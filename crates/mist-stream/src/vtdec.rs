//! VideoToolbox hardware H.264 decoder (macOS). Takes Annex-B access units, decodes synchronously,
//! hands the resulting CVPixelBuffer to a caller-supplied closure-free counter/slot.
#![allow(non_snake_case, non_camel_case_types, clippy::missing_safety_doc)]
use anyhow::{Result, bail};
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

type OSStatus = i32;
type CFTypeRef = *const c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}

#[repr(C)]
struct OutputCallbackRecord {
    cb: extern "C" fn(*mut c_void, *mut c_void, OSStatus, u32, *mut c_void, CMTime, CMTime),
    refcon: *mut c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: CFTypeRef);
    fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    static kCFBooleanTrue: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: [u8; 64];
    static kCFTypeDictionaryValueCallBacks: [u8; 64];
    fn CFNumberCreate(alloc: CFTypeRef, ty: isize, v: *const c_void) -> CFTypeRef;
    fn CFDictionaryCreate(alloc: CFTypeRef, keys: *const CFTypeRef, vals: *const CFTypeRef, n: isize, kcb: *const c_void, vcb: *const c_void) -> CFTypeRef;
}
#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(alloc: CFTypeRef, count: usize, ptrs: *const *const u8, sizes: *const usize, nal_hdr_len: i32, out: *mut CFTypeRef) -> OSStatus;
    fn CMBlockBufferCreateWithMemoryBlock(alloc: CFTypeRef, mem: *mut c_void, len: usize, block_alloc: CFTypeRef, custom: *const c_void, offset: usize, data_len: usize, flags: u32, out: *mut CFTypeRef) -> OSStatus;
    fn CMBlockBufferReplaceDataBytes(src: *const c_void, block: CFTypeRef, offset: usize, len: usize) -> OSStatus;
    fn CMSampleBufferCreateReady(alloc: CFTypeRef, data: CFTypeRef, fmt: CFTypeRef, n: isize, nt: isize, timing: *const c_void, ns: isize, sizes: *const usize, out: *mut CFTypeRef) -> OSStatus;
}
#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    fn VTDecompressionSessionCreate(alloc: CFTypeRef, fmt: CFTypeRef, spec: CFTypeRef, attrs: CFTypeRef, cb: *const OutputCallbackRecord, out: *mut CFTypeRef) -> OSStatus;
    fn VTDecompressionSessionDecodeFrame(s: CFTypeRef, sample: CFTypeRef, flags: u32, refcon: *mut c_void, info: *mut u32) -> OSStatus;
    fn VTDecompressionSessionInvalidate(s: CFTypeRef);
    fn VTSessionSetProperty(s: CFTypeRef, key: CFTypeRef, val: CFTypeRef) -> OSStatus;
    static kVTDecompressionPropertyKey_RealTime: CFTypeRef;
}
#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    fn CVPixelBufferGetWidth(b: *mut c_void) -> usize;
    fn CVPixelBufferGetHeight(b: *mut c_void) -> usize;
    fn CVPixelBufferGetBytesPerRow(b: *mut c_void) -> usize;
    fn CVPixelBufferGetBaseAddress(b: *mut c_void) -> *const u8;
    fn CVPixelBufferLockBaseAddress(b: *mut c_void, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(b: *mut c_void, flags: u64) -> i32;
    static kCVPixelBufferPixelFormatTypeKey: CFTypeRef;
}

struct Shared {
    frames: AtomicU64,
    errors: AtomicU64,
    last: AtomicPtr<c_void>, // retained CVPixelBuffer of the latest decoded frame
}

extern "C" fn on_frame(refcon: *mut c_void, _src: *mut c_void, status: OSStatus, _flags: u32, img: *mut c_void, _pts: CMTime, _dur: CMTime) {
    let sh = unsafe { &*(refcon as *const Shared) };
    if status != 0 || img.is_null() {
        sh.errors.fetch_add(1, Ordering::SeqCst);
        return;
    }
    unsafe { CFRetain(img as CFTypeRef) };
    let old = sh.last.swap(img, Ordering::SeqCst);
    if !old.is_null() {
        unsafe { CFRelease(old as CFTypeRef) };
    }
    sh.frames.fetch_add(1, Ordering::SeqCst);
}

pub struct VtDecoder {
    sh: Box<Shared>,
    fmt: CFTypeRef,
    sess: CFTypeRef,
    sps: Vec<u8>,
    pps: Vec<u8>,
    bgra: bool,
}

fn split_annexb(d: &[u8]) -> Vec<&[u8]> {
    let mut starts = vec![];
    let mut i = 0;
    while i + 3 <= d.len() {
        if d[i] == 0 && d[i + 1] == 0 && d[i + 2] == 1 {
            starts.push((i, i + 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = vec![];
    for (k, &(_, s)) in starts.iter().enumerate() {
        let mut e = if k + 1 < starts.len() { starts[k + 1].0 } else { d.len() };
        while e > s && d[e - 1] == 0 {
            e -= 1;
        }
        if e > s {
            out.push(&d[s..e]);
        }
    }
    out
}

impl VtDecoder {
    /// `bgra`: have VideoToolbox convert output to 32-bit BGRA (needed for `copy_bgra`).
    pub fn new(bgra: bool) -> Self {
        VtDecoder {
            bgra, sh: Box::new(Shared { frames: AtomicU64::new(0), errors: AtomicU64::new(0), last: AtomicPtr::new(null_mut()) }), fmt: null(), sess: null(), sps: vec![], pps: vec![] }
    }

    fn reset(&mut self) {
        unsafe {
            if !self.sess.is_null() {
                VTDecompressionSessionInvalidate(self.sess);
                CFRelease(self.sess);
                self.sess = null();
            }
            if !self.fmt.is_null() {
                CFRelease(self.fmt);
                self.fmt = null();
            }
        }
    }

    fn open(&mut self) -> Result<()> {
        self.reset();
        unsafe {
            let ptrs = [self.sps.as_ptr(), self.pps.as_ptr()];
            let sizes = [self.sps.len(), self.pps.len()];
            let mut fmt: CFTypeRef = null();
            let st = CMVideoFormatDescriptionCreateFromH264ParameterSets(null(), 2, ptrs.as_ptr(), sizes.as_ptr(), 4, &mut fmt);
            if st != 0 {
                bail!("CMVideoFormatDescriptionCreateFromH264ParameterSets {st}");
            }
            let rec = OutputCallbackRecord { cb: on_frame, refcon: &*self.sh as *const Shared as *mut c_void };
            let mut sess: CFTypeRef = null();
            // ask VideoToolbox to output BGRA (colour conversion done by the decoder/GPU, not the CPU)
            let attrs = if self.bgra {
                let fmt32: i32 = 0x42475241; // 'BGRA'
                let num = CFNumberCreate(null(), 3, &fmt32 as *const i32 as *const c_void);
                let keys = [kCVPixelBufferPixelFormatTypeKey];
                let vals = [num];
                let d = CFDictionaryCreate(null(), keys.as_ptr(), vals.as_ptr(), 1, kCFTypeDictionaryKeyCallBacks.as_ptr() as *const c_void, kCFTypeDictionaryValueCallBacks.as_ptr() as *const c_void);
                CFRelease(num);
                d
            } else {
                null()
            };
            let st = VTDecompressionSessionCreate(null(), fmt, null(), attrs, &rec, &mut sess);
            if !attrs.is_null() {
                CFRelease(attrs);
            }
            if st != 0 {
                bail!("VTDecompressionSessionCreate {st}");
            }
            VTSessionSetProperty(sess, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);
            self.fmt = fmt;
            self.sess = sess;
        }
        Ok(())
    }

    /// Decode one Annex-B access unit. Returns true if a picture was produced.
    pub fn decode(&mut self, annexb: &[u8]) -> Result<bool> {
        let mut avcc: Vec<u8> = Vec::with_capacity(annexb.len() + 16);
        let (mut sps, mut pps) = (None, None);
        for nal in split_annexb(annexb) {
            match nal[0] & 0x1f {
                7 => sps = Some(nal.to_vec()),
                8 => pps = Some(nal.to_vec()),
                1 | 5 => {
                    avcc.extend_from_slice(&(nal.len() as u32).to_be_bytes());
                    avcc.extend_from_slice(nal);
                }
                _ => {}
            }
        }
        if let (Some(s), Some(p)) = (sps, pps) {
            if s != self.sps || p != self.pps || self.sess.is_null() {
                self.sps = s;
                self.pps = p;
                self.open()?;
            }
        }
        if self.sess.is_null() || avcc.is_empty() {
            return Ok(false);
        }
        let before = self.sh.frames.load(Ordering::SeqCst);
        unsafe {
            let mut blk: CFTypeRef = null();
            let st = CMBlockBufferCreateWithMemoryBlock(null(), null_mut(), avcc.len(), null(), null(), 0, avcc.len(), 1, &mut blk);
            if st != 0 {
                bail!("CMBlockBufferCreate {st}");
            }
            let st = CMBlockBufferReplaceDataBytes(avcc.as_ptr() as *const c_void, blk, 0, avcc.len());
            if st != 0 {
                CFRelease(blk);
                bail!("CMBlockBufferReplaceDataBytes {st}");
            }
            let size = avcc.len();
            let mut sb: CFTypeRef = null();
            let st = CMSampleBufferCreateReady(null(), blk, self.fmt, 1, 0, null(), 1, &size, &mut sb);
            CFRelease(blk);
            if st != 0 {
                bail!("CMSampleBufferCreateReady {st}");
            }
            let mut info = 0u32;
            let st = VTDecompressionSessionDecodeFrame(self.sess, sb, 0, null_mut(), &mut info);
            CFRelease(sb);
            if st != 0 {
                bail!("VTDecompressionSessionDecodeFrame {st}");
            }
        }
        Ok(self.sh.frames.load(Ordering::SeqCst) > before)
    }

    /// Copy the latest decoded picture into `out` (0xAARRGGBB little-endian pixels). Needs `new(true)`.
    pub fn copy_bgra(&self, out: &mut Vec<u32>) -> Option<(usize, usize)> {
        let p = self.sh.last.load(Ordering::SeqCst);
        if p.is_null() {
            return None;
        }
        unsafe {
            if CVPixelBufferLockBaseAddress(p, 1) != 0 {
                return None;
            }
            let (w, h, stride, base) = (CVPixelBufferGetWidth(p), CVPixelBufferGetHeight(p), CVPixelBufferGetBytesPerRow(p), CVPixelBufferGetBaseAddress(p));
            out.resize(w * h, 0);
            for y in 0..h {
                std::ptr::copy_nonoverlapping(base.add(y * stride), out.as_mut_ptr().add(y * w) as *mut u8, w * 4);
            }
            CVPixelBufferUnlockBaseAddress(p, 1);
            Some((w, h))
        }
    }

    pub fn errors(&self) -> u64 {
        self.sh.errors.load(Ordering::SeqCst)
    }

    /// Size of the latest decoded picture, if any.
    pub fn last_size(&self) -> Option<(usize, usize)> {
        let p = self.sh.last.load(Ordering::SeqCst);
        if p.is_null() { None } else { Some(unsafe { (CVPixelBufferGetWidth(p), CVPixelBufferGetHeight(p)) }) }
    }
}

impl Drop for VtDecoder {
    fn drop(&mut self) {
        self.reset();
        let p = self.sh.last.swap(null_mut(), Ordering::SeqCst);
        if !p.is_null() {
            unsafe { CFRelease(p as CFTypeRef) };
        }
    }
}
