//! Deferred file clipboard protocol, safe path sanitization, directory scanning,
//! and on-demand streaming over QUIC bidirectional streams (tag 'F').
//!
//! Design:
//! - Copy sends only `FileOffer` metadata (relative paths, sizes, dir flags, mtime) — zero file bytes read.
//! - Paste opens a QUIC bi-stream `[b'F'][offer_id u64][file_index u32][offset u64]`.
//! - Host replies `[status u8][file_size u64]` followed by raw bytes streamed in 64 KiB chunks.
//! - Dropping the reader cancels the QUIC stream immediately (`stop_sending`), stopping disk reads on the host.

use anyhow::{Context, Result, anyhow, bail};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;
use tokio::io::AsyncReadExt;

use crate::net::BI_FILE_FETCH;

pub const FETCH_STATUS_OK: u8 = 0;
pub const FETCH_STATUS_NOT_FOUND: u8 = 1;
pub const FETCH_STATUS_ERR: u8 = 2;

const MAX_OFFERS_KEPT: usize = 4;
const MAX_OFFER_ENTRIES: usize = 65_536;
const CHUNK_SIZE: usize = 64 * 1024;

/// File paths read from the local clipboard, bound to the identity allowed to touch them.
///
/// An ordinary interactive process owns its clipboard files through its own token. The Windows
/// SYSTEM service only receives files from the interactive user's session, so every directory
/// listing and file open for that offer must run as that captured user, never as SYSTEM.
#[derive(Clone)]
pub struct ClipboardFiles {
    pub paths: Vec<PathBuf>,
    pub(crate) origin: FileOrigin,
}

impl std::fmt::Debug for ClipboardFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardFiles").field("paths", &self.paths).finish_non_exhaustive()
    }
}

#[cfg(windows)]
#[derive(Clone)]
pub enum FileOrigin {
    /// Clipboard of the ordinary (non-SYSTEM) process itself.
    CurrentUser,
    /// SYSTEM service: files were read by the active interactive user this token belongs to.
    InteractiveUser(Arc<super::win_ole::ClipboardUser>),
}

#[cfg(not(windows))]
#[derive(Clone, Copy)]
pub enum FileOrigin {
    CurrentUser,
}

impl ClipboardFiles {
    /// Files read from the clipboard by the current ordinary user process.
    pub fn current_user(paths: Vec<PathBuf>) -> Self {
        Self { paths, origin: FileOrigin::CurrentUser }
    }

    #[cfg(windows)]
    pub(crate) fn interactive_user(paths: Vec<PathBuf>, user: Arc<super::win_ole::ClipboardUser>) -> Self {
        Self { paths, origin: FileOrigin::InteractiveUser(user) }
    }
}

/// SYSTEM must never enumerate or open clipboard files with its own token, and an interactive
/// user token is only meaningful inside the SYSTEM service that captured it.
#[cfg(windows)]
fn ensure_file_origin_matches_process(origin: &FileOrigin, running_as_system: bool) -> Result<()> {
    match origin {
        FileOrigin::CurrentUser if running_as_system => {
            bail!("refusing clipboard file access with the SYSTEM token");
        }
        FileOrigin::InteractiveUser(_) if !running_as_system => {
            bail!("interactive-user clipboard files are only valid in the SYSTEM service");
        }
        _ => Ok(()),
    }
}

/// Runs `f` synchronously with the clipboard owner's file access. On Windows SYSTEM this installs
/// the captured interactive user's token for the duration of `f` only and reverts on return.
fn with_file_origin<T>(origin: &FileOrigin, f: impl FnOnce() -> T) -> Result<T> {
    #[cfg(windows)]
    {
        let running_as_system = super::win_ole::process_is_system().context("cannot confirm the file access identity")?;
        ensure_file_origin_matches_process(origin, running_as_system)?;
        match origin {
            FileOrigin::CurrentUser => Ok(f()),
            FileOrigin::InteractiveUser(user) => user.run(f),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = origin;
        Ok(f())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// Forward-slash separated relative path, e.g. `"docs/readme.txt"` or `"docs"`.
    pub rel_path: String,
    pub size: u64,
    pub is_dir: bool,
    pub mtime_sec: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileOffer {
    pub offer_id: u64,
    pub entries: Vec<FileEntry>,
}

const WIN_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitize a single path component for cross-platform safety (Windows-incompatible chars & reserved names).
pub fn sanitize_component(raw: &str) -> Result<String> {
    if raw.is_empty() || raw == "." || raw == ".." {
        bail!("illegal path component: {raw:?}");
    }
    if raw.contains('\0') {
        bail!("NUL byte in path component");
    }
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let bad = matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || (ch as u32) < 0x20;
        s.push(if bad { '_' } else { ch });
    }
    // Windows forbids trailing spaces or dots in filenames.
    while s.ends_with(' ') || s.ends_with('.') {
        s.pop();
    }
    if s.is_empty() || s == "." || s == ".." {
        s = "_".to_string();
    }
    let stem = s.split('.').next().unwrap_or("");
    if WIN_RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
        if let Some(dot) = s.find('.') {
            s.insert(dot, '_');
        } else {
            s.push('_');
        }
    }
    Ok(s)
}

/// Validate and sanitize a relative path from the wire or local scan.
/// Rejects absolute paths, drive prefixes, `..`, `.`, and NUL bytes.
pub fn sanitize_rel_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("empty or NUL path");
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        bail!("absolute path rejected: {raw:?}");
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        bail!("drive-prefixed path rejected: {raw:?}");
    }
    let mut parts = Vec::new();
    for seg in raw.split(|c| c == '/' || c == '\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            bail!("path traversal segment rejected: {raw:?}");
        }
        parts.push(sanitize_component(seg)?);
    }
    if parts.is_empty() {
        bail!("no valid path components in {raw:?}");
    }
    Ok(parts.join("/"))
}

/// Join `dest_root` with a validated relative path, guaranteeing the result stays inside `dest_root`.
pub fn safe_join(dest_root: &Path, rel_path: &str) -> Result<PathBuf> {
    let clean = sanitize_rel_path(rel_path)?;
    let mut out = dest_root.to_path_buf();
    for seg in clean.split('/') {
        let p = Path::new(seg);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(os)), None) => out.push(os),
            _ => bail!("unsafe path component after sanitize: {seg:?}"),
        }
    }
    if !out.starts_with(dest_root) {
        bail!("resolved path escaped destination root");
    }
    Ok(out)
}

/// Deduplicate case-insensitive collisions (e.g. macOS `Foo.txt` + `foo.txt` pasted onto Windows).
fn dedup_case_insensitive(entries: &mut [FileEntry]) {
    let mut seen: HashSet<String> = HashSet::new();
    // Map renamed directory prefixes so children follow their parent folder's new name.
    let mut dir_renames: HashMap<String, String> = HashMap::new();

    for e in entries.iter_mut() {
        // Apply any parent directory renames first.
        let mut cur = e.rel_path.clone();
        for (old_p, new_p) in &dir_renames {
            if let Some(rest) = cur.strip_prefix(&format!("{old_p}/")) {
                cur = format!("{new_p}/{rest}");
            }
        }
        let orig = cur.clone();
        let mut candidate = cur;
        let mut suffix = 2usize;
        while !seen.insert(candidate.to_lowercase()) {
            let (parent, name) = match candidate.rsplit_once('/') {
                Some((p, n)) => (Some(p.to_string()), n.to_string()),
                None => (None, candidate.clone()),
            };
            let base = orig.rsplit_once('/').map(|(_, n)| n).unwrap_or(&orig);
            let new_name = if e.is_dir {
                format!("{base} ({suffix})")
            } else if let Some((stem, ext)) = base.rsplit_once('.') {
                if !stem.is_empty() {
                    format!("{stem} ({suffix}).{ext}")
                } else {
                    format!("{base} ({suffix})")
                }
            } else {
                format!("{base} ({suffix})")
            };
            let _ = name;
            candidate = match parent {
                Some(p) => format!("{p}/{new_name}"),
                None => new_name,
            };
            suffix += 1;
        }
        if e.is_dir && candidate != orig {
            dir_renames.insert(orig, candidate.clone());
        }
        e.rel_path = candidate;
    }
}

pub fn encode_offer(offer: &FileOffer) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&offer.offer_id.to_le_bytes());
    out.extend_from_slice(&(offer.entries.len() as u32).to_le_bytes());
    for e in &offer.entries {
        let pb = e.rel_path.as_bytes();
        out.push(if e.is_dir { 1 } else { 0 });
        out.extend_from_slice(&e.size.to_le_bytes());
        out.extend_from_slice(&e.mtime_sec.to_le_bytes());
        out.extend_from_slice(&(pb.len() as u16).to_le_bytes());
        out.extend_from_slice(pb);
    }
    out
}

pub fn decode_offer(mut b: &[u8]) -> Result<FileOffer> {
    if b.len() < 12 {
        bail!("file offer truncated");
    }
    let offer_id = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let count = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    if count > MAX_OFFER_ENTRIES {
        bail!("too many file offer entries: {count}");
    }
    b = &b[12..];
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if b.len() < 1 + 8 + 8 + 2 {
            bail!("file offer entry header truncated");
        }
        let is_dir = (b[0] & 1) != 0;
        let size = u64::from_le_bytes(b[1..9].try_into().unwrap());
        let mtime_sec = i64::from_le_bytes(b[9..17].try_into().unwrap());
        let plen = u16::from_le_bytes(b[17..19].try_into().unwrap()) as usize;
        b = &b[19..];
        if b.len() < plen {
            bail!("file offer path truncated");
        }
        let raw_path = std::str::from_utf8(&b[..plen]).context("non-UTF8 path in offer")?;
        let rel_path = sanitize_rel_path(raw_path)?;
        b = &b[plen..];
        entries.push(FileEntry { rel_path, size, is_dir, mtime_sec });
    }
    dedup_case_insensitive(&mut entries);
    Ok(FileOffer { offer_id, entries })
}

fn mtime_secs(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn walk_dir_rec(
    base_rel: &str,
    dir_path: &Path,
    entries: &mut Vec<FileEntry>,
    local_paths: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut children: Vec<_> = std::fs::read_dir(dir_path)?.filter_map(|e| e.ok()).collect();
    children.sort_by_key(|e| e.file_name());
    for ch in children {
        if entries.len() >= MAX_OFFER_ENTRIES {
            break;
        }
        let p = ch.path();
        let meta = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            // Skip symlinks for security (never escape user's copied tree).
            continue;
        }
        let name = ch.file_name().to_string_lossy().into_owned();
        let clean_name = sanitize_component(&name)?;
        let rel = format!("{base_rel}/{clean_name}");
        if meta.is_dir() {
            entries.push(FileEntry { rel_path: rel.clone(), size: 0, is_dir: true, mtime_sec: mtime_secs(&meta) });
            local_paths.push(p.clone());
            walk_dir_rec(&rel, &p, entries, local_paths)?;
        } else if meta.is_file() {
            entries.push(FileEntry { rel_path: rel, size: meta.len(), is_dir: false, mtime_sec: mtime_secs(&meta) });
            local_paths.push(p);
        }
    }
    Ok(())
}

/// Scan local paths (files and/or folders) into a `FileOffer` + parallel `Vec<PathBuf>`
/// without opening or reading any file contents.
pub fn scan_paths(paths: &[PathBuf], offer_id: u64) -> Result<(FileOffer, Vec<PathBuf>)> {
    let mut entries = Vec::new();
    let mut local_paths = Vec::new();
    for p in paths {
        let meta = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(fname) = p.file_name() else { continue };
        let clean_name = sanitize_component(&fname.to_string_lossy())?;
        if meta.is_dir() {
            entries.push(FileEntry { rel_path: clean_name.clone(), size: 0, is_dir: true, mtime_sec: mtime_secs(&meta) });
            local_paths.push(p.clone());
            walk_dir_rec(&clean_name, p, &mut entries, &mut local_paths)?;
        } else if meta.is_file() {
            entries.push(FileEntry { rel_path: clean_name, size: meta.len(), is_dir: false, mtime_sec: mtime_secs(&meta) });
            local_paths.push(p.clone());
        }
    }
    dedup_case_insensitive(&mut entries);
    Ok((FileOffer { offer_id, entries }, local_paths))
}

struct OpenedLocalFile {
    file: std::fs::File,
    size: u64,
}

/// Opens an offered file synchronously with exactly the clipboard owner's file access. The
/// returned handle carries only the access granted to that identity; reads never reopen the path.
fn open_offered_file(origin: &FileOrigin, path: &Path, offset: u64) -> Result<OpenedLocalFile> {
    with_file_origin(origin, || -> Result<OpenedLocalFile> {
        let mut file = std::fs::File::open(path).with_context(|| format!("open offered file {}", path.display()))?;
        let meta = file.metadata().with_context(|| format!("read metadata of {}", path.display()))?;
        if !meta.is_file() {
            bail!("offered path is not a regular file: {}", path.display());
        }
        let size = meta.len();
        if offset > 0 {
            file.seek(SeekFrom::Start(offset.min(size))).context("seek offered file")?;
        }
        Ok(OpenedLocalFile { file, size })
    })?
}

struct StoredOffer {
    offer_id: u64,
    local_paths: Vec<PathBuf>,
    origin: FileOrigin,
}

/// Host-side store of recently offered file lists, serving only explicitly copied paths on demand.
#[derive(Clone, Default)]
pub struct OfferStore {
    inner: Arc<Mutex<VecDeque<StoredOffer>>>,
    next_id: Arc<AtomicU64>,
    fetch_count: Arc<AtomicU64>,
    bytes_served: Arc<AtomicU64>,
    cancelled_count: Arc<AtomicU64>,
}

impl OfferStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::new())),
            next_id: Arc::new(AtomicU64::new(1)),
            fetch_count: Arc::new(AtomicU64::new(0)),
            bytes_served: Arc::new(AtomicU64::new(0)),
            cancelled_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Enumerates the copied paths under the clipboard owner's own file access. If that access
    /// cannot be established (SYSTEM without a current interactive user, locked, switched user),
    /// no offer is stored and nothing is listed.
    pub fn register_files(&self, files: ClipboardFiles) -> Result<FileOffer> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ClipboardFiles { paths, origin } = files;
        let (offer, local_paths) = with_file_origin(&origin, || scan_paths(&paths, id))??;
        let mut q = self.inner.lock().unwrap();
        q.push_back(StoredOffer { offer_id: id, local_paths, origin });
        while q.len() > MAX_OFFERS_KEPT {
            q.pop_front();
        }
        Ok(offer)
    }

    pub fn lookup(&self, offer_id: u64, file_index: u32) -> Option<(PathBuf, FileOrigin)> {
        let q = self.inner.lock().unwrap();
        q.iter()
            .find(|o| o.offer_id == offer_id)
            .and_then(|o| o.local_paths.get(file_index as usize).map(|path| (path.clone(), o.origin.clone())))
    }

    pub fn fetch_count(&self) -> u64 {
        self.fetch_count.load(Ordering::Relaxed)
    }

    pub fn bytes_served(&self) -> u64 {
        self.bytes_served.load(Ordering::Relaxed)
    }

    pub fn cancelled_count(&self) -> u64 {
        self.cancelled_count.load(Ordering::Relaxed)
    }

    /// Serve one incoming QUIC bi-stream file fetch (the leading `BI_FILE_FETCH` byte was already read).
    pub async fn serve_fetch_stream(&self, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
        let mut req = [0u8; 8 + 4 + 8];
        if recv.read_exact(&mut req).await.is_err() {
            return;
        }
        let offer_id = u64::from_le_bytes(req[0..8].try_into().unwrap());
        let file_index = u32::from_le_bytes(req[8..12].try_into().unwrap());
        let offset = u64::from_le_bytes(req[12..20].try_into().unwrap());

        let Some((path, origin)) = self.lookup(offer_id, file_index) else {
            let mut hdr = [0u8; 9];
            hdr[0] = FETCH_STATUS_NOT_FOUND;
            let _ = send.write_all(&hdr).await;
            let _ = send.finish();
            return;
        };

        // Open on a blocking worker: the SYSTEM service impersonates the interactive user for
        // this whole synchronous open, and the guard reverts before the future is polled again.
        // There is no fallback to opening the path with the service's own SYSTEM token.
        let opened = tokio::task::spawn_blocking(move || open_offered_file(&origin, &path, offset)).await;
        let Ok(Ok(opened)) = opened else {
            let mut hdr = [0u8; 9];
            hdr[0] = FETCH_STATUS_ERR;
            let _ = send.write_all(&hdr).await;
            let _ = send.finish();
            return;
        };
        let size = opened.size;
        let mut f = tokio::fs::File::from_std(opened.file);

        self.fetch_count.fetch_add(1, Ordering::Relaxed);
        let mut hdr = [0u8; 9];
        hdr[0] = FETCH_STATUS_OK;
        hdr[1..9].copy_from_slice(&size.to_le_bytes());
        if send.write_all(&hdr).await.is_err() {
            self.cancelled_count.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = match f.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            if send.write_all(&buf[..n]).await.is_err() {
                // Peer cancelled (`stop_sending` or dropped stream) — stop reading disk immediately.
                self.cancelled_count.fetch_add(1, Ordering::Relaxed);
                return;
            }
            self.bytes_served.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = send.finish();
    }
}

/// Blocking streaming reader returned to clipboard consumers (such as Windows `IStream::Read`).
/// Dropping this reader cancels any in-flight remote transfer.
pub trait FileStreamReader: Send {
    fn total_size(&self) -> u64;
    fn read_some(&mut self, dst: &mut [u8]) -> Result<usize>;
}

/// Abstraction for fetching a remote file's bytes on demand.
pub trait FileFetcher: Send + Sync {
    fn open_file(&self, offer_id: u64, file_index: u32, offset: u64) -> Result<Box<dyn FileStreamReader>>;
}

/// QUIC-backed on-demand file fetcher using a tokio runtime handle and live `quinn::Connection`.
#[derive(Clone)]
pub struct QuicFileFetcher {
    access: Option<super::ClipAccess>,
    conn: quinn::Connection,
    rt: tokio::runtime::Handle,
}

impl QuicFileFetcher {
    pub fn new(conn: quinn::Connection, rt: tokio::runtime::Handle) -> Self {
        Self { conn, rt, access: None }
    }

    #[cfg(windows)]
    pub(super) fn with_access(mut self, access: super::ClipAccess) -> Self {
        self.access = Some(access);
        self
    }
}

fn check_access(access: &Option<super::ClipAccess>) -> Result<()> {
    // Deferred fetch of an already-copied remote file is allowed while the viewer is still
    // connected and its tab selected, even if foreground moved to Explorer/Notepad.
    if access
        .as_ref()
        .is_some_and(|policy| !policy.allows_deferred_file_fetch())
    {
        anyhow::bail!("clipboard is no longer active");
    }
    Ok(())
}

struct QuicStreamReader {
    access: Option<super::ClipAccess>,
    total_size: u64,
    rx: std::sync::mpsc::Receiver<Result<Vec<u8>>>,
    cur: Vec<u8>,
    cur_pos: usize,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for QuicStreamReader {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl FileStreamReader for QuicStreamReader {
    fn total_size(&self) -> u64 {
        self.total_size
    }

    fn read_some(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        while self.cur_pos >= self.cur.len() {
            check_access(&self.access)?;
            match self.rx.recv_timeout(std::time::Duration::from_millis(100)) {
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Ok(Ok(chunk)) => {
                    if chunk.is_empty() {
                        return Ok(0);
                    }
                    self.cur = chunk;
                    self.cur_pos = 0;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(0),
            }
        }
        check_access(&self.access)?;
        let avail = self.cur.len() - self.cur_pos;
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&self.cur[self.cur_pos..self.cur_pos + take]);
        self.cur_pos += take;
        Ok(take)
    }
}

impl FileFetcher for QuicFileFetcher {
    fn open_file(&self, offer_id: u64, file_index: u32, offset: u64) -> Result<Box<dyn FileStreamReader>> {
        check_access(&self.access)?;
        let access = self.access.clone();
        let conn = self.conn.clone();
        let (hdr_tx, hdr_rx) = std::sync::mpsc::sync_channel::<Result<u64>>(1);
        // Bounded channel provides natural backpressure so huge files never blow up RAM.
        let (chunk_tx, chunk_rx) = std::sync::mpsc::sync_channel::<Result<Vec<u8>>>(8);
        let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();

        self.rt.spawn(async move {
            let opened = tokio::select! {
                _ = &mut cancel_rx => return,
                result = conn.open_bi() => result,
            };
            let (mut send, mut recv) = match opened {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = hdr_tx.send(Err(anyhow!("open_bi failed: {e}")));
                    return;
                }
            };
            if let Err(e) = check_access(&access) {
                let _ = hdr_tx.send(Err(e));
                return;
            }
            let mut req = [0u8; 21];
            req[0] = BI_FILE_FETCH;
            req[1..9].copy_from_slice(&offer_id.to_le_bytes());
            req[9..13].copy_from_slice(&file_index.to_le_bytes());
            req[13..21].copy_from_slice(&offset.to_le_bytes());
            if let Err(e) = send.write_all(&req).await {
                let _ = hdr_tx.send(Err(anyhow!("send file req failed: {e}")));
                return;
            }
            let _ = send.finish();

            let mut hdr = [0u8; 9];
            let header = tokio::select! {
                _ = &mut cancel_rx => return,
                result = recv.read_exact(&mut hdr) => result,
            };
            if let Err(e) = header {
                let _ = hdr_tx.send(Err(anyhow!("read file resp hdr failed: {e}")));
                return;
            }
            if hdr[0] != FETCH_STATUS_OK {
                let _ = hdr_tx.send(Err(anyhow!("remote file fetch status={}", hdr[0])));
                return;
            }
            let total_size = u64::from_le_bytes(hdr[1..9].try_into().unwrap());
            let _ = hdr_tx.send(Ok(total_size));

            let mut buf = vec![0u8; CHUNK_SIZE];
            loop {
                if let Err(e) = check_access(&access) {
                    let _ = chunk_tx.send(Err(e));
                    return;
                }
                tokio::select! {
                    _ = &mut cancel_rx => {
                        let _ = recv.stop(0u32.into());
                        return;
                    }
                    res = recv.read(&mut buf) => {
                        match res {
                            Ok(Some(n)) if n > 0 => {
                                if chunk_tx.send(Ok(buf[..n].to_vec())).is_err() {
                                    let _ = recv.stop(0u32.into());
                                    return;
                                }
                            }
                            Ok(_) => {
                                let _ = chunk_tx.send(Ok(Vec::new()));
                                return;
                            }
                            Err(e) => {
                                let _ = chunk_tx.send(Err(anyhow!("file stream read error: {e}")));
                                return;
                            }
                        }
                    }
                }
            }
        });

        let start = std::time::Instant::now();
        let total_size = loop {
            check_access(&self.access)?;
            if start.elapsed() >= std::time::Duration::from_secs(30) {
                anyhow::bail!("file fetch header timeout");
            }
            match hdr_rx.recv_timeout(std::time::Duration::from_millis(100)) {
                Ok(size) => break size?,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => anyhow::bail!("file fetch worker dropped"),
            }
        };
        check_access(&self.access)?;
        Ok(Box::new(QuicStreamReader {
            access: self.access.clone(),
            total_size,
            rx: chunk_rx,
            cur: Vec::new(),
            cur_pos: 0,
            cancel_tx: Some(cancel_tx),
        }))
    }
}

#[test]
fn delayed_fetch_observes_focus_loss_even_with_buffered_data() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let active = std::sync::Arc::new(AtomicBool::new(true));
    let access = super::ClipAccess {
        paused: std::sync::Arc::new(AtomicBool::new(false)),
        viewer_active: Some(active.clone()),
        viewer_selected: None,
    };
    let mut stream = QuicStreamReader {
        access: Some(access), total_size: 2, rx: std::sync::mpsc::channel().1,
        cur: vec![1, 2], cur_pos: 0, cancel_tx: None,
    };
    assert_eq!(stream.read_some(&mut [0]).unwrap(), 1);
    active.store(false, Ordering::Release);
    assert!(stream.read_some(&mut [0]).is_err());
}

#[test]
fn deferred_fetch_survives_focus_loss_on_selected_tab_but_stops_on_tab_close_or_view_only() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let focused = Arc::new(AtomicBool::new(false)); // another local app owns foreground
    let selected = Arc::new(AtomicBool::new(true)); // still the current visible viewer tab
    let paused = Arc::new(AtomicBool::new(false));
    let access = super::ClipAccess {
        paused: paused.clone(),
        viewer_active: Some(focused.clone()),
        viewer_selected: Some(selected.clone()),
    };
    let mut stream = QuicStreamReader {
        access: Some(access.clone()), total_size: 2, rx: std::sync::mpsc::channel().1,
        cur: vec![1, 2], cur_pos: 0, cancel_tx: None,
    };
    // Focus moved to Explorer: new sync is paused, but already-copied remote file bytes still flow.
    assert!(access.is_paused());
    assert_eq!(stream.read_some(&mut [0]).unwrap(), 1);
    assert!(check_access(&Some(access.clone())).is_ok());

    // Switched to another tab (visible=false): fetch is cut off.
    selected.store(false, Ordering::Release);
    assert!(check_access(&Some(access.clone())).is_err());
    // Even if the tab becomes visible again, View-Only must refuse deferred fetch.
    selected.store(true, Ordering::Release);
    paused.store(true, Ordering::Release);
    assert!(check_access(&Some(access.clone())).is_err());
    paused.store(false, Ordering::Release);
    assert!(check_access(&Some(access.clone())).is_ok());

    // Disconnected: selected cleared -> refused even while the focus flag is still true.
    focused.store(true, Ordering::Release);
    selected.store(false, Ordering::Release);
    assert!(check_access(&Some(access.clone())).is_err());
    assert!(stream.read_some(&mut [0]).is_err());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_blocks_traversal_and_cleans_win_chars() {
        assert!(sanitize_rel_path("../secret.txt").is_err());
        assert!(sanitize_rel_path("a/../../b").is_err());
        assert!(sanitize_rel_path("/etc/passwd").is_err());
        assert!(sanitize_rel_path("C:\\Windows\\win.ini").is_err());
        assert!(sanitize_rel_path("foo\0bar").is_err());
        assert_eq!(sanitize_rel_path("dir/a:b*c?.txt").unwrap(), "dir/a_b_c_.txt");
        assert_eq!(sanitize_rel_path("CON.txt").unwrap(), "CON_.txt");
        assert_eq!(sanitize_rel_path("folder/中文檔名.txt").unwrap(), "folder/中文檔名.txt");
    }

    #[test]
    fn offer_roundtrip_and_case_dedup() {
        let offer = FileOffer {
            offer_id: 42,
            entries: vec![
                FileEntry { rel_path: "Notes.txt".into(), size: 10, is_dir: false, mtime_sec: 1700000000 },
                FileEntry { rel_path: "notes.txt".into(), size: 20, is_dir: false, mtime_sec: 1700000001 },
                FileEntry { rel_path: "sub".into(), size: 0, is_dir: true, mtime_sec: 1700000002 },
                FileEntry { rel_path: "sub/檔案.bin".into(), size: 1024, is_dir: false, mtime_sec: 1700000003 },
            ],
        };
        let wire = encode_offer(&offer);
        let decoded = decode_offer(&wire).unwrap();
        assert_eq!(decoded.offer_id, 42);
        assert_eq!(decoded.entries.len(), 4);
        assert_eq!(decoded.entries[0].rel_path, "Notes.txt");
        assert_eq!(decoded.entries[1].rel_path, "notes (2).txt");
        assert_eq!(decoded.entries[3].rel_path, "sub/檔案.bin");
    }

    #[test]
    fn safe_join_never_escapes() {
        let root = PathBuf::from("C:\\temp\\paste");
        assert!(safe_join(&root, "a/b.txt").unwrap().starts_with(&root));
        assert!(safe_join(&root, "../escape.txt").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn system_process_refuses_current_user_clipboard_file_origin() {
        // A SYSTEM service must never enumerate or open files with its own token.
        assert!(ensure_file_origin_matches_process(&FileOrigin::CurrentUser, true).is_err());
        assert!(ensure_file_origin_matches_process(&FileOrigin::CurrentUser, false).is_ok());
    }

    #[test]
    fn ordinary_user_offers_and_opens_files_from_the_requested_offset() {
        use std::io::Read;
        let path = std::env::temp_dir().join(format!("mist-clip-origin-test-{}.txt", std::process::id()));
        std::fs::write(&path, b"abcdef").unwrap();

        let store = OfferStore::new();
        let offer = store.register_files(ClipboardFiles::current_user(vec![path.clone()])).unwrap();
        assert_eq!(offer.entries.len(), 1);
        let (found_path, origin) = store.lookup(offer.offer_id, 0).unwrap();
        assert_eq!(found_path, path);
        #[cfg(windows)]
        assert!(matches!(origin, FileOrigin::CurrentUser));
        assert!(store.lookup(offer.offer_id, 1).is_none());

        // Ordinary user behavior is unchanged: open the offered file and honor a byte offset.
        let mut opened = open_offered_file(&origin, &found_path, 3).unwrap();
        assert_eq!(opened.size, 6);
        let mut bytes = Vec::new();
        opened.file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"def");
        // A directory is never served as a file.
        let parent = path.parent().unwrap().to_path_buf();
        assert!(open_offered_file(&origin, &parent, 0).is_err());

        let _ = std::fs::remove_file(&path);
    }
}
