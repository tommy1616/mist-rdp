//! Bidirectional clipboard sync:
//! - Text (KIND_TEXT = 1, UTF-8 with LF newlines)
//! - Images (KIND_IMAGE_PNG = 2, PNG on wire <-> CF_DIB + PNG on Windows)
//! - Deferred files (KIND_FILE_OFFER = 3, metadata offer on 'C' stream + on-demand content via QUIC bi-stream 'F')
//! - Rich text (KIND_RICH_TEXT = 4, plain text + HTML + RTF bundle)
//!
//! Wire format on dedicated uni stream tagged 'C': repeated `[kind u8][len u32 LE][payload]`.
//! Windows polls `GetClipboardSequenceNumber()` so it never contends for the clipboard lock while idle,
//! and records both sequence number and content digest on remote updates to prevent echo loops.

pub mod files;
pub mod image;
pub mod rich;
#[cfg(windows)]
pub mod win_ole;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use files::{ClipboardFiles, FileOffer, OfferStore, QuicFileFetcher, decode_offer, encode_offer};
use rich::{RichTextBundle, decode_rich_text, encode_rich_text};

pub const KIND_TEXT: u8 = 1;
pub const KIND_IMAGE_PNG: u8 = 2;
pub const KIND_FILE_OFFER: u8 = 3;
pub const KIND_RICH_TEXT: u8 = 4;

const MAX_CLIP_MSG: usize = 64 << 20;

fn digest(kind: u8, bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    kind.hash(&mut h);
    bytes.hash(&mut h);
    h.finish()
}

#[derive(Clone, Debug)]
enum LocalSnap {
    Text(String),
    RichText(RichTextBundle),
    ImagePng(Vec<u8>),
    Files(ClipboardFiles),
}

#[cfg(windows)]
mod sys {
    use super::LocalSnap;
    use super::rich::RichTextBundle;
    use super::win_ole;

    pub fn seq() -> Option<u32> {
        Some(win_ole::get_clipboard_seq())
    }

    pub fn read_local() -> Option<LocalSnap> {
        // Remote-origin clipboard writes from the other MistRDP protocol (or another
        // MistStream peer) must never be echoed back out as if the user copied them.
        if win_ole::clipboard_owned_by_rdp_client() || win_ole::has_remote_origin_marker() {
            return None;
        }
        if let Some(paths) = win_ole::get_hdrop_paths() {
            return Some(LocalSnap::Files(paths));
        }
        if let Some(png) = win_ole::get_image_png() {
            return Some(LocalSnap::ImagePng(png));
        }
        if let Some(rich) = win_ole::get_rich_text() {
            return Some(LocalSnap::RichText(rich));
        }
        win_ole::get_text().map(LocalSnap::Text)
    }

    pub fn set_text(t: &str) -> bool {
        win_ole::set_text(t)
    }

    pub fn set_rich_text(b: &RichTextBundle) -> bool {
        win_ole::set_rich_text(b)
    }

    pub fn set_image_png(png: &[u8]) -> bool {
        win_ole::set_image_png(png)
    }
}

#[cfg(target_os = "macos")]
mod sys {
    use super::LocalSnap;
    use super::rich::RichTextBundle;
    use std::io::Write;
    use std::process::{Command, Stdio};

    pub fn seq() -> Option<u32> {
        None
    }

    pub fn read_local() -> Option<LocalSnap> {
        let o = Command::new("pbpaste").env("LANG", "en_US.UTF-8").output().ok()?;
        let s = String::from_utf8(o.stdout).ok()?;
        Some(LocalSnap::Text(s))
    }

    pub fn set_text(t: &str) -> bool {
        let Ok(mut c) = Command::new("pbcopy").env("LANG", "en_US.UTF-8").stdin(Stdio::piped()).spawn() else {
            return false;
        };
        if let Some(mut i) = c.stdin.take() {
            let _ = i.write_all(t.as_bytes());
        }
        c.wait().map(|s| s.success()).unwrap_or(false)
    }

    pub fn set_rich_text(b: &RichTextBundle) -> bool {
        // Fallback to plain text until macOS NSPasteboard integration runs in an active GUI session.
        set_text(&b.plain)
    }

    pub fn set_image_png(_png: &[u8]) -> bool {
        false
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod sys {
    use super::LocalSnap;
    use super::rich::RichTextBundle;
    pub fn seq() -> Option<u32> {
        None
    }
    pub fn read_local() -> Option<LocalSnap> {
        None
    }
    pub fn set_text(_t: &str) -> bool {
        false
    }
    pub fn set_rich_text(_b: &RichTextBundle) -> bool {
        false
    }
    pub fn set_image_png(_png: &[u8]) -> bool {
        false
    }
}

struct ClipState {
    last_seq: Option<u32>,
    last_digest: u64,
    last_remote_offer: Option<FileOffer>,
}

// Copy the live policy without retaining the OLE clipboard that owns the fetcher.
#[derive(Clone)]
pub(super) struct ClipAccess {
    paused: Arc<AtomicBool>,
    viewer_active: Option<Arc<AtomicBool>>,
    /// `connected && visible`（目前選中的分頁已連線且可見），不要求前景焦點。
    viewer_selected: Option<Arc<AtomicBool>>,
}

impl ClipAccess {
    pub fn is_view_only(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn is_paused(&self) -> bool {
        self.is_view_only()
            || self.viewer_active.as_ref().is_some_and(|flag| !flag.load(Ordering::Acquire))
    }

    /// 是否允許延遲取回已在剪貼簿上的遠端檔案（例如檔案總管貼上時才向遠端取內容）。
    ///
    /// 與 `is_paused()` 分開：失焦時仍不收新的遠端覆蓋、也不送出新的本機複製，
    /// 但已複製好的遠端檔案只要還屬於目前選中的可見分頁就能繼續取回；
    /// 否則一打開本機檔案總管（或複製進度視窗搶走焦點）就會被砍斷而貼出 0 個檔案。
    pub(super) fn allows_deferred_file_fetch(&self) -> bool {
        if self.is_view_only() {
            return false;
        }
        match &self.viewer_selected {
            Some(flag) => flag.load(Ordering::Acquire),
            None => !self.is_paused(),
        }
    }
}

#[derive(Clone)]
pub struct Clip {
    state: Arc<Mutex<ClipState>>,
    pub offers: OfferStore,
    access: ClipAccess,
    #[cfg(windows)]
    file_status: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    #[cfg(windows)]
    ole: Arc<Mutex<Option<win_ole::OleFileClipboard>>>,
}

impl Default for Clip {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SenderGate {
    /// No clipboard poll or baseline change on this tick.
    Wait,
    /// View-Only was just left: re-seed the baseline without sending anything.
    ReseedAfterViewOnly,
    /// Sync is allowed; compare the clipboard sequence and send changes.
    Poll,
}

/// Decides what `Clip::spawn_sender` should do on one tick.
///
/// - View-Only (`paused`) swallows local copies by advancing `last_seq` and sets `was_view_only`.
/// - Leaving View-Only asks the sender to re-seed `last_seq`/`last_digest` without sending.
/// - An inactive viewer (another tab, minimized window, another app focused) only pauses polling;
///   it never overwrites `last_seq`, so changes made while inactive are sent once it returns.
fn gate_sender_tick(
    is_view_only: bool,
    is_paused: bool,
    was_view_only: &mut bool,
    last_seq: &mut Option<u32>,
    cur_seq: Option<u32>,
) -> SenderGate {
    if is_view_only {
        *was_view_only = true;
        if cur_seq.is_some() {
            *last_seq = cur_seq;
        }
        SenderGate::Wait
    } else if *was_view_only {
        *was_view_only = false;
        SenderGate::ReseedAfterViewOnly
    } else if is_paused {
        SenderGate::Wait
    } else {
        SenderGate::Poll
    }
}

/// Returns the sequence that a completed read may commit. A clipboard snapshot may only advance
/// `last_seq` when the read succeeded and the sequence stayed the same for the entire blocking
/// read. Advancing it after a failed read or a mid-read copy permanently hides that update from
/// the sender (the next tick sees the same sequence and skips it).
fn sender_commit_seq(
    observed_seq: Option<u32>,
    after_seq: Option<u32>,
    snapshot_available: bool,
) -> Option<Option<u32>> {
    (snapshot_available && observed_seq == after_seq).then_some(after_seq)
}

/// Retry a remote clipboard write a few times: `OpenClipboard` is a machine-wide lock and a
/// short contention window must not silently drop an image/text update.
///
/// `allowed` is re-evaluated immediately before every actual write attempt, including after a
/// backoff or a wait for a blocking worker. Once focus/tab/View-Only/disconnect invalidates the
/// receiver, no further attempt may overwrite the local clipboard.
fn apply_with_retry<T>(
    value: &T,
    mut allowed: impl FnMut() -> bool,
    mut apply: impl FnMut(&T) -> bool,
) -> bool {
    const ATTEMPTS: usize = 4;
    for attempt in 0..ATTEMPTS {
        if !allowed() {
            return false;
        }
        if apply(value) {
            return true;
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(Duration::from_millis(40 * (attempt as u64 + 1)));
        }
    }
    false
}

impl Clip {
    pub fn new() -> Self {
        Self::with_paused_flag(Arc::new(AtomicBool::new(false)))
    }

    pub fn with_paused_flag(paused: Arc<AtomicBool>) -> Self {
        let last_seq = sys::seq();
        let last_digest = match sys::read_local() {
            Some(LocalSnap::Text(t)) => digest(KIND_TEXT, t.as_bytes()),
            Some(LocalSnap::RichText(b)) => digest(KIND_RICH_TEXT, &encode_rich_text(&b)),
            Some(LocalSnap::ImagePng(p)) => digest(KIND_IMAGE_PNG, &p),
            Some(LocalSnap::Files(_)) | None => 0,
        };
        Self {
            state: Arc::new(Mutex::new(ClipState { last_seq, last_digest, last_remote_offer: None })),
            offers: OfferStore::new(),
            access: ClipAccess {
                paused,
                viewer_active: None,
                viewer_selected: None,
            },
            #[cfg(windows)]
            file_status: None,
            #[cfg(windows)]
            ole: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(windows)]
    pub(crate) fn with_file_status(mut self, report: impl Fn(bool) + Send + Sync + 'static) -> Self {
        self.file_status = Some(Arc::new(report));
        self
    }

    pub(crate) fn with_viewer_active(mut self, active: Arc<AtomicBool>) -> Self {
        self.access.viewer_active = Some(active);
        self
    }

    /// `selected` 代表 `connected && visible`（不要求前景）；只用於延遲檔案取回的授權。
    pub(crate) fn with_viewer_selected(mut self, selected: Arc<AtomicBool>) -> Self {
        self.access.viewer_selected = Some(selected);
        self
    }

    pub fn is_view_only(&self) -> bool {
        self.access.is_view_only()
    }

    pub fn is_paused(&self) -> bool {
        self.access.is_paused()
    }

    pub fn set_paused(&self, p: bool) {
        self.access.paused.store(p, Ordering::Release);
    }

    pub fn last_remote_offer(&self) -> Option<FileOffer> {
        self.state.lock().unwrap().last_remote_offer.clone()
    }

    /// Serve an incoming QUIC bi-stream file fetch request (leading `BI_FILE_FETCH` byte already consumed).
    pub async fn handle_file_fetch(&self, send: quinn::SendStream, recv: quinn::RecvStream) {
        if self.is_paused() {
            return;
        }
        self.offers.serve_fetch_stream(send, recv).await;
    }

    #[cfg(windows)]
    fn apply_remote_file_offer(&self, offer: FileOffer, conn: quinn::Connection, rt: tokio::runtime::Handle) -> bool {
        let mut guard = self.ole.lock().unwrap();
        if guard.is_none() {
            match win_ole::OleFileClipboard::spawn() {
                Ok(o) => *guard = Some(o),
                Err(e) => {
                    eprintln!("[clip] OLE clipboard thread failed: {e}");
                    return false;
                }
            }
        }
        let fetcher = Arc::new(QuicFileFetcher::new(conn, rt).with_access(self.access.clone()));
        if let Some(ole) = guard.as_ref() {
            match ole.set_remote_files(offer, fetcher) {
                Ok(new_seq) => {
                    self.state.lock().unwrap().last_seq = Some(new_seq);
                    return true;
                }
                Err(e) => {
                    eprintln!("[clip] OleSetClipboard failed: {e}");
                }
            }
        }
        false
    }

    #[cfg(windows)]
    pub fn clear_deferred_files(&self) {
        if let Some(ole) = self.ole.lock().unwrap().as_ref() {
            let _ = ole.clear();
        }
    }

    /// Open our outgoing clipboard stream and push local changes until the connection ends.
    pub fn spawn_sender(&self, conn: quinn::Connection) {
        let clip = self.clone();
        tokio::spawn(async move {
            let Ok(mut s) = conn.open_uni().await else { return };
            if s.write_all(b"C").await.is_err() {
                return;
            }
            if let Ok(t) = std::env::var("MIST_CLIPTEST") {
                tokio::time::sleep(Duration::from_secs(8)).await;
                if write_clip_msg(&mut s, KIND_TEXT, t.as_bytes()).await.is_err() {
                    return;
                }
                eprintln!("[clip] test message sent ({} bytes)", t.len());
            }
            let mut was_view_only = clip.is_view_only();
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if conn.close_reason().is_some() { return; }
                let gate = {
                    let mut st = clip.state.lock().unwrap();
                    let mut last_seq = st.last_seq;
                    let gate = gate_sender_tick(
                        clip.is_view_only(),
                        clip.is_paused(),
                        &mut was_view_only,
                        &mut last_seq,
                        sys::seq(),
                    );
                    st.last_seq = last_seq;
                    gate
                };
                match gate {
                    SenderGate::Wait => continue,
                    SenderGate::ReseedAfterViewOnly => {
                        // Resuming from View-Only: re-seed local baseline without sending anything
                        // that was copied while View-Only was active.
                        let cur_seq = sys::seq();
                        let baseline_digest = tokio::task::spawn_blocking(sys::read_local)
                            .await
                            .ok()
                            .flatten()
                            .and_then(|snap| match snap {
                                LocalSnap::Text(t) => Some(digest(KIND_TEXT, t.as_bytes())),
                                LocalSnap::RichText(b) => Some(digest(KIND_RICH_TEXT, &encode_rich_text(&b))),
                                LocalSnap::ImagePng(p) => Some(digest(KIND_IMAGE_PNG, &p)),
                                LocalSnap::Files(_) => None,
                            });
                        let mut st = clip.state.lock().unwrap();
                        st.last_seq = cur_seq;
                        if let Some(d) = baseline_digest {
                            st.last_digest = d;
                        }
                        continue;
                    }
                    SenderGate::Poll => {}
                }
                let observed_seq = sys::seq();
                if let Some(cur_seq) = observed_seq {
                    let unchanged = {
                        let st = clip.state.lock().unwrap();
                        st.last_seq == Some(cur_seq)
                    };
                    if unchanged {
                        continue;
                    }
                }
                let snap = tokio::task::spawn_blocking(sys::read_local).await.ok().flatten();
                if clip.is_paused() {
                    continue;
                }
                let after_seq = sys::seq();
                // A failed/refused read (including a remote-origin marker) is not a completed
                // update, and a sequence that changed during the read may describe different
                // bytes. In both cases keep last_seq pending so a later tick retries it.
                let Some(new_seq) =
                    sender_commit_seq(observed_seq, after_seq, snap.is_some())
                else {
                    continue;
                };
                let Some(snap) = snap else {
                    continue;
                };

                let (kind, payload, d) = match snap {
                    LocalSnap::Text(t) => {
                        if t.is_empty() {
                            if new_seq.is_some() {
                                clip.state.lock().unwrap().last_seq = new_seq;
                            }
                            continue;
                        }
                        let b = t.into_bytes();
                        let d = digest(KIND_TEXT, &b);
                        (KIND_TEXT, b, d)
                    }
                    LocalSnap::RichText(b) => {
                        let payload = encode_rich_text(&b);
                        let d = digest(KIND_RICH_TEXT, &payload);
                        (KIND_RICH_TEXT, payload, d)
                    }
                    LocalSnap::ImagePng(png) => {
                        let d = digest(KIND_IMAGE_PNG, &png);
                        (KIND_IMAGE_PNG, png, d)
                    }
                    LocalSnap::Files(files) => {
                        let offers = clip.offers.clone();
                        let offer = match tokio::task::spawn_blocking(move || offers.register_files(files)).await {
                            Ok(Ok(o)) if !o.entries.is_empty() => o,
                            _ => {
                                if !clip.is_paused() && new_seq.is_some() {
                                    clip.state.lock().unwrap().last_seq = new_seq;
                                }
                                continue;
                            }
                        };
                        if clip.is_paused() || new_seq != sys::seq() {
                            continue;
                        }
                        let payload = encode_offer(&offer);
                        let d = digest(KIND_FILE_OFFER, &payload);
                        (KIND_FILE_OFFER, payload, d)
                    }
                };

                if clip.is_paused() {
                    continue;
                }
                let changed = {
                    let mut st = clip.state.lock().unwrap();
                    st.last_seq = new_seq;
                    if st.last_digest != d {
                        st.last_digest = d;
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    if write_clip_msg(&mut s, kind, &payload).await.is_err() {
                        return;
                    }
                    eprintln!("[clip] sent kind={kind} {} bytes", payload.len());
                }
            }
        });
    }

    /// Handle the peer's clipboard stream (the 'C' tag byte was already consumed).
    pub fn spawn_receiver(&self, conn: quinn::Connection, mut s: quinn::RecvStream) {
        let clip = self.clone();
        let rt = tokio::runtime::Handle::current();
        tokio::spawn(async move {
            loop {
                let mut h = [0u8; 5];
                if s.read_exact(&mut h).await.is_err() {
                    return;
                }
                let kind = h[0];
                let len = u32::from_le_bytes(h[1..5].try_into().unwrap()) as usize;
                if len > MAX_CLIP_MSG {
                    return;
                }
                let mut p = vec![0u8; len];
                if s.read_exact(&mut p).await.is_err() {
                    return;
                }
                if clip.is_paused() {
                    continue;
                }
                match kind {
                    KIND_TEXT => {
                        if let Ok(t) = String::from_utf8(p) {
                            let d = digest(KIND_TEXT, t.as_bytes());
                            let clip_for_write = clip.clone();
                            let conn_for_write = conn.clone();
                            let ok = tokio::task::spawn_blocking(move || {
                                apply_with_retry(
                                    &t,
                                    || {
                                        !clip_for_write.is_paused()
                                            && conn_for_write.close_reason().is_none()
                                    },
                                    |t| sys::set_text(t),
                                )
                            })
                            .await
                            .unwrap_or(false);
                            if ok {
                                let mut st = clip.state.lock().unwrap();
                                st.last_digest = d;
                                st.last_seq = sys::seq();
                            }
                            eprintln!("[clip] received text {len} bytes, applied={ok}");
                        }
                    }
                    KIND_RICH_TEXT => {
                        if let Ok(bundle) = decode_rich_text(&p) {
                            let d = digest(KIND_RICH_TEXT, &p);
                            let clip_for_write = clip.clone();
                            let conn_for_write = conn.clone();
                            let ok = tokio::task::spawn_blocking(move || {
                                apply_with_retry(
                                    &bundle,
                                    || {
                                        !clip_for_write.is_paused()
                                            && conn_for_write.close_reason().is_none()
                                    },
                                    |b| sys::set_rich_text(b),
                                )
                            })
                            .await
                            .unwrap_or(false);
                            if ok {
                                let mut st = clip.state.lock().unwrap();
                                st.last_digest = d;
                                st.last_seq = sys::seq();
                            }
                            eprintln!("[clip] received rich text {len} bytes, applied={ok}");
                        }
                    }
                    KIND_IMAGE_PNG => {
                        let d = digest(KIND_IMAGE_PNG, &p);
                        let clip_for_write = clip.clone();
                        let conn_for_write = conn.clone();
                        let ok = tokio::task::spawn_blocking(move || {
                            apply_with_retry(
                                &p,
                                || {
                                    !clip_for_write.is_paused()
                                        && conn_for_write.close_reason().is_none()
                                },
                                |p| sys::set_image_png(p),
                            )
                        })
                        .await
                        .unwrap_or(false);
                        if ok {
                            let mut st = clip.state.lock().unwrap();
                            st.last_digest = d;
                            st.last_seq = sys::seq();
                        }
                        eprintln!("[clip] received image PNG {len} bytes, applied={ok}");
                    }
                    KIND_FILE_OFFER => {
                        if let Ok(offer) = decode_offer(&p) {
                            let count = offer.entries.len();
                            let d = digest(KIND_FILE_OFFER, &p);
                            {
                                let mut st = clip.state.lock().unwrap();
                                st.last_digest = d;
                                st.last_remote_offer = Some(offer.clone());
                            }
                            #[cfg(windows)]
                            let ok = {
                                let receiver = clip.clone();
                                let conn = conn.clone();
                                let rt = rt.clone();
                                let applied = tokio::task::spawn_blocking(move || {
                                    conn.close_reason().is_none()
                                        && !receiver.is_paused()
                                        && receiver.apply_remote_file_offer(offer, conn, rt)
                                })
                                .await
                                .unwrap_or(false);
                                if let Some(report) = clip.file_status.as_ref().filter(|_| !clip.is_paused()) {
                                    report(applied);
                                }
                                applied
                            };
                            #[cfg(not(windows))]
                            let ok = {
                                let _ = (&conn, &rt, offer);
                                false
                            };
                            eprintln!("[clip] received file offer ({count} entries), applied={ok}");
                        }
                    }
                    _ => {}
                }
            }
        });
    }
}

pub async fn write_clip_msg(s: &mut quinn::SendStream, kind: u8, payload: &[u8]) -> anyhow::Result<()> {
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    s.write_all(&hdr).await?;
    s.write_all(payload).await?;
    Ok(())
}

#[cfg(test)]
mod clip_pause_tests {
    use super::*;

    #[test]
    fn inactive_viewer_and_view_only_block_clipboard_independently() {
        let active = Arc::new(AtomicBool::new(false));
        let clip = Clip::new().with_viewer_active(active.clone());
        assert!(clip.is_paused());
        assert!(!clip.is_view_only());
        active.store(true, Ordering::Release);
        assert!(!clip.is_paused());
        clip.set_paused(true);
        assert!(clip.is_paused());
        assert!(clip.is_view_only());
        active.store(false, Ordering::Release);
        clip.set_paused(false);
        assert!(clip.is_paused());
        assert!(!clip.is_view_only());
    }

    #[test]
    fn unfocused_current_tab_pauses_new_sync_but_allows_deferred_file_fetch() {
        let active = Arc::new(AtomicBool::new(false));
        let selected = Arc::new(AtomicBool::new(true));
        let clip = Clip::new()
            .with_viewer_active(active.clone())
            .with_viewer_selected(selected.clone());

        // Still the selected tab, but another local app (Notepad/Explorer) owns foreground:
        // new remote overwrites and outgoing local copies stay paused...
        assert!(clip.is_paused());
        // ...while deferred fetch of an already-copied remote file may continue.
        assert!(clip.access.allows_deferred_file_fetch());

        // Switching to another tab hides this viewer (connected && visible == false): both stop.
        selected.store(false, Ordering::Release);
        assert!(clip.is_paused());
        assert!(!clip.access.allows_deferred_file_fetch());

        // Returning to this tab with focus: full sync resumes.
        selected.store(true, Ordering::Release);
        active.store(true, Ordering::Release);
        assert!(!clip.is_paused());
        assert!(clip.access.allows_deferred_file_fetch());
    }

    #[test]
    fn view_only_or_offline_blocks_deferred_file_fetch() {
        let active = Arc::new(AtomicBool::new(true));
        let selected = Arc::new(AtomicBool::new(true));
        let clip = Clip::new()
            .with_viewer_active(active.clone())
            .with_viewer_selected(selected.clone());

        // View-Only blocks deferred fetch even while the tab is selected and focused.
        clip.set_paused(true);
        assert!(clip.is_view_only());
        assert!(clip.is_paused());
        assert!(!clip.access.allows_deferred_file_fetch());
        clip.set_paused(false);
        assert!(clip.access.allows_deferred_file_fetch());

        // Disconnected: viewer_selected is cleared regardless of the focus flag.
        selected.store(false, Ordering::Release);
        assert!(!clip.access.allows_deferred_file_fetch());
        active.store(false, Ordering::Release);
        assert!(!clip.access.allows_deferred_file_fetch());
        // View-Only together with a selected tab is still blocked.
        selected.store(true, Ordering::Release);
        active.store(true, Ordering::Release);
        clip.set_paused(true);
        assert!(!clip.access.allows_deferred_file_fetch());
    }

    #[test]
    fn deferred_file_fetch_falls_back_to_pause_state_without_selected_flag() {
        // Viewers that never set `viewer_selected` (old tests, macOS viewer) keep the old rule.
        let active = Arc::new(AtomicBool::new(true));
        let clip = Clip::new().with_viewer_active(active.clone());
        assert!(clip.access.allows_deferred_file_fetch());
        active.store(false, Ordering::Release);
        assert!(!clip.access.allows_deferred_file_fetch());
        active.store(true, Ordering::Release);
        clip.set_paused(true);
        assert!(!clip.access.allows_deferred_file_fetch());
    }

    #[test]
    fn inactive_viewer_preserves_pending_clipboard_sequence_for_resume() {
        let active = Arc::new(AtomicBool::new(true));
        let clip = Clip::new().with_viewer_active(active.clone());
        let mut was_view_only = clip.is_view_only();
        let mut last_seq = Some(10u32);

        // User minimizes/switches away while not in View-Only; copies files on the desktop.
        active.store(false, Ordering::Release);
        for seq in [11u32, 12] {
            let gate = gate_sender_tick(
                clip.is_view_only(),
                clip.is_paused(),
                &mut was_view_only,
                &mut last_seq,
                Some(seq),
            );
            assert_eq!(gate, SenderGate::Wait);
            assert_eq!(last_seq, Some(10), "inactive viewer must not swallow clipboard changes");
            assert!(!was_view_only);
        }

        // Viewer returns: the sequence copied while inactive is still pending and polled.
        active.store(true, Ordering::Release);
        let gate = gate_sender_tick(
            clip.is_view_only(),
            clip.is_paused(),
            &mut was_view_only,
            &mut last_seq,
            Some(12),
        );
        assert_eq!(gate, SenderGate::Poll);
        assert_eq!(last_seq, Some(10));
    }

    #[test]
    fn view_only_still_discards_copies_and_reseeds_baseline_on_exit() {
        let active = Arc::new(AtomicBool::new(true));
        let clip = Clip::new().with_viewer_active(active.clone());
        let mut was_view_only = clip.is_view_only();
        let mut last_seq = Some(10u32);

        clip.set_paused(true);
        let gate = gate_sender_tick(
            clip.is_view_only(),
            clip.is_paused(),
            &mut was_view_only,
            &mut last_seq,
            Some(20),
        );
        assert_eq!(gate, SenderGate::Wait);
        assert!(was_view_only);
        assert_eq!(last_seq, Some(20), "View-Only copies are advanced past and never sent");

        // Even if the viewer is briefly inactive while leaving View-Only, re-seed is requested once
        // and the following tick polls again without waiting for any extra clipboard change.
        active.store(false, Ordering::Release);
        clip.set_paused(false);
        let gate = gate_sender_tick(
            clip.is_view_only(),
            clip.is_paused(),
            &mut was_view_only,
            &mut last_seq,
            Some(20),
        );
        assert_eq!(gate, SenderGate::ReseedAfterViewOnly);
        assert!(!was_view_only);

        active.store(true, Ordering::Release);
        let gate = gate_sender_tick(
            clip.is_view_only(),
            clip.is_paused(),
            &mut was_view_only,
            &mut last_seq,
            Some(21),
        );
        assert_eq!(gate, SenderGate::Poll);
        assert_eq!(last_seq, Some(20), "copies after leaving View-Only are delivered");
    }

    #[test]
    fn failed_or_racing_clipboard_read_never_swallows_the_pending_sequence() {
        // OpenClipboard temporarily failed while sequence 11 was current: snapshot is None.
        // No sequence is returned, so last_seq stays at 10 and 11 is retried once the lock frees.
        assert_eq!(sender_commit_seq(Some(11), Some(11), false), None);

        // Clipboard changed from 11 to 12 during the blocking read: the bytes read may be the
        // old contents, so this attempt must not commit either sequence.
        assert_eq!(sender_commit_seq(Some(11), Some(12), true), None);

        // Next tick reads a stable snapshot for sequence 12 and only then advances last_seq.
        assert_eq!(sender_commit_seq(Some(12), Some(12), true), Some(Some(12)));

        // Platforms without a sequence number (macOS) keep digest-based deduplication.
        assert_eq!(sender_commit_seq(None, None, true), Some(None));
    }

    #[test]
    fn transient_remote_write_failure_is_retried_before_giving_up() {
        let mut attempts = 0;
        let ok = apply_with_retry(
            &[1u8, 2, 3],
            || true,
            |payload| {
                attempts += 1;
                payload == &[1, 2, 3] && attempts >= 3
            },
        );
        assert!(ok);
        assert_eq!(attempts, 3);

        let mut failed_attempts = 0;
        let failed = apply_with_retry(
            &7u32,
            || true,
            |_| {
                failed_attempts += 1;
                false
            },
        );
        assert!(!failed);
        assert_eq!(failed_attempts, 4);
    }

    #[test]
    fn tab_switch_during_retry_stops_further_clipboard_writes() {
        use std::cell::Cell;

        // First write fails temporarily (clipboard busy). While backing off, the viewer loses
        // focus / switches to another tab, so every later attempt must stop before writing.
        let allowed = Cell::new(true);
        let mut actual_writes = 0;
        let ok = apply_with_retry(
            b"remote image",
            || allowed.get(),
            |payload| {
                actual_writes += 1;
                assert_eq!(payload, b"remote image");
                // The write failed and the receiver became inactive before the next retry.
                allowed.set(false);
                false
            },
        );
        assert!(!ok);
        assert_eq!(actual_writes, 1, "no retry may touch the clipboard after the tab switch");

        // Already unfocused/View-Only/disconnected before the worker starts: zero writes.
        let blocked = Cell::new(false);
        let mut blocked_writes = 0;
        let ok = apply_with_retry(
            &7u32,
            || blocked.get(),
            |_| {
                blocked_writes += 1;
                true
            },
        );
        assert!(!ok);
        assert_eq!(blocked_writes, 0);
    }

    #[tokio::test]
    async fn paused_clip_drops_incoming_messages_until_resumed() {
        let srv = crate::net::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = srv.local_addr().unwrap();
        let cli = crate::net::client_endpoint().unwrap();

        let (srv_conn, cli_conn) = tokio::try_join!(
            async {
                let inc = srv.accept().await.ok_or_else(|| anyhow::anyhow!("no inc"))?;
                Ok::<_, anyhow::Error>(inc.await?)
            },
            async { Ok::<_, anyhow::Error>(cli.connect(addr, "mist")?.await?) }
        )
        .unwrap();

        let paused = Arc::new(AtomicBool::new(true));
        let clip = Clip::with_paused_flag(paused.clone());
        assert!(clip.is_paused());

        let mut send = cli_conn.open_uni().await.unwrap();
        send.write_all(b"C").await.unwrap();
        let mut recv = srv_conn.accept_uni().await.unwrap();
        let mut tag = [0u8; 1];
        recv.read_exact(&mut tag).await.unwrap();
        assert_eq!(tag[0], b'C');

        clip.spawn_receiver(srv_conn.clone(), recv);

        // Send a file offer while paused: must be silently ignored (not recorded in last_remote_offer)
        let offer = FileOffer {
            offer_id: 42,
            entries: vec![files::FileEntry {
                rel_path: "secret.txt".into(),
                size: 5,
                is_dir: false,
                mtime_sec: 0,
            }],
        };
        let payload = encode_offer(&offer);
        write_clip_msg(&mut send, KIND_FILE_OFFER, &payload).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            clip.last_remote_offer().is_none(),
            "paused clip must NOT apply incoming remote offer"
        );

        // Toggle pause off -> subsequent offer IS accepted (even if OLE fails in headless test, last_remote_offer updates)
        paused.store(false, Ordering::Release);
        assert!(!clip.is_paused());
        let offer2 = FileOffer {
            offer_id: 43,
            entries: vec![files::FileEntry {
                rel_path: "ok.txt".into(),
                size: 2,
                is_dir: false,
                mtime_sec: 0,
            }],
        };
        write_clip_msg(&mut send, KIND_FILE_OFFER, &encode_offer(&offer2))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            clip.last_remote_offer().map(|o| o.offer_id),
            Some(43),
            "resumed clip should process subsequent offers"
        );
    }
}
