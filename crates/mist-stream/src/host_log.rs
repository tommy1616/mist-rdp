//! Durable Host-side log sink.
//!
//! `hlog!` / `herr!` already print to stdout/stderr; they now also append to
//! `C:\ProgramData\MistStream\logs\host-YYYYMMDD.log` so a session can be diagnosed
//! after the console / service window is gone.
//!
//! Guarantees:
//! - Logging never affects the streaming path: every filesystem error is swallowed.
//! - One file per local day (`Asia/Taipei`, matching `win_service::log_timestamp`).
//! - A file over 5 MiB rotates to `.1`..`.4`, keeping the newest 5 files total.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const LOG_DIR: &str = r"C:\ProgramData\MistStream\logs";
const MAX_BYTES: u64 = 5 * 1024 * 1024;
/// Base file + `.1` .. `.4` = 5 files kept.
const ROTATED_FILES: usize = 4;

struct Sink {
    date: String,
    file: File,
    bytes: u64,
}

static SINK: OnceLock<Mutex<Option<Sink>>> = OnceLock::new();

fn sink() -> &'static Mutex<Option<Sink>> {
    SINK.get_or_init(|| Mutex::new(None))
}

fn local_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
        + 8 * 3600; // Asia/Taipei (UTC+8), same offset as win_service::log_timestamp
    let days = secs.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}{m:02}{d:02}")
}

/// Howard Hinnant's days-since-epoch to civil date conversion.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn base_path(date: &str) -> std::path::PathBuf {
    Path::new(LOG_DIR).join(format!("host-{date}.log"))
}

fn rotate(base: &Path) {
    let _ = fs::remove_file(format!("{}.{ROTATED_FILES}", base.display()));
    for i in (1..ROTATED_FILES).rev() {
        let from = format!("{}.{i}", base.display());
        let to = format!("{}.{}", base.display(), i + 1);
        let _ = fs::rename(from, to);
    }
    let _ = fs::rename(base, format!("{}.1", base.display()));
}

fn open_sink(date: &str) -> Option<Sink> {
    fs::create_dir_all(LOG_DIR).ok()?;
    let path = base_path(date);
    let mut file = OpenOptions::new().create(true).append(true).open(&path).ok()?;
    let mut bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
    if bytes >= MAX_BYTES {
        drop(file);
        rotate(&path);
        file = OpenOptions::new().create(true).append(true).open(&path).ok()?;
        bytes = 0;
    }
    Some(Sink {
        date: date.to_string(),
        file,
        bytes,
    })
}

/// Append one already-formatted line. Best-effort: a failure here never propagates.
pub(crate) fn write_line(line: &str) {
    if cfg!(test) {
        return;
    }
    let Ok(mut guard) = sink().lock() else {
        return;
    };
    let date = local_date();
    let stale = guard.as_ref().is_none_or(|s| s.date != date);
    if stale {
        *guard = open_sink(&date);
    } else if guard.as_ref().is_some_and(|s| s.bytes >= MAX_BYTES) {
        rotate(&base_path(&date));
        *guard = open_sink(&date);
    }
    if let Some(s) = guard.as_mut() {
        if writeln!(s.file, "{line}").is_ok() {
            s.bytes += line.len() as u64 + 1;
        }
    }
}

macro_rules! hlog {
    ($($arg:tt)*) => {{
        let line = format!(
            "[{}] [host] {}",
            crate::win_service::log_timestamp(),
            format_args!($($arg)*)
        );
        println!("{line}");
        $crate::host_log::write_line(&line);
    }};
}
pub(crate) use hlog;

macro_rules! herr {
    ($($arg:tt)*) => {{
        let line = format!(
            "[{}] [host] {}",
            crate::win_service::log_timestamp(),
            format_args!($($arg)*)
        );
        eprintln!("{line}");
        $crate::host_log::write_line(&line);
    }};
}
pub(crate) use herr;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_matches_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_795), (2026, 12, 8));
    }

    #[test]
    fn local_date_is_eight_digits() {
        let d = local_date();
        assert_eq!(d.len(), 8, "got {d}");
        assert!(d.starts_with("20"), "got {d}");
        assert!(d.bytes().all(|b| b.is_ascii_digit()), "got {d}");
    }
}
