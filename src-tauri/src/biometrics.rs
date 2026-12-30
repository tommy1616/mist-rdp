use crate::vault::write_atomic_text;
#[cfg(target_os = "macos")]
use anyhow::anyhow;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const BIOMETRIC_SETTINGS_FILE: &str = "biometric-settings.json";
/// Reuse a Touch ID verification completed within this window during the same launch
/// sequence (e.g. App Lock unlock immediately followed by vault auto-unlock).
const RECENT_AUTH_GRACE: Duration = Duration::from_secs(10);

#[cfg(target_os = "macos")]
static AUTH_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mist_macos_biometrics_available() -> bool;
    fn mist_macos_authenticate(reason_utf8: *const std::ffi::c_char) -> i32;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BiometricStatus {
    pub supported: bool,
    pub enabled: bool,
    pub has_saved_secrets: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum AuthOutcome {
    Authenticated,
    Cancelled,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BiometricSettingsFile {
    enabled: bool,
}

pub fn is_supported() -> bool {
    #[cfg(target_os = "macos")]
    {
        unsafe { mist_macos_biometrics_available() }
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

pub async fn authenticate_detailed(reason: &str) -> Result<AuthOutcome> {
    #[cfg(target_os = "macos")]
    {
        let _guard = AUTH_GATE.lock().await;
        let sanitized = reason.replace('\0', " ");
        let c_reason = std::ffi::CString::new(sanitized)
            .unwrap_or_else(|_| std::ffi::CString::new("Unlock MistRDP").expect("valid CString"));
        let code = tokio::task::spawn_blocking(move || unsafe {
            mist_macos_authenticate(c_reason.as_ptr())
        })
        .await
        .map_err(|e| anyhow!("Touch ID 驗證背景工作失敗：{e}"))?;
        match code {
            1 => Ok(AuthOutcome::Authenticated),
            0 => Ok(AuthOutcome::Cancelled),
            _ => Ok(AuthOutcome::Unavailable),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        Ok(AuthOutcome::Unavailable)
    }
}

#[allow(dead_code)]
pub async fn authenticate(reason: &str) -> Result<bool> {
    Ok(matches!(
        authenticate_detailed(reason).await?,
        AuthOutcome::Authenticated
    ))
}

pub struct BiometricsManager {
    path: PathBuf,
    supported: bool,
    enabled: bool,
    last_auth_at: Option<Instant>,
}

impl BiometricsManager {
    pub fn load(app_data_dir: &Path) -> Self {
        Self::load_with_support(app_data_dir.join(BIOMETRIC_SETTINGS_FILE), is_supported())
    }

    pub fn load_with_support(path: PathBuf, supported: bool) -> Self {
        let enabled = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<BiometricSettingsFile>(&text)
                .map(|cfg| cfg.enabled)
                .unwrap_or(supported),
            Err(err) if err.kind() == ErrorKind::NotFound => supported,
            Err(err) => {
                tracing::warn!(%err, "無法讀取生物辨識設定，已套用預設值");
                supported
            }
        };
        Self {
            path,
            supported,
            enabled: supported && enabled,
            last_auth_at: None,
        }
    }

    pub fn is_supported(&self) -> bool {
        self.supported
    }

    pub fn is_enabled(&self) -> bool {
        self.supported && self.enabled
    }

    pub fn status(&self, has_saved_secrets: bool) -> BiometricStatus {
        BiometricStatus {
            supported: self.supported,
            enabled: self.is_enabled(),
            has_saved_secrets,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool, has_saved_secrets: bool) -> Result<BiometricStatus> {
        ensure!(
            self.supported || !enabled,
            "此裝置不支援 Touch ID 指紋解鎖"
        );
        let file = BiometricSettingsFile { enabled };
        let text = serde_json::to_string_pretty(&file).context("序列化生物辨識設定失敗")?;
        write_atomic_text(&self.path, &text).context("儲存生物辨識設定失敗")?;
        self.enabled = self.supported && enabled;
        if !self.enabled {
            self.last_auth_at = None;
        }
        Ok(self.status(has_saved_secrets))
    }

    pub fn mark_authenticated(&mut self) {
        self.last_auth_at = Some(Instant::now());
    }

    pub fn clear_recent_auth(&mut self) {
        self.last_auth_at = None;
    }

    pub fn has_recent_auth(&self) -> bool {
        self.last_auth_at
            .is_some_and(|at| at.elapsed() <= RECENT_AUTH_GRACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_settings_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mistrdp_bio_test_{}_{}.json",
            tag,
            uuid::Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn defaults_follow_hardware_support_and_persist_preference() {
        let path_supported = temp_settings_path("supported");
        let mut mgr = BiometricsManager::load_with_support(path_supported.clone(), true);
        assert_eq!(
            mgr.status(true),
            BiometricStatus {
                supported: true,
                enabled: true,
                has_saved_secrets: true,
            }
        );

        // User disables Touch ID and setting persists across restarts.
        let updated = mgr.set_enabled(false, true).unwrap();
        assert!(!updated.enabled);
        let reopened = BiometricsManager::load_with_support(path_supported.clone(), true);
        assert!(reopened.is_supported());
        assert!(!reopened.is_enabled());

        // Re-enabling persists as true.
        let mut mgr2 = BiometricsManager::load_with_support(path_supported.clone(), true);
        assert!(mgr2.set_enabled(true, false).unwrap().enabled);
        let reopened2 = BiometricsManager::load_with_support(path_supported.clone(), true);
        assert!(reopened2.is_enabled());

        // If hardware is later unavailable, status reports false even if file says true.
        let no_hw = BiometricsManager::load_with_support(path_supported.clone(), false);
        assert!(!no_hw.is_supported());
        assert!(!no_hw.is_enabled());

        let _ = fs::remove_file(path_supported);
    }

    #[test]
    fn unsupported_platform_defaults_disabled_and_rejects_enable() {
        let path = temp_settings_path("unsupported");
        let mut mgr = BiometricsManager::load_with_support(path.clone(), false);
        assert!(!mgr.is_supported());
        assert!(!mgr.is_enabled());
        assert!(mgr.set_enabled(true, false).is_err());
        assert!(!mgr.set_enabled(false, false).unwrap().enabled);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn recent_auth_grace_tracks_authentication_and_clears() {
        let path = temp_settings_path("grace");
        let mut mgr = BiometricsManager::load_with_support(path.clone(), true);
        assert!(!mgr.has_recent_auth());
        mgr.mark_authenticated();
        assert!(mgr.has_recent_auth());
        mgr.clear_recent_auth();
        assert!(!mgr.has_recent_auth());
        let _ = fs::remove_file(path);
    }
}
