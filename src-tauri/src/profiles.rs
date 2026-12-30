use crate::sync::{
    create_webdav_vault, inspect_remote_target, RemoteTargetStatus, SaveSyncConfigInput, SyncConfigPublic,
    SyncManager, SyncMode,
};
use crate::vault::{VaultManager, VaultStatus, write_atomic_text};
use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const LEGACY_ID: &str = "legacy-webdav";

pub fn profile_name(raw: &str) -> Result<&str, String> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 60 {
        return Err("請輸入 1 到 60 字的保管庫名稱".into());
    }
    Ok(name)
}

pub struct WebDavProfile {
    pub id: String,
    pub vault: Mutex<VaultManager>,
    pub sync: Mutex<SyncManager>,
    pub gate: tokio::sync::Mutex<()>,
    name_path: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct WebDavProfileView {
    pub id: String,
    pub name: String,
    pub status: VaultStatus,
    pub config: SyncConfigPublic,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SaveConfigOutcome {
    Saved { profile: WebDavProfileView },
    MissingRemote,
    DifferentVault,
}

/// The two destructive target-change confirmations never stand in for each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetConfirm {
    Upload,
    Merge,
}

impl TargetConfirm {
    fn parse(value: Option<&str>) -> Result<Option<Self>, String> {
        match value {
            None | Some("") => Ok(None),
            Some("upload") => Ok(Some(Self::Upload)),
            Some("merge") => Ok(Some(Self::Merge)),
            Some(_) => Err("不支援的確認種類".into()),
        }
    }
}

impl WebDavProfile {
    fn new(root: &Path, id: String) -> Self {
        let path = root.join(&id);
        Self {
            vault: Mutex::new(VaultManager::for_remote(path.join("mist-rdp.vault.json"), &id)),
            sync: Mutex::new(SyncManager::new(path.clone(), &id)),
            gate: tokio::sync::Mutex::new(()),
            name_path: path.join("name.json"),
            id,
        }
    }

    pub fn set_name(&self, name: &str) -> Result<()> {
        write_atomic_text(&self.name_path, &serde_json::to_string(name)?)
    }

    pub fn name(&self) -> Result<String, String> {
        fs::read_to_string(&self.name_path).ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .ok_or_else(|| "無法讀取 WebDAV 保管庫名稱".to_string())
    }

    pub fn view(&self) -> Result<WebDavProfileView, String> {
        let name = self.name()?;
        let status = self.vault.lock().map_err(|e| e.to_string())?.status();
        let config = self.sync.lock().map_err(|e| e.to_string())?.public_config();
        Ok(WebDavProfileView { id: self.id.clone(), name, status, config })
    }
}

pub struct PendingProfile(Option<Arc<WebDavProfile>>);

impl PendingProfile {
    pub fn new(profile: Arc<WebDavProfile>) -> Self { Self(Some(profile)) }

    pub fn commit(&mut self) { self.0 = None; }
}

impl Drop for PendingProfile {
    fn drop(&mut self) {
        let Some(profile) = self.0.take() else { return; };
        if let Ok(mut vault) = profile.vault.lock() {
            let status = vault.status();
            if status.remember_keychain { let _ = vault.set_remember_keychain(false); }
            vault.lock();
            let _ = fs::remove_file(status.vault_path);
        }
        if let Ok(sync) = profile.sync.lock() { sync.discard_unregistered(); }
        let _ = fs::remove_file(&profile.name_path);
        if let Some(dir) = profile.name_path.parent() { let _ = fs::remove_dir(dir); }
    }
}

pub struct WebDavProfiles {
    root: PathBuf,
    entries: Mutex<Vec<Arc<WebDavProfile>>>,
    pub registration: tokio::sync::Mutex<()>,
}

impl WebDavProfiles {
    pub fn new(data_dir: &Path) -> Result<Self> {
        let root = data_dir.join("webdav-vaults");
        fs::create_dir_all(&root).context("無法建立 WebDAV 保管庫目錄")?;
        let legacy = root.join(LEGACY_ID);
        if !legacy.join("name.json").try_exists()? {
            if SyncManager::copy_legacy_config(data_dir, &legacy).unwrap_or_else(|error| {
                tracing::warn!(%error, "Legacy WebDAV settings could not be migrated");
                false
            }) {
                WebDavProfile::new(&root, LEGACY_ID.into()).set_name("原有 WebDAV")?;
            }
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if (id == LEGACY_ID || Uuid::parse_str(&id).is_ok())
                && entry.file_type()?.is_dir()
                && entry.path().join("name.json").is_file()
            {
                entries.push(Arc::new(WebDavProfile::new(&root, id)));
            }
        }
        Ok(Self { root, entries: Mutex::new(entries), registration: Default::default() })
    }

    pub fn get(&self, id: &str) -> Result<Arc<WebDavProfile>, String> {
        self.entries.lock().map_err(|e| e.to_string())?.iter()
            .find(|profile| profile.id == id).cloned().ok_or_else(|| "找不到 WebDAV 保管庫".into())
    }

    pub fn has_target(&self, target: &str, exclude_id: Option<&str>) -> Result<bool, String> {
        for profile in self.entries.lock().map_err(|e| e.to_string())?.iter() {
            if exclude_id == Some(profile.id.as_str()) { continue; }
            let cfg = profile.sync.lock().map_err(|e| e.to_string())?.config_clone();
            if cfg.target_url().is_ok_and(|url| url == target) { return Ok(true); }
        }
        Ok(false)
    }

    /// Save edits to a registered vault. Changing the target requires the vault to be
    /// unlocked, an unused destination, and a present file that opens with this vault's
    /// key and belongs to the same vault (shared host/group id, or an empty side).
    /// Missing files and unrelated same-password vaults are reported for their own
    /// distinct confirmation instead of being created or merged silently.
    pub async fn save_config(
        &self,
        vault_id: &str,
        raw_name: &str,
        mut input: SaveSyncConfigInput,
        confirm: Option<&str>,
    ) -> Result<SaveConfigOutcome, String> {
        let confirm = TargetConfirm::parse(confirm)?;
        let profile = self.get(vault_id)?;
        let _gate = profile.gate.try_lock().map_err(|_| "請等待 WebDAV 操作完成")?;
        let name = profile_name(raw_name)?.to_owned();
        input.mode = SyncMode::WebDav;
        let cfg = input.connection_config().map_err(|e| format!("{e:#}"))?;
        let requested_target = cfg.target_url().map_err(|e| format!("{e:#}"))?;
        let configured_target = profile.sync.lock().map_err(|e| e.to_string())?
            .config_clone().target_url().map_err(|e| format!("{e:#}"))?;
        if requested_target == configured_target {
            profile.sync.lock().map_err(|e| e.to_string())?
                .save_config(input).map_err(|e| format!("{e:#}"))?;
            profile.set_name(&name).map_err(|e| format!("{e:#}"))?;
            return Ok(SaveConfigOutcome::Saved { profile: profile.view()? });
        }

        let _registration = self.registration.lock().await;
        if self.has_target(&requested_target, Some(&profile.id))? {
            return Err("這個 WebDAV 位置已被另一個保管庫使用，請改用其他網址或檔名".into());
        }
        let (master_password, local_identity) = {
            let vault = profile.vault.lock().map_err(|e| e.to_string())?;
            let master_password = vault.master_password_clone()
                .map_err(|_| "請先解鎖這個 WebDAV 保管庫，再變更 WebDAV 網址或檔名".to_string())?;
            let identity = vault.content_identity().map_err(|e| format!("{e:#}"))?;
            (master_password, identity)
        };
        let webdav_password = profile.sync.lock().map_err(|e| e.to_string())?
            .connection_password(&cfg, &input);
        let previous_name = profile.name()?;
        let remote = inspect_remote_target(&cfg, webdav_password.as_ref(), &master_password, &local_identity)
            .await.map_err(|e| format!("{e:#}"))?;
        let uploaded = match remote {
            RemoteTargetStatus::SameVault => false,
            RemoteTargetStatus::Missing => {
                if confirm != Some(TargetConfirm::Upload) {
                    return Ok(SaveConfigOutcome::MissingRemote);
                }
                let encrypted = profile.vault.lock().map_err(|e| e.to_string())?
                    .export_encrypted_json().map_err(|e| format!("{e:#}"))?;
                create_webdav_vault(&cfg, webdav_password.as_deref(), encrypted)
                    .await.map_err(|e| format!("{e:#}"))?;
                true
            }
            RemoteTargetStatus::DifferentVault => {
                if confirm != Some(TargetConfirm::Merge) {
                    return Ok(SaveConfigOutcome::DifferentVault);
                }
                false
            }
        };

        let saved = (|| -> Result<(), String> {
            profile.set_name(&name).map_err(|e| format!("{e:#}"))?;
            profile.sync.lock().map_err(|e| e.to_string())?
                .save_config(input).map_err(|e| format!("{e:#}"))?;
            Ok(())
        })();
        if let Err(error) = saved {
            let _ = profile.set_name(&previous_name);
            return Err(if uploaded {
                format!("已將目前的保管庫上傳到新位置，但本機設定儲存失敗，仍保留原本的設定：{error}")
            } else {
                error
            });
        }
        Ok(SaveConfigOutcome::Saved { profile: profile.view()? })
    }

    pub fn draft(&self) -> Arc<WebDavProfile> {
        Arc::new(WebDavProfile::new(&self.root, Uuid::new_v4().to_string()))
    }

    pub fn add(&self, profile: Arc<WebDavProfile>) -> Result<(), String> {
        self.entries.lock().map_err(|e| e.to_string())?.push(profile);
        Ok(())
    }

    pub fn all(&self) -> Result<Vec<Arc<WebDavProfile>>, String> {
        Ok(self.entries.lock().map_err(|e| e.to_string())?.clone())
    }

    pub fn list(&self) -> Result<Vec<WebDavProfileView>, String> {
        let entries = self.all()?;
        let mut views = entries.iter().map(|profile| profile.view()).collect::<Result<Vec<_>, _>>()?;
        views.sort_by(|a,b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(views)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{SaveSyncConfigInput, SyncMode};

    #[test]
    fn remote_profiles_reopen_with_separate_caches_and_targets() {
        let root = std::env::temp_dir().join(format!("mistrdp-profiles-{}",Uuid::new_v4()));
        let profiles = WebDavProfiles::new(&root).unwrap();
        let mut ids = Vec::new();
        for (name, password) in [("Home", "Home#1234"),("Work", "Work#1234")] {
            let profile = profiles.draft();
            profile.vault.lock().unwrap().create(password).unwrap();
            profile.vault.lock().unwrap().change_group(None,Some(name)).unwrap();
            profile.sync.lock().unwrap().save_config(SaveSyncConfigInput {
                mode:SyncMode::WebDav, webdav_url:"http://127.0.0.1/dav".into(), webdav_username:String::new(),
                webdav_file_name:format!("{name}.json"), webdav_allow_invalid_certs:false, webdav_password:None,
                clear_webdav_password:false,
            }).unwrap();
            profile.set_name(name).unwrap();
            ids.push(profile.id.clone());
            profiles.add(profile).unwrap();
        }
        drop(profiles);
        let reopened = WebDavProfiles::new(&root).unwrap();
        assert!(reopened.has_target("http://127.0.0.1/dav/Home.json", None).unwrap());
        assert!(reopened.has_target("http://127.0.0.1/dav/Work.json", None).unwrap());
        let home = reopened.get(&ids[0]).unwrap();
        let work = reopened.get(&ids[1]).unwrap();
        assert!(!reopened.has_target("http://127.0.0.1/dav/Home.json", Some(&home.id)).unwrap());
        assert!(reopened.has_target("http://127.0.0.1/dav/Home.json", Some(&work.id)).unwrap());
        assert_ne!(home.vault.lock().unwrap().status().vault_path, work.vault.lock().unwrap().status().vault_path);
        assert!(work.vault.lock().unwrap().unlock("Home#1234").is_err());
        assert_eq!(home.vault.lock().unwrap().unlock("Home#1234").unwrap().groups[0].name,"Home");
        assert_eq!(work.vault.lock().unwrap().unlock("Work#1234").unwrap().groups[0].name,"Work");
        let _ = fs::remove_dir_all(root);
    }
}
