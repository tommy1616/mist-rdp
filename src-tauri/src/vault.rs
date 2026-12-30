use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const VAULT_FILE_NAME: &str = "mist-rdp.vault.json";
const BACKUP_DIR_NAME: &str = ".mist-rdp-backups";
const MAX_ROLLING_BACKUPS: usize = 5;
const KEYCHAIN_ACCOUNT: &str = "vault-master-password";
/// Error text for a master password that cannot decrypt the vault.
pub const WRONG_PASSWORD: &str = "保管庫密碼錯誤";

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn keychain_save(account: &str, password: &str) -> Result<()> {
    crate::keychain_store::global().set_secret(account, password)
}

fn keychain_load(account: &str) -> Option<Zeroizing<String>> {
    crate::keychain_store::global().get_secret(account)
}

fn keychain_delete(account: &str) -> Result<()> {
    crate::keychain_store::global().delete_secret(account)
}

/// Legacy separate account record (kept only for automatic migration of older vault files).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LegacyVaultAccount {
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_true")]
    pub save_password: bool,
    #[serde(default)]
    pub password: Option<String>,
}

/// Connection protocol for a saved host entry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostProtocol {
    #[default]
    Rdp,
    MistStream,
}

/// Host + paired credentials in a single 1:1 record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SavedHost {
    pub id: String,
    pub name: String,
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_true")]
    pub save_password: bool,
    #[serde(default)]
    pub password: Option<String>,
    /// Legacy reference used only during migration from older vaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// 0 = auto fit window
    #[serde(default)]
    pub width: u16,
    /// 0 = auto fit window
    #[serde(default)]
    pub height: u16,
    #[serde(default = "default_true")]
    pub clipboard_enabled: bool,
    #[serde(default = "default_true")]
    pub keyboard_hook_enabled: bool,
    #[serde(default = "default_true")]
    pub audio_enabled: bool,
    #[serde(default)]
    pub shared_folder: String,
    /// Connection protocol (`rdp` or `mist_stream`). Defaults to `rdp` for legacy vaults.
    #[serde(default)]
    pub protocol: HostProtocol,
    /// Address and credential for the other protocol, when configured.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub alternate_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternate_password: Option<String>,
    /// Legacy per-device relay, retained for downgrade compatibility and one-time migration.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mist_relay: String,
    /// Optional Windows password/PIN for safe automatic unlock on Winlogon (MistStream only).
    /// Stored ONLY inside this client's encrypted vault — never stored on the Host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mist_unlock_secret: Option<String>,
    /// UTC epoch milliseconds of last modification (used for zero-knowledge LWW sync merge).
    #[serde(default)]
    pub updated_at: u64,
    /// Soft-delete tombstone timestamp (UTC epoch ms). Tombstones always strip password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<u64>,
}

impl SavedHost {
    pub fn address_for(&self, protocol: HostProtocol) -> Option<&str> {
        let address = if protocol == self.protocol {
            self.address.as_str()
        } else {
            self.alternate_address.as_str()
        };
        (!address.is_empty()).then_some(address)
    }

    pub fn password_for(&self, protocol: HostProtocol) -> Option<&str> {
        if !self.save_password || self.address_for(protocol).is_none() {
            return None;
        }
        if protocol == self.protocol {
            self.password.as_deref()
        } else {
            self.alternate_password.as_deref()
        }
    }

    fn zeroize_secrets(&mut self) {
        for secret in [
            &mut self.password,
            &mut self.alternate_password,
            &mut self.mist_unlock_secret,
        ]
        .into_iter()
        .flatten()
        {
            secret.zeroize();
        }
    }

    fn clear_secrets(&mut self) {
        self.zeroize_secrets();
        self.password = None;
        self.alternate_password = None;
        self.mist_unlock_secret = None;
    }

    pub fn effective_timestamp(&self) -> u64 {
        self.updated_at.max(self.deleted_at.unwrap_or(0))
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// Public view sent to WebView — never exposes plaintext password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedHostView {
    pub id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub group_id: Option<String>,
    pub username: String,
    pub domain: String,
    pub save_password: bool,
    pub has_password: bool,
    pub width: u16,
    pub height: u16,
    pub clipboard_enabled: bool,
    pub keyboard_hook_enabled: bool,
    pub audio_enabled: bool,
    pub shared_folder: String,
    pub protocol: HostProtocol,
    #[serde(default)]
    pub alternate_address: String,
    #[serde(default)]
    pub has_alternate_password: bool,
    pub mist_relay: String,
    pub has_mist_unlock_secret: bool,
}

impl From<&SavedHost> for SavedHostView {
    fn from(h: &SavedHost) -> Self {
        Self {
            id: h.id.clone(),
            name: h.name.clone(),
            address: h.address.clone(),
            port: if h.port == 0 { 3389 } else { h.port },
            group_id: h.group_id.clone(),
            username: h.username.clone(),
            domain: h.domain.clone(),
            save_password: h.save_password,
            has_password: h.save_password && h.password.as_ref().is_some_and(|p| !p.is_empty()),
            width: h.width,
            height: h.height,
            clipboard_enabled: h.clipboard_enabled,
            keyboard_hook_enabled: h.keyboard_hook_enabled,
            audio_enabled: h.audio_enabled,
            shared_folder: h.shared_folder.clone(),
            protocol: h.protocol,
            alternate_address: h.alternate_address.clone(),
            has_alternate_password: h.save_password
                && h.alternate_password.as_ref().is_some_and(|p| !p.is_empty()),
            mist_relay: h.mist_relay.clone(),
            has_mist_unlock_secret: h
                .mist_unlock_secret
                .as_ref()
                .is_some_and(|s| !s.is_empty()),
        }
    }
}

fn default_port() -> u16 {
    3389
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppSettings {
    #[serde(default = "default_true")]
    pub mac_cmd_to_ctrl: bool,
    #[serde(default = "default_true")]
    pub accept_self_signed_tls: bool,
    #[serde(default = "default_true")]
    pub lossless_quality: bool,
    /// Legacy vault relay, retained for downgrade compatibility and one-time migration.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_mist_relay: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mac_cmd_to_ctrl: true,
            accept_self_signed_tls: true,
            lossless_quality: true,
            default_mist_relay: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedGroup {
    pub id: String,
    pub name: String,
    updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deleted_at: Option<u64>,
}

impl SavedGroup {
    fn is_active(&self) -> bool {
        self.deleted_at.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VaultPayload {
    #[serde(default)]
    pub accounts: Vec<LegacyVaultAccount>,
    #[serde(default)]
    pub hosts: Vec<SavedHost>,
    #[serde(default)]
    pub groups: Vec<SavedGroup>,
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub settings_updated_at: u64,
    #[serde(default)]
    pub device_id: String,
}

impl VaultPayload {
    /// Zeroize and drop every secret in a decrypted payload once it is no longer needed.
    pub fn clear_secrets(&mut self) {
        for host in &mut self.hosts {
            host.clear_secrets();
        }
        for account in &mut self.accounts {
            if let Some(password) = account.password.as_mut() {
                password.zeroize();
            }
            account.password = None;
        }
        self.accounts.clear();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPublicData {
    pub hosts: Vec<SavedHostView>,
    pub groups: Vec<SavedGroup>,
    pub settings: AppSettings,
    pub vault_path: String,
    pub remember_keychain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub exists: bool,
    pub unlocked: bool,
    pub vault_path: String,
    pub remember_keychain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub version: u32,
    pub kdf: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MergeStats {
    pub added: usize,
    pub updated: usize,
    pub deleted: usize,
    pub local_changed: bool,
    pub remote_needs_update: bool,
}

/// New key material for a master-password change, ready before anything is written.
pub struct Rekey {
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    password: Zeroizing<String>,
}

impl Rekey {
    fn new(password: &str) -> Result<Self> {
        if password.chars().count() < 4 {
            return Err(anyhow!("保管庫密碼至少 4 碼"));
        }
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = Zeroizing::new(derive_key(password, &salt)?);
        Ok(Self { key, salt, password: Zeroizing::new(password.to_owned()) })
    }
}

pub struct VaultManager {
    path: PathBuf,
    keychain_account: String,
    key: Option<[u8; 32]>,
    salt: Option<[u8; 16]>,
    master_password: Option<Zeroizing<String>>,
    remember_keychain: bool,
    payload: Option<VaultPayload>,
}

impl Drop for VaultManager {
    fn drop(&mut self) {
        self.lock();
    }
}

fn migrate_legacy(payload: &mut VaultPayload) {
    let mut changed = false;
    if !payload.accounts.is_empty() {
        for host in &mut payload.hosts {
            if let Some(acc_id) = host.account_id.take() {
                if host.username.is_empty() {
                    if let Some(acc) = payload.accounts.iter().find(|a| a.id == acc_id) {
                        host.username = acc.username.clone();
                        host.domain = acc.domain.clone();
                        host.save_password = acc.save_password;
                        host.password = if acc.save_password {
                            acc.password.clone()
                        } else {
                            None
                        };
                    }
                }
                changed = true;
            }
        }
        if changed {
            payload.accounts.clear();
        }
    }
    if payload.device_id.is_empty() {
        payload.device_id = Uuid::new_v4().to_string();
    }
    let mut group_ids: HashSet<_> = payload.groups.iter().map(|g| g.id.clone()).collect();
    for host in &mut payload.hosts {
        let legacy_name = std::mem::take(&mut host.group);
        let name = legacy_name.trim();
        if host.is_deleted() || host.group_id.is_some() || name.is_empty() || name == "預設" {
            continue;
        }
        // The same legacy name must migrate to the same ID on every device.
        let id = format!("legacy-{}", B64.encode(name));
        if group_ids.insert(id.clone()) {
            payload.groups.push(SavedGroup {
                id: id.clone(),
                name: name.to_owned(),
                updated_at: 0,
                deleted_at: None,
            });
        }
        host.group_id = Some(id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultIdentityRelation {
    /// At least one side has no hosts and no groups.
    EmptySide,
    /// Both sides have items and share at least one host/group id (tombstones included).
    SharedId,
    /// Both sides have items but share no host/group id.
    DifferentVault,
}

/// Secret-free host/group identity of a vault payload after legacy normalization.
pub struct VaultContentIdentity {
    has_items: bool,
    ids: HashSet<String>,
}

impl VaultContentIdentity {
    pub fn from_payload(payload: &VaultPayload) -> Self {
        let mut normalized = payload.clone();
        migrate_legacy(&mut normalized);
        let mut ids = HashSet::new();
        for host in &normalized.hosts {
            if let Some(id) = identity_id(&host.id, false) { ids.insert(id.to_owned()); }
        }
        for group in &normalized.groups {
            if let Some(id) = identity_id(&group.id, true) { ids.insert(id.to_owned()); }
        }
        let has_items = !normalized.hosts.is_empty() || !normalized.groups.is_empty();
        normalized.clear_secrets();
        Self { has_items, ids }
    }

    pub fn relation_to(&self, remote: &VaultPayload) -> VaultIdentityRelation {
        let remote = Self::from_payload(remote);
        if !self.has_items || !remote.has_items {
            VaultIdentityRelation::EmptySide
        } else if self.ids.iter().any(|id| remote.ids.contains(id)) {
            VaultIdentityRelation::SharedId
        } else {
            VaultIdentityRelation::DifferentVault
        }
    }
}

fn identity_id(raw: &str, group: bool) -> Option<&str> {
    let id = raw.trim();
    if id.is_empty() || matches!(id, "default" | "ungrouped" | "預設" | "未分組") {
        return None;
    }
    // Legacy group ids are derived from the group name only, so unrelated vaults can
    // collide on a shared group name; host ids and explicit group ids remain comparable.
    if group && id.starts_with("legacy-") {
        return None;
    }
    Some(id)
}

/// Decrypt an encrypted vault envelope JSON string using the given master password.
/// Works seamlessly across devices even when remote vaults were initialized with a different salt.
pub fn decrypt_envelope_with_password(
    json_str: &str,
    master_password: &str,
) -> Result<(VaultPayload, [u8; 32], [u8; 16])> {
    let env: VaultEnvelope = serde_json::from_str(json_str).context("保管庫格式錯誤")?;
    if env.kdf != "argon2id" {
        return Err(anyhow!("不支援的金鑰衍生演算法：{}", env.kdf));
    }
    let salt_vec = B64.decode(&env.salt_b64).context("salt 解碼失敗")?;
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| anyhow!("保管庫 salt 長度錯誤"))?;
    let nonce_vec = B64.decode(&env.nonce_b64).context("nonce 解碼失敗")?;
    if nonce_vec.len() != 12 {
        return Err(anyhow!("保管庫 nonce 長度錯誤"));
    }
    let ciphertext = B64
        .decode(&env.ciphertext_b64)
        .context("ciphertext 解碼失敗")?;

    let key = derive_key(master_password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("AES 初始化失敗"))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce_vec), ciphertext.as_ref())
            .map_err(|_| anyhow!(WRONG_PASSWORD))?,
    );

    let mut payload: VaultPayload =
        serde_json::from_slice(&plaintext).context("保管庫內容解析失敗")?;
    migrate_legacy(&mut payload);
    Ok((payload, key, salt))
}

/// Encrypt a vault payload into a pretty-printed `VaultEnvelope` JSON string with a fresh 96-bit nonce.
pub fn encrypt_payload_to_json(
    key: &[u8; 32],
    salt: &[u8; 16],
    payload: &VaultPayload,
) -> Result<String> {
    let mut json = serde_json::to_vec(payload).context("序列化失敗")?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("AES 初始化失敗"))?;
    let encrypt_res = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), json.as_ref())
        .map_err(|_| anyhow!("加密失敗"));
    json.zeroize();
    let ciphertext = encrypt_res?;

    let env = VaultEnvelope {
        version: 2,
        kdf: "argon2id".to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ciphertext),
        updated_at: now_epoch_ms(),
    };
    serde_json::to_string_pretty(&env).context("信封序列化失敗")
}

/// Merge groups and hosts by ID. A deleted ID stays deleted even after offline edits.
pub fn merge_vault_payloads(
    local: &VaultPayload,
    remote: &VaultPayload,
) -> (VaultPayload, MergeStats) {
    let mut local_norm = local.clone();
    let mut remote_norm = remote.clone();
    migrate_legacy(&mut local_norm);
    migrate_legacy(&mut remote_norm);

    let mut stats = MergeStats::default();
    let mut groups = std::collections::BTreeMap::new();
    for group in local_norm.groups.iter().chain(&remote_norm.groups) {
        let chosen = groups.entry(group.id.clone()).or_insert(group);
        let rank = |g: &SavedGroup| (g.deleted_at.is_some(), g.updated_at, g.deleted_at);
        if rank(group).cmp(&rank(chosen)).then(group.name.cmp(&chosen.name)).is_gt() {
            *chosen = group;
        }
    }
    let groups: Vec<_> = groups.into_values().cloned().collect();
    for (existing, is_local) in [(&local_norm.groups, true), (&remote_norm.groups, false)] {
        let existing: HashMap<_, _> = existing.iter().map(|group| (&group.id, group)).collect();
        for group in &groups {
            let previous = existing.get(&group.id).copied();
            if previous == Some(group) {
                continue;
            }
            if is_local {
                stats.local_changed = true;
                match (previous.map(SavedGroup::is_active), group.is_active()) {
                    (None, true) => stats.added += 1,
                    (Some(true), true) => stats.updated += 1,
                    (Some(true), false) => stats.deleted += 1,
                    _ => {}
                }
            } else {
                stats.remote_needs_update = true;
            }
        }
    }

    let local_map: HashMap<String, SavedHost> = local_norm
        .hosts
        .iter()
        .cloned()
        .map(|h| (h.id.clone(), h))
        .collect();
    let remote_map: HashMap<String, SavedHost> = remote_norm
        .hosts
        .iter()
        .cloned()
        .map(|h| (h.id.clone(), h))
        .collect();

    let mut ordered_ids: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for h in &local_norm.hosts {
        if seen.insert(h.id.clone()) {
            ordered_ids.push(h.id.clone());
        }
    }
    let mut remote_only_ids: Vec<&SavedHost> = remote_norm
        .hosts
        .iter()
        .filter(|h| !seen.contains(&h.id))
        .collect();
    remote_only_ids.sort_by(|a, b| {
        a.effective_timestamp()
            .cmp(&b.effective_timestamp())
            .then_with(|| a.id.cmp(&b.id))
    });
    for h in remote_only_ids {
        if seen.insert(h.id.clone()) {
            ordered_ids.push(h.id.clone());
        }
    }

    let mut merged_hosts: Vec<SavedHost> = Vec::with_capacity(ordered_ids.len());

    for id in ordered_ids {
        let chosen: SavedHost = match (local_map.get(&id), remote_map.get(&id)) {
            (Some(l), Some(r)) => {
                let l_ts = (l.is_deleted(), l.effective_timestamp());
                let r_ts = (r.is_deleted(), r.effective_timestamp());
                if r_ts > l_ts {
                    stats.local_changed = true;
                    match (l.is_deleted(), r.is_deleted()) {
                        (false, true) => stats.deleted += 1,
                        (true, false) => stats.added += 1,
                        (false, false) => stats.updated += 1,
                        (true, true) => {}
                    }
                    r.clone()
                } else if l_ts > r_ts {
                    stats.remote_needs_update = true;
                    l.clone()
                } else if l != r {
                    // Include every field to resolve simultaneous edits consistently.
                    if r > l {
                        stats.local_changed = true;
                        stats.updated += 1;
                        r.clone()
                    } else {
                        stats.remote_needs_update = true;
                        l.clone()
                    }
                } else {
                    l.clone()
                }
            }
            (None, Some(r)) => {
                stats.local_changed = true;
                if !r.is_deleted() {
                    stats.added += 1;
                }
                r.clone()
            }
            (Some(l), None) => {
                stats.remote_needs_update = true;
                l.clone()
            }
            (None, None) => continue,
        };

        let mut normalized = chosen;
        if normalized.is_deleted() {
            normalized.clear_secrets();
            normalized.save_password = false;
        }
        merged_hosts.push(normalized);
    }

    let (settings, settings_updated_at) =
        if remote_norm.settings_updated_at > local_norm.settings_updated_at {
            stats.local_changed = true;
            (remote_norm.settings.clone(), remote_norm.settings_updated_at)
        } else {
            if local_norm.settings_updated_at > remote_norm.settings_updated_at {
                stats.remote_needs_update = true;
            }
            (local_norm.settings.clone(), local_norm.settings_updated_at)
        };

    // Zeroize temporary host passwords & unlock secrets cloned for merging.
    for h in &mut local_norm.hosts {
        h.zeroize_secrets();
    }
    for h in &mut remote_norm.hosts {
        h.zeroize_secrets();
    }
    for mut h in local_map.into_values() {
        h.zeroize_secrets();
    }
    for mut h in remote_map.into_values() {
        h.zeroize_secrets();
    }

    let merged = VaultPayload {
        accounts: Vec::new(),
        hosts: merged_hosts,
        groups,
        settings,
        settings_updated_at,
        device_id: if local_norm.device_id.is_empty() {
            Uuid::new_v4().to_string()
        } else {
            local_norm.device_id
        },
    };

    (merged, stats)
}

impl VaultManager {
    pub fn new(fallback_dir: PathBuf) -> Self {
        let legacy = resolve_vault_path(fallback_dir);
        #[cfg(windows)]
        let path = {
            let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
            let path = PathBuf::from(base).join("MistRDP").join(VAULT_FILE_NAME);
            select_local_vault_path(legacy, path)
        };
        #[cfg(not(windows))]
        let path = legacy;
        Self::with_exact_path(path)
    }

    pub fn with_exact_path(path: PathBuf) -> Self {
        Self {
            path,
            keychain_account: KEYCHAIN_ACCOUNT.to_owned(),
            key: None,
            salt: None,
            master_password: None,
            remember_keychain: false,
            payload: None,
        }
    }

    pub fn for_remote(path: PathBuf, id: &str) -> Self {
        let mut vault = Self::with_exact_path(path);
        vault.keychain_account = format!("{KEYCHAIN_ACCOUNT}:{id}");
        vault
    }

    pub fn status(&self) -> VaultStatus {
        VaultStatus {
            exists: self.path.exists(),
            unlocked: self.payload.is_some(),
            vault_path: self.path.display().to_string(),
            remember_keychain: self.remember_keychain,
        }
    }

    pub fn master_password_clone(&self) -> Result<Zeroizing<String>> {
        self.master_password
            .clone()
            .ok_or_else(|| anyhow!("保管庫尚未解鎖"))
    }

    /// Capture the unlocked vault's host/group ids without exposing payload secrets.
    pub fn content_identity(&self) -> Result<VaultContentIdentity> {
        let payload = self.payload.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        Ok(VaultContentIdentity::from_payload(payload))
    }

    pub fn create(&mut self, master_password: &str) -> Result<VaultPublicData> {
        if self.path.try_exists()? {
            return Err(anyhow!("本機已經有保管庫"));
        }
        if master_password.chars().count() < 4 {
            return Err(anyhow!("保管庫密碼至少 4 碼"));
        }
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = derive_key(master_password, &salt)?;
        let payload = VaultPayload {
            device_id: Uuid::new_v4().to_string(),
            ..VaultPayload::default()
        };
        let envelope = encrypt_payload_to_json(&key, &salt, &payload)?;
        write_atomic_text_exclusive(&self.path, &envelope)?;
        self.key = Some(key);
        self.salt = Some(salt);
        self.master_password = Some(Zeroizing::new(master_password.to_owned()));
        self.payload = Some(payload);
        self.public_data()
    }

    pub fn unlock(&mut self, master_password: &str) -> Result<VaultPublicData> {
        let raw = fs::read_to_string(&self.path)
            .with_context(|| format!("無法讀取保管庫：{}", self.path.display()))?;
        let (payload, key, salt) = decrypt_envelope_with_password(&raw, master_password)?;

        self.key = Some(key);
        self.salt = Some(salt);
        self.master_password = Some(Zeroizing::new(master_password.to_owned()));
        self.payload = Some(payload);
        self.public_data()
    }

    pub fn keychain_account(&self) -> &str {
        &self.keychain_account
    }

    pub fn try_auto_unlock_with_password(&mut self, pwd: &str) -> Option<VaultPublicData> {
        if !self.path.exists() {
            return None;
        }
        match self.unlock(pwd) {
            Ok(_) => {
                self.remember_keychain = true;
                self.public_data().ok()
            }
            Err(err) => {
                // Only remove keychain entry when decryption failed due to wrong master password;
                // preserve it on transient file I/O errors.
                if err.to_string() == WRONG_PASSWORD {
                    let _ = keychain_delete(&self.keychain_account);
                    self.remember_keychain = false;
                }
                None
            }
        }
    }

    pub fn try_auto_unlock_from_keychain(&mut self) -> Option<VaultPublicData> {
        if !self.path.exists() {
            return None;
        }
        let pwd = keychain_load(&self.keychain_account)?;
        self.try_auto_unlock_with_password(&pwd)
    }

    pub fn set_remember_keychain(&mut self, enable: bool) -> Result<VaultPublicData> {
        if self.payload.is_none() {
            return Err(anyhow!("保管庫尚未解鎖"));
        }
        if enable {
            let pwd = self
                .master_password
                .as_ref()
                .ok_or_else(|| anyhow!("無法取得保管庫密碼"))?;
            keychain_save(&self.keychain_account, pwd)?;
            self.remember_keychain = true;
        } else {
            keychain_delete(&self.keychain_account)?;
            self.remember_keychain = false;
        }
        self.public_data()
    }

    pub fn lock(&mut self) {
        if let Some(mut k) = self.key.take() {
            k.zeroize();
        }
        self.master_password = None;
        self.salt = None;
        if let Some(mut p) = self.payload.take() {
            for h in &mut p.hosts {
                h.zeroize_secrets();
            }
            for a in &mut p.accounts {
                if let Some(ref mut pw) = a.password {
                    pw.zeroize();
                }
            }
        }
    }

    pub fn public_data(&self) -> Result<VaultPublicData> {
        let p = self.payload.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let active_groups: Vec<_> = p.groups.iter().filter(|g| g.is_active()).cloned().collect();
        let active_ids: HashSet<_> = active_groups.iter().map(|g| g.id.as_str()).collect();
        Ok(VaultPublicData {
            hosts: p
                .hosts
                .iter()
                .filter(|h| !h.is_deleted())
                .map(|host| {
                    let mut view = SavedHostView::from(host);
                    view.group_id = view.group_id.filter(|id| active_ids.contains(id.as_str()));
                    view
                })
                .collect(),
            groups: active_groups,
            settings: p.settings.clone(),
            vault_path: self.path.display().to_string(),
            remember_keychain: self.remember_keychain,
        })
    }

    pub fn save_host(&mut self, host: SavedHost) -> Result<VaultPublicData> {
        self.save_host_with_options(host, false)
    }

    pub fn save_host_with_options(
        &mut self,
        mut host: SavedHost,
        clear_mist_unlock_secret: bool,
    ) -> Result<VaultPublicData> {
        if !host.save_password {
            host.password = None;
            host.alternate_password = None;
        }
        if host.alternate_address.is_empty() {
            host.alternate_password = None;
        }
        host.account_id = None;
        if host.port == 0 {
            host.port = 3389;
        }
        host.shared_folder = host.shared_folder.trim().to_string();
        host.mist_relay = host.mist_relay.trim().to_string();
        if clear_mist_unlock_secret {
            host.mist_unlock_secret = None;
        } else {
            host.mist_unlock_secret = host.mist_unlock_secret.filter(|s| !s.is_empty());
        }
        host.deleted_at = None;

        let p = self.payload.as_mut().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        if host.group_id.as_ref().is_some_and(|id| {
            !p.groups.iter().any(|group| &group.id == id && group.is_active())
        }) {
            return Err(anyhow!("此群組已不存在，請重新選擇"));
        }
        let now = now_epoch_ms();
        let previous = if let Some(index) = p.hosts.iter().position(|h| h.id == host.id) {
            let existing = &mut p.hosts[index];
            if existing.is_deleted() {
                return Err(anyhow!("此主機已刪除"));
            }
            if host.save_password {
                let other_protocol = match host.protocol {
                    HostProtocol::Rdp => HostProtocol::MistStream,
                    HostProtocol::MistStream => HostProtocol::Rdp,
                };
                if host.password.as_deref().unwrap_or("").is_empty() {
                    host.password = existing.password_for(host.protocol).map(str::to_owned);
                }
                if !host.alternate_address.is_empty()
                    && host.alternate_password.as_deref().unwrap_or("").is_empty()
                {
                    host.alternate_password = existing.password_for(other_protocol).map(str::to_owned);
                }
            }
            if host.mist_relay.is_empty() {
                host.mist_relay.clone_from(&existing.mist_relay);
            }
            if !clear_mist_unlock_secret
                && host.mist_unlock_secret.is_none()
                && existing.mist_unlock_secret.is_some()
            {
                host.mist_unlock_secret = existing.mist_unlock_secret.clone();
            }
            host.updated_at = now.max(existing.effective_timestamp().saturating_add(1));
            Some((index, std::mem::replace(existing, host)))
        } else {
            host.updated_at = now;
            p.hosts.push(host);
            None
        };
        if let Err(error) = self.persist() {
            let hosts = &mut self.payload.as_mut().expect("vault is unlocked").hosts;
            if let Some((index, previous)) = previous {
                std::mem::replace(&mut hosts[index], previous).zeroize_secrets();
            } else if let Some(mut added) = hosts.pop() {
                added.zeroize_secrets();
            }
            return Err(error);
        }
        if let Some((_, mut previous)) = previous {
            previous.zeroize_secrets();
        }
        self.public_data()
    }

    pub fn change_group(&mut self, id: Option<&str>, name: Option<&str>) -> Result<VaultPublicData> {
        let payload = self.payload.as_mut().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let mut groups = payload.groups.clone();
        let now = now_epoch_ms();
        let name = name.map(str::trim);
        if let Some(name) = name {
            if name.is_empty() || name == "未分組" || name.chars().count() > 60 {
                return Err(anyhow!("請輸入 1 到 60 字的群組名稱，且不能使用「未分組」"));
            }
            if groups.iter().any(|g| g.is_active() && Some(g.id.as_str()) != id && g.name == name) {
                return Err(anyhow!("此群組名稱已存在"));
            }
        }
        if let Some(id) = id {
            let group = groups.iter_mut().find(|g| g.id == id && g.is_active())
                .ok_or_else(|| anyhow!("此群組已不存在"))?;
            group.updated_at = now.max(group.updated_at.saturating_add(1));
            match name {
                Some(name) => group.name = name.to_owned(),
                None => group.deleted_at = Some(group.updated_at),
            }
        } else {
            groups.push(SavedGroup {
                id: Uuid::new_v4().to_string(),
                name: name.ok_or_else(|| anyhow!("請輸入群組名稱"))?.to_owned(),
                updated_at: now,
                deleted_at: None,
            });
        }
        let previous = std::mem::replace(&mut payload.groups, groups);
        if let Err(error) = self.persist() {
            self.payload.as_mut().expect("vault is unlocked").groups = previous;
            return Err(error);
        }
        self.public_data()
    }

    pub fn update_host_credentials(
        &mut self,
        host_id: &str,
        username: Option<String>,
        password: String,
        protocol: Option<HostProtocol>,
    ) -> Result<VaultPublicData> {
        let p = self.payload.as_mut().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let host = p
            .hosts
            .iter_mut()
            .find(|h| h.id == host_id && !h.is_deleted())
            .ok_or_else(|| anyhow!("找不到指定主機"))?;
        let protocol = protocol.unwrap_or(host.protocol);
        if let Some(u) = username.filter(|s| !s.trim().is_empty() && protocol == HostProtocol::Rdp) {
            host.username = u.trim().to_string();
        }
        if host.save_password {
            if host.protocol == protocol {
                host.password = Some(password);
            } else if !host.alternate_address.is_empty() {
                host.alternate_password = Some(password);
            }
        }
        host.updated_at = now_epoch_ms().max(host.effective_timestamp().saturating_add(1));
        self.persist()?;
        self.public_data()
    }

    pub fn delete_host(&mut self, id: &str) -> Result<VaultPublicData> {
        let p = self.payload.as_mut().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let now = now_epoch_ms();
        if let Some(existing) = p.hosts.iter_mut().find(|h| h.id == id) {
            existing.clear_secrets();
            existing.save_password = false;
            let ts = now.max(existing.effective_timestamp().saturating_add(1));
            existing.deleted_at = Some(ts);
            existing.updated_at = ts;
        }
        self.persist()?;
        self.public_data()
    }

    pub fn update_settings(&mut self, mut settings: AppSettings) -> Result<VaultPublicData> {
        settings.default_mist_relay = settings.default_mist_relay.trim().to_string();
        let p = self.payload.as_mut().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        p.settings = settings;
        p.settings_updated_at = now_epoch_ms().max(p.settings_updated_at.saturating_add(1));
        self.persist()?;
        self.public_data()
    }

    pub fn get_host_secret(&self, id: &str) -> Result<SavedHost> {
        let p = self.payload.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        p.hosts
            .iter()
            .find(|h| h.id == id && !h.is_deleted())
            .cloned()
            .ok_or_else(|| anyhow!("找不到指定主機"))
    }

    pub fn get_settings(&self) -> AppSettings {
        self.payload
            .as_ref()
            .map(|p| p.settings.clone())
            .unwrap_or_default()
    }

    pub fn export_encrypted_json(&self) -> Result<String> {
        fs::read_to_string(&self.path).context("讀取加密檔案失敗")
    }

    /// Encrypt current in-memory payload into a fresh VaultEnvelope JSON for uploading to a sync target.
    pub fn build_sync_envelope_json(&self) -> Result<String> {
        let key = self.key.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let salt = self.salt.as_ref().ok_or_else(|| anyhow!("salt 遺失"))?;
        let payload = self.payload.as_ref().ok_or_else(|| anyhow!("無資料"))?;
        encrypt_payload_to_json(key, salt, payload)
    }

    /// Merge an already-decrypted remote `VaultPayload` into the current unlocked vault,
    /// persist locally if changed, and return `(MergeStats, merged_envelope_json, VaultPublicData)`.
    pub fn apply_remote_merge(
        &mut self,
        remote: &VaultPayload,
    ) -> Result<(MergeStats, String, VaultPublicData)> {
        let local = self.payload.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let (merged, stats) = merge_vault_payloads(local, remote);
        let key = self.key.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let salt = self.salt.as_ref().ok_or_else(|| anyhow!("salt 遺失"))?;

        if stats.local_changed {
            write_encrypted(&self.path, key, salt, &merged)?;
            self.payload = Some(merged);
        }

        let envelope_json = self.build_sync_envelope_json()?;
        let pub_data = self.public_data()?;
        Ok((stats, envelope_json, pub_data))
    }

    pub fn import_encrypted_json(
        &mut self,
        json_str: &str,
        master_password: &str,
    ) -> Result<VaultPublicData> {
        let (payload, key, salt) = decrypt_envelope_with_password(json_str, master_password)?;
        write_encrypted(&self.path, &key, &salt, &payload)?;
        self.install_unlocked(payload, key, salt, master_password)
    }

    pub fn restore_webdav(&mut self, json: &str, master_password: &str) -> Result<VaultPublicData> {
        let (mut remote, key, salt) = decrypt_envelope_with_password(json, master_password)?;
        let key = Zeroizing::new(key);
        if self.path.try_exists()? {
            self.unlock(master_password).context("本機保管庫無法以同一保管庫密碼解鎖")?;
            return self.apply_remote_merge(&remote).map(|(_, _, data)| data);
        }
        remote.device_id = Uuid::new_v4().to_string();
        write_encrypted(&self.path, &key, &salt, &remote)?;
        self.install_unlocked(remote, *key, salt, master_password)
    }

    /// Replace a local cache that no longer opens with this password (the password was
    /// changed on another device). The old cache stays in the rolling backups.
    pub fn replace_with_remote(&mut self, json: &str, master_password: &str) -> Result<VaultPublicData> {
        let (mut remote, key, salt) = decrypt_envelope_with_password(json, master_password)?;
        remote.device_id = Uuid::new_v4().to_string();
        write_encrypted(&self.path, &key, &salt, &remote)?;
        self.install_unlocked(remote, key, salt, master_password)
    }

    /// Check `current` against the unlocked vault and derive key material for `next`.
    pub fn prepare_rekey(&self, current: &str, next: &str) -> Result<Rekey> {
        let key = self.key.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let salt = self.salt.as_ref().ok_or_else(|| anyhow!("salt 遺失"))?;
        let check = Zeroizing::new(derive_key(current, salt)?);
        if check.iter().zip(key).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0 {
            return Err(anyhow!("目前的保管庫密碼錯誤"));
        }
        if current == next {
            return Err(anyhow!("新密碼不能與目前密碼相同"));
        }
        Rekey::new(next)
    }

    /// Envelope for the local payload (merged with `remote` when given) under the new key.
    pub fn rekeyed_envelope(&self, rekey: &Rekey, remote: Option<&VaultPayload>) -> Result<(String, Option<VaultPayload>)> {
        let local = self.payload.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let merged = remote.map(|remote| merge_vault_payloads(local, remote).0);
        let json = encrypt_payload_to_json(&rekey.key, &rekey.salt, merged.as_ref().unwrap_or(local))?;
        Ok((json, merged))
    }

    /// Switch to the new password: rewrite the file, drop backups that the old password
    /// still opens, and update the keychain. `merged` is folded into the current payload
    /// so edits made while a remote upload was in flight are kept.
    pub fn commit_rekey(&mut self, rekey: Rekey, merged: Option<VaultPayload>) -> Result<VaultPublicData> {
        let local = self.payload.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let merged = merged.map(|m| merge_vault_payloads(local, &m).0);
        let payload = merged.as_ref().unwrap_or(local);
        write_atomic_text(&self.path, &encrypt_payload_to_json(&rekey.key, &rekey.salt, payload)?)?;
        purge_backups(&self.path);
        if let Some(merged) = merged {
            self.payload = Some(merged);
        }
        if let Some(mut old) = self.key.replace(*rekey.key) {
            old.zeroize();
        }
        self.salt = Some(rekey.salt);
        self.master_password = Some(rekey.password);
        if self.remember_keychain {
            let pwd = self.master_password.as_ref().map(|p| p.as_str()).unwrap_or_default();
            if keychain_save(&self.keychain_account, pwd).is_err() {
                let _ = keychain_delete(&self.keychain_account);
                self.remember_keychain = false;
            }
        }
        self.public_data()
    }

    pub fn change_master_password(&mut self, current: &str, next: &str) -> Result<VaultPublicData> {
        let rekey = self.prepare_rekey(current, next)?;
        self.commit_rekey(rekey, None)
    }

    /// Follow a password change made on another device: open the remote copy with the new
    /// password and fold in local edits that never reached it.
    pub fn adopt_remote_password(&mut self, json: &str, password: &str) -> Result<VaultPublicData> {
        if self.payload.is_none() {
            return Err(anyhow!("保管庫尚未解鎖"));
        }
        let (remote, key, salt) = decrypt_envelope_with_password(json, password)?;
        let rekey = Rekey { key: Zeroizing::new(key), salt, password: Zeroizing::new(password.to_owned()) };
        self.commit_rekey(rekey, Some(remote))
    }

    fn install_unlocked(
        &mut self,
        payload: VaultPayload,
        key: [u8; 32],
        salt: [u8; 16],
        master_password: &str,
    ) -> Result<VaultPublicData> {
        self.key = Some(key);
        self.salt = Some(salt);
        self.master_password = Some(Zeroizing::new(master_password.to_owned()));
        self.payload = Some(payload);
        if self.remember_keychain {
            let _ = keychain_save(&self.keychain_account, master_password);
        }
        self.public_data()
    }

    fn persist(&self) -> Result<()> {
        let key = self.key.as_ref().ok_or_else(|| anyhow!("保管庫尚未解鎖"))?;
        let salt = self.salt.as_ref().ok_or_else(|| anyhow!("salt 遺失"))?;
        let payload = self.payload.as_ref().ok_or_else(|| anyhow!("無資料"))?;
        write_encrypted(&self.path, key, salt, payload)
    }
}

fn resolve_vault_path(fallback_dir: PathBuf) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(VAULT_FILE_NAME);
            if candidate.exists() {
                return candidate;
            }
        }
    }
    let _ = fs::create_dir_all(&fallback_dir);
    fallback_dir.join(VAULT_FILE_NAME)
}

#[cfg(any(windows, test))]
fn select_local_vault_path(legacy: PathBuf, target: PathBuf) -> PathBuf {
    match migrate_local_vault(&legacy, &target) {
        Ok(()) => target,
        Err(error) => {
            tracing::warn!(%error, "Local vault migration to ProgramData failed; retaining the previous vault path");
            legacy
        }
    }
}

#[cfg(any(windows, test))]
fn migrate_local_vault(legacy: &Path, target: &Path) -> Result<()> {
    if !target.try_exists()? && legacy.try_exists()? {
        let text = fs::read_to_string(legacy).context("無法讀取舊保管庫")?;
        if let Err(error) = write_atomic_text_exclusive(target, &text) {
            if !target.try_exists()? { return Err(error); }
        }
    }
    Ok(())
}

pub fn derive_key(password: &str, salt: &[u8; 16]) -> Result<[u8; 32]> {
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|e| anyhow!("Argon2 參數錯誤：{e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("金鑰衍生失敗：{e}"))?;
    Ok(key)
}

fn create_rolling_backup(path: &Path) {
    if !path.exists() {
        return;
    }
    let Some(parent) = path.parent() else {
        return;
    };
    let backup_dir = parent.join(BACKUP_DIR_NAME);
    if fs::create_dir_all(&backup_dir).is_err() {
        return;
    }
    let backup_name = format!("mist-rdp.{}.{}.vault.json", now_epoch_ms(), Uuid::new_v4().simple());
    let backup_path = backup_dir.join(backup_name);
    if fs::copy(path, &backup_path).is_err() {
        return;
    }
    if let Ok(entries) = fs::read_dir(&backup_dir) {
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        if files.len() > MAX_ROLLING_BACKUPS {
            let remove_count = files.len() - MAX_ROLLING_BACKUPS;
            for old in files.into_iter().take(remove_count) {
                let _ = fs::remove_file(old);
            }
        }
    }
}

/// Delete rolling backups; after a password change they would still open with the old one.
fn purge_backups(path: &Path) {
    if let Some(dir) = path.parent().map(|p| p.join(BACKUP_DIR_NAME)) {
        let _ = fs::remove_dir_all(dir);
    }
}

pub fn write_atomic_text(path: &Path, content: &str) -> Result<()> {
    write_atomic_text_impl(path, content, false)
}

fn write_atomic_text_exclusive(path: &Path, content: &str) -> Result<()> {
    write_atomic_text_impl(path, content, true)
}

fn write_atomic_text_impl(path: &Path, content: &str, exclusive: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok();
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault.json");
    let tmp_path = path.with_file_name(format!(".{}.{}.tmp", file_name, Uuid::new_v4().simple()));
    let write_res = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("建立暫存檔失敗：{}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .with_context(|| format!("寫入暫存檔失敗：{}", tmp_path.display()))?;
        f.sync_all().context("同步暫存檔失敗")?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if exclusive {
        let result = fs::hard_link(&tmp_path, path);
        let _ = fs::remove_file(&tmp_path);
        return result.with_context(|| format!("建立檔案失敗：{}", path.display()));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("更新檔案失敗：{}", path.display()));
    }
    Ok(())
}

fn write_encrypted(
    path: &Path,
    key: &[u8; 32],
    salt: &[u8; 16],
    payload: &VaultPayload,
) -> Result<()> {
    let env_json = encrypt_payload_to_json(key, salt, payload)?;
    create_rolling_backup(path);
    write_atomic_text(path, &env_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("mistrdp_test_{}_{}", name, Uuid::new_v4().simple()));
        fs::create_dir_all(&p).ok();
        p.join("mist-rdp.vault.json")
    }

    fn cleanup_temp_vault(path: &Path) {
        if let Some(dir) = path.parent() {
            let _ = fs::remove_dir_all(dir);
        }
    }

    fn sample_host(id: &str, name: &str, updated_at: u64) -> SavedHost {
        SavedHost {
            id: id.into(),
            name: name.into(),
            address: "10.0.0.1".into(),
            port: 3389,
            group: "預設".into(),
            group_id: None,
            username: "admin".into(),
            domain: String::new(),
            save_password: true,
            password: Some("Secret123!".into()),
            account_id: None,
            width: 0,
            height: 0,
            clipboard_enabled: true,
            keyboard_hook_enabled: true,
            audio_enabled: true,
            shared_folder: String::new(),
            protocol: HostProtocol::Rdp,
            alternate_address: String::new(),
            alternate_password: None,
            mist_relay: String::new(),
            mist_unlock_secret: None,
            updated_at,
            deleted_at: None,
        }
    }

    #[test]
    fn vault_paired_host_encrypt_unlock_and_wrong_password() {
        let path = temp_vault_path("paired");
        let mut vm = VaultManager::with_exact_path(path.clone());
        assert!(!vm.status().exists);

        vm.create("SuperSecretMaster!2026").unwrap();
        assert!(vm.status().exists);
        assert!(vm.status().unlocked);

        vm.save_host(SavedHost {
            id: "host-1".into(),
            name: "主力機".into(),
            address: "192.168.1.105".into(),
            port: 3389,
            group: "家中".into(),
            group_id: None,
            username: "Administrator".into(),
            domain: "CORP".into(),
            save_password: true,
            password: Some("P@ssw0rd_Plaintext_Check".into()),
            account_id: None,
            width: 2560,
            height: 1440,
            clipboard_enabled: true,
            keyboard_hook_enabled: true,
            audio_enabled: true,
            shared_folder: "C:\\Users\\Public\\Share".into(),
            protocol: HostProtocol::Rdp,
            alternate_address: String::new(),
            alternate_password: None,
            mist_relay: String::new(),
            mist_unlock_secret: None,
            updated_at: 0,
            deleted_at: None,
        })
        .unwrap();

        let on_disk = fs::read_to_string(&path).unwrap();
        assert!(!on_disk.contains("P@ssw0rd_Plaintext_Check"));
        assert!(!on_disk.contains("Administrator"));
        assert!(on_disk.contains("argon2id"));

        vm.lock();
        assert!(!vm.status().unlocked);
        let wrong_err = vm.unlock("WrongPassword").unwrap_err().to_string();
        assert!(wrong_err.contains("保管庫密碼錯誤"));

        let pub_data = vm.unlock("SuperSecretMaster!2026").unwrap();
        assert_eq!(pub_data.hosts.len(), 1);
        assert!(pub_data.hosts[0].has_password);
        assert_eq!(pub_data.hosts[0].width, 2560);
        assert_eq!(pub_data.hosts[0].height, 1440);
        assert!(pub_data.hosts[0].audio_enabled);
        assert_eq!(pub_data.hosts[0].shared_folder, "C:\\Users\\Public\\Share");
        let secret = vm.get_host_secret("host-1").unwrap();
        assert_eq!(secret.password.as_deref(), Some("P@ssw0rd_Plaintext_Check"));

        cleanup_temp_vault(&path);
    }

    #[test]
    fn vault_save_password_false_strips_secret_and_migrates_legacy() {
        let path1 = temp_vault_path("legacy_src");
        let path2 = temp_vault_path("import_dst");

        let mut v1 = VaultManager::with_exact_path(path1.clone());
        v1.create("MasterKey#1").unwrap();

        let pub1 = v1
            .save_host(SavedHost {
                id: "host-ask".into(),
                name: "VPS".into(),
                address: "10.0.0.5".into(),
                port: 3390,
                group: "雲端".into(),
            group_id: None,
                username: "ops".into(),
                domain: String::new(),
                save_password: false,
                password: Some("ShouldBeStripped".into()),
                account_id: None,
                width: 0,
                height: 0,
                clipboard_enabled: true,
                keyboard_hook_enabled: true,
                audio_enabled: false,
                shared_folder: String::new(),
                protocol: HostProtocol::Rdp,
                alternate_address: String::new(),
                alternate_password: None,
                mist_relay: String::new(),
                mist_unlock_secret: None,
                updated_at: 0,
                deleted_at: None,
            })
            .unwrap();
        assert!(!pub1.hosts[0].has_password);
        assert!(!pub1.hosts[0].audio_enabled);
        assert_eq!(v1.get_host_secret("host-ask").unwrap().password, None);

        let exported = v1.export_encrypted_json().unwrap();
        let mut v2 = VaultManager::with_exact_path(path2.clone());
        assert!(v2.import_encrypted_json(&exported, "BadKey").is_err());
        let pub2 = v2.import_encrypted_json(&exported, "MasterKey#1").unwrap();
        assert_eq!(pub2.hosts.len(), 1);
        assert_eq!(pub2.hosts[0].username, "ops");
        assert_eq!(pub2.hosts[0].port, 3390);
        assert!(!pub2.hosts[0].has_password);
        assert!(!pub2.hosts[0].audio_enabled);

        cleanup_temp_vault(&path1);
        cleanup_temp_vault(&path2);
    }

    #[test]
    fn merge_lww_handles_concurrent_edits_additions_and_tombstone_deletes() {
        let now = 1_750_000_000_000u64;
        let local = VaultPayload {
            accounts: vec![],
            groups: vec![],
            hosts: vec![
                sample_host("h1", "LocalNewer", now - 100),
                sample_host("h2", "LocalOlder", now - 500),
                sample_host("h3", "OnlyLocal", now - 200),
                SavedHost {
                    deleted_at: Some(now - 50),
                    password: None,
                    save_password: false,
                    ..sample_host("h4", "DeletedLocally", now - 50)
                },
            ],
            settings: AppSettings {
                mac_cmd_to_ctrl: true,
                accept_self_signed_tls: true,
                lossless_quality: true,
                default_mist_relay: String::new(),
            },
            settings_updated_at: now - 500,
            device_id: "dev-a".into(),
        };

        let remote = VaultPayload {
            accounts: vec![],
            groups: vec![],
            hosts: vec![
                sample_host("h1", "RemoteOlder", now - 300),
                sample_host("h2", "RemoteNewer", now - 50),
                sample_host("h4", "StillAliveOnRemote", now - 400),
                sample_host("h5", "OnlyRemote", now - 150),
            ],
            settings: AppSettings {
                mac_cmd_to_ctrl: false,
                accept_self_signed_tls: true,
                lossless_quality: true,
                default_mist_relay: "relay.example.com:7701".into(),
            },
            settings_updated_at: now - 10,
            device_id: "dev-b".into(),
        };

        let (merged, stats) = merge_vault_payloads(&local, &remote);
        assert_eq!(stats.added, 1); // h5
        assert_eq!(stats.updated, 1); // h2
        assert_eq!(stats.deleted, 0); // h4 was already deleted locally
        assert!(stats.local_changed);
        assert!(stats.remote_needs_update);

        let by_id: HashMap<&str, &SavedHost> =
            merged.hosts.iter().map(|h| (h.id.as_str(), h)).collect();
        assert_eq!(by_id["h1"].name, "LocalNewer");
        assert_eq!(by_id["h2"].name, "RemoteNewer");
        assert_eq!(by_id["h3"].name, "OnlyLocal");
        assert!(by_id["h4"].is_deleted());
        assert_eq!(by_id["h4"].password, None);
        assert_eq!(by_id["h5"].name, "OnlyRemote");
        assert!(!merged.settings.mac_cmd_to_ctrl);

        // Now verify Device B merging this result also receives the deletion of h4
        let (b_merged, b_stats) = merge_vault_payloads(&remote, &merged);
        assert_eq!(b_stats.deleted, 1);
        assert_eq!(b_stats.added, 1); // h3
        assert_eq!(b_stats.updated, 1); // h1
        let b_h4 = b_merged.hosts.iter().find(|h| h.id == "h4").unwrap();
        assert!(b_h4.is_deleted());
        assert_eq!(b_h4.password, None);
    }

    #[test]
    fn unavailable_programdata_preserves_the_previous_vault_path() {
        let source = temp_vault_path("programdata_fallback");
        let mut legacy = VaultManager::with_exact_path(source.clone());
        legacy.create("Legacy#1234").unwrap();
        let target = source.join(VAULT_FILE_NAME);
        assert_eq!(select_local_vault_path(source.clone(), target), source);
        assert!(legacy.unlock("Legacy#1234").is_ok());
        cleanup_temp_vault(&source);
    }

    #[test]
    fn creating_vault_rejects_short_password_without_writing_a_file() {
        let path = temp_vault_path("short_password");
        let mut vault = VaultManager::with_exact_path(path.clone());
        assert!(vault.create("abc").is_err());
        assert!(!path.exists());
        cleanup_temp_vault(&path);
    }

    #[test]
    fn local_vault_upgrade_copies_encrypted_file_without_overwriting_destination() {
        let source = temp_vault_path("programdata_legacy");
        let target = temp_vault_path("programdata_new");
        let mut legacy = VaultManager::with_exact_path(source.clone());
        legacy.create("Legacy#1234").unwrap();
        legacy.save_host(sample_host("device", "Legacy workstation", 0)).unwrap();
        let encrypted = fs::read(&source).unwrap();
        migrate_local_vault(&source,&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(),encrypted);
        let mut current = VaultManager::with_exact_path(target.clone());
        assert_eq!(current.unlock("Legacy#1234").unwrap().hosts[0].name,"Legacy workstation");
        current.save_host(sample_host("device","Updated workstation",0)).unwrap();
        migrate_local_vault(&source,&target).unwrap();
        assert_eq!(current.unlock("Legacy#1234").unwrap().hosts[0].name,"Updated workstation");
        assert_eq!(fs::read(&source).unwrap(),encrypted);
        cleanup_temp_vault(&source);
        cleanup_temp_vault(&target);
    }

    #[test]
    fn migrated_groups_keep_identity_and_deletion_wins_over_offline_rename() {
        let mut legacy = sample_host("legacy-host", "Legacy host", 10);
        legacy.group = "辦公室".into();
        let mut local = VaultPayload { hosts: vec![legacy], ..VaultPayload::default() };
        let mut remote = local.clone();
        migrate_legacy(&mut local);
        migrate_legacy(&mut remote);
        let id = local.groups[0].id.clone();
        assert_eq!(remote.hosts[0].group_id.as_deref(), Some(id.as_str()));

        local.groups[0].name = "已改名".into();
        local.groups[0].updated_at = 100;
        local.hosts[0].name = "Edited while offline".into();
        local.hosts[0].updated_at = 100;
        remote.groups[0].deleted_at = Some(20);
        remote.groups[0].updated_at = 20;
        let (merged, _) = merge_vault_payloads(&local, &remote);
        let (reversed, _) = merge_vault_payloads(&remote, &local);
        assert_eq!(merged.groups, reversed.groups);
        assert_eq!(merged.hosts, reversed.hosts);
        assert!(!merged.groups[0].is_active());
        assert_eq!(merged.hosts[0].name, "Edited while offline");
    }

    #[test]
    fn webdav_restore_keeps_local_data_and_rejects_wrong_password_without_writes() {
        let source_path = temp_vault_path("webdav_source");
        let mut source = VaultManager::with_exact_path(source_path.clone());
        source.create("TestMaster#1").unwrap();
        let data = source.change_group(None, Some("Empty group")).unwrap();
        let id = data.groups[0].id.clone();
        source.change_group(Some(&id), Some("Renamed group")).unwrap();
        let encrypted = source.build_sync_envelope_json().unwrap();

        let local_path = temp_vault_path("webdav_restore");
        let mut local = VaultManager::with_exact_path(local_path.clone());
        assert!(local.restore_webdav(&encrypted, "WrongMaster").is_err());
        assert!(!local_path.exists());
        let data = local.restore_webdav(&encrypted, "TestMaster#1").unwrap();
        assert_eq!(data.groups[0].id, id);
        assert_eq!(data.groups[0].name, "Renamed group");
        let mut host = sample_host("local-only", "Local host", 0);
        host.group_id = Some(id.clone());
        local.save_host(host).unwrap();
        let data = local.change_group(Some(&id), None).unwrap();
        assert!(data.groups.is_empty());
        assert_eq!(data.hosts[0].group_id, None);
        local.lock();
        let before = fs::read(&local_path).unwrap();
        assert!(local.restore_webdav(&encrypted, "WrongMaster").is_err());
        assert_eq!(fs::read(&local_path).unwrap(), before);
        let restored = local.restore_webdav(&encrypted, "TestMaster#1").unwrap();
        assert_eq!(restored.hosts[0].id, "local-only");
        assert!(restored.groups.is_empty());
        cleanup_temp_vault(&source_path);
        cleanup_temp_vault(&local_path);
    }

    #[test]
    fn delete_host_creates_secretless_tombstone_and_rolling_backups_cap_at_5() {
        let path = temp_vault_path("tombstone_backup");
        let mut vm = VaultManager::with_exact_path(path.clone());
        vm.create("SyncPass#2026").unwrap();

        for i in 0..8 {
            vm.save_host(sample_host(&format!("h-{i}"), &format!("Host {i}"), 0))
                .unwrap();
        }
        let pub_after_del = vm.delete_host("h-0").unwrap();
        assert_eq!(pub_after_del.hosts.len(), 7);
        assert!(vm.get_host_secret("h-0").is_err());

        // Verify backups exist and are capped at MAX_ROLLING_BACKUPS
        let backup_dir = path.parent().unwrap().join(BACKUP_DIR_NAME);
        let count = fs::read_dir(&backup_dir).unwrap().count();
        assert!(count > 0 && count <= MAX_ROLLING_BACKUPS);

        // Verify different-salt decrypt still works
        let exported = vm.build_sync_envelope_json().unwrap();
        let (decrypted, _, _) = decrypt_envelope_with_password(&exported, "SyncPass#2026").unwrap();
        let tomb = decrypted.hosts.iter().find(|h| h.id == "h-0").unwrap();
        assert!(tomb.is_deleted());
        assert_eq!(tomb.password, None);

        cleanup_temp_vault(&path);
    }

    #[test]
    fn dual_protocol_host_keeps_independent_credentials_when_primary_changes() {
        let path = temp_vault_path("dual_protocol");
        let mut vault = VaultManager::with_exact_path(path.clone());
        vault.create("test-master").unwrap();
        let mut host = sample_host("paired-id", "Paired desktop", 0);
        host.password = Some("rdp-password".into());
        vault.save_host(host).unwrap();

        let mut host = vault.get_host_secret("paired-id").unwrap();
        let rdp_address = std::mem::replace(&mut host.address, "123456".into());
        host.protocol = HostProtocol::MistStream;
        host.alternate_address = rdp_address.clone();
        host.password = Some("stream-password".into());
        host.alternate_password = None;
        let data = vault.save_host(host).unwrap();
        assert!(data.hosts[0].has_password && data.hosts[0].has_alternate_password);

        vault
            .update_host_credentials(
                "paired-id",
                None,
                "new-rdp-password".into(),
                Some(HostProtocol::Rdp),
            )
            .unwrap();
        vault.lock();
        vault.unlock("test-master").unwrap();
        let mut host = vault.get_host_secret("paired-id").unwrap();
        assert_eq!(host.address_for(HostProtocol::MistStream), Some("123456"));
        assert_eq!(host.address_for(HostProtocol::Rdp), Some(rdp_address.as_str()));
        assert_eq!(host.password_for(HostProtocol::MistStream), Some("stream-password"));
        assert_eq!(host.password_for(HostProtocol::Rdp), Some("new-rdp-password"));

        host.protocol = HostProtocol::Rdp;
        std::mem::swap(&mut host.address, &mut host.alternate_address);
        host.password = None;
        host.alternate_password = None;
        vault.save_host(host).unwrap();
        let host = vault.get_host_secret("paired-id").unwrap();
        assert_eq!(host.password_for(HostProtocol::Rdp), Some("new-rdp-password"));
        assert_eq!(host.password_for(HostProtocol::MistStream), Some("stream-password"));

        vault.delete_host("paired-id").unwrap();
        let payload = vault.payload.as_ref().unwrap();
        assert!(payload.hosts[0].password.is_none() && payload.hosts[0].alternate_password.is_none());
        cleanup_temp_vault(&path);
    }

    #[test]
    fn vault_miststream_host_unlock_secret_and_tombstone_strip() {
        let path = temp_vault_path("miststream_host");
        let mut vm = VaultManager::with_exact_path(path.clone());
        vm.create("VaultMaster#2026").unwrap();

        let pub1 = vm
            .save_host_with_options(
                SavedHost {
                    id: "ms-1".into(),
                    name: "家中桌機".into(),
                    address: "482917".into(),
                    port: 3389,
                    group: String::new(),
                    group_id: None,
                    username: String::new(),
                    domain: String::new(),
                    save_password: true,
                    password: Some("HomeDoor#99".into()),
                    account_id: None,
                    width: 0,
                    height: 0,
                    clipboard_enabled: true,
                    keyboard_hook_enabled: true,
                    audio_enabled: true,
                    shared_folder: String::new(),
                    protocol: HostProtocol::MistStream,
                    alternate_address: String::new(),
                    alternate_password: None,
                    mist_relay: "203.0.113.10:7701".into(),
                    mist_unlock_secret: Some("WinPin1234".into()),
                    updated_at: 0,
                    deleted_at: None,
                },
                false,
            )
            .unwrap();
        assert_eq!(pub1.hosts.len(), 1);
        assert_eq!(pub1.hosts[0].protocol, HostProtocol::MistStream);
        assert!(pub1.hosts[0].has_password);
        assert!(pub1.hosts[0].has_mist_unlock_secret);
        assert_eq!(pub1.hosts[0].mist_relay, "203.0.113.10:7701");

        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("HomeDoor#99"));
        assert!(!raw.contains("WinPin1234"));

        let mut edited = vm.get_host_secret("ms-1").unwrap();
        edited.name = "家中桌機-已改名".into();
        edited.password = None;
        edited.mist_unlock_secret = None;
        let pub2 = vm.save_host_with_options(edited, false).unwrap();
        assert!(pub2.hosts[0].has_password);
        assert!(pub2.hosts[0].has_mist_unlock_secret);
        assert_eq!(
            vm.get_host_secret("ms-1").unwrap().mist_unlock_secret.as_deref(),
            Some("WinPin1234")
        );

        let mut cleared = vm.get_host_secret("ms-1").unwrap();
        cleared.mist_unlock_secret = None;
        let pub3 = vm.save_host_with_options(cleared, true).unwrap();
        assert!(!pub3.hosts[0].has_mist_unlock_secret);
        assert_eq!(vm.get_host_secret("ms-1").unwrap().mist_unlock_secret, None);

        let mut re_set = vm.get_host_secret("ms-1").unwrap();
        re_set.mist_unlock_secret = Some("WinPin5678".into());
        vm.save_host_with_options(re_set, false).unwrap();
        vm.delete_host("ms-1").unwrap();
        let exported = vm.build_sync_envelope_json().unwrap();
        let (dec, _, _) = decrypt_envelope_with_password(&exported, "VaultMaster#2026").unwrap();
        let tomb = dec.hosts.iter().find(|h| h.id == "ms-1").unwrap();
        assert!(tomb.is_deleted());
        assert_eq!(tomb.password, None);
        assert_eq!(tomb.mist_unlock_secret, None);

        cleanup_temp_vault(&path);
    }

    #[test]
    fn change_master_password_rekeys_file_and_drops_old_backups() {
        let path = temp_vault_path("rekey");
        let mut vault = VaultManager::with_exact_path(path.clone());
        vault.create("OldPass#1").unwrap();
        vault.save_host(sample_host("h1", "One", 1)).unwrap();
        vault.save_host(sample_host("h2", "Two", 2)).unwrap();
        let backups = path.parent().unwrap().join(BACKUP_DIR_NAME);
        assert!(backups.exists());
        let before = fs::read_to_string(&path).unwrap();

        let err = vault.change_master_password("WrongPass", "NewPass#2").unwrap_err();
        assert!(err.to_string().contains("目前的保管庫密碼錯誤"));
        assert!(vault.change_master_password("OldPass#1", "abc").is_err());
        assert!(vault.change_master_password("OldPass#1", "OldPass#1").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), before);

        let data = vault.change_master_password("OldPass#1", "NewPass#2").unwrap();
        assert_eq!(data.hosts.len(), 2);
        assert!(!backups.exists());
        let after = fs::read_to_string(&path).unwrap();
        assert_ne!(
            serde_json::from_str::<VaultEnvelope>(&after).unwrap().salt_b64,
            serde_json::from_str::<VaultEnvelope>(&before).unwrap().salt_b64
        );
        assert_eq!(decrypt_envelope_with_password(&after, "OldPass#1").unwrap_err().to_string(), WRONG_PASSWORD);

        vault.save_host(sample_host("h3", "Three", 3)).unwrap();
        vault.lock();
        assert!(vault.unlock("OldPass#1").is_err());
        let data = vault.unlock("NewPass#2").unwrap();
        assert_eq!(data.hosts.len(), 3);
        assert_eq!(vault.get_host_secret("h1").unwrap().password.as_deref(), Some("Secret123!"));
        cleanup_temp_vault(&path);
    }

    #[test]
    fn adopt_remote_password_keeps_unsynced_local_edits() {
        let a_path = temp_vault_path("adopt_a");
        let b_path = temp_vault_path("adopt_b");
        let mut a = VaultManager::with_exact_path(a_path.clone());
        a.create("OldPass#1").unwrap();
        a.save_host(sample_host("shared", "Shared", 1)).unwrap();
        let mut b = VaultManager::with_exact_path(b_path.clone());
        b.restore_webdav(&a.build_sync_envelope_json().unwrap(), "OldPass#1").unwrap();

        a.change_master_password("OldPass#1", "NewPass#2").unwrap();
        b.save_host(sample_host("offline", "Offline", 5)).unwrap();
        let remote = a.build_sync_envelope_json().unwrap();

        assert_eq!(b.adopt_remote_password(&remote, "OldPass#1").unwrap_err().to_string(), WRONG_PASSWORD);
        let data = b.adopt_remote_password(&remote, "NewPass#2").unwrap();
        assert_eq!(data.hosts.len(), 2);
        b.lock();
        assert!(b.unlock("OldPass#1").is_err());
        assert_eq!(b.unlock("NewPass#2").unwrap().hosts.len(), 2);

        // A stale cache that the new password cannot open is rebuilt from the remote copy.
        let c_path = temp_vault_path("adopt_c");
        let mut c = VaultManager::with_exact_path(c_path.clone());
        c.create("OldPass#1").unwrap();
        c.lock();
        assert_eq!(c.unlock("NewPass#2").unwrap_err().to_string(), WRONG_PASSWORD);
        assert_eq!(c.replace_with_remote(&remote, "NewPass#2").unwrap().hosts.len(), 1);
        for path in [&a_path, &b_path, &c_path] {
            cleanup_temp_vault(path);
        }
    }

    #[test]
    fn vault_identity_uses_shared_ids_from_items_and_tombstones() {
        let mut local = VaultPayload::default();
        local.hosts.push(sample_host("host-shared", "Local", 1));
        let mut remote = VaultPayload::default();
        remote.hosts.push(sample_host("host-other", "Remote", 2));
        assert_eq!(
            VaultContentIdentity::from_payload(&local).relation_to(&remote),
            VaultIdentityRelation::DifferentVault
        );

        let mut deleted = sample_host("host-shared", "Local", 1);
        deleted.deleted_at = Some(10);
        let mut remote_with_tombstone = VaultPayload::default();
        remote_with_tombstone.hosts.push(deleted);
        remote_with_tombstone.hosts.push(sample_host("host-extra", "Extra", 2));
        assert_eq!(
            VaultContentIdentity::from_payload(&local).relation_to(&remote_with_tombstone),
            VaultIdentityRelation::SharedId
        );

        let mut local_group = VaultPayload::default();
        local_group.groups.push(SavedGroup {
            id: "group-1".into(), name: "Team".into(), updated_at: 1, deleted_at: Some(5),
        });
        let mut remote_group = VaultPayload::default();
        remote_group.groups.push(SavedGroup {
            id: "group-1".into(), name: "Team".into(), updated_at: 2, deleted_at: None,
        });
        remote_group.groups.push(SavedGroup {
            id: "group-2".into(), name: "Other".into(), updated_at: 2, deleted_at: None,
        });
        assert_eq!(
            VaultContentIdentity::from_payload(&local_group).relation_to(&remote_group),
            VaultIdentityRelation::SharedId
        );
    }

    #[test]
    fn vault_identity_treats_either_empty_side_as_safe() {
        let empty = VaultPayload::default();
        let mut full = VaultPayload::default();
        full.hosts.push(sample_host("h1", "Host", 1));
        assert_eq!(
            VaultContentIdentity::from_payload(&empty).relation_to(&full),
            VaultIdentityRelation::EmptySide
        );
        assert_eq!(
            VaultContentIdentity::from_payload(&full).relation_to(&empty),
            VaultIdentityRelation::EmptySide
        );
        assert_eq!(
            VaultContentIdentity::from_payload(&empty).relation_to(&empty),
            VaultIdentityRelation::EmptySide
        );
    }

    #[test]
    fn vault_identity_ignores_default_ids_and_name_derived_legacy_groups() {
        let mut first = VaultPayload::default();
        first.groups.push(SavedGroup {
            id: "default".into(), name: "Default".into(), updated_at: 0, deleted_at: None,
        });
        let mut second = VaultPayload::default();
        second.groups.push(SavedGroup {
            id: "default".into(), name: "Default".into(), updated_at: 0, deleted_at: None,
        });
        assert_eq!(
            VaultContentIdentity::from_payload(&first).relation_to(&second),
            VaultIdentityRelation::DifferentVault
        );

        let legacy_host = |id: &str| {
            let mut host = sample_host(id, id, 1);
            host.group = "Family".into();
            host.group_id = None;
            host
        };
        let mut legacy_a = VaultPayload::default();
        legacy_a.hosts.push(legacy_host("host-a"));
        let mut legacy_b = VaultPayload::default();
        legacy_b.hosts.push(legacy_host("host-b"));
        // migrate_legacy derives the same deterministic legacy-* group id from the shared
        // group name, but different host ids still mean different vaults.
        assert_eq!(
            VaultContentIdentity::from_payload(&legacy_a).relation_to(&legacy_b),
            VaultIdentityRelation::DifferentVault
        );
        assert_eq!(
            VaultContentIdentity::from_payload(&legacy_a).relation_to(&legacy_a),
            VaultIdentityRelation::SharedId
        );
    }

    #[test]
    fn migrate_legacy_group_ids_are_deterministic_and_idempotent() {
        let mut first = VaultPayload::default();
        let mut host = sample_host("h1", "Host", 1);
        host.group = "Family".into();
        host.group_id = None;
        first.hosts.push(host);
        let mut second = first.clone();
        migrate_legacy(&mut first);
        migrate_legacy(&mut second);
        let first_ids: Vec<_> = first.groups.iter().map(|g| g.id.clone()).collect();
        let second_ids: Vec<_> = second.groups.iter().map(|g| g.id.clone()).collect();
        assert_eq!(first_ids, second_ids);
        assert_eq!(first_ids, vec![format!("legacy-{}", B64.encode("Family"))]);
        assert_eq!(first.hosts[0].group_id.as_deref(), Some(first_ids[0].as_str()));
        assert!(first.hosts[0].group.is_empty());
        migrate_legacy(&mut first);
        assert_eq!(first.groups.len(), 1);
        assert_eq!(first.hosts[0].group_id.as_deref(), Some(first_ids[0].as_str()));
    }

    #[test]
    fn clearing_decrypted_payload_wipes_host_and_legacy_account_secrets() {
        let mut payload = VaultPayload::default();
        let mut host = sample_host("h1", "Host", 1);
        host.save_password = true;
        host.password = Some("HostSecret#1".into());
        host.alternate_password = Some("AltSecret#2".into());
        host.mist_unlock_secret = Some("UnlockSecret#3".into());
        payload.hosts.push(host);
        payload.accounts.push(LegacyVaultAccount {
            id: "a1".into(), label: "Legacy".into(), username: "user".into(), domain: String::new(),
            save_password: true, password: Some("AccountSecret#4".into()),
        });
        payload.clear_secrets();
        assert!(payload.accounts.is_empty());
        assert_eq!(payload.hosts[0].password, None);
        assert_eq!(payload.hosts[0].alternate_password, None);
        assert_eq!(payload.hosts[0].mist_unlock_secret, None);
    }

}
