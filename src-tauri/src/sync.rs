use crate::vault::{
    decrypt_envelope_with_password, now_epoch_ms, write_atomic_text, MergeStats, VaultContentIdentity,
    VaultIdentityRelation, VaultManager, VaultPublicData, WRONG_PASSWORD,
};
use anyhow::{anyhow, Context, Result};
use reqwest::header::{CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

const SYNC_CONFIG_FILE_NAME: &str = "mist-rdp.sync.json";
const DEFAULT_SYNC_FILE_NAME: &str = "mist-rdp.vault.json";
const KEYCHAIN_WEBDAV_ACCOUNT: &str = "sync-webdav-password";
const MAX_REMOTE_VAULT_BYTES: usize = 10 * 1024 * 1024; // 10 MiB safety cap
const MAX_WEBDAV_RETRIES: usize = 3;
/// Prefix the UI matches to ask for the password set on another device.
pub const REMOTE_PASSWORD_CHANGED: &str = "REMOTE_PASSWORD_CHANGED";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SyncMode {
    #[default]
    #[serde(alias = "folder")]
    Disabled,
    WebDav,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    #[serde(default)]
    pub mode: SyncMode,
    #[serde(default)]
    pub webdav_url: String,
    #[serde(default)]
    pub webdav_username: String,
    #[serde(default = "default_sync_filename")]
    pub webdav_file_name: String,
    #[serde(default)]
    pub webdav_allow_invalid_certs: bool,
    #[serde(default)]
    pub has_saved_password: Option<bool>,
    #[serde(default)]
    pub last_sync_at: Option<u64>,
    #[serde(default)]
    pub last_sync_status: String,
}

fn default_sync_filename() -> String {
    DEFAULT_SYNC_FILE_NAME.to_string()
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            mode: SyncMode::Disabled,
            webdav_url: String::new(),
            webdav_username: String::new(),
            webdav_file_name: default_sync_filename(),
            webdav_allow_invalid_certs: false,
            has_saved_password: None,
            last_sync_at: None,
            last_sync_status: String::new(),
        }
    }
}

impl SyncConfig {
    pub fn target_url(&self) -> Result<String> {
        let url = build_webdav_target_url(&self.webdav_url, &self.webdav_file_name)?;
        Ok(reqwest::Url::parse(&url)?.to_string())
    }
}

/// Public sync config sent to WebView — never exposes WebDAV password.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfigPublic {
    pub mode: SyncMode,
    pub webdav_url: String,
    pub webdav_username: String,
    pub webdav_file_name: String,
    pub webdav_allow_invalid_certs: bool,
    pub has_webdav_password: bool,
    pub last_sync_at: Option<u64>,
    pub last_sync_status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveSyncConfigInput {
    pub mode: SyncMode,
    #[serde(default)]
    pub webdav_url: String,
    #[serde(default)]
    pub webdav_username: String,
    #[serde(default)]
    pub webdav_file_name: String,
    #[serde(default)]
    pub webdav_allow_invalid_certs: bool,
    #[serde(default)]
    pub webdav_password: Option<String>,
    #[serde(default)]
    pub clear_webdav_password: bool,
}

impl SaveSyncConfigInput {
    pub fn connection_config(&self) -> Result<SyncConfig> {
        let webdav_url = if self.mode == SyncMode::WebDav {
            validate_webdav_url(&self.webdav_url)?
        } else {
            self.webdav_url.trim().trim_end_matches('/').to_owned()
        };
        Ok(SyncConfig {
            mode: self.mode,
            webdav_url,
            webdav_username: self.webdav_username.trim().to_owned(),
            webdav_file_name: sanitize_remote_filename(&self.webdav_file_name)?,
            webdav_allow_invalid_certs: self.webdav_allow_invalid_certs,
            ..SyncConfig::default()
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncOutcome {
    pub local_changed: bool,
    pub added: usize,
    pub updated: usize,
    pub deleted: usize,
    pub uploaded: bool,
    pub pulled: bool,
    pub synced_at: u64,
    pub summary: String,
    pub vault_data: VaultPublicData,
    pub config: SyncConfigPublic,
}

pub struct SyncManager {
    config_path: PathBuf,
    account: String,
    config: SyncConfig,
    #[cfg(test)]
    test_store: Option<std::sync::Arc<crate::keychain_store::KeychainStore>>,
}

impl SyncManager {
    pub fn copy_legacy_config(from: &std::path::Path, to: &std::path::Path) -> Result<bool> {
        let source = from.join(SYNC_CONFIG_FILE_NAME);
        if !source.try_exists()? {
            return Ok(false);
        }
        let raw = fs::read_to_string(source)?;
        let cfg: SyncConfig = serde_json::from_str(&raw)?;
        if cfg.mode != SyncMode::WebDav || validate_webdav_url(&cfg.webdav_url).is_err() {
            return Ok(false);
        }
        write_atomic_text(&to.join(SYNC_CONFIG_FILE_NAME), &raw)?;
        Ok(true)
    }

    pub fn new(config_dir: PathBuf, profile_id: &str) -> Self {
        let _ = fs::create_dir_all(&config_dir);
        let config_path = config_dir.join(SYNC_CONFIG_FILE_NAME);
        let config = fs::read_to_string(&config_path)
            .ok()
            .and_then(|s| serde_json::from_str::<SyncConfig>(&s).ok())
            .unwrap_or_default();
        Self {
            config_path,
            account: if profile_id == "legacy-webdav" { KEYCHAIN_WEBDAV_ACCOUNT.to_owned() } else { format!("{KEYCHAIN_WEBDAV_ACCOUNT}:{profile_id}") },
            config,
            #[cfg(test)]
            test_store: None,
        }
    }

    #[cfg(test)]
    fn new_with_store(
        config_dir: PathBuf,
        profile_id: &str,
        store: std::sync::Arc<crate::keychain_store::KeychainStore>,
    ) -> Self {
        let mut manager = Self::new(config_dir, profile_id);
        manager.test_store = Some(store);
        manager
    }

    fn store(&self) -> &crate::keychain_store::KeychainStore {
        #[cfg(test)]
        if let Some(store) = &self.test_store {
            return store;
        }
        crate::keychain_store::global()
    }

    pub fn config_clone(&self) -> SyncConfig {
        self.config.clone()
    }

    pub fn stored_password(&self) -> Option<Zeroizing<String>> {
        self.store().get_secret(&self.account).filter(|s| !s.is_empty())
    }

    pub fn discard_unregistered(&self) {
        let should_delete = self.config.has_saved_password.unwrap_or(false)
            || self.store().peek_cached_presence(&self.account).unwrap_or(false);
        if should_delete {
            let _ = self.store().delete_secret(&self.account);
        }
        let _ = fs::remove_file(&self.config_path);
    }

    pub fn public_config(&self) -> SyncConfigPublic {
        self.public_config_with_store(self.store())
    }

    fn public_config_with_store(
        &self,
        store: &crate::keychain_store::KeychainStore,
    ) -> SyncConfigPublic {
        let has_webdav_password = self
            .config
            .has_saved_password
            .or_else(|| store.peek_cached_presence(&self.account))
            .unwrap_or(false);
        Self::to_public(&self.config, has_webdav_password)
    }

    fn to_public(cfg: &SyncConfig, has_webdav_password: bool) -> SyncConfigPublic {
        SyncConfigPublic {
            mode: cfg.mode,
            webdav_url: cfg.webdav_url.clone(),
            webdav_username: cfg.webdav_username.clone(),
            webdav_file_name: cfg.webdav_file_name.clone(),
            webdav_allow_invalid_certs: cfg.webdav_allow_invalid_certs,
            has_webdav_password,
            last_sync_at: cfg.last_sync_at,
            last_sync_status: cfg.last_sync_status.clone(),
        }
    }

    fn same_account(&self, cfg: &SyncConfig) -> bool {
        validate_webdav_url(&self.config.webdav_url).ok().as_deref() == Some(&cfg.webdav_url)
            && self.config.webdav_username == cfg.webdav_username
            && self.config.webdav_allow_invalid_certs == cfg.webdav_allow_invalid_certs
    }

    pub fn connection_password(&self, cfg: &SyncConfig, input: &SaveSyncConfigInput) -> Option<Zeroizing<String>> {
        if input.clear_webdav_password || cfg.webdav_username.is_empty() {
            return None;
        }
        input.webdav_password.as_ref().filter(|pwd| !pwd.is_empty()).cloned().map(Zeroizing::new)
            .or_else(|| {
                if !self.same_account(cfg) || self.config.has_saved_password == Some(false) {
                    return None;
                }
                self.stored_password()
            })
    }

    pub fn save_config(&mut self, input: SaveSyncConfigInput) -> Result<SyncConfigPublic> {
        let mut cfg = input.connection_config()?;
        if self.same_account(&cfg) && self.config.webdav_file_name == cfg.webdav_file_name {
            cfg.last_sync_at = self.config.last_sync_at;
            cfg.last_sync_status = self.config.last_sync_status.clone();
        }
        let previous_password = if self.config.has_saved_password == Some(false)
            || (self.config.has_saved_password.is_none() && !self.config_path.exists())
        {
            None
        } else {
            self.stored_password()
        };
        let next_password = if input.clear_webdav_password || cfg.webdav_username.is_empty() {
            None
        } else if let Some(pwd) = input.webdav_password.as_ref().filter(|pwd| !pwd.is_empty()) {
            Some(Zeroizing::new(pwd.clone()))
        } else if self.same_account(&cfg) {
            previous_password.clone()
        } else {
            None
        };
        cfg.has_saved_password = Some(next_password.is_some());
        let credentials_changed = previous_password.as_deref() != next_password.as_deref();
        let store = self.store();
        if credentials_changed {
            match next_password.as_deref() {
                Some(password) => store.set_secret(&self.account, password)?,
                None => store.delete_secret(&self.account)?,
            }
        }
        let text = serde_json::to_string_pretty(&cfg).context("序列化同步設定失敗")?;
        if let Err(error) = write_atomic_text(&self.config_path, &text) {
            if credentials_changed {
                match previous_password.as_deref() {
                    Some(password) => store.set_secret(&self.account, password),
                    None => store.delete_secret(&self.account),
                }.context("同步設定儲存失敗，且無法還原系統鑰匙圈內的密碼")?;
            }
            return Err(error);
        }
        self.config = cfg;
        Ok(Self::to_public(&self.config, next_password.is_some()))
    }

    pub fn record_sync_result(&mut self, synced_at: u64, status: String) -> SyncConfigPublic {
        self.config.last_sync_at = Some(synced_at);
        self.config.last_sync_status = status;
        if self.config.has_saved_password.is_none() {
            if let Some(present) = self.store().peek_cached_presence(&self.account) {
                self.config.has_saved_password = Some(present);
            }
        }
        let _ = self.persist();
        self.public_config()
    }

    fn persist(&self) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.config).context("序列化同步設定失敗")?;
        write_atomic_text(&self.config_path, &text)
    }
}

fn is_local_or_private_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
            }
        };
    }
    false
}

pub fn validate_webdav_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("請輸入 WebDAV 網址"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(anyhow!("WebDAV 網址不可包含空白或控制字元"));
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| anyhow!("WebDAV 網址格式不正確"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(anyhow!("WebDAV 網址必須以 https:// 或 http:// 開頭"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(anyhow!("WebDAV 網址不可內嵌帳號密碼，請改填於下方欄位"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(anyhow!("WebDAV 網址不可包含查詢參數（?）或片段（#）"));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("WebDAV 網址缺少主機名稱"))?;
    if scheme == "http" && !is_local_or_private_host(host) {
        return Err(anyhow!(
            "公開網路 WebDAV 必須使用 https://（僅本機或區域網路允許 http://）"
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub fn sanitize_remote_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_SYNC_FILE_NAME.to_string());
    }
    if trimmed.len() > 128 {
        return Err(anyhow!("同步檔名過長（上限 128 字元）"));
    }
    if trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(anyhow!(
            "同步檔名僅限英數字、點、底線與連字號（不可包含空白或特殊符號）"
        ));
    }
    Ok(trimmed.to_string())
}

fn build_webdav_target_url(base_url: &str, file_name: &str) -> Result<String> {
    let base = validate_webdav_url(base_url)?;
    let fname = sanitize_remote_filename(file_name)?;
    if base.to_ascii_lowercase().ends_with(".json") {
        Ok(base)
    } else {
        Ok(format!("{base}/{fname}"))
    }
}

fn build_http_client(allow_invalid_certs: bool) -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(allow_invalid_certs)
        .user_agent("MistRDP/0.2")
        .build()
        .context("建立 HTTP 連線端失敗")
}

pub async fn test_sync_connection(
    cfg: &SyncConfig,
    webdav_password_override: Option<Zeroizing<String>>,
) -> Result<String> {
    match cfg.mode {
        SyncMode::Disabled => Err(anyhow!("同步功能尚未啟用")),
        SyncMode::WebDav => {
            let target_url = build_webdav_target_url(&cfg.webdav_url, &cfg.webdav_file_name)?;
            let client = build_http_client(cfg.webdav_allow_invalid_certs)?;
            let pwd = webdav_password_override;

            let mut req = client.get(&target_url);
            if !cfg.webdav_username.is_empty() {
                req = req.basic_auth(
                    &cfg.webdav_username,
                    pwd.as_deref().map(|s| s.as_str()),
                );
            }
            let resp = req.send().await.context("無法連線至 WebDAV 伺服器")?;
            match resp.status() {
                StatusCode::OK => Ok("WebDAV 連線成功（已偵測到遠端加密同步檔）".to_string()),
                StatusCode::NOT_FOUND => {
                    Ok("WebDAV 連線成功（首次同步將建立遠端加密檔）".to_string())
                }
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    Err(anyhow!("WebDAV 認證失敗，請檢查帳號與密碼"))
                }
                code if code.is_redirection() => {
                    Err(anyhow!("WebDAV 伺服器回傳重導向（{code}），請填入最終 HTTPS 網址"))
                }
                code => Err(anyhow!("WebDAV 伺服器回傳異常狀態碼：{code}")),
            }
        }
    }
}

async fn download_webdav(
    client: &Client,
    target_url: &str,
    cfg: &SyncConfig,
    password: Option<&String>,
) -> Result<(Option<String>, Option<String>)> {
    let mut request = client.get(target_url);
    if !cfg.webdav_username.is_empty() {
        request = request.basic_auth(&cfg.webdav_username, password);
    }
    let mut response = request.send().await.context("下載 WebDAV 同步檔失敗")?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Ok((None, None)),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            return Err(anyhow!("WebDAV 認證失敗，請檢查帳號與密碼"));
        }
        status if status.is_redirection() => {
            return Err(anyhow!("WebDAV 伺服器回傳重導向（{status}），請填入最終網址"));
        }
        status => return Err(anyhow!("WebDAV 下載失敗，狀態碼：{status}")),
    }
    let etag = response.headers().get(ETAG).and_then(|v| v.to_str().ok())
        .filter(|v| v.len() >= 2 && v.starts_with('"') && v.ends_with('"')).map(str::to_owned);
    if response.content_length().is_some_and(|n| n > MAX_REMOTE_VAULT_BYTES as u64) {
        return Err(anyhow!("遠端同步檔案超過大小上限（10 MB）"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.context("讀取 WebDAV 回應內容失敗")? {
        if bytes.len() + chunk.len() > MAX_REMOTE_VAULT_BYTES {
            return Err(anyhow!("遠端同步檔案超過大小上限（10 MB）"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(bytes).context("遠端同步檔不是有效 UTF-8")?;
    Ok((Some(text), etag))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteTargetStatus {
    Missing,
    SameVault,
    /// Same master password, but both sides have items and no common host/group id.
    DifferentVault,
}

/// Inspect a candidate WebDAV target before an existing vault is moved to it.
/// A present file must open with the vault's current master password and share at least
/// one host/group id (unless either side is empty). Nothing is written here and the
/// decrypted payload's secrets are cleared before returning.
pub async fn inspect_remote_target(
    cfg: &SyncConfig,
    webdav_password: Option<&Zeroizing<String>>,
    master_password: &str,
    local_identity: &VaultContentIdentity,
) -> Result<RemoteTargetStatus> {
    let url = cfg.target_url()?;
    let client = build_http_client(cfg.webdav_allow_invalid_certs)?;
    let (raw, _) = download_webdav(&client, &url, cfg, webdav_password.map(|p| &**p)).await?;
    let Some(raw) = raw else {
        return Ok(RemoteTargetStatus::Missing);
    };
    let master_password = Zeroizing::new(master_password.to_owned());
    let decrypted = tokio::task::spawn_blocking(move || {
        decrypt_envelope_with_password(&raw, &master_password)
    })
    .await
    .map_err(|e| anyhow!("解密背景工作失敗：{e}"))?;
    let (mut payload, _, _) = decrypted.map_err(|_| {
        anyhow!("新位置已有保管庫檔案，但無法用目前保管庫的密碼解開，那是另一個保管庫；設定維持不變")
    })?;
    let status = match local_identity.relation_to(&payload) {
        VaultIdentityRelation::EmptySide | VaultIdentityRelation::SharedId => RemoteTargetStatus::SameVault,
        VaultIdentityRelation::DifferentVault => RemoteTargetStatus::DifferentVault,
    };
    payload.clear_secrets();
    Ok(status)
}

pub async fn fetch_webdav_vault(cfg: &SyncConfig, password: Option<&String>) -> Result<String> {
    let target_url = build_webdav_target_url(&cfg.webdav_url, &cfg.webdav_file_name)?;
    let client = build_http_client(cfg.webdav_allow_invalid_certs)?;
    download_webdav(&client, &target_url, cfg, password).await?.0
        .ok_or_else(|| anyhow!("伺服器上找不到保管庫，請檢查檔名或選擇建立 WebDAV 保管庫"))
}

pub async fn create_webdav_vault(cfg: &SyncConfig, password: Option<&String>, encrypted: String) -> Result<()> {
    let url = cfg.target_url()?;
    let client = build_http_client(cfg.webdav_allow_invalid_certs)?;
    if download_webdav(&client, &url, cfg, password).await?.0.is_some() {
        return Err(anyhow!("遠端已有同名保管庫，請改用連線既有保管庫"));
    }
    let mut request = client.put(url).header(IF_NONE_MATCH, "*")
        .header(CONTENT_TYPE, "application/json; charset=utf-8").body(encrypted);
    if !cfg.webdav_username.is_empty() {
        request = request.basic_auth(&cfg.webdav_username, password);
    }
    let status = request.send().await.context("建立遠端 WebDAV 保管庫失敗")?.status();
    match status {
        StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => Ok(()),
        StatusCode::PRECONDITION_FAILED => Err(anyhow!("遠端已有同名保管庫，請改用連線既有保管庫")),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(anyhow!("WebDAV 寫入權限不足或認證失敗")),
        _ => Err(anyhow!("建立遠端保管庫失敗，狀態碼：{status}")),
    }
}

fn format_merge_summary(stats: &MergeStats, uploaded: bool, pulled: bool) -> String {
    let mut parts = Vec::new();
    if stats.added > 0 {
        parts.push(format!("+{} 新增", stats.added));
    }
    if stats.updated > 0 {
        parts.push(format!("{} 更新", stats.updated));
    }
    if stats.deleted > 0 {
        parts.push(format!("{} 移除", stats.deleted));
    }
    if parts.is_empty() {
        if uploaded && !pulled {
            "已上傳本機保管庫".to_string()
        } else if uploaded {
            "已同步並更新遠端".to_string()
        } else {
            "已是最新狀態".to_string()
        }
    } else if uploaded {
        format!("已合併（{}）並更新遠端", parts.join(" / "))
    } else {
        format!("已合併（{}）", parts.join(" / "))
    }
}

async fn decrypt_remote_off_thread(
    remote_raw: String,
    master_password: Zeroizing<String>,
) -> Result<crate::vault::VaultPayload> {
    tokio::task::spawn_blocking(move || {
        let (payload, _, _) = decrypt_envelope_with_password(&remote_raw, &master_password)?;
        Ok(payload)
    })
    .await
    .map_err(|e| anyhow!("解密背景工作失敗：{e}"))?
}

pub async fn run_sync_with_vault(
    vault: &Mutex<VaultManager>,
    cfg: &SyncConfig,
    webdav_password_override: Option<Zeroizing<String>>,
) -> Result<(MergeStats, bool, bool, VaultPublicData)> {
    match cfg.mode {
        SyncMode::Disabled => Err(anyhow!("同步功能尚未啟用")),
        SyncMode::WebDav => sync_webdav(vault, cfg, webdav_password_override).await,
    }
}

async fn sync_webdav(
    vault: &Mutex<VaultManager>,
    cfg: &SyncConfig,
    webdav_password_override: Option<Zeroizing<String>>,
) -> Result<(MergeStats, bool, bool, VaultPublicData)> {
    let target_url = build_webdav_target_url(&cfg.webdav_url, &cfg.webdav_file_name)?;
    let client = build_http_client(cfg.webdav_allow_invalid_certs)?;
    let webdav_pwd = webdav_password_override;

    let mut total_stats = MergeStats::default();
    let mut any_pulled = false;

    for _ in 0..MAX_WEBDAV_RETRIES {
        let master_pwd = {
            let v = vault.lock().map_err(|e| anyhow!("{e}"))?;
            v.master_password_clone()?
        };

        let (remote_raw, etag) = download_webdav(&client, &target_url, cfg, webdav_pwd.as_deref()).await?;

        let remote_payload = match remote_raw {
            Some(raw) => Some(decrypt_remote_off_thread(raw, master_pwd).await.map_err(remote_decrypt_error)?),
            None => None,
        };

        let (stats, merged_json, pub_data, should_upload, pulled) = {
            let mut v = vault.lock().map_err(|e| anyhow!("{e}"))?;
            if let Some(ref remote) = remote_payload {
                let (st, json, pub_d) = v.apply_remote_merge(remote)?;
                let need_up = st.remote_needs_update;
                (st, json, pub_d, need_up, true)
            } else {
                let json = v.build_sync_envelope_json()?;
                let pub_d = v.public_data()?;
                let st = MergeStats {
                    remote_needs_update: true,
                    ..MergeStats::default()
                };
                (st, json, pub_d, true, false)
            }
        };

        total_stats.added += stats.added;
        total_stats.updated += stats.updated;
        total_stats.deleted += stats.deleted;
        total_stats.local_changed |= stats.local_changed;
        total_stats.remote_needs_update |= stats.remote_needs_update;
        any_pulled |= pulled;

        if !should_upload {
            return Ok((total_stats, false, any_pulled, pub_data));
        }
        if put_webdav(&client, &target_url, cfg, webdav_pwd.as_deref(), merged_json, pulled, etag).await? {
            // Re-read latest public_data after async PUT so concurrent local edits are never masked in UI.
            let latest_pub = vault
                .lock()
                .ok()
                .and_then(|v| v.public_data().ok())
                .unwrap_or(pub_data);
            return Ok((total_stats, true, any_pulled, latest_pub));
        }
        tracing::info!("WebDAV ETag conflict (412), retrying pull-merge-push...");
    }

    Err(anyhow!("WebDAV 並發衝突過多，請稍後重試"))
}

fn remote_decrypt_error(err: anyhow::Error) -> anyhow::Error {
    if err.to_string() == WRONG_PASSWORD {
        anyhow!("{REMOTE_PASSWORD_CHANGED}：遠端保管庫的密碼已在其他裝置變更，請輸入新的保管庫密碼")
    } else {
        err.context("解密遠端 WebDAV 保管庫失敗")
    }
}

/// PUT guarded by the ETag from the last pull. `Ok(false)` means 412: pull and merge again.
async fn put_webdav(
    client: &Client,
    target_url: &str,
    cfg: &SyncConfig,
    password: Option<&String>,
    body: String,
    pulled: bool,
    etag: Option<String>,
) -> Result<bool> {
    if body.len() > MAX_REMOTE_VAULT_BYTES {
        return Err(anyhow!("保管庫超過 WebDAV 同步大小上限（10 MB）"));
    }
    let mut put_req = client
        .put(target_url)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(body);
    if !cfg.webdav_username.is_empty() {
        put_req = put_req.basic_auth(&cfg.webdav_username, password);
    }
    match (pulled, etag) {
        (_, Some(etag)) => put_req = put_req.header(IF_MATCH, etag),
        (false, None) => put_req = put_req.header(IF_NONE_MATCH, "*"),
        (true, None) => return Err(anyhow!("WebDAV 未回傳可用的 ETag，已停止上傳以避免覆蓋遠端資料")),
    }
    let put_resp = put_req.send().await.context("上傳至 WebDAV 失敗")?;
    match put_resp.status() {
        StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => Ok(true),
        StatusCode::PRECONDITION_FAILED => Ok(false),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(anyhow!("WebDAV 寫入權限不足或認證失敗")),
        code => Err(anyhow!("WebDAV 上傳失敗，狀態碼：{code}")),
    }
}

/// Change the master password of a WebDAV vault. The remote copy is re-encrypted first
/// (pull, merge, conditional PUT); the local cache only switches after the upload lands,
/// so a failed upload leaves both sides on the old password.
pub async fn change_remote_password(
    vault: &Mutex<VaultManager>,
    cfg: &SyncConfig,
    webdav_pwd: Option<Zeroizing<String>>,
    current: Zeroizing<String>,
    next: &str,
) -> Result<VaultPublicData> {
    if cfg.mode != SyncMode::WebDav {
        return Err(anyhow!("同步功能尚未啟用"));
    }
    let target_url = build_webdav_target_url(&cfg.webdav_url, &cfg.webdav_file_name)?;
    let client = build_http_client(cfg.webdav_allow_invalid_certs)?;
    let rekey = vault.lock().map_err(|e| anyhow!("{e}"))?.prepare_rekey(&current, next)?;
    for _ in 0..MAX_WEBDAV_RETRIES {
        let (remote_raw, etag) = download_webdav(&client, &target_url, cfg, webdav_pwd.as_deref()).await?;
        let pulled = remote_raw.is_some();
        let remote = match remote_raw {
            Some(raw) => Some(decrypt_remote_off_thread(raw, current.clone()).await.map_err(remote_decrypt_error)?),
            None => None,
        };
        let (body, merged) = vault.lock().map_err(|e| anyhow!("{e}"))?.rekeyed_envelope(&rekey, remote.as_ref())?;
        if put_webdav(&client, &target_url, cfg, webdav_pwd.as_deref(), body, pulled, etag).await? {
            return vault.lock().map_err(|e| anyhow!("{e}"))?.commit_rekey(rekey, merged)
                .context("遠端已改用新密碼，但本機更新失敗；請鎖定後用新密碼重新解鎖");
        }
    }
    Err(anyhow!("WebDAV 並發衝突過多，請稍後重試"))
}

pub fn build_sync_outcome(
    stats: MergeStats,
    uploaded: bool,
    pulled: bool,
    vault_data: VaultPublicData,
    sync_mgr: &Mutex<SyncManager>,
) -> SyncOutcome {
    let synced_at = now_epoch_ms();
    let summary = format_merge_summary(&stats, uploaded, pulled);
    let config = sync_mgr
        .lock()
        .map(|mut m| m.record_sync_result(synced_at, summary.clone()))
        .unwrap_or_else(|_| SyncConfigPublic {
            mode: SyncMode::Disabled,
            webdav_url: String::new(),
            webdav_username: String::new(),
            webdav_file_name: default_sync_filename(),
            webdav_allow_invalid_certs: false,
            has_webdav_password: false,
            last_sync_at: Some(synced_at),
            last_sync_status: summary.clone(),
        });
    SyncOutcome {
        local_changed: stats.local_changed,
        added: stats.added,
        updated: stats.updated,
        deleted: stats.deleted,
        uploaded,
        pulled,
        synced_at,
        summary,
        vault_data,
        config,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::SavedHost;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn mk_temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "mistrdp_sync_test_{}_{}",
            tag,
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn mk_host(id: &str, name: &str, addr: &str) -> SavedHost {
        SavedHost {
            id: id.into(),
            name: name.into(),
            address: addr.into(),
            port: 3389,
            group: "預設".into(),
            group_id: None,
            username: "admin".into(),
            domain: String::new(),
            save_password: true,
            password: Some("HostSecret#99".into()),
            account_id: None,
            width: 0,
            height: 0,
            clipboard_enabled: true,
            keyboard_hook_enabled: true,
            audio_enabled: true,
            shared_folder: String::new(),
            protocol: crate::vault::HostProtocol::Rdp,
            alternate_address: String::new(),
            alternate_password: None,
            mist_relay: String::new(),
            mist_unlock_secret: None,
            updated_at: 0,
            deleted_at: None,
        }
    }

    #[test]
    fn webdav_url_and_filename_validation() {
        assert!(validate_webdav_url("https://nas.local:5006/dav/mistrdp/").is_ok());
        assert!(validate_webdav_url("https://cloud.example.com/remote.php/dav/files/u").is_ok());
        assert!(validate_webdav_url("http://192.168.1.50/webdav").is_ok());
        assert!(validate_webdav_url("http://127.0.0.1:8080/dav").is_ok());
        assert!(validate_webdav_url("http://nas.local:5005/dav").is_ok());

        // Reject embedded credentials, public plain HTTP, query/fragment, invalid schemes
        assert!(validate_webdav_url("https://user:secret@nas.local/dav").is_err());
        assert!(validate_webdav_url("https://user@nas.local/dav").is_err());
        assert!(validate_webdav_url("http://public.example.com/dav").is_err());
        assert!(validate_webdav_url("https://nas.local/dav?foo=1").is_err());
        assert!(validate_webdav_url("https://nas.local/dav#frag").is_err());
        assert!(validate_webdav_url("file:///etc/passwd").is_err());
        assert!(validate_webdav_url("ftp://nas.local").is_err());
        assert!(validate_webdav_url("https://nas.local/bad path").is_err());
        assert!(validate_webdav_url("https://").is_err());

        assert_eq!(sanitize_remote_filename("").unwrap(), "mist-rdp.vault.json");
        assert_eq!(sanitize_remote_filename("my-vault_2.json").unwrap(), "my-vault_2.json");
        assert!(sanitize_remote_filename("my vault.json").is_err());
        assert!(sanitize_remote_filename("a?b.json").is_err());
        assert!(sanitize_remote_filename("a#b.json").is_err());
        assert!(sanitize_remote_filename("a%20b.json").is_err());
        assert!(sanitize_remote_filename(".hidden.json").is_err());
        assert!(sanitize_remote_filename("../evil.json").is_err());
        assert!(sanitize_remote_filename("sub/file.json").is_err());
        assert!(sanitize_remote_filename("sub\\file.json").is_err());
    }

    #[tokio::test]
    async fn webdav_creation_refuses_a_competing_create() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let service = tokio::spawn(async move {
            for response_code in ["404 Not Found","412 Precondition Failed"] {
                let (mut socket,_) = server.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let byte = socket.read_u8().await.unwrap();
                    request.push(byte);
                    if request.ends_with(b"\r\n\r\n") { break; }
                }
                let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
                if response_code.starts_with("404") {
                    assert!(request.starts_with("get /dav/mist-rdp.vault.json "));
                } else {
                    assert!(request.starts_with("put /dav/mist-rdp.vault.json "));
                    assert!(request.contains("\r\nif-none-match: *\r\n"));
                    let mut body = [0u8;2];
                    socket.read_exact(&mut body).await.unwrap();
                    assert_eq!(&body,b"{}");
                }
                socket.write_all(format!("HTTP/1.1 {response_code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            }
        });
        let config = SyncConfig { mode:SyncMode::WebDav, webdav_url:format!("http://{address}/dav"), ..SyncConfig::default() };
        let result = create_webdav_vault(&config,None,"{}".into()).await.unwrap_err();
        assert!(result.to_string().contains("已有同名保管庫"));
        service.await.unwrap();
    }

    #[tokio::test]
    async fn webdav_sync_with_etag_412_conflict_retry_converges() {
        let dir = mk_temp_dir("webdav_412");
        let dev_a = Mutex::new(VaultManager::with_exact_path(dir.join("a.vault.json")));
        let dev_b = Mutex::new(VaultManager::with_exact_path(dir.join("b.vault.json")));

        {
            let mut a = dev_a.lock().unwrap();
            a.create("DavMaster#2026").unwrap();
            a.save_host(mk_host("ha", "Alpha", "10.1.0.1")).unwrap();
        }
        let remote_v1_json = dev_a.lock().unwrap().build_sync_envelope_json().unwrap();

        // Simulate concurrent Device B pushing an update that bumps remote ETag from "v1" -> "v2"
        {
            let mut b = dev_b.lock().unwrap();
            b.create("DavMaster#2026").unwrap();
            b.save_host(mk_host("hb", "Beta", "10.1.0.2")).unwrap();
        }
        let remote_v2_json = dev_b.lock().unwrap().build_sync_envelope_json().unwrap();

        // Now Device A adds a new host locally and tries to sync while server races on first PUT
        dev_a
            .lock()
            .unwrap()
            .save_host(mk_host("ha2", "AlphaTwo", "10.1.0.3"))
            .unwrap();

        struct MockState {
            body: String,
            etag: String,
            put_count: usize,
            race_body: String,
        }
        let server_state = Arc::new(Mutex::new(MockState {
            body: remote_v1_json,
            etag: "\"v1\"".to_string(),
            put_count: 0,
            race_body: remote_v2_json,
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_state = server_state.clone();

        let server_task = tokio::spawn(async move {
            // Serve up to 6 requests
            for _ in 0..6 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 65536];
                let mut total = 0usize;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len: usize = headers_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&buf[..total]);
                let first_line = req_str.lines().next().unwrap_or("");
                let method = first_line.split_whitespace().next().unwrap_or("");
                let body_part = req_str
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default();

                let resp = {
                    let mut st = srv_state.lock().unwrap();
                    if method == "GET" {
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            st.etag,
                            st.body.len(),
                            st.body
                        )
                    } else if method == "PUT" {
                        st.put_count += 1;
                        if st.put_count == 1 {
                            // Simulate concurrent write from Device B right before A's PUT
                            st.body = st.race_body.clone();
                            st.etag = "\"v2\"".to_string();
                            "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            st.body = body_part;
                            st.etag = "\"v3\"".to_string();
                            "HTTP/1.1 204 No Content\r\nETag: \"v3\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        }
                    } else {
                        "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let cfg = SyncConfig {
            mode: SyncMode::WebDav,
            webdav_url: format!("http://{addr}/dav"),
            webdav_username: "user".into(),
            webdav_file_name: "mist-rdp.vault.json".into(),
            ..SyncConfig::default()
        };

        let (stats, uploaded, pulled, pub_data) =
            run_sync_with_vault(&dev_a, &cfg, Some(Zeroizing::new("pass".into())))
                .await
                .unwrap();

        assert!(uploaded);
        assert!(pulled);
        assert_eq!(stats.added, 1); // hb from Device B pulled during 412 retry!
        assert_eq!(pub_data.hosts.len(), 3); // ha + ha2 + hb all preserved!
        assert_eq!(server_state.lock().unwrap().put_count, 2);

        server_task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Minimal WebDAV file: GET returns body + ETag, PUT honours If-Match / If-None-Match.
    async fn spawn_dav(body: Option<String>) -> (std::net::SocketAddr, Arc<Mutex<(Option<String>, u32)>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new((body, 1u32)));
        let srv = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = vec![0u8; 65536];
                let (head, body) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let len: usize = head.lines().find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                        }).unwrap_or(0);
                        if buf.len() >= end + 4 + len || n == 0 {
                            break (head, String::from_utf8_lossy(&buf[end + 4..]).to_string());
                        }
                    } else if n == 0 {
                        break (String::new(), String::new());
                    }
                };
                let header = |name: &str| head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                });
                let resp = {
                    let mut st = srv.lock().unwrap();
                    let etag = format!("\"v{}\"", st.1);
                    if head.starts_with("GET") {
                        match &st.0 {
                            Some(b) => format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                        }
                    } else if header("if-match").is_some_and(|m| m == etag) || (header("if-none-match").is_some() && st.0.is_none()) {
                        st.0 = Some(body);
                        st.1 += 1;
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                    } else {
                        "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (addr, state, task)
    }

    #[tokio::test]
    async fn remote_password_change_reaches_other_devices() {
        let dir = mk_temp_dir("remote_rekey");
        let dev_a = Mutex::new(VaultManager::with_exact_path(dir.join("a.vault.json")));
        let dev_b = Mutex::new(VaultManager::with_exact_path(dir.join("b.vault.json")));
        dev_a.lock().unwrap().create("OldPass#1").unwrap();
        dev_a.lock().unwrap().save_host(mk_host("ha", "Alpha", "10.1.0.1")).unwrap();
        let initial = dev_a.lock().unwrap().build_sync_envelope_json().unwrap();
        dev_b.lock().unwrap().restore_webdav(&initial, "OldPass#1").unwrap();
        let (addr, server, task) = spawn_dav(Some(initial)).await;
        let cfg = SyncConfig {
            mode: SyncMode::WebDav,
            webdav_url: format!("http://{addr}/dav"),
            ..SyncConfig::default()
        };

        // B adds a host and syncs first, so A's change has to merge it.
        dev_b.lock().unwrap().save_host(mk_host("hb", "Beta", "10.1.0.2")).unwrap();
        run_sync_with_vault(&dev_b, &cfg, None).await.unwrap();

        let wrong = change_remote_password(&dev_a, &cfg, None, Zeroizing::new("nope".into()), "NewPass#2").await;
        assert!(wrong.unwrap_err().to_string().contains("目前的保管庫密碼錯誤"));
        let data = change_remote_password(&dev_a, &cfg, None, Zeroizing::new("OldPass#1".into()), "NewPass#2").await.unwrap();
        assert_eq!(data.hosts.len(), 2);
        let remote = server.lock().unwrap().0.clone().unwrap();
        assert!(decrypt_envelope_with_password(&remote, "OldPass#1").is_err());
        assert_eq!(decrypt_envelope_with_password(&remote, "NewPass#2").unwrap().0.hosts.len(), 2);

        // B still holds the old password: its sync asks for the new one and keeps its offline edit.
        dev_b.lock().unwrap().save_host(mk_host("hb2", "BetaTwo", "10.1.0.3")).unwrap();
        let err = run_sync_with_vault(&dev_b, &cfg, None).await.unwrap_err();
        assert!(err.to_string().starts_with(REMOTE_PASSWORD_CHANGED));
        let raw = fetch_webdav_vault(&cfg, None).await.unwrap();
        dev_b.lock().unwrap().adopt_remote_password(&raw, "NewPass#2").unwrap();
        let (_, uploaded, _, data) = run_sync_with_vault(&dev_b, &cfg, None).await.unwrap();
        assert!(uploaded);
        assert_eq!(data.hosts.len(), 3);
        let remote = server.lock().unwrap().0.clone().unwrap();
        assert_eq!(decrypt_envelope_with_password(&remote, "NewPass#2").unwrap().0.hosts.len(), 3);

        task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_remote_upload_keeps_old_password_everywhere() {
        let dir = mk_temp_dir("remote_rekey_fail");
        let dev = Mutex::new(VaultManager::with_exact_path(dir.join("a.vault.json")));
        dev.lock().unwrap().create("OldPass#1").unwrap();
        let initial = dev.lock().unwrap().build_sync_envelope_json().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let resp = if buf[..n].starts_with(b"GET") {
                    format!("HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{initial}", initial.len())
                } else {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        let cfg = SyncConfig { mode: SyncMode::WebDav, webdav_url: format!("http://{addr}/dav"), ..SyncConfig::default() };
        assert!(change_remote_password(&dev, &cfg, None, Zeroizing::new("OldPass#1".into()), "NewPass#2").await.is_err());
        let mut v = dev.lock().unwrap();
        v.lock();
        assert!(v.unlock("NewPass#2").is_err());
        v.unlock("OldPass#1").unwrap();
        drop(v);
        task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_config_never_reads_os_keychain() {
        use crate::keychain_store::{BackendRead, KeychainBackend, KeychainStore};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingBackend(Arc<AtomicUsize>);
        impl KeychainBackend for CountingBackend {
            fn read(&self, _service: &str, _account: &str) -> BackendRead {
                self.0.fetch_add(1, Ordering::SeqCst);
                BackendRead::NotFound
            }
            fn write(&self, _service: &str, _account: &str, _value: &str) -> Result<()> {
                Ok(())
            }
            fn delete(&self, _service: &str, _account: &str) -> Result<()> {
                Ok(())
            }
        }

        let dir = mk_temp_dir("public_cfg_no_kc");
        let reads = Arc::new(AtomicUsize::new(0));
        let store = KeychainStore::new(Box::new(CountingBackend(reads.clone())), None);

        // Legacy sync config without `has_saved_password` must still NOT read the OS keychain.
        fs::write(
            dir.join(SYNC_CONFIG_FILE_NAME),
            r#"{"mode":"webdav","webdav_url":"https://nas.local/dav","webdav_username":"alice"}"#,
        )
        .unwrap();
        let mgr = SyncManager::new(dir.clone(), "profile-1");
        let pub_cfg = mgr.public_config_with_store(&store);
        assert!(!pub_cfg.has_webdav_password);
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // Config with `has_saved_password: true` reports true without touching OS keychain.
        fs::write(
            dir.join(SYNC_CONFIG_FILE_NAME),
            r#"{"mode":"webdav","webdav_url":"https://nas.local/dav","webdav_username":"alice","has_saved_password":true}"#,
        )
        .unwrap();
        let mgr2 = SyncManager::new(dir.clone(), "profile-1");
        let pub_cfg2 = mgr2.public_config_with_store(&store);
        assert!(pub_cfg2.has_webdav_password);
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        // If `has_saved_password` is None but the bundle is already loaded in memory, use cache (0 new reads).
        store.set_secret("sync-webdav-password:profile-1", "DavSecret").unwrap();
        let reads_after_set = reads.load(Ordering::SeqCst);
        let pub_cfg3 = mgr.public_config_with_store(&store);
        assert!(pub_cfg3.has_webdav_password);
        assert_eq!(reads.load(Ordering::SeqCst), reads_after_set);

        let _ = fs::remove_dir_all(&dir);
    }

    use crate::keychain_store::{BackendRead, KeychainBackend, KeychainStore};
    use crate::profiles::{SaveConfigOutcome, WebDavProfile, WebDavProfiles};
    use base64::Engine as _;
    use std::collections::BTreeMap;
    use std::path::Path;

    #[derive(Default)]
    struct MemoryKeychain {
        items: Mutex<BTreeMap<(String, String), String>>,
    }

    impl KeychainBackend for MemoryKeychain {
        fn read(&self, service: &str, account: &str) -> BackendRead {
            match self.items.lock().unwrap().get(&(service.to_owned(), account.to_owned())) {
                Some(value) => BackendRead::Found(Zeroizing::new(value.clone())),
                None => BackendRead::NotFound,
            }
        }
        fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
            self.items.lock().unwrap().insert((service.to_owned(), account.to_owned()), value.to_owned());
            Ok(())
        }
        fn delete(&self, service: &str, account: &str) -> Result<()> {
            self.items.lock().unwrap().remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    fn memory_store() -> Arc<KeychainStore> {
        Arc::new(KeychainStore::new(Box::new(MemoryKeychain::default()), None))
    }

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
    }

    impl RecordedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
    }

    struct RecordingDav {
        addr: std::net::SocketAddr,
        state: Arc<Mutex<(BTreeMap<String, String>, u32)>>,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for RecordingDav {
        fn drop(&mut self) { self.task.abort(); }
    }

    impl RecordingDav {
        fn url(&self, path: &str) -> String { format!("http://{}{}", self.addr, path) }
        fn set_file(&self, path: &str, body: &str) {
            self.state.lock().unwrap().0.insert(path.to_owned(), body.to_owned());
        }
        fn file(&self, path: &str) -> Option<String> {
            self.state.lock().unwrap().0.get(path).cloned()
        }
        fn requests(&self) -> Vec<RecordedRequest> { self.requests.lock().unwrap().clone() }
        fn methods(&self) -> Vec<String> {
            self.requests.lock().unwrap().iter().map(|r| r.method.clone()).collect()
        }
    }

    /// In-memory WebDAV file server that records every request (used by the target-move tests).
    async fn spawn_recording_dav(files: &[(&str, &str)]) -> RecordingDav {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new((
            files.iter().map(|(path, body)| ((*path).to_owned(), (*body).to_owned())).collect::<BTreeMap<_, _>>(),
            1u32,
        )));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server_state = state.clone();
        let server_requests = requests.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 65536];
                let (head, body) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 { break (String::new(), String::new()); }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head_text = String::from_utf8_lossy(&buf[..end]).to_string();
                        let len: usize = head_text.lines().find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                        }).unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break (head_text, String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).to_string());
                        }
                    }
                };
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let headers: Vec<(String, String)> = head.lines().skip(1).filter_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
                }).collect();
                let header = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
                server_requests.lock().unwrap().push(RecordedRequest {
                    method: method.clone(), path: path.clone(), headers: headers.clone(),
                });
                let resp = {
                    let mut st = server_state.lock().unwrap();
                    let (files, version) = &mut *st;
                    let etag = format!("\"v{}\"", *version);
                    match method.as_str() {
                        "GET" => match files.get(&path) {
                            Some(b) => format!("HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                        },
                        "PUT" => {
                            let allowed = header("if-match").is_some_and(|m| m == etag)
                                || (header("if-none-match").is_some_and(|m| m == "*") && !files.contains_key(&path));
                            if allowed {
                                files.insert(path, body);
                                *version += 1;
                                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                            } else {
                                "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
                            }
                        }
                        _ => "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                    }
                };
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        RecordingDav { addr, state, requests, task }
    }

    fn dav_input(url: &str, file: &str, username: &str, password: Option<&str>, insecure: bool) -> SaveSyncConfigInput {
        SaveSyncConfigInput {
            mode: SyncMode::WebDav,
            webdav_url: url.into(),
            webdav_username: username.into(),
            webdav_file_name: file.into(),
            webdav_allow_invalid_certs: insecure,
            webdav_password: password.map(str::to_owned),
            clear_webdav_password: false,
        }
    }

    struct StoredProfile {
        dir: PathBuf,
        profiles: WebDavProfiles,
        profile: Arc<WebDavProfile>,
        store: Arc<KeychainStore>,
    }

    impl Drop for StoredProfile {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.dir); }
    }

    impl StoredProfile {
        fn account(&self) -> String { format!("{KEYCHAIN_WEBDAV_ACCOUNT}:{}", self.profile.id) }
        fn saved_password(&self) -> Option<String> {
            self.store.get_secret(&self.account()).map(|s| s.as_str().to_owned())
        }
        fn config(&self) -> SyncConfig { self.profile.sync.lock().unwrap().config_clone() }
    }

    fn add_stored_profile(
        dir: &Path,
        profiles: &WebDavProfiles,
        store: &Arc<KeychainStore>,
        master: &str,
        name: &str,
        old: SaveSyncConfigInput,
        host_id: Option<&str>,
    ) -> Arc<WebDavProfile> {
        let profile = profiles.draft();
        let config_dir = dir.join("webdav-vaults").join(&profile.id);
        *profile.sync.lock().unwrap() = SyncManager::new_with_store(config_dir, &profile.id, store.clone());
        {
            let mut vault = profile.vault.lock().unwrap();
            vault.create(master).unwrap();
            if let Some(id) = host_id {
                vault.save_host(mk_host(id, &format!("Host {id}"), "10.0.0.9")).unwrap();
            }
        }
        profile.sync.lock().unwrap().save_config(old).unwrap();
        profile.set_name(name).unwrap();
        profiles.add(profile.clone()).unwrap();
        profile
    }

    fn stored_profile(
        tag: &str, master: &str, name: &str, old: SaveSyncConfigInput, host_id: Option<&str>,
    ) -> StoredProfile {
        let dir = mk_temp_dir(tag);
        let store = memory_store();
        let profiles = WebDavProfiles::new(&dir).unwrap();
        let profile = add_stored_profile(&dir, &profiles, &store, master, name, old, host_id);
        StoredProfile { dir, profiles, profile, store }
    }

    fn saved_view(outcome: SaveConfigOutcome) -> crate::profiles::WebDavProfileView {
        match outcome {
            SaveConfigOutcome::Saved { profile } => profile,
            other => panic!("預期儲存成功，實際為 {other:?}"),
        }
    }

    #[tokio::test]
    async fn target_change_to_same_vault_moves_config_and_keeps_state() {
        let old = spawn_recording_dav(&[]).await;
        let saved = stored_profile(
            "move_same", "Vault#8", "Old Name",
            dav_input(&old.url("/dav"), "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        let initial = saved.profile.vault.lock().unwrap().export_encrypted_json().unwrap();
        old.set_file("/dav/vault.json", &initial);
        saved.profile.sync.lock().unwrap().record_sync_result(1_700_000_000_000, "舊位置已同步".into());
        let new = spawn_recording_dav(&[("/next/renamed.json", &initial)]).await;

        let outcome = saved.profiles.save_config(
            &saved.profile.id, "New Name",
            dav_input(&new.url("/next"), "renamed.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        let value = serde_json::to_value(&outcome).unwrap();
        assert_eq!(value["status"], "saved");
        let view = saved_view(outcome);
        assert_eq!(view.name, "New Name");
        assert_eq!(view.config.webdav_url, new.url("/next"));
        assert_eq!(view.config.webdav_file_name, "renamed.json");
        assert_eq!(view.config.webdav_username, "alice");
        assert!(view.config.has_webdav_password);
        assert_eq!(view.config.last_sync_at, None);
        assert_eq!(view.config.last_sync_status, "");
        assert_eq!(saved.saved_password().as_deref(), Some("NewDav#2"));
        assert_eq!(saved.profile.vault.lock().unwrap().public_data().unwrap().hosts.len(), 1);
        assert_eq!(new.methods(), vec!["GET"], "existing vault only needs a verification download");
        assert!(old.requests().is_empty(), "old server is not contacted during the move");
        assert_eq!(old.file("/dav/vault.json").as_deref(), Some(initial.as_str()));

        // Persisted profile index sees the new target and no longer the old one.
        let reopened = WebDavProfiles::new(&saved.dir).unwrap();
        assert!(reopened.has_target(&format!("{}/renamed.json", new.url("/next")), None).unwrap());
        assert!(!reopened.has_target(&format!("{}/vault.json", old.url("/dav")), None).unwrap());
    }

    #[tokio::test]
    async fn target_change_to_other_vault_is_rejected_without_changes() {
        let saved = stored_profile(
            "move_other", "Vault#8", "Mine",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.sync.lock().unwrap().record_sync_result(1_700_000_000_123, "舊位置已同步".into());
        let before = saved.config();
        let other_dir = mk_temp_dir("other_vault");
        let mut other = VaultManager::with_exact_path(other_dir.join("other.vault.json"));
        other.create("Other#9").unwrap();
        other.save_host(mk_host("h2", "Other Host", "10.0.0.2")).unwrap();
        let other_json = other.export_encrypted_json().unwrap();
        let new = spawn_recording_dav(&[("/new/vault.json", &other_json)]).await;

        let error = saved.profiles.save_config(
            &saved.profile.id, "Changed",
            dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), Some("merge"),
        ).await.unwrap_err();
        assert!(error.contains("另一個保管庫"), "{error}");
        let after = saved.config();
        assert_eq!(after.webdav_url, before.webdav_url);
        assert_eq!(after.webdav_file_name, before.webdav_file_name);
        assert_eq!(after.webdav_username, before.webdav_username);
        assert_eq!(after.webdav_allow_invalid_certs, before.webdav_allow_invalid_certs);
        assert_eq!(after.last_sync_at, before.last_sync_at);
        assert_eq!(after.last_sync_status, before.last_sync_status);
        assert_eq!(saved.profile.name().unwrap(), "Mine");
        assert_eq!(saved.saved_password().as_deref(), Some("OldDav#1"));
        assert_eq!(new.methods(), vec!["GET"], "must not upload over another vault");
        let hosts = saved.profile.vault.lock().unwrap().public_data().unwrap().hosts;
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].id, "h1");
        let _ = fs::remove_dir_all(other_dir);
    }

    #[tokio::test]
    async fn target_change_missing_remote_reports_without_creating() {
        let saved = stored_profile(
            "move_missing", "Vault#8", "Old Name",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.sync.lock().unwrap().record_sync_result(1_700_000_000_000, "舊位置已同步".into());
        let before = saved.config();
        let new = spawn_recording_dav(&[]).await;

        let outcome = saved.profiles.save_config(
            &saved.profile.id, "New Name",
            dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        assert_eq!(serde_json::to_value(&outcome).unwrap()["status"], "missing_remote");
        assert!(matches!(outcome, SaveConfigOutcome::MissingRemote));
        assert_eq!(new.methods(), vec!["GET"]);
        assert_eq!(new.file("/new/vault.json"), None);
        let after = saved.config();
        assert_eq!(after.webdav_url, before.webdav_url);
        assert_eq!(after.last_sync_at, before.last_sync_at);
        assert_eq!(saved.profile.name().unwrap(), "Old Name");
        assert_eq!(saved.saved_password().as_deref(), Some("OldDav#1"));
    }

    #[tokio::test]
    async fn confirmed_target_change_uploads_current_vault_with_if_none_match() {
        let saved = stored_profile(
            "move_confirm", "Vault#8", "Old Name",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.sync.lock().unwrap().record_sync_result(1_700_000_000_000, "舊位置已同步".into());
        let new = spawn_recording_dav(&[]).await;

        let first = saved.profiles.save_config(
            &saved.profile.id, "New Name",
            dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        assert!(matches!(first, SaveConfigOutcome::MissingRemote));
        assert_eq!(new.file("/new/vault.json"), None);
        let second = saved.profiles.save_config(
            &saved.profile.id, "New Name",
            dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), Some("upload"),
        ).await.unwrap();
        let view = saved_view(second);
        assert_eq!(view.name, "New Name");
        assert_eq!(view.config.webdav_url, new.url("/new"));
        assert!(view.config.has_webdav_password);
        assert_eq!(view.config.last_sync_at, None);
        assert_eq!(view.config.last_sync_status, "");
        assert_eq!(saved.saved_password().as_deref(), Some("NewDav#2"));

        let uploaded = new.file("/new/vault.json").expect("vault file uploaded");
        let (payload, _, _) = decrypt_envelope_with_password(&uploaded, "Vault#8").unwrap();
        assert_eq!(payload.hosts.len(), 1);
        assert_eq!(payload.hosts[0].name, "Host h1");
        let requests = new.requests();
        assert_eq!(requests.iter().map(|r| r.method.as_str()).collect::<Vec<_>>(), vec!["GET", "GET", "GET", "PUT"]);
        let put = requests.last().unwrap();
        assert_eq!(put.path, "/new/vault.json");
        assert_eq!(put.header("if-none-match"), Some("*"), "must never overwrite another file");
        assert_eq!(saved.profile.vault.lock().unwrap().public_data().unwrap().hosts.len(), 1);
    }

    #[tokio::test]
    async fn target_change_rejects_target_used_by_another_profile() {
        let dir = mk_temp_dir("dup_targets");
        let store = memory_store();
        let profiles = WebDavProfiles::new(&dir).unwrap();
        let first = add_stored_profile(
            &dir, &profiles, &store, "Vault#1", "First",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("FirstDav#1"), false), Some("h1"),
        );
        let second = add_stored_profile(
            &dir, &profiles, &store, "Vault#2", "Second",
            dav_input("http://127.0.0.1:9/taken", "shared.json", "bob", Some("SecondDav#2"), false), Some("h2"),
        );
        let first_before = first.sync.lock().unwrap().config_clone();
        let second_before = second.sync.lock().unwrap().config_clone();
        let error = profiles.save_config(
            &first.id, "First Moved",
            dav_input("http://127.0.0.1:9/taken", "shared.json", "bob", Some("FirstNew#3"), false), Some("merge"),
        ).await.unwrap_err();
        assert!(error.contains("另一個保管庫"), "{error}");
        let first_after = first.sync.lock().unwrap().config_clone();
        assert_eq!(first_after.webdav_url, first_before.webdav_url);
        assert_eq!(first_after.webdav_file_name, first_before.webdav_file_name);
        assert_eq!(second.sync.lock().unwrap().config_clone().webdav_url, second_before.webdav_url);
        assert_eq!(first.name().unwrap(), "First");
        let first_key = format!("{KEYCHAIN_WEBDAV_ACCOUNT}:{}", first.id);
        assert_eq!(store.get_secret(&first_key).as_deref().map(String::as_str), Some("FirstDav#1"));
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn target_change_never_reuses_old_password_on_new_server() {
        let saved = stored_profile(
            "no_reuse", "Vault#8", "NAS",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        let initial = saved.profile.vault.lock().unwrap().export_encrypted_json().unwrap();
        let new = spawn_recording_dav(&[("/new/vault.json", &initial)]).await;

        let outcome = saved.profiles.save_config(
            &saved.profile.id, "NAS",
            dav_input(&new.url("/new"), "vault.json", "alice", None, false), None,
        ).await.unwrap();
        let view = saved_view(outcome);
        assert!(!view.config.has_webdav_password);
        assert_eq!(view.config.webdav_url, new.url("/new"));
        assert_eq!(saved.saved_password(), None, "old-server password must be dropped");
        let requests = new.requests();
        assert_eq!(requests.len(), 1);
        let old_auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("alice:OldDav#1"));
        let empty_auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("alice:"));
        for request in &requests {
            let auth = request.header("authorization");
            assert_ne!(auth, Some(old_auth.as_str()));
            if let Some(auth) = auth {
                assert_eq!(auth, empty_auth, "only an empty password may accompany the username");
            }
        }
    }

    #[tokio::test]
    async fn filename_change_on_same_account_reuses_saved_password() {
        let server = spawn_recording_dav(&[]).await;
        let saved = stored_profile(
            "same_file", "Vault#8", "NAS",
            dav_input(&server.url("/dav"), "a.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        let initial = saved.profile.vault.lock().unwrap().export_encrypted_json().unwrap();
        server.set_file("/dav/a.json", &initial);
        server.set_file("/dav/b.json", &initial);
        saved.profile.sync.lock().unwrap().record_sync_result(123, "已同步".into());

        let outcome = saved.profiles.save_config(
            &saved.profile.id, "NAS",
            dav_input(&server.url("/dav"), "b.json", "alice", None, false), None,
        ).await.unwrap();
        let view = saved_view(outcome);
        assert_eq!(view.config.webdav_file_name, "b.json");
        assert!(view.config.has_webdav_password);
        assert_eq!(view.config.last_sync_at, None);
        assert_eq!(saved.saved_password().as_deref(), Some("OldDav#1"));
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/dav/b.json");
        let auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("alice:OldDav#1"));
        assert_eq!(requests[0].header("authorization"), Some(auth.as_str()));
    }

    #[tokio::test]
    async fn same_target_edit_saves_offline_and_while_locked() {
        let saved = stored_profile(
            "same_target", "Vault#8", "Old",
            dav_input("http://127.0.0.1:1/dav", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.sync.lock().unwrap().record_sync_result(1_700_000_000_000, "已同步".into());
        saved.profile.vault.lock().unwrap().lock();
        assert!(!saved.profile.vault.lock().unwrap().status().unlocked);

        // Rename and change the WebDAV password at the same target: no network, no unlock.
        let outcome = saved.profiles.save_config(
            &saved.profile.id, "New Name",
            dav_input("http://127.0.0.1:1/dav/", "vault.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        let view = saved_view(outcome);
        assert_eq!(view.name, "New Name");
        assert_eq!(view.config.webdav_url, "http://127.0.0.1:1/dav");
        assert!(view.config.has_webdav_password);
        assert_eq!(view.config.last_sync_at, Some(1_700_000_000_000));
        assert_eq!(view.config.last_sync_status, "已同步");
        assert_eq!(saved.saved_password().as_deref(), Some("NewDav#2"));

        // Changing only the TLS option also stays local and works while locked.
        let outcome = saved.profiles.save_config(
            &saved.profile.id, "New Name",
            dav_input("http://127.0.0.1:1/dav", "vault.json", "alice", Some("TlsDav#3"), true), None,
        ).await.unwrap();
        let view = saved_view(outcome);
        assert!(view.config.webdav_allow_invalid_certs);
        assert!(view.config.has_webdav_password);
        assert_eq!(saved.saved_password().as_deref(), Some("TlsDav#3"));
        assert!(!saved.profile.vault.lock().unwrap().status().unlocked);
    }

    #[tokio::test]
    async fn confirmed_upload_reports_local_save_failure_and_keeps_old_settings() {
        let saved = stored_profile(
            "upload_fail", "Vault#8", "Old Name",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.sync.lock().unwrap().record_sync_result(555, "舊位置已同步".into());
        let before = saved.config();
        let new = spawn_recording_dav(&[]).await;
        let input = || dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false);
        let first = saved.profiles.save_config(&saved.profile.id, "New Name", input(), None).await.unwrap();
        assert!(matches!(first, SaveConfigOutcome::MissingRemote));

        // Make the local sync config unwritable after it was loaded.
        let config_path = saved.dir.join("webdav-vaults").join(&saved.profile.id).join(SYNC_CONFIG_FILE_NAME);
        fs::remove_file(&config_path).unwrap();
        fs::create_dir(&config_path).unwrap();
        fs::write(config_path.join("blocker"), "x").unwrap();

        let error = saved.profiles.save_config(&saved.profile.id, "New Name", input(), Some("upload")).await.unwrap_err();
        assert!(error.contains("上傳") && error.contains("本機設定儲存失敗"), "{error}");
        assert!(new.file("/new/vault.json").is_some(), "upload happened before the local write failed");
        assert_eq!(saved.profile.name().unwrap(), "Old Name");
        let after = saved.config();
        assert_eq!(after.webdav_url, before.webdav_url);
        assert_eq!(after.last_sync_at, before.last_sync_at);
        assert_eq!(after.last_sync_status, before.last_sync_status);
        assert_eq!(saved.saved_password().as_deref(), Some("OldDav#1"));
        assert_eq!(saved.profile.vault.lock().unwrap().public_data().unwrap().hosts.len(), 1);
    }

    fn vault_envelope(tag: &str, master: &str, host_id: Option<&str>) -> String {
        let dir = mk_temp_dir(tag);
        let json = {
            let mut vault = VaultManager::with_exact_path(dir.join("remote.vault.json"));
            vault.create(master).unwrap();
            if let Some(id) = host_id {
                vault.save_host(mk_host(id, &format!("Host {id}"), "10.0.0.8")).unwrap();
            }
            vault.export_encrypted_json().unwrap()
        };
        let _ = fs::remove_dir_all(&dir);
        json
    }

    #[tokio::test]
    async fn same_password_different_vault_requires_merge_confirmation() {
        let saved = stored_profile(
            "same_pw_diff", "Shared#8", "Mine",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.sync.lock().unwrap().record_sync_result(1_700_000_000_321, "舊位置已同步".into());
        let before = saved.config();
        let other_json = vault_envelope("same_pw_other", "Shared#8", Some("h2"));
        let new = spawn_recording_dav(&[("/new/vault.json", &other_json)]).await;
        let input = || dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false);

        let outcome = saved.profiles.save_config(&saved.profile.id, "Renamed", input(), None).await.unwrap();
        assert_eq!(serde_json::to_value(&outcome).unwrap()["status"], "different_vault");
        assert!(matches!(outcome, SaveConfigOutcome::DifferentVault));

        // An upload confirmation is not merge consent for a different vault.
        let upload_only = saved.profiles.save_config(&saved.profile.id, "Renamed", input(), Some("upload")).await.unwrap();
        assert!(matches!(upload_only, SaveConfigOutcome::DifferentVault));
        assert_eq!(new.methods(), vec!["GET", "GET"]);
        assert_eq!(new.file("/new/vault.json").as_deref(), Some(other_json.as_str()));
        let after = saved.config();
        assert_eq!(after.webdav_url, before.webdav_url);
        assert_eq!(after.webdav_file_name, before.webdav_file_name);
        assert_eq!(after.last_sync_at, before.last_sync_at);
        assert_eq!(after.last_sync_status, before.last_sync_status);
        assert_eq!(saved.profile.name().unwrap(), "Mine");
        assert_eq!(saved.saved_password().as_deref(), Some("OldDav#1"));
        let hosts = saved.profile.vault.lock().unwrap().public_data().unwrap().hosts;
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].id, "h1");

        let unknown = saved.profiles.save_config(&saved.profile.id, "Renamed", input(), Some("everything")).await.unwrap_err();
        assert!(unknown.contains("確認種類"), "{unknown}");
        assert_eq!(new.methods(), vec!["GET", "GET"]);

        let confirmed = saved.profiles.save_config(&saved.profile.id, "Renamed", input(), Some("merge")).await.unwrap();
        let view = saved_view(confirmed);
        assert_eq!(view.name, "Renamed");
        assert_eq!(view.config.webdav_url, new.url("/new"));
        assert_eq!(view.config.last_sync_at, None);
        assert!(view.config.has_webdav_password);
        assert_eq!(saved.saved_password().as_deref(), Some("NewDav#2"));
        assert_eq!(new.methods(), vec!["GET", "GET", "GET"]);
        assert_eq!(new.file("/new/vault.json").as_deref(), Some(other_json.as_str()), "moving does not upload or merge yet");
        let hosts = saved.profile.vault.lock().unwrap().public_data().unwrap().hosts;
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].id, "h1");
    }

    #[tokio::test]
    async fn merge_confirmation_does_not_authorize_upload_and_each_call_rechecks() {
        let saved = stored_profile(
            "confirm_kinds", "Shared#8", "Mine",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        let before = saved.config();
        let new = spawn_recording_dav(&[]).await;
        let input = || dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false);

        let wrong = saved.profiles.save_config(&saved.profile.id, "Renamed", input(), Some("merge")).await.unwrap();
        assert!(matches!(wrong, SaveConfigOutcome::MissingRemote));
        assert_eq!(new.methods(), vec!["GET"]);
        assert_eq!(new.file("/new/vault.json"), None);
        assert_eq!(saved.config().webdav_url, before.webdav_url);
        assert_eq!(saved.profile.name().unwrap(), "Mine");
        assert_eq!(saved.saved_password().as_deref(), Some("OldDav#1"));

        let uploaded = saved.profiles.save_config(&saved.profile.id, "Renamed", input(), Some("upload")).await.unwrap();
        assert_eq!(saved_view(uploaded).config.webdav_url, new.url("/new"));
        assert!(new.file("/new/vault.json").is_some());
    }

    #[tokio::test]
    async fn shared_id_only_in_tombstone_counts_as_same_vault() {
        let saved = stored_profile(
            "tombstone_shared", "Shared#8", "Mine",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        saved.profile.vault.lock().unwrap().delete_host("h1").unwrap();
        assert_eq!(saved.profile.vault.lock().unwrap().public_data().unwrap().hosts.len(), 0);
        let remote_json = vault_envelope("tombstone_remote", "Shared#8", Some("h1"));
        let new = spawn_recording_dav(&[("/new/vault.json", &remote_json)]).await;

        let outcome = saved.profiles.save_config(
            &saved.profile.id, "Mine",
            dav_input(&new.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        let view = saved_view(outcome);
        assert_eq!(view.config.webdav_url, new.url("/new"));
        assert_eq!(new.methods(), vec!["GET"]);
        assert_eq!(saved.saved_password().as_deref(), Some("NewDav#2"));
    }

    #[tokio::test]
    async fn empty_side_is_safe_to_move_without_confirmation() {
        let local_empty = stored_profile(
            "empty_local", "Shared#8", "Mine",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), None,
        );
        let remote_full = vault_envelope("empty_local_remote", "Shared#8", Some("h2"));
        let server = spawn_recording_dav(&[("/new/vault.json", &remote_full)]).await;
        let outcome = local_empty.profiles.save_config(
            &local_empty.profile.id, "Mine",
            dav_input(&server.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        assert_eq!(saved_view(outcome).config.webdav_url, server.url("/new"));
        assert_eq!(server.methods(), vec!["GET"]);

        let local_full = stored_profile(
            "remote_empty", "Shared#8", "Mine",
            dav_input("http://127.0.0.1:9/old", "vault.json", "alice", Some("OldDav#1"), false), Some("h1"),
        );
        let remote_empty = vault_envelope("remote_empty_other", "Shared#8", None);
        let server = spawn_recording_dav(&[("/new/vault.json", &remote_empty)]).await;
        let outcome = local_full.profiles.save_config(
            &local_full.profile.id, "Mine",
            dav_input(&server.url("/new"), "vault.json", "alice", Some("NewDav#2"), false), None,
        ).await.unwrap();
        assert_eq!(saved_view(outcome).config.webdav_url, server.url("/new"));
        assert_eq!(server.methods(), vec!["GET"]);
    }

}
