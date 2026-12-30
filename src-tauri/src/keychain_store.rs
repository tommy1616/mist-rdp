use crate::vault::write_atomic_text;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

pub const KEYCHAIN_SERVICE: &str = "pw.shxj.mistrdp";
pub const BUNDLE_ACCOUNT: &str = "mistrdp-secrets-v1";
const BUNDLE_VERSION: u32 = 1;
const INDEX_FILE_NAME: &str = "keychain-index.json";

#[derive(Debug, PartialEq, Eq)]
pub enum BackendRead {
    Found(Zeroizing<String>),
    NotFound,
    DeniedOrError(String),
}

pub trait KeychainBackend: Send + Sync {
    fn read(&self, service: &str, account: &str) -> BackendRead;
    fn write(&self, service: &str, account: &str, value: &str) -> Result<()>;
    fn delete(&self, service: &str, account: &str) -> Result<()>;
}

struct OsKeychainBackend;

impl KeychainBackend for OsKeychainBackend {
    fn read(&self, service: &str, account: &str) -> BackendRead {
        let entry = match keyring::Entry::new(service, account) {
            Ok(entry) => entry,
            Err(err) => return BackendRead::DeniedOrError(err.to_string()),
        };
        match entry.get_password() {
            Ok(secret) => BackendRead::Found(Zeroizing::new(secret)),
            Err(keyring::Error::NoEntry) => BackendRead::NotFound,
            Err(err) => BackendRead::DeniedOrError(err.to_string()),
        }
    }

    fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| anyhow!("鑰匙圈初始化失敗：{e}"))?;
        entry
            .set_password(value)
            .map_err(|e| anyhow!("寫入系統鑰匙圈失敗：{e}"))?;
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| anyhow!("鑰匙圈初始化失敗：{e}"))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(anyhow!("移除系統鑰匙圈項目失敗：{e}")),
        }
    }
}

#[derive(Deserialize)]
struct BundleWireRead {
    #[serde(default = "default_bundle_version")]
    v: u32,
    #[serde(default)]
    entries: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct BundleWireWrite<'a> {
    v: u32,
    entries: BTreeMap<&'a str, &'a str>,
}

fn default_bundle_version() -> u32 {
    BUNDLE_VERSION
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KeychainIndexFile {
    #[serde(default)]
    keys: BTreeSet<String>,
}

enum StoreState {
    Unloaded,
    Loaded {
        entries: BTreeMap<String, Zeroizing<String>>,
        bundle_exists: bool,
        legacy_checked: HashSet<String>,
    },
    Denied,
}

struct StoreInner {
    state: StoreState,
    index_path: Option<PathBuf>,
    /// `None` when the non-secret index file has not been initialized yet (e.g. first launch after upgrade).
    known_keys: Option<BTreeSet<String>>,
}

pub struct KeychainStore {
    backend: Box<dyn KeychainBackend>,
    inner: Mutex<StoreInner>,
}

static GLOBAL_STORE: OnceLock<KeychainStore> = OnceLock::new();

pub fn global() -> &'static KeychainStore {
    GLOBAL_STORE.get_or_init(|| KeychainStore::new(Box::new(OsKeychainBackend), None))
}

pub fn init_index_dir(app_data_dir: &Path) {
    global().set_index_path(app_data_dir.join(INDEX_FILE_NAME));
}

fn read_index_file(path: &Path) -> Option<BTreeSet<String>> {
    let raw = fs::read_to_string(path).ok()?;
    let parsed: KeychainIndexFile = serde_json::from_str(&raw).ok()?;
    Some(parsed.keys)
}

fn write_index_file(path: &Path, keys: &BTreeSet<String>) {
    let file = KeychainIndexFile { keys: keys.clone() };
    if let Ok(text) = serde_json::to_string(&file) {
        let _ = write_atomic_text(path, &text);
    }
}

fn parse_bundle(raw: Zeroizing<String>) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let parsed: BundleWireRead =
        serde_json::from_str(&raw).map_err(|_| anyhow!("鑰匙圈金鑰包格式錯誤"))?;
    if parsed.v != BUNDLE_VERSION {
        return Err(anyhow!("不支援的鑰匙圈金鑰包版本：{}", parsed.v));
    }
    let mut out = BTreeMap::new();
    for (k, v) in parsed.entries {
        if !v.is_empty() {
            out.insert(k, Zeroizing::new(v));
        }
    }
    Ok(out)
}

fn serialize_bundle(entries: &BTreeMap<String, Zeroizing<String>>) -> Result<Zeroizing<String>> {
    let wire = BundleWireWrite {
        v: BUNDLE_VERSION,
        entries: entries
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
    };
    serde_json::to_string(&wire)
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("序列化鑰匙圈金鑰包失敗"))
}

impl KeychainStore {
    pub fn new(backend: Box<dyn KeychainBackend>, index_path: Option<PathBuf>) -> Self {
        let known_keys = index_path.as_deref().and_then(read_index_file);
        Self {
            backend,
            inner: Mutex::new(StoreInner {
                state: StoreState::Unloaded,
                index_path,
                known_keys,
            }),
        }
    }

    pub fn set_index_path(&self, path: PathBuf) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let loaded_from_disk = read_index_file(&path);
        inner.index_path = Some(path);
        if let StoreState::Loaded { ref entries, .. } = inner.state {
            let keys: BTreeSet<String> = entries.keys().cloned().collect();
            if let Some(ref p) = inner.index_path {
                write_index_file(p, &keys);
            }
            inner.known_keys = Some(keys);
        } else {
            inner.known_keys = loaded_from_disk;
        }
    }

    fn sync_index(inner: &mut StoreInner, entries: &BTreeMap<String, Zeroizing<String>>) {
        let keys: BTreeSet<String> = entries.keys().cloned().collect();
        if let Some(ref path) = inner.index_path {
            write_index_file(path, &keys);
        }
        inner.known_keys = Some(keys);
    }

    fn ensure_loaded(&self, inner: &mut StoreInner) -> bool {
        match inner.state {
            StoreState::Loaded { .. } => true,
            StoreState::Denied => false,
            StoreState::Unloaded => match self.backend.read(KEYCHAIN_SERVICE, BUNDLE_ACCOUNT) {
                BackendRead::Found(raw) => match parse_bundle(raw) {
                    Ok(entries) => {
                        Self::sync_index(inner, &entries);
                        inner.state = StoreState::Loaded {
                            entries,
                            bundle_exists: true,
                            legacy_checked: HashSet::new(),
                        };
                        true
                    }
                    Err(_) => {
                        tracing::warn!("系統鑰匙圈金鑰包無法解析，將以空狀態重新初始化");
                        inner.state = StoreState::Loaded {
                            entries: BTreeMap::new(),
                            bundle_exists: false,
                            legacy_checked: HashSet::new(),
                        };
                        true
                    }
                },
                BackendRead::NotFound => {
                    inner.state = StoreState::Loaded {
                        entries: BTreeMap::new(),
                        bundle_exists: false,
                        legacy_checked: HashSet::new(),
                    };
                    true
                }
                BackendRead::DeniedOrError(_) => {
                    tracing::warn!("無法讀取系統鑰匙圈（本輪啟動不再重複詢問）");
                    inner.state = StoreState::Denied;
                    false
                }
            },
        }
    }

    fn persist_bundle(&self, entries: &BTreeMap<String, Zeroizing<String>>) -> Result<bool> {
        if entries.is_empty() {
            self.backend.delete(KEYCHAIN_SERVICE, BUNDLE_ACCOUNT)?;
            Ok(false)
        } else {
            let serialized = serialize_bundle(entries)?;
            self.backend
                .write(KEYCHAIN_SERVICE, BUNDLE_ACCOUNT, &serialized)?;
            Ok(true)
        }
    }

    /// Clear a previous `Denied` state when the user explicitly initiates an interactive unlock.
    pub fn reset_denied(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(inner.state, StoreState::Denied) {
            inner.state = StoreState::Unloaded;
        }
    }

    /// Non-blocking check that never calls the OS keychain.
    /// Returns `Some(true/false)` if the keychain bundle is already loaded in memory,
    /// or `None` if it has not been loaded yet.
    pub fn peek_cached_presence(&self, key: &str) -> Option<bool> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &inner.state {
            StoreState::Loaded { entries, .. } => {
                Some(entries.get(key).is_some_and(|v| !v.is_empty()))
            }
            StoreState::Unloaded | StoreState::Denied => None,
        }
    }

    /// Non-blocking check using only in-memory cache or the non-secret index file.
    /// Returns `true` if any of `keys` is known to be saved, OR if the index file has not
    /// yet been initialized (first launch after upgrade) so lazy migration can run once.
    pub fn might_have_any(&self, keys: &[String]) -> bool {
        if keys.is_empty() {
            return false;
        }
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let StoreState::Loaded {
            ref entries,
            bundle_exists,
            ..
        } = inner.state
        {
            if keys
                .iter()
                .any(|k| entries.get(k).is_some_and(|v| !v.is_empty()))
            {
                return true;
            }
            if bundle_exists {
                return false;
            }
        }
        match &inner.known_keys {
            Some(known) => keys.iter().any(|k| known.contains(k)),
            // Index not yet written (fresh upgrade from legacy per-item keychain):
            // allow one lazy check for existing vaults.
            None => true,
        }
    }

    /// Non-blocking check for UI display (`BiometricStatus.has_saved_secrets`).
    /// Never reads the OS keychain.
    pub fn has_saved_any(&self, keys: &[String]) -> bool {
        self.might_have_any(keys)
    }

    /// Read a secret from the unified bundle (at most one OS keychain read per process).
    /// If the unified bundle does not exist yet, attempts a one-time lazy migration of
    /// the legacy per-account entry `key`, writes the unified bundle, and deletes the legacy entry.
    pub fn get_secret(&self, key: &str) -> Option<Zeroizing<String>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !self.ensure_loaded(&mut inner) {
            return None;
        }

        let need_legacy = match &inner.state {
            StoreState::Loaded {
                entries,
                bundle_exists,
                legacy_checked,
            } => {
                if let Some(val) = entries.get(key).filter(|v| !v.is_empty()) {
                    return Some(val.clone());
                }
                !*bundle_exists && !legacy_checked.contains(key)
            }
            _ => return None,
        };

        if !need_legacy {
            return None;
        }

        match self.backend.read(KEYCHAIN_SERVICE, key) {
            BackendRead::Found(val) if !val.is_empty() => {
                if let StoreState::Loaded {
                    ref mut entries,
                    ref mut bundle_exists,
                    ref mut legacy_checked,
                } = inner.state
                {
                    legacy_checked.insert(key.to_owned());
                    entries.insert(key.to_owned(), val.clone());
                    if let Ok(exists) = self.persist_bundle(entries) {
                        *bundle_exists = exists;
                        let _ = self.backend.delete(KEYCHAIN_SERVICE, key);
                    }
                    let snapshot = entries.clone();
                    Self::sync_index(&mut inner, &snapshot);
                }
                Some(val)
            }
            BackendRead::Found(_) | BackendRead::NotFound => {
                if let StoreState::Loaded {
                    ref mut legacy_checked,
                    ..
                } = inner.state
                {
                    legacy_checked.insert(key.to_owned());
                }
                None
            }
            BackendRead::DeniedOrError(_) => {
                tracing::warn!("讀取舊版系統鑰匙圈項目遭拒或失敗（本輪不再重試）");
                inner.state = StoreState::Denied;
                None
            }
        }
    }

    /// Fetch secrets for all existing vaults in a single serialized call.
    /// - If the unified bundle exists: reads OS keychain once, returns all matching secrets from cache.
    /// - If the unified bundle does not exist yet: performs a one-time lazy migration across `keys`
    ///   (existing vault files only), writes the unified bundle once, removes migrated legacy entries,
    ///   and updates the non-secret index so subsequent launches never probe legacy entries again.
    pub fn load_secrets_for_auto_unlock(
        &self,
        keys: &[String],
    ) -> BTreeMap<String, Zeroizing<String>> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = BTreeMap::new();
        if keys.is_empty() {
            return out;
        }
        if !self.ensure_loaded(&mut inner) {
            return out;
        }

        let bundle_exists = match &inner.state {
            StoreState::Loaded {
                entries,
                bundle_exists,
                ..
            } => {
                for key in keys {
                    if let Some(val) = entries.get(key).filter(|v| !v.is_empty()) {
                        out.insert(key.clone(), val.clone());
                    }
                }
                *bundle_exists
            }
            _ => return out,
        };

        if bundle_exists {
            return out;
        }

        // Unified bundle does not exist yet: lazily migrate legacy entries for existing vaults.
        let mut migrated_keys: Vec<String> = Vec::new();
        let mut denied = false;

        for key in keys {
            let already_checked = match &inner.state {
                StoreState::Loaded { legacy_checked, .. } => legacy_checked.contains(key),
                _ => true,
            };
            if already_checked {
                continue;
            }
            match self.backend.read(KEYCHAIN_SERVICE, key) {
                BackendRead::Found(val) if !val.is_empty() => {
                    if let StoreState::Loaded {
                        ref mut entries,
                        ref mut legacy_checked,
                        ..
                    } = inner.state
                    {
                        legacy_checked.insert(key.clone());
                        entries.insert(key.clone(), val.clone());
                    }
                    out.insert(key.clone(), val);
                    migrated_keys.push(key.clone());
                }
                BackendRead::Found(_) | BackendRead::NotFound => {
                    if let StoreState::Loaded {
                        ref mut legacy_checked,
                        ..
                    } = inner.state
                    {
                        legacy_checked.insert(key.clone());
                    }
                }
                BackendRead::DeniedOrError(_) => {
                    tracing::warn!("讀取舊版系統鑰匙圈項目遭拒或失敗（本輪不再重試）");
                    inner.state = StoreState::Denied;
                    denied = true;
                    break;
                }
            }
        }

        if denied {
            return out;
        }

        if let StoreState::Loaded {
            ref entries,
            ref mut bundle_exists,
            ..
        } = inner.state
        {
            if !migrated_keys.is_empty() {
                if let Ok(exists) = self.persist_bundle(entries) {
                    *bundle_exists = exists;
                    for legacy_key in &migrated_keys {
                        let _ = self.backend.delete(KEYCHAIN_SERVICE, legacy_key);
                    }
                }
            }
            let snapshot = entries.clone();
            Self::sync_index(&mut inner, &snapshot);
        }

        out
    }

    /// Save a secret into the unified bundle and remove any legacy standalone entry for `key`.
    pub fn set_secret(&self, key: &str, value: &str) -> Result<()> {
        if value.is_empty() {
            return self.delete_secret(key);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(inner.state, StoreState::Denied) {
            // Explicit user write: retry loading once so we don't clobber other keys.
            inner.state = StoreState::Unloaded;
        }
        if !self.ensure_loaded(&mut inner) {
            return Err(anyhow!("無法存取系統鑰匙圈，請確認已允許 MistRDP 存取鑰匙圈"));
        }

        let (next_bundle_exists, snapshot) = {
            let StoreState::Loaded {
                ref mut entries,
                ref mut bundle_exists,
                ref mut legacy_checked,
            } = inner.state
            else {
                return Err(anyhow!("無法存取系統鑰匙圈"));
            };

            let previous = entries.insert(key.to_owned(), Zeroizing::new(value.to_owned()));
            match self.persist_bundle(entries) {
                Ok(exists) => {
                    *bundle_exists = exists;
                    legacy_checked.insert(key.to_owned());
                    let _ = self.backend.delete(KEYCHAIN_SERVICE, key);
                    (exists, entries.clone())
                }
                Err(err) => {
                    match previous {
                        Some(old) => {
                            entries.insert(key.to_owned(), old);
                        }
                        None => {
                            entries.remove(key);
                        }
                    }
                    return Err(err);
                }
            }
        };
        let _ = next_bundle_exists;
        Self::sync_index(&mut inner, &snapshot);
        Ok(())
    }

    /// Delete a secret from the unified bundle and remove any legacy standalone entry for `key`.
    pub fn delete_secret(&self, key: &str) -> Result<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(inner.state, StoreState::Denied) {
            inner.state = StoreState::Unloaded;
        }
        if !self.ensure_loaded(&mut inner) {
            // Still try removing any legacy entry if bundle couldn't be read.
            let _ = self.backend.delete(KEYCHAIN_SERVICE, key);
            return Err(anyhow!("無法存取系統鑰匙圈"));
        }

        let snapshot = {
            let StoreState::Loaded {
                ref mut entries,
                ref mut bundle_exists,
                ref mut legacy_checked,
            } = inner.state
            else {
                return Err(anyhow!("無法存取系統鑰匙圈"));
            };

            legacy_checked.insert(key.to_owned());
            let removed = entries.remove(key);
            if removed.is_some() || *bundle_exists {
                match self.persist_bundle(entries) {
                    Ok(exists) => {
                        *bundle_exists = exists;
                    }
                    Err(err) => {
                        if let Some(old) = removed {
                            entries.insert(key.to_owned(), old);
                        }
                        return Err(err);
                    }
                }
            }
            let _ = self.backend.delete(KEYCHAIN_SERVICE, key);
            entries.clone()
        };
        Self::sync_index(&mut inner, &snapshot);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    #[derive(Default)]
    struct MockKeychain {
        items: Mutex<BTreeMap<(String, String), String>>,
        read_count: AtomicUsize,
        write_count: AtomicUsize,
        delete_count: AtomicUsize,
        deny_reads: AtomicBool,
    }

    impl MockKeychain {
        fn insert(&self, account: &str, value: &str) {
            self.items
                .lock()
                .unwrap()
                .insert((KEYCHAIN_SERVICE.to_owned(), account.to_owned()), value.to_owned());
        }

        fn contains(&self, account: &str) -> bool {
            self.items
                .lock()
                .unwrap()
                .contains_key(&(KEYCHAIN_SERVICE.to_owned(), account.to_owned()))
        }

        fn raw(&self, account: &str) -> Option<String> {
            self.items
                .lock()
                .unwrap()
                .get(&(KEYCHAIN_SERVICE.to_owned(), account.to_owned()))
                .cloned()
        }

        fn reads(&self) -> usize {
            self.read_count.load(Ordering::SeqCst)
        }
    }

    struct SharedMock(Arc<MockKeychain>);

    impl KeychainBackend for SharedMock {
        fn read(&self, service: &str, account: &str) -> BackendRead {
            self.0.read_count.fetch_add(1, Ordering::SeqCst);
            if self.0.deny_reads.load(Ordering::SeqCst) {
                return BackendRead::DeniedOrError("user denied".into());
            }
            match self
                .0
                .items
                .lock()
                .unwrap()
                .get(&(service.to_owned(), account.to_owned()))
            {
                Some(v) => BackendRead::Found(Zeroizing::new(v.clone())),
                None => BackendRead::NotFound,
            }
        }

        fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
            self.0.write_count.fetch_add(1, Ordering::SeqCst);
            self.0
                .items
                .lock()
                .unwrap()
                .insert((service.to_owned(), account.to_owned()), value.to_owned());
            Ok(())
        }

        fn delete(&self, service: &str, account: &str) -> Result<()> {
            self.0.delete_count.fetch_add(1, Ordering::SeqCst);
            self.0
                .items
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    fn temp_index_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mistrdp_kc_idx_{}_{}.json",
            tag,
            uuid::Uuid::new_v4().simple()
        ))
    }

    #[test]
    fn single_bundle_pack_read_write_delete_and_cache_hit() {
        let mock = Arc::new(MockKeychain::default());
        let idx = temp_index_path("bundle");
        let store = KeychainStore::new(Box::new(SharedMock(mock.clone())), Some(idx.clone()));

        store.set_secret("vault-master-password", "Local#123").unwrap();
        store.set_secret("vault-master-password:p1", "Remote#456").unwrap();
        store.set_secret("sync-webdav-password:p1", "Dav#789").unwrap();

        // Only the unified bundle exists in the OS keychain.
        assert!(mock.contains(BUNDLE_ACCOUNT));
        assert!(!mock.contains("vault-master-password"));
        assert!(!mock.contains("vault-master-password:p1"));
        assert!(!mock.contains("sync-webdav-password:p1"));

        let raw = mock.raw(BUNDLE_ACCOUNT).unwrap();
        assert!(raw.contains("\"v\":1"));

        // Non-secret index contains only key names, never passwords.
        let idx_text = fs::read_to_string(&idx).unwrap();
        assert!(idx_text.contains("vault-master-password"));
        assert!(!idx_text.contains("Local#123"));
        assert!(!idx_text.contains("Remote#456"));
        assert!(!idx_text.contains("Dav#789"));

        // Simulate fresh process restart: reading 3 secrets must hit OS keychain ONLY ONCE.
        let store2 = KeychainStore::new(Box::new(SharedMock(mock.clone())), Some(idx.clone()));
        let before = mock.reads();
        let all = store2.load_secrets_for_auto_unlock(&[
            "vault-master-password".into(),
            "vault-master-password:p1".into(),
        ]);
        assert_eq!(all.get("vault-master-password").map(|s| s.as_str()), Some("Local#123"));
        assert_eq!(all.get("vault-master-password:p1").map(|s| s.as_str()), Some("Remote#456"));
        assert_eq!(
            store2.get_secret("sync-webdav-password:p1").as_deref().map(String::as_str),
            Some("Dav#789")
        );
        assert_eq!(mock.reads() - before, 1, "must read OS keychain only once");

        // Deleting all entries removes the bundle cleanly.
        store2.delete_secret("vault-master-password").unwrap();
        store2.delete_secret("vault-master-password:p1").unwrap();
        store2.delete_secret("sync-webdav-password:p1").unwrap();
        assert!(!mock.contains(BUNDLE_ACCOUNT));
        assert!(!store2.has_saved_any(&["vault-master-password".into()]));

        let _ = fs::remove_file(idx);
    }

    #[test]
    fn denied_read_caches_and_does_not_reprompt_within_launch() {
        let mock = Arc::new(MockKeychain::default());
        mock.insert(BUNDLE_ACCOUNT, r#"{"v":1,"entries":{"vault-master-password":"Secret"}}"#);
        mock.deny_reads.store(true, Ordering::SeqCst);

        let store = KeychainStore::new(Box::new(SharedMock(mock.clone())), None);
        assert_eq!(store.get_secret("vault-master-password"), None);
        assert_eq!(mock.reads(), 1);

        // Subsequent reads in the same session must NOT hit the backend again.
        assert_eq!(store.get_secret("vault-master-password"), None);
        assert_eq!(store.get_secret("vault-master-password:p2"), None);
        assert!(store
            .load_secrets_for_auto_unlock(&[
                "vault-master-password".into(),
                "vault-master-password:p2".into()
            ])
            .is_empty());
        assert_eq!(mock.reads(), 1);

        // Explicit interactive retry resets Denied and succeeds once permitted.
        mock.deny_reads.store(false, Ordering::SeqCst);
        store.reset_denied();
        assert_eq!(
            store.get_secret("vault-master-password").as_deref().map(String::as_str),
            Some("Secret")
        );
        assert_eq!(mock.reads(), 2);
    }

    #[test]
    fn legacy_multi_item_migrates_once_into_single_bundle() {
        let mock = Arc::new(MockKeychain::default());
        mock.insert("vault-master-password", "LegacyLocal#1");
        mock.insert("vault-master-password:dav-1", "LegacyRemote#2");

        let idx = temp_index_path("migrate");
        let store = KeychainStore::new(Box::new(SharedMock(mock.clone())), Some(idx.clone()));

        // Fresh upgrade has no index file yet, so might_have_any allows one lazy check.
        assert!(store.might_have_any(&["vault-master-password".into()]));

        let unlocked = store.load_secrets_for_auto_unlock(&[
            "vault-master-password".into(),
            "vault-master-password:dav-1".into(),
        ]);
        assert_eq!(
            unlocked.get("vault-master-password").map(|s| s.as_str()),
            Some("LegacyLocal#1")
        );
        assert_eq!(
            unlocked.get("vault-master-password:dav-1").map(|s| s.as_str()),
            Some("LegacyRemote#2")
        );

        // Legacy standalone items are removed and consolidated into the single bundle.
        assert!(mock.contains(BUNDLE_ACCOUNT));
        assert!(!mock.contains("vault-master-password"));
        assert!(!mock.contains("vault-master-password:dav-1"));

        // Next process launch reads ONLY the unified bundle (1 read total).
        let store_next = KeychainStore::new(Box::new(SharedMock(mock.clone())), Some(idx.clone()));
        let before = mock.reads();
        let next_unlocked = store_next.load_secrets_for_auto_unlock(&[
            "vault-master-password".into(),
            "vault-master-password:dav-1".into(),
            "vault-master-password:nonexistent".into(),
        ]);
        assert_eq!(next_unlocked.len(), 2);
        assert_eq!(mock.reads() - before, 1);

        let _ = fs::remove_file(idx);
    }

    #[test]
    fn empty_index_skips_os_keychain_reads_completely() {
        let mock = Arc::new(MockKeychain::default());
        let idx = temp_index_path("empty");
        let store = KeychainStore::new(Box::new(SharedMock(mock.clone())), Some(idx.clone()));

        // First launch discovers nothing and records an empty index.
        let res = store.load_secrets_for_auto_unlock(&["vault-master-password".into()]);
        assert!(res.is_empty());

        // Subsequent launch sees empty index and knows no secrets exist without reading OS keychain.
        let store2 = KeychainStore::new(Box::new(SharedMock(mock.clone())), Some(idx.clone()));
        let before = mock.reads();
        assert!(!store2.might_have_any(&["vault-master-password".into()]));
        assert_eq!(mock.reads(), before);

        let _ = fs::remove_file(idx);
    }
}
