use crate::AppState;
use crate::vault::VaultPublicData;
use mist_stream::relay_settings::{
    LEGACY_HOST_SOURCE, RelayChange, RelayNode, RelaySettings, canonical_address, probe_addresses,
    rank_nodes,
};
use std::collections::HashMap;
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Default)]
pub(crate) struct Relays {
    measurements: Mutex<HashMap<String, u32>>,
    refresh: tokio::sync::Mutex<()>,
}

fn configured_addresses() -> Result<Vec<String>, String> {
    let settings = RelaySettings::load().map_err(|err| format!("{err:#}"))?;
    let legacy = legacy_host_relay();
    Ok(settings.host_addresses(&legacy))
}

fn legacy_host_relay() -> String {
    #[cfg(windows)]
    return mist_stream::host_config::load_public_host_config()
        .map(|config| config.relay)
        .unwrap_or_default();
    #[cfg(not(windows))]
    String::new()
}

impl Relays {
    pub fn list(&self) -> Result<Vec<RelayNode>, String> {
        let addresses = configured_addresses()?;
        let measurements = self.measurements.lock().map_err(|err| err.to_string())?;
        let mut nodes: Vec<_> = addresses
            .into_iter()
            .map(|address| RelayNode { rtt_ms: measurements.get(&address).copied(), address })
            .collect();
        rank_nodes(&mut nodes);
        Ok(nodes)
    }

    async fn refresh(&self) -> Result<Vec<RelayNode>, String> {
        let Ok(_guard) = self.refresh.try_lock() else {
            return self.list();
        };
        let measured = probe_addresses(configured_addresses()?).await;
        *self.measurements.lock().map_err(|err| err.to_string())? = measured
            .into_iter()
            .filter_map(|node| node.rtt_ms.map(|rtt| (node.address, rtt)))
            .collect();
        self.list()
    }
}

fn announce(app: &AppHandle, nodes: &[RelayNode]) {
    let _ = app.emit("mist-relays-updated", nodes);
}

pub fn initialize(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let legacy = legacy_host_relay();
        if !legacy.is_empty() {
            migrate(&app, LEGACY_HOST_SOURCE.into(), vec![legacy]).await;
        }
        match app.state::<AppState>().relays.refresh().await {
            Ok(nodes) => announce(&app, &nodes),
            Err(err) => tracing::warn!(%err, "Unable to refresh MistStream relays"),
        }
    });
}

pub fn migrate_vault(app: &AppHandle, vault_id: Option<&str>, data: &VaultPublicData) {
    let mut addresses = vec![data.settings.default_mist_relay.clone()];
    addresses.extend(data.hosts.iter().map(|host| host.mist_relay.clone()));
    addresses.retain(|address| !address.trim().is_empty());
    if addresses.is_empty() {
        return;
    }
    let source = format!("vault:{}", vault_id.unwrap_or("local"));
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        migrate(&app, source, addresses).await;
    });
}

async fn migrate(app: &AppHandle, source: String, addresses: Vec<String>) {
    let result = tokio::task::spawn_blocking(move || {
        let settings = RelaySettings::load().map_err(|err| format!("{err:#}"))?;
        if settings.has_migrated(&source) {
            return Ok(());
        }
        apply_update(vec![RelayChange::Migrate { source, addresses }])
    }).await;
    match result {
        Ok(Ok(())) => {
            if let Ok(nodes) = app.state::<AppState>().relays.list() {
                announce(app, &nodes);
            }
        }
        Ok(Err(err)) => tracing::warn!(%err, "Unable to migrate MistStream relays"),
        Err(err) => tracing::warn!(%err, "MistStream relay migration task failed"),
    }
}

fn apply_update(changes: Vec<RelayChange>) -> Result<(), String> {
    static UPDATE: Mutex<()> = Mutex::new(());
    let _guard = UPDATE.lock().map_err(|err| err.to_string())?;
    let settings = RelaySettings::load().map_err(|err| format!("{err:#}"))?;
    let changes: Vec<_> = changes.into_iter().filter(|change| {
        !matches!(change, RelayChange::Migrate { source, .. } if settings.has_migrated(source))
    }).collect();
    if changes.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } == 0 {
        use std::io::Write;
        let path = crate::mist_bridge::private_pending_config_path()?;
        let payload = serde_json::to_vec(&changes).map_err(|err| err.to_string())?;
        let result = (|| {
            std::fs::OpenOptions::new().write(true).create_new(true).open(&path)
                .and_then(|mut file| file.write_all(&payload)).map_err(|err| err.to_string())?;
            let path = path.to_str().ok_or("中繼設定檔路徑無效")?;
            crate::mist_bridge::run_elevated_self(&format!("--mist-relay-update \"{path}\""))
        })();
        let _ = std::fs::remove_file(path);
        return result;
    }
    RelaySettings::update(&changes).map(|_| ()).map_err(|err| format!("{err:#}"))
}

#[cfg(windows)]
pub fn apply_pending_update(path: &std::path::Path) -> Result<(), String> {
    use std::io::Read;
    const MAX_UPDATE_BYTES: u64 = 1024 * 1024;
    let meta = std::fs::symlink_metadata(path).map_err(|err| err.to_string())?;
    if !meta.file_type().is_file() || meta.len() > MAX_UPDATE_BYTES {
        return Err("中繼設定檔格式無效".into());
    }
    let mut payload = Vec::new();
    std::fs::File::open(path).and_then(|file| file.take(MAX_UPDATE_BYTES + 1).read_to_end(&mut payload))
        .map_err(|err| err.to_string())?;
    if payload.len() as u64 > MAX_UPDATE_BYTES {
        return Err("中繼設定檔超過大小上限".into());
    }
    let changes: Vec<RelayChange> = serde_json::from_slice(&payload)
        .map_err(|err| err.to_string())?;
    RelaySettings::update(&changes).map(|_| ()).map_err(|err| format!("{err:#}"))
}

#[tauri::command]
pub fn mist_relay_list(state: State<'_, AppState>) -> Result<Vec<RelayNode>, String> {
    state.relays.list()
}

#[tauri::command]
pub async fn mist_relay_refresh(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<RelayNode>, String> {
    let nodes = state.relays.refresh().await?;
    announce(&app, &nodes);
    Ok(nodes)
}

async fn change(app: AppHandle, make_change: impl FnOnce() -> RelayChange + Send + 'static) -> Result<Vec<RelayNode>, String> {
    tokio::task::spawn_blocking(move || {
        let legacy = legacy_host_relay();
        let mut changes = Vec::new();
        if !legacy.is_empty() {
            changes.push(RelayChange::Migrate { source: LEGACY_HOST_SOURCE.into(), addresses: vec![legacy] });
        }
        changes.push(make_change());
        apply_update(changes)
    }).await.map_err(|err| err.to_string())??;
    let nodes = app.state::<AppState>().relays.list()?;
    announce(&app, &nodes);
    Ok(nodes)
}

#[tauri::command]
pub async fn mist_relay_add(app: AppHandle, address: String) -> Result<Vec<RelayNode>, String> {
    let address = canonical_address(&address).map_err(|err| err.to_string())?;
    change(app, move || RelayChange::Add(address)).await
}

#[tauri::command]
pub async fn mist_relay_remove(app: AppHandle, address: String) -> Result<Vec<RelayNode>, String> {
    let address = canonical_address(&address).map_err(|err| err.to_string())?;
    change(app, move || RelayChange::Remove(address)).await
}
