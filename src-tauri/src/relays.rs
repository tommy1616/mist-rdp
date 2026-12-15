use crate::AppState;
use crate::vault::VaultPublicData;
use mist_stream::relay_settings::{
    LEGACY_HOST_SOURCE, RelayChange, RelayNode, RelaySettings, canonical_address, probe_addresses,
    rank_nodes,
};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State};

const RELAY_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(180);

#[derive(Clone, Debug, serde::Serialize)]
pub struct RelaySnapshot {
    pub nodes: Vec<RelayNode>,
    pub probed: bool,
    pub interval_secs: u64,
}

#[derive(Default)]
pub(crate) struct Relays {
    measurements: Mutex<HashMap<String, u32>>,
    refresh: tokio::sync::Mutex<()>,
    probed: AtomicBool,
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
    fn snapshot_for(&self, addresses: Vec<String>) -> Result<RelaySnapshot, String> {
        let measurements = self.measurements.lock().map_err(|err| err.to_string())?;
        let mut nodes: Vec<_> = addresses
            .iter()
            .map(|address| RelayNode { rtt_ms: measurements.get(address).copied(), address: address.clone() })
            .collect();
        rank_nodes(&mut nodes);
        let probed = addresses.is_empty() || self.probed.load(Ordering::Acquire);
        Ok(RelaySnapshot {
            nodes,
            probed,
            interval_secs: RELAY_HEARTBEAT_INTERVAL.as_secs(),
        })
    }

    fn record_measurements(&self, measured: Vec<RelayNode>) -> Result<(), String> {
        *self.measurements.lock().map_err(|err| err.to_string())? = measured
            .into_iter()
            .filter_map(|node| node.rtt_ms.map(|rtt| (node.address, rtt)))
            .collect();
        self.probed.store(true, Ordering::Release);
        Ok(())
    }

    fn clear_measurements(&self) -> Result<(), String> {
        self.measurements.lock().map_err(|err| err.to_string())?.clear();
        Ok(())
    }

    fn remove_measurement(&self, address: &str) -> Result<(), String> {
        self.measurements.lock().map_err(|err| err.to_string())?.remove(address);
        Ok(())
    }

    pub fn snapshot(&self) -> Result<RelaySnapshot, String> {
        self.snapshot_for(configured_addresses()?)
    }

    pub fn list(&self) -> Result<Vec<RelayNode>, String> {
        Ok(self.snapshot()?.nodes)
    }

    async fn refresh(&self) -> Result<RelaySnapshot, String> {
        self.refresh_inner(false).await
    }

    async fn refresh_force(&self) -> Result<RelaySnapshot, String> {
        self.refresh_inner(true).await
    }

    async fn refresh_inner(&self, force: bool) -> Result<RelaySnapshot, String> {
        let _guard = if force {
            self.refresh.lock().await
        } else {
            match self.refresh.try_lock() {
                Ok(guard) => guard,
                Err(_) => {
                    // Another batch is already in flight; wait for it rather than
                    // sending duplicate probes, then report its fresh snapshot.
                    let _guard = self.refresh.lock().await;
                    return self.snapshot();
                }
            }
        };
        let addresses = configured_addresses()?;
        if addresses.is_empty() {
            self.clear_measurements()?;
            self.probed.store(true, Ordering::Release);
            return self.snapshot_for(Vec::new());
        }
        let measured = probe_addresses(addresses).await;
        self.record_measurements(measured)?;
        self.snapshot()
    }
}

fn announce(app: &AppHandle, snapshot: &RelaySnapshot) {
    let _ = app.emit("mist-relays-updated", snapshot.clone());
}

pub fn initialize(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let legacy = legacy_host_relay();
        let migrated = if !legacy.is_empty() {
            migrate(&app, LEGACY_HOST_SOURCE.into(), vec![legacy]).await
        } else {
            false
        };
        if !migrated {
            match app.state::<AppState>().relays.refresh().await {
                Ok(snapshot) => announce(&app, &snapshot),
                Err(err) => tracing::warn!(%err, "Unable to refresh MistStream relays"),
            }
        }
        let mut heartbeat = tokio::time::interval(RELAY_HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick: the initial refresh above already ran.
        heartbeat.tick().await;
        loop {
            heartbeat.tick().await;
            match app.state::<AppState>().relays.refresh().await {
                Ok(snapshot) => announce(&app, &snapshot),
                Err(err) => tracing::warn!(%err, "Unable to refresh MistStream relays"),
            }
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

struct UpdateOutcome {
    addresses_added: bool,
}

/// Migrates legacy relay addresses, then refreshes once and announces it.
/// Returns `true` when a refresh was performed.
async fn migrate(app: &AppHandle, source: String, addresses: Vec<String>) -> bool {
    let result = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let settings = RelaySettings::load().map_err(|err| format!("{err:#}"))?;
        if settings.has_migrated(&source) {
            return Ok(false);
        }
        apply_update(vec![RelayChange::Migrate { source, addresses }])
            .map(|outcome| outcome.addresses_added)
    }).await;
    match result {
        Ok(Ok(true)) => {
            match app.state::<AppState>().relays.refresh_force().await {
                Ok(snapshot) => announce(app, &snapshot),
                Err(err) => tracing::warn!(%err, "Unable to refresh MistStream relays after migration"),
            }
            true
        }
        Ok(Ok(false)) => false,
        Ok(Err(err)) => {
            tracing::warn!(%err, "Unable to migrate MistStream relays");
            false
        }
        Err(err) => {
            tracing::warn!(%err, "MistStream relay migration task failed");
            false
        }
    }
}

fn apply_update(changes: Vec<RelayChange>) -> Result<UpdateOutcome, String> {
    static UPDATE: Mutex<()> = Mutex::new(());
    let _guard = UPDATE.lock().map_err(|err| err.to_string())?;
    let settings = RelaySettings::load().map_err(|err| format!("{err:#}"))?;
    let changes: Vec<_> = changes.into_iter().filter(|change| {
        !matches!(change, RelayChange::Migrate { source, .. } if settings.has_migrated(source))
    }).collect();
    if changes.is_empty() {
        return Ok(UpdateOutcome { addresses_added: false });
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
        return result.map(|_| UpdateOutcome { addresses_added: true });
    }
    let updated = RelaySettings::update(&changes).map_err(|err| format!("{err:#}"))?;
    let addresses_added = updated
        .addresses()
        .iter()
        .any(|address| !settings.addresses().contains(address));
    Ok(UpdateOutcome { addresses_added })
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
pub fn mist_relay_list(state: State<'_, AppState>) -> Result<RelaySnapshot, String> {
    state.relays.snapshot()
}

#[tauri::command]
pub async fn mist_relay_refresh(app: AppHandle, state: State<'_, AppState>) -> Result<RelaySnapshot, String> {
    let snapshot = state.relays.refresh().await?;
    announce(&app, &snapshot);
    Ok(snapshot)
}

fn change_with_legacy(make_change: impl FnOnce() -> RelayChange + Send + 'static) -> Result<UpdateOutcome, String> {
    let legacy = legacy_host_relay();
    let mut changes = Vec::new();
    if !legacy.is_empty() {
        changes.push(RelayChange::Migrate { source: LEGACY_HOST_SOURCE.into(), addresses: vec![legacy] });
    }
    changes.push(make_change());
    apply_update(changes)
}

#[tauri::command]
pub async fn mist_relay_add(app: AppHandle, address: String) -> Result<RelaySnapshot, String> {
    let address = canonical_address(&address).map_err(|err| err.to_string())?;
    let outcome = tokio::task::spawn_blocking(move || {
        change_with_legacy(move || RelayChange::Add(address))
    }).await.map_err(|err| err.to_string())??;
    let relays = &app.state::<AppState>().relays;
    let snapshot = if outcome.addresses_added {
        relays.refresh_force().await?
    } else {
        relays.snapshot()?
    };
    announce(&app, &snapshot);
    Ok(snapshot)
}

#[tauri::command]
pub async fn mist_relay_remove(app: AppHandle, address: String) -> Result<RelaySnapshot, String> {
    let address = canonical_address(&address).map_err(|err| err.to_string())?;
    let removed = address.clone();
    tokio::task::spawn_blocking(move || {
        change_with_legacy(move || RelayChange::Remove(removed))
    }).await.map_err(|err| err.to_string())??;
    let relays = &app.state::<AppState>().relays;
    relays.remove_measurement(&address)?;
    let snapshot = relays.snapshot()?;
    announce(&app, &snapshot);
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(relays: &Relays, entries: &[(&str, Option<u32>)]) {
        let mut measurements = relays.measurements.lock().unwrap();
        for (address, rtt) in entries {
            if let Some(rtt) = rtt {
                measurements.insert((*address).to_string(), *rtt);
            }
        }
    }

    #[test]
    fn heartbeat_interval_is_three_minutes() {
        assert_eq!(RELAY_HEARTBEAT_INTERVAL, Duration::from_secs(180));
    }

    #[test]
    fn empty_snapshot_is_direct_without_waiting_for_probe() {
        let relays = Relays::default();
        let snapshot = relays.snapshot_for(Vec::new()).unwrap();
        assert!(snapshot.nodes.is_empty());
        assert!(snapshot.probed);
        assert_eq!(snapshot.interval_secs, 180);
    }

    #[test]
    fn non_empty_snapshot_reports_probed_state() {
        let relays = Relays::default();
        let addresses = vec!["relay-a.example.com".to_string()];
        let pending = relays.snapshot_for(addresses.clone()).unwrap();
        assert!(!pending.probed);
        assert_eq!(pending.nodes.len(), 1);
        assert_eq!(pending.nodes[0].rtt_ms, None);
        assert_eq!(pending.interval_secs, 180);

        relays.probed.store(true, Ordering::Release);
        let done = relays.snapshot_for(addresses).unwrap();
        assert!(done.probed);
    }

    #[test]
    fn record_measurements_marks_probed_and_clears_for_empty_list() {
        let relays = Relays::default();
        relays.probed.store(true, Ordering::Release);
        seed(&relays, &[("relay-a.example.com", Some(23))]);
        relays.clear_measurements().unwrap();
        assert!(relays.measurements.lock().unwrap().is_empty());

        relays.record_measurements(vec![
            RelayNode { address: "relay-a.example.com".into(), rtt_ms: Some(30) },
            RelayNode { address: "relay-b.example.com".into(), rtt_ms: None },
        ]).unwrap();
        assert!(relays.probed.load(Ordering::Acquire));
        assert_eq!(relays.measurements.lock().unwrap().len(), 1);
    }

    #[test]
    fn removing_node_clears_cached_measurement() {
        let relays = Relays::default();
        relays.probed.store(true, Ordering::Release);
        seed(&relays, &[
            ("relay-a.example.com", Some(12)),
            ("relay-b.example.com", Some(45)),
        ]);
        relays.remove_measurement("relay-a.example.com").unwrap();
        let snapshot = relays.snapshot_for(vec![
            "relay-a.example.com".into(),
            "relay-b.example.com".into(),
        ]).unwrap();
        assert_eq!(snapshot.nodes[0].address, "relay-b.example.com");
        assert_eq!(snapshot.nodes[0].rtt_ms, Some(45));
        assert_eq!(snapshot.nodes[1].address, "relay-a.example.com");
        assert_eq!(snapshot.nodes[1].rtt_ms, None);
        assert!(!relays.measurements.lock().unwrap().contains_key("relay-a.example.com"));
    }

    #[test]
    fn snapshot_ranks_fastest_first_and_unresponsive_last() {
        let relays = Relays::default();
        relays.probed.store(true, Ordering::Release);
        seed(&relays, &[
            ("relay-a.example.com", Some(80)),
            ("relay-b.example.com", Some(12)),
        ]);
        let snapshot = relays.snapshot_for(vec![
            "relay-c.example.com".into(),
            "relay-a.example.com".into(),
            "relay-b.example.com".into(),
        ]).unwrap();
        let order: Vec<_> = snapshot.nodes.iter()
            .map(|node| (node.address.as_str(), node.rtt_ms))
            .collect();
        assert_eq!(order, vec![
            ("relay-b.example.com", Some(12)),
            ("relay-a.example.com", Some(80)),
            ("relay-c.example.com", None),
        ]);
    }

    #[test]
    fn snapshot_serializes_with_expected_fields() {
        let relays = Relays::default();
        let snapshot = relays.snapshot_for(Vec::new()).unwrap();
        let json = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(json["nodes"], serde_json::json!([]));
        assert_eq!(json["probed"], serde_json::json!(true));
        assert_eq!(json["interval_secs"], serde_json::json!(180));
    }
}
