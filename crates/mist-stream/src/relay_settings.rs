//! Machine-local routing shared by the viewer and host worker. In Windows,
//! the public MistStream directory is writable only by administrators/SYSTEM.

use crate::{host_config, net};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::path::Path;

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RelaySettings {
    addresses: Vec<String>,
    migrated_sources: BTreeSet<String>,
    removed: BTreeSet<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub enum RelayChange {
    Add(String),
    Remove(String),
    Migrate { source: String, addresses: Vec<String> },
}

pub const LEGACY_HOST_SOURCE: &str = "windows-host";

/// Relay candidates configured in the app, in preference order: the shared relay list merged
/// with the legacy Windows host relay (matching what the GUI uses for device-ID connections).
pub fn configured_addresses() -> Result<Vec<String>, String> {
    let settings = RelaySettings::load().map_err(|err| format!("{err:#}"))?;
    let mut legacy = String::new();
    #[cfg(windows)]
    if let Some(cfg) = host_config::load_public_host_config() {
        legacy = cfg.relay;
    }
    Ok(settings.host_addresses(&legacy))
}

pub fn canonical_address(input: &str) -> Result<String> {
    let (host, port) = net::relay_host_and_port(input)?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    Ok(if port == 7701 {
        host
    } else {
        format!("{host}:{port}")
    })
}

impl RelaySettings {
    pub fn load() -> Result<Self> {
        Self::load_from(&host_config::public_data_dir().join("relays.json"))
    }

    fn load_from(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).context("無法讀取中繼清單"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error).context("無法開啟中繼清單"),
        }
    }

    pub fn addresses(&self) -> &[String] {
        &self.addresses
    }

    pub fn has_migrated(&self, source: &str) -> bool {
        self.migrated_sources.contains(source)
    }

    pub fn host_addresses(&self, legacy: &str) -> Vec<String> {
        let mut addresses = self.addresses.clone();
        if !self.has_migrated(LEGACY_HOST_SOURCE)
            && let Ok(legacy) = canonical_address(legacy)
            && !self.removed.contains(&legacy)
            && !addresses.contains(&legacy)
        {
            addresses.push(legacy);
        }
        addresses
    }

    pub fn update(changes: &[RelayChange]) -> Result<Self> {
        let dir = host_config::public_data_dir();
        if cfg!(windows) && !dir.is_dir() {
            host_config::ensure_data_dir_secure(&host_config::data_dir());
        }
        Self::update_at(&dir, changes)
    }

    fn update_at(dir: &Path, changes: &[RelayChange]) -> Result<Self> {
        fs::create_dir_all(dir)?;
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("relays.lock"))?;
        // The GUI, elevated action and Windows host worker can update concurrently.
        guard.lock()?;
        let path = dir.join("relays.json");
        let mut settings = Self::load_from(&path)?;
        let mut dirty = false;
        for change in changes {
            dirty |= settings.apply(change)?;
        }
        if dirty {
            host_config::atomic_write_json(&path, &settings)?;
        }
        Ok(settings)
    }

    fn apply(&mut self, change: &RelayChange) -> Result<bool> {
        match change {
            RelayChange::Add(raw) => {
                let address = canonical_address(raw)?;
                if self.addresses.contains(&address) {
                    return Ok(false);
                }
                self.removed.remove(&address);
                self.addresses.push(address);
            }
            RelayChange::Remove(raw) => {
                let address = canonical_address(raw)?;
                self.addresses.retain(|item| item != &address);
                // Honor this removal even when another encrypted vault is unlocked later.
                return Ok(self.removed.insert(address));
            }
            RelayChange::Migrate { source, addresses } => {
                if !self.migrated_sources.insert(source.clone()) {
                    return Ok(false);
                }
                for raw in addresses {
                    if let Ok(address) = canonical_address(raw)
                        && !self.addresses.contains(&address)
                        && !self.removed.contains(&address)
                    {
                        self.addresses.push(address);
                    }
                }
            }
        }
        Ok(true)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RelayNode {
    pub address: String,
    pub rtt_ms: Option<u32>,
}

/// One bounded batch per caller refresh. Failed/unmeasured nodes sort last so
/// a temporarily failed probe never removes a configured backup.
pub async fn probe_addresses(addresses: Vec<String>) -> Vec<RelayNode> {
    const MAX_SIMULTANEOUS_PROBES: usize = 4;
    let mut queue = tokio::task::JoinSet::new();
    let mut rtts = vec![None; addresses.len()];
    let mut pending = addresses.iter().cloned().enumerate();
    loop {
        for (index, address) in pending.by_ref().take(MAX_SIMULTANEOUS_PROBES - queue.len()) {
            queue.spawn(async move {
                let rtt_ms = net::probe_relay(&address).await.ok().map(|probe| probe.rtt_ms);
                (index, rtt_ms)
            });
        }
        match queue.join_next().await {
            Some(Ok((index, rtt_ms))) => rtts[index] = rtt_ms,
            Some(Err(error)) => eprintln!("[relay probe] {error}"),
            None => break,
        }
    }
    let mut nodes: Vec<_> = addresses.into_iter().zip(rtts)
        .map(|(address, rtt_ms)| RelayNode { address, rtt_ms })
        .collect();
    rank_nodes(&mut nodes);
    nodes
}

pub fn rank_nodes(nodes: &mut [RelayNode]) {
    nodes.sort_by_key(|node| (node.rtt_ms.is_none(), node.rtt_ms));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_is_deduplicated_and_does_not_restore_a_deleted_address() {
        let dir = std::env::temp_dir().join(format!(
            "mist-relays-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let change = RelayChange::Migrate {
            source: LEGACY_HOST_SOURCE.into(),
            addresses: vec!["Relay-A.example.com:7701".into(), "relay-a.example.com.".into()],
        };
        let first = RelaySettings::update_at(&dir, &[change]).unwrap();
        assert_eq!(first.addresses(), ["relay-a.example.com"]);
        let removed = RelaySettings::update_at(&dir, &[
            RelayChange::Remove("relay-a.example.com".into()),
            RelayChange::Migrate {
                source: "previously-locked-vault".into(),
                addresses: vec!["relay-a.example.com".into(), "relay-b.example.com".into()],
            }
        ]).unwrap();
        assert_eq!(removed.host_addresses("relay-a.example.com"), ["relay-b.example.com"]);
        let saved = RelaySettings::load_from(&dir.join("relays.json")).unwrap();
        assert!(saved.has_migrated("previously-locked-vault"));
        assert_eq!(saved.addresses(), ["relay-b.example.com"]);
        fs::remove_file(dir.join("relays.json")).unwrap();
        fs::remove_file(dir.join("relays.lock")).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn reports_reachable_relays_first_in_latency_order() {
        let mut nodes = [
            RelayNode { address: "relay-a.example.com".into(), rtt_ms: None },
            RelayNode { address: "relay-b.example.com".into(), rtt_ms: Some(38) },
            RelayNode { address: "relay-c.example.com".into(), rtt_ms: Some(29) },
        ];
        rank_nodes(&mut nodes);
        assert_eq!(nodes.map(|node| node.rtt_ms), [Some(29), Some(38), None]);
    }
}
