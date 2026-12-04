//! Manage the OHTTP key configuration
//!
//! The gateway holds one secp256k1 key configuration (key ID 1) and one or more ML-KEM-768
//! key configurations for BIP 77's post-quantum OHTTP. Each key is derived from a 32-byte IKM
//! stored as `<key id>.ikm`. The ML-KEM key with the highest key ID is the one the gateway
//! lists. Rotating adds a key with the next ID; the older ones are retired and stay usable for
//! the message retention period after they stopped being listed, so a Payjoin URI committed to
//! one keeps working for as long as its messages can live.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Result};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::SymmetricSuite;
use tracing::info;

const KEY_ID: u8 = 1;
const KEM: Kem = Kem::K256Sha256;
const PQ_KEM: Kem = Kem::MlKem768;
const FIRST_PQ_KEY_ID: u8 = 2;
const SYMMETRIC: &[SymmetricSuite] =
    &[SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];

/// OHTTP server key configuration
///
/// This is combined so that the test path and the prod path both use the same
/// code. The ServerKeyConfig.ikm is persisted to the configured path, and the
/// server is used to run the directory server.
#[derive(Debug, Clone)]
pub struct ServerKeyConfig {
    ikm: [u8; 32],
    pq_keys: Vec<PqKey>,
    server: ohttp::Server,
}

/// An ML-KEM-768 key configuration and, once a newer one replaced it, when that happened.
#[derive(Debug, Clone)]
struct PqKey {
    key_id: u8,
    ikm: [u8; 32],
    retired_at: Option<SystemTime>,
}

impl From<ServerKeyConfig> for ohttp::Server {
    fn from(value: ServerKeyConfig) -> Self { value.server }
}

impl ServerKeyConfig {
    fn new(ikm: [u8; 32], mut pq_keys: Vec<PqKey>) -> Result<Self> {
        pq_keys.sort_by_key(|k| k.key_id);
        let mut configs = vec![ohttp::KeyConfig::derive(KEY_ID, KEM, Vec::from(SYMMETRIC), &ikm)?];
        // Listed key first, so the gateway's configurations read in order of preference.
        for key in pq_keys.iter().rev() {
            configs.push(ohttp::KeyConfig::derive(
                key.key_id,
                PQ_KEM,
                Vec::from(SYMMETRIC),
                &key.ikm,
            )?);
        }
        Ok(ServerKeyConfig { ikm, pq_keys, server: ohttp::Server::new_with_configs(configs)? })
    }

    /// When each retired ML-KEM key stops being accepted: `retention` after it was replaced.
    pub fn retired_pq_deadlines(&self, retention: Duration) -> Vec<(u8, SystemTime)> {
        self.pq_keys
            .iter()
            .filter_map(|k| k.retired_at.map(|at| (k.key_id, at + retention)))
            .collect()
    }
}

/// Generate a new OHTTP server key configuration
pub fn gen_ohttp_server_config() -> Result<ServerKeyConfig> {
    let ikm = bitcoin::key::rand::random::<[u8; 32]>();
    let pq_key = PqKey {
        key_id: FIRST_PQ_KEY_ID,
        ikm: bitcoin::key::rand::random::<[u8; 32]>(),
        retired_at: None,
    };
    ServerKeyConfig::new(ikm, vec![pq_key])
}

/// Persist an OHTTP Key Configuration to the default path
pub fn persist_new_key_config(ohttp_config: ServerKeyConfig, dir: &Path) -> Result<PathBuf> {
    let classic_path = key_path(dir, KEY_ID);
    write_new_ikm(&classic_path, &ohttp_config.ikm)?;
    for key in &ohttp_config.pq_keys {
        write_new_ikm(&key_path(dir, key.key_id), &key.ikm)?;
    }
    Ok(classic_path)
}

fn write_new_ikm(path: &Path, ikm: &[u8; 32]) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| anyhow!("Failed to create new OHTTP key file: {}", e))?;
    file.write_all(ikm).map_err(|e| anyhow!("Failed to write OHTTP keys to file: {}", e))?;
    info!("Saved OHTTP Key Configuration to {}", path.display());
    Ok(())
}

/// Read the configured server from the default path
/// May panic if key exists but is the unexpected format.
pub fn read_server_config(dir: &Path) -> Result<ServerKeyConfig> {
    read_server_config_with_retention(dir, None)
}

/// Read the configured server, deleting the ML-KEM keys retired for longer than `retention`.
///
/// A directory created before post-quantum OHTTP has only the secp256k1 key; it gets its first
/// ML-KEM key here.
pub fn read_server_config_with_retention(
    dir: &Path,
    retention: Option<Duration>,
) -> Result<ServerKeyConfig> {
    let classic_path = key_path(dir, KEY_ID);
    let ikm = read_ikm(&classic_path)?;
    let mut pq_keys = read_pq_keys(dir)?;
    if pq_keys.is_empty() {
        let key = PqKey {
            key_id: FIRST_PQ_KEY_ID,
            ikm: bitcoin::key::rand::random::<[u8; 32]>(),
            retired_at: None,
        };
        write_new_ikm(&key_path(dir, key.key_id), &key.ikm)?;
        pq_keys.push(key);
    }
    if let Some(retention) = retention {
        let now = SystemTime::now();
        pq_keys.retain(|key| match key.retired_at {
            Some(at) if at + retention <= now => {
                // Deleting the key gives forward secrecy for everything sent to it.
                let path = key_path(dir, key.key_id);
                match fs::remove_file(&path) {
                    Ok(()) => info!("Deleted retired OHTTP key {}", path.display()),
                    Err(e) => tracing::error!("Failed to delete {}: {e}", path.display()),
                }
                false
            }
            _ => true,
        });
    }

    info!("Loaded existing OHTTP Key Configuration from {}", classic_path.display());
    ServerKeyConfig::new(ikm, pq_keys)
}

/// Add an ML-KEM-768 key with the next key ID. The gateway lists it from its next start, and
/// the key it replaces is retired from now.
pub fn rotate_pq_key(dir: &Path) -> Result<u8> {
    let newest = read_pq_keys(dir)?.iter().map(|k| k.key_id).max().unwrap_or(KEY_ID);
    let key_id = newest.checked_add(1).ok_or_else(|| anyhow!("no OHTTP key IDs left"))?;
    write_new_ikm(&key_path(dir, key_id), &bitcoin::key::rand::random::<[u8; 32]>())?;
    Ok(key_id)
}

fn read_ikm(path: &Path) -> Result<[u8; 32]> {
    Ok(fs::read(path)
        .map_err(|e| anyhow!("Failed to read OHTTP key file: {}", e))?
        .try_into()
        .expect("Key wrong size: expected 32 bytes"))
}

/// Every ML-KEM key in `dir`. A key is retired at the time the next newer key was written.
fn read_pq_keys(dir: &Path) -> Result<Vec<PqKey>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let key_id = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".ikm"))
            .and_then(|id| id.parse::<u8>().ok());
        if let Some(key_id) = key_id.filter(|id| *id >= FIRST_PQ_KEY_ID) {
            found.push((key_id, read_ikm(&path)?, fs::metadata(&path)?.modified()?));
        }
    }
    found.sort_by_key(|(key_id, ..)| *key_id);
    let created: Vec<SystemTime> = found.iter().map(|(_, _, created)| *created).collect();
    Ok(found
        .into_iter()
        .enumerate()
        .map(|(i, (key_id, ikm, _))| PqKey { key_id, ikm, retired_at: created.get(i + 1).copied() })
        .collect())
}

fn key_path(dir: &Path, key_id: u8) -> PathBuf { dir.join(format!("{key_id}.ikm")) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_server_config() {
        let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
        let ohttp_config = gen_ohttp_server_config().expect("Failed to generate server config");
        let _path = persist_new_key_config(ohttp_config.clone(), temp_dir.path())
            .expect("Failed to persist server config");
        let ohttp_config_again =
            read_server_config(temp_dir.path()).expect("Failed to read server config");
        assert_eq!(ohttp_config.ikm, ohttp_config_again.ikm);
        assert_eq!(
            ohttp::KeyConfig::encode_list(ohttp_config.server.configs())
                .expect("Failed to encode server config"),
            ohttp::KeyConfig::encode_list(ohttp_config_again.server.configs())
                .expect("Failed to encode server config"),
        );
    }
}
