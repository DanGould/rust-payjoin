pub use error::OhttpError;

pub mod error {
    #[derive(Debug, thiserror::Error, uniffi::Object)]
    #[uniffi::export(Debug, Display)]
    #[error(transparent)]
    pub struct OhttpError(#[from] payjoin::OhttpKeysError);
}

impl From<payjoin::OhttpKeys> for OhttpKeys {
    fn from(value: payjoin::OhttpKeys) -> Self { Self(value, None) }
}
impl From<OhttpKeys> for payjoin::OhttpKeys {
    fn from(value: OhttpKeys) -> Self { value.0 }
}
// A directory's secp256k1 key configuration and, when the directory offers BIP 77's
// post-quantum OHTTP, its ML-KEM-768 configuration. Plain comments, not doc comments: uniffi
// copies doc comments into the generated bindings.
#[derive(Debug, Clone, uniffi::Object)]
pub struct OhttpKeys(payjoin::OhttpKeys, pub(crate) Option<payjoin::PqOhttpKeys>);

#[uniffi::export]
impl OhttpKeys {
    /// Decode an OHTTP KeyConfig
    #[uniffi::constructor]
    pub fn decode(bytes: Vec<u8>) -> Result<Self, OhttpError> {
        // A directory's `?config_list` answer is a key configuration list, or one bare
        // configuration from a directory that predates post-quantum OHTTP.
        if let Some(keys) = payjoin::OhttpKeys::from_config_list(&bytes) {
            return Ok(Self(keys, payjoin::PqOhttpKeys::from_config_list(&bytes)));
        }
        payjoin::OhttpKeys::decode(bytes.as_slice()).map(Into::into).map_err(Into::into)
    }
}

use std::sync::Mutex;

// The context for reading the response to one request. The flag marks a receiver's request that
// stores its post-quantum key message, whose response `Initialized` processes apart from a poll.
#[derive(uniffi::Object)]
pub struct ClientResponse(Mutex<Option<payjoin::OhttpResponse>>, pub(crate) bool);

impl ClientResponse {
    pub(crate) fn for_pq_key_request(value: payjoin::OhttpResponse) -> Self {
        Self(Mutex::new(Some(value)), true)
    }
}

impl From<&ClientResponse> for payjoin::OhttpResponse {
    fn from(value: &ClientResponse) -> Self {
        let mut data_guard = value.0.lock().unwrap();
        Option::take(&mut *data_guard).expect("ClientResponse moved out of memory")
    }
}

impl From<payjoin::OhttpResponse> for ClientResponse {
    fn from(value: payjoin::OhttpResponse) -> Self { Self(Mutex::new(Some(value)), false) }
}
