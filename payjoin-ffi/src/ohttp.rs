pub use error::OhttpError;

pub mod error {
    #[derive(Debug, thiserror::Error, uniffi::Object)]
    #[uniffi::export(Debug, Display)]
    #[error(transparent)]
    pub struct OhttpError(#[from] payjoin::OhttpKeysError);
}

impl From<payjoin::OhttpKeys> for OhttpKeys {
    fn from(value: payjoin::OhttpKeys) -> Self { Self(value) }
}
impl From<OhttpKeys> for payjoin::OhttpKeys {
    fn from(value: OhttpKeys) -> Self { value.0 }
}
/// A directory's secp256k1 OHTTP key configuration.
#[derive(Debug, Clone, uniffi::Object)]
pub struct OhttpKeys(payjoin::OhttpKeys);

#[uniffi::export]
impl OhttpKeys {
    /// Decode an OHTTP KeyConfig, or read the secp256k1 configuration from the key configuration
    /// list a directory serves at `/.well-known/ohttp-gateway?config_list`
    #[uniffi::constructor]
    pub fn decode(bytes: Vec<u8>) -> Result<Self, OhttpError> {
        if let Some(keys) = payjoin::OhttpKeys::from_config_list(&bytes) {
            return Ok(Self(keys));
        }
        payjoin::OhttpKeys::decode(bytes.as_slice()).map(Into::into).map_err(Into::into)
    }
}

/// A directory's post-quantum OHTTP key configuration, one RFC 9458 key configuration whose KEM is
/// ML-KEM-768.
///
/// Pass it to [`crate::receive::ReceiverBuilder::with_post_quantum`]. Get it from the directory
/// with [`crate::receive::ReceiverBuilder::create_pq_config_request`], or read it from a key
/// configuration list with [`pq_ohttp_keys_from_config_list`].
#[derive(Debug, Clone, uniffi::Object)]
pub struct PqOhttpKeys(pub(crate) payjoin::PqOhttpKeys);

impl From<payjoin::PqOhttpKeys> for PqOhttpKeys {
    fn from(value: payjoin::PqOhttpKeys) -> Self { Self(value) }
}

#[uniffi::export]
impl PqOhttpKeys {
    /// Decode one RFC 9458 key configuration, which must be ML-KEM-768 with HKDF-SHA256 and
    /// ChaCha20Poly1305.
    #[uniffi::constructor]
    pub fn decode(bytes: Vec<u8>) -> Result<Self, OhttpError> {
        payjoin::PqOhttpKeys::decode(&bytes).map(Self).map_err(Into::into)
    }

    /// The RFC 9458 encoding of this key configuration, which [`PqOhttpKeys::decode`] reads.
    pub fn encode(&self) -> Vec<u8> { self.0.encode() }
}

/// Select the first usable post-quantum configuration from the key configuration list a directory
/// serves at `/.well-known/ohttp-gateway?config_list`.
///
/// Returns `None` when the bytes are not such a list or the list has no usable post-quantum
/// configuration, which means the directory does not offer post-quantum OHTTP.
#[uniffi::export]
pub fn pq_ohttp_keys_from_config_list(config_list: Vec<u8>) -> Option<Arc<PqOhttpKeys>> {
    payjoin::PqOhttpKeys::from_config_list(&config_list).map(|keys| Arc::new(keys.into()))
}

use std::sync::{Arc, Mutex};

#[derive(uniffi::Object)]
pub struct ClientResponse(Mutex<Option<payjoin::OhttpResponse>>);

impl From<&ClientResponse> for payjoin::OhttpResponse {
    fn from(value: &ClientResponse) -> Self {
        let mut data_guard = value.0.lock().unwrap();
        Option::take(&mut *data_guard).expect("ClientResponse moved out of memory")
    }
}

impl From<payjoin::OhttpResponse> for ClientResponse {
    fn from(value: payjoin::OhttpResponse) -> Self { Self(Mutex::new(Some(value))) }
}
