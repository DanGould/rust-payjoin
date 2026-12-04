//! BIP 77's post-quantum layer.
//!
//! Each message keeps its secp256k1 HPKE encryption as the outer layer. Inside it, Message A
//! carries an HPKE Base-mode encryption to the receiver's ML-KEM-768 key (draft-ietf-hpke-pq,
//! KEM 0x0041, HKDF-SHA256, ChaCha20Poly1305), and every reply is encrypted under a key exported
//! from that inner context. A payload stays confidential while either secp256k1 or ML-KEM-768
//! holds.
//!
//! The receiver's 1184-byte encapsulation key is too large for a URI, so the URI carries a
//! commitment `C = SHA256(kem_id || u16be(len(ek)) || ek || u16be(len(config)) || config)` to
//! the receiver's KEM and key and to the directory's ML-KEM-768 OHTTP key configuration. The
//! receiver stores these at the directory in a key message, encrypted under a key derived from
//! `C`, in a mailbox whose ID is derived from `C`. Because `C` covers the KEM ID, a later suite
//! needs no new URI parameter, and a sender that finds a suite it doesn't implement behind a
//! matching `C` knows the receiver chose it and proceeds with classic BIP 77.

use std::fmt;

use bitcoin::hashes::{sha256, Hash, HashEngine, Hmac, HmacEngine};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::MlKem768;
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};

use crate::hpke::{
    open_message_a, open_message_b, pad_plaintext, seal_message_a, seal_message_b, HpkeError,
    HpkeKeyPair, HpkePublicKey, HpkeSecretKey, PADDED_MESSAGE_BYTES, PADDED_PLAINTEXT_A_LENGTH,
    PADDED_PLAINTEXT_B_LENGTH, POLY1305_TAG_SIZE,
};

/// ML-KEM-768 encapsulation key size (FIPS 203).
pub(crate) const EK_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext size, which is the HPKE `enc` (FIPS 203).
pub(crate) const MLKEM_CT_BYTES: usize = 1088;
/// ML-KEM-768 private key size, the seed `d || z` (draft-ietf-hpke-pq).
pub(crate) const MLKEM_SEED_BYTES: usize = 64;
const COMMITMENT_BYTES: usize = 32;
const NONCE_BYTES: usize = 32;
const LEN_PREFIX_BYTES: usize = 2;
const KEM_ID_BYTES: usize = 2;

/// Body size of a post-quantum Message A: the classic body minus the ML-KEM ciphertext and the
/// inner AEAD tag.
pub(crate) const PQ_PLAINTEXT_A_LENGTH: usize =
    PADDED_PLAINTEXT_A_LENGTH - MLKEM_CT_BYTES - POLY1305_TAG_SIZE;
/// Body size of a post-quantum Message B: the classic body minus the response nonce and the
/// inner AEAD tag.
pub(crate) const PQ_PLAINTEXT_B_LENGTH: usize =
    PADDED_PLAINTEXT_B_LENGTH - NONCE_BYTES - POLY1305_TAG_SIZE;
const KEY_MESSAGE_PLAINTEXT_BYTES: usize = PADDED_MESSAGE_BYTES - POLY1305_TAG_SIZE;

pub(crate) const INFO_A_PQ: &[u8] = b"PjV2PqMsgA";
pub(crate) const INFO_B_PQ: &[u8] = b"PjV2PqMsgB";
const INFO_INNER_A: &[u8] = b"PjV2PqInnerA";
const EXPORT_INNER_B: &[u8] = b"PjV2PqInnerB";
#[cfg(feature = "pq")]
const INFO_KEY_ID: &[u8] = b"PjV2PqKeyId";
const INFO_KEY_MESSAGE: &[u8] = b"PjV2PqKey";
const INFO_REPLY_KEY: &[u8] = b"key";
const INFO_REPLY_NONCE: &[u8] = b"nonce";

/// KEM ID of ML-KEM-768 (draft-ietf-hpke-pq).
pub(crate) const KEM_ML_KEM_768: u16 = 0x0041;
/// The (KDF, AEAD) pair BIP 77 uses at every layer: HKDF-SHA256 with ChaCha20Poly1305.
const SUITE_HKDF_SHA256_CHACHA20POLY1305: [u8; 4] = [0x00, 0x01, 0x00, 0x03];

type MlKemPublicKey = <MlKem768 as Kem>::PublicKey;
type MlKemPrivateKey = <MlKem768 as Kem>::PrivateKey;
type MlKemEncappedKey = <MlKem768 as Kem>::EncappedKey;

/// `C`, the URI's commitment to the receiver's ML-KEM-768 key and the directory's
/// post-quantum OHTTP key configuration.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Commitment(pub(crate) [u8; COMMITMENT_BYTES]);

impl Commitment {
    /// `SHA256` of a key message preimage.
    fn of(preimage: &[u8]) -> Self { Self(sha256::Hash::hash(preimage).to_byte_array()) }

    fn prk(&self) -> [u8; 32] { hkdf_extract(&[], &self.0) }

    /// The mailbox holding the key message.
    #[cfg(feature = "pq")]
    pub(crate) fn key_mailbox_id(&self) -> crate::uri::ShortId {
        let mut id = [0u8; 8];
        hkdf_expand(&self.prk(), INFO_KEY_ID, &mut id);
        crate::uri::ShortId(id)
    }

    fn key_message_key(&self) -> [u8; 32] {
        let mut key = [0u8; 32];
        hkdf_expand(&self.prk(), INFO_KEY_MESSAGE, &mut key);
        key
    }
}

impl fmt::Debug for Commitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Commitment({})", bitcoin::hex::DisplayHex::to_lower_hex_string(&self.0[..]))
    }
}

/// The key message preimage `kem_id || u16be(len(ek)) || ek || u16be(len(config)) || config`.
/// Its SHA256 is `C`, and zero-padded it is the key message plaintext. Every variable-length
/// field is length-prefixed, so distinct keys never share a preimage.
fn key_message_preimage(kem_id: u16, ek: &[u8], config: &[u8]) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(KEY_MESSAGE_PLAINTEXT_BYTES);
    preimage.extend_from_slice(&kem_id.to_be_bytes());
    preimage.extend_from_slice(&(ek.len() as u16).to_be_bytes());
    preimage.extend_from_slice(ek);
    preimage.extend_from_slice(&(config.len() as u16).to_be_bytes());
    preimage.extend_from_slice(config);
    preimage
}

/// Seal the key message for an ML-KEM-768 key, zero-padded, under a key derived from the
/// commitment, so the directory holding it can't read it.
pub(crate) fn seal_key_message(
    ek: &[u8; EK_BYTES],
    config: &[u8],
) -> Result<(Commitment, Vec<u8>), KeyMessageError> {
    validate_pq_config(config)?;
    let mut message = key_message_preimage(KEM_ML_KEM_768, ek, config);
    let commitment = Commitment::of(&message);
    message.resize(KEY_MESSAGE_PLAINTEXT_BYTES, 0);
    // Each key is derived from one commitment and seals exactly this plaintext, so the fixed
    // nonce never encrypts two different messages under one key.
    let tag = aead_seal(&commitment.key_message_key(), &[0u8; 12], &mut message);
    message.extend_from_slice(&tag);
    Ok((commitment, message))
}

/// The receiver keys a sender recovered from a key message and checked against `C`.
#[cfg(feature = "pq")]
#[derive(Clone)]
pub(crate) struct OpenedKeyMessage {
    pub(crate) ek: [u8; EK_BYTES],
    pub(crate) config: Vec<u8>,
}

#[cfg(feature = "pq")]
/// Open a key message and check it against the URI's commitment.
///
/// Returns `None` when the keys match `C` but name an E2EE KEM or an OHTTP KEM this
/// implementation doesn't implement. Only the receiver could have committed to them, so the
/// sender proceeds with classic BIP 77, which receivers accept while they migrate.
pub(crate) fn open_key_message(
    message: &[u8],
    commitment: &Commitment,
) -> Result<Option<OpenedKeyMessage>, KeyMessageError> {
    if message.len() != PADDED_MESSAGE_BYTES {
        return Err(KeyMessageError::Length(message.len()));
    }
    let (ciphertext, tag) = message.split_at(KEY_MESSAGE_PLAINTEXT_BYTES);
    let mut plaintext = ciphertext.to_vec();
    aead_open(&commitment.key_message_key(), &[0u8; 12], &mut plaintext, tag)
        .map_err(|_| KeyMessageError::Decryption)?;

    // Lengths are untrusted until `C` matches, so check that each field fits first.
    let mut fields = &plaintext[..];
    let kem_id = take(&mut fields, KEM_ID_BYTES)?;
    let kem_id = u16::from_be_bytes([kem_id[0], kem_id[1]]);
    let ek = take_length_prefixed(&mut fields)?;
    let config = take_length_prefixed(&mut fields)?;
    let preimage_len = KEY_MESSAGE_PLAINTEXT_BYTES - fields.len();
    if Commitment::of(&plaintext[..preimage_len]) != *commitment {
        return Err(KeyMessageError::CommitmentMismatch);
    }

    if kem_id != KEM_ML_KEM_768 {
        return Ok(None);
    }
    let ek: [u8; EK_BYTES] = ek.try_into().map_err(|_| KeyMessageError::InvalidEncapsulationKey)?;
    MlKemPublicKey::from_bytes(&ek).map_err(|_| KeyMessageError::InvalidEncapsulationKey)?;
    if config.len() < CONFIG_HEADER_BYTES {
        return Err(KeyMessageError::Config);
    }
    if u16::from_be_bytes([config[1], config[2]]) != KEM_ML_KEM_768 {
        return Ok(None);
    }
    validate_pq_config(config)?;
    Ok(Some(OpenedKeyMessage { ek, config: config.to_vec() }))
}

#[cfg(feature = "pq")]
/// Split `len` bytes off the front of `fields`.
fn take<'a>(fields: &mut &'a [u8], len: usize) -> Result<&'a [u8], KeyMessageError> {
    let (field, rest) = fields.split_at_checked(len).ok_or(KeyMessageError::FieldLength)?;
    *fields = rest;
    Ok(field)
}

#[cfg(feature = "pq")]
/// Split a `u16be(len) || field` off the front of `fields`.
fn take_length_prefixed<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8], KeyMessageError> {
    let len = take(fields, LEN_PREFIX_BYTES)?;
    take(fields, u16::from_be_bytes([len[0], len[1]]) as usize)
}

/// key_id(1) || kem_id(2) of an RFC 9458 key configuration.
const CONFIG_HEADER_BYTES: usize = 1 + 2;

/// Check that `config` is one RFC 9458 key configuration for ML-KEM-768 with a valid key that
/// offers HKDF-SHA256 with ChaCha20Poly1305, short enough to fit a key message.
pub(crate) fn validate_pq_config(config: &[u8]) -> Result<(), KeyMessageError> {
    // key_id(1) || kem_id(2) || public key(1184) || u16be(suites length) || suites
    let header = CONFIG_HEADER_BYTES;
    let suites_at = header + EK_BYTES;
    if config.len() < suites_at + LEN_PREFIX_BYTES {
        return Err(KeyMessageError::Config);
    }
    if KEM_ID_BYTES + LEN_PREFIX_BYTES + EK_BYTES + LEN_PREFIX_BYTES + config.len()
        > KEY_MESSAGE_PLAINTEXT_BYTES
    {
        return Err(KeyMessageError::FieldLength);
    }
    if u16::from_be_bytes([config[1], config[2]]) != KEM_ML_KEM_768 {
        return Err(KeyMessageError::Config);
    }
    MlKemPublicKey::from_bytes(&config[header..suites_at]).map_err(|_| KeyMessageError::Config)?;
    let suites_len = u16::from_be_bytes([config[suites_at], config[suites_at + 1]]) as usize;
    let suites = &config[suites_at + LEN_PREFIX_BYTES..];
    if suites_len == 0 || suites_len % 4 != 0 || suites.len() != suites_len {
        return Err(KeyMessageError::Config);
    }
    if !suites.chunks_exact(4).any(|s| s == SUITE_HKDF_SHA256_CHACHA20POLY1305) {
        return Err(KeyMessageError::Config);
    }
    Ok(())
}

/// A receiver's ML-KEM-768 key for one session, stored as its 64-byte seed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MlKemSecretKey([u8; MLKEM_SEED_BYTES]);

impl MlKemSecretKey {
    #[cfg(feature = "pq")]
    pub(crate) fn generate() -> Self {
        let mut seed = [0u8; MLKEM_SEED_BYTES];
        hpke::rand_core::OsRng.fill_bytes(&mut seed);
        Self(seed)
    }

    #[cfg(all(test, feature = "pq"))]
    pub(crate) fn from_seed(seed: [u8; MLKEM_SEED_BYTES]) -> Self { Self(seed) }

    fn private_key(&self) -> MlKemPrivateKey {
        MlKemPrivateKey::from_bytes(&self.0).expect("every 64-byte seed is a valid private key")
    }

    pub(crate) fn encapsulation_key(&self) -> [u8; EK_BYTES] {
        let pk = <MlKem768 as Kem>::sk_to_pk(&self.private_key());
        let mut ek = [0u8; EK_BYTES];
        ek.copy_from_slice(&pk.to_bytes());
        ek
    }
}

impl fmt::Debug for MlKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlKemSecretKey([REDACTED])")
    }
}

impl Serialize for MlKemSecretKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for MlKemSecretKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| serde::de::Error::custom("ML-KEM seed must be 64 bytes"))
    }
}

/// What a party needs to seal or open the replies of a session whose Message A was
/// post-quantum: the secret exported from the inner Message A context and the ML-KEM
/// ciphertext that salts each reply key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReplySecret {
    secret: [u8; 32],
    mlkem_ciphertext: Vec<u8>,
}

impl fmt::Debug for ReplySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReplySecret([REDACTED])")
    }
}

impl ReplySecret {
    /// The AEAD key and nonce for the reply that carries `response_nonce`, following the
    /// response construction of RFC 9458 §4.4 with the ML-KEM ciphertext in place of `enc`.
    fn reply_key(&self, response_nonce: &[u8; NONCE_BYTES]) -> ([u8; 32], [u8; 12]) {
        let mut salt = self.mlkem_ciphertext.clone();
        salt.extend_from_slice(response_nonce);
        let prk = hkdf_extract(&salt, &self.secret);
        let mut key = [0u8; 32];
        let mut nonce = [0u8; 12];
        hkdf_expand(&prk, INFO_REPLY_KEY, &mut key);
        hkdf_expand(&prk, INFO_REPLY_NONCE, &mut nonce);
        (key, nonce)
    }
}

/// Encrypt a post-quantum Message A. `inner_rng` supplies the ML-KEM encapsulation randomness
/// and `outer_rng` the secp256k1 ephemeral key.
pub(crate) fn encrypt_message_a<R1, R2>(
    mut body: Vec<u8>,
    reply_pk: &HpkePublicKey,
    receiver_pk: &HpkePublicKey,
    ek: &[u8; EK_BYTES],
    outer_rng: &mut R1,
    inner_rng: &mut R2,
) -> Result<(Vec<u8>, ReplySecret), HpkeError>
where
    R1: CryptoRng + RngCore,
    R2: CryptoRng + RngCore,
{
    pad_plaintext(&mut body, PQ_PLAINTEXT_A_LENGTH)?;
    let ek = MlKemPublicKey::from_bytes(ek)?;
    let (mlkem_ct, mut inner_ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, MlKem768, _>(
        &OpModeS::Base,
        &ek,
        INFO_INNER_A,
        inner_rng,
    )?;
    let mut inner = mlkem_ct.to_bytes().to_vec();
    inner.extend(inner_ctx.seal(&body, &[])?);
    let mut secret = [0u8; 32];
    inner_ctx.export(EXPORT_INNER_B, &mut secret)?;
    let message_a = seal_message_a(&inner, reply_pk, receiver_pk, INFO_A_PQ, outer_rng)?;
    Ok((message_a, ReplySecret { secret, mlkem_ciphertext: mlkem_ct.to_bytes().to_vec() }))
}

/// Open a Message A as a receiver that offered the post-quantum layer.
///
/// The post-quantum form is tried first. A message whose post-quantum outer layer opens but
/// whose inner layer does not is rejected, never retried as classic.
pub(crate) fn decrypt_message_a(
    message_a: &[u8],
    receiver_sk: &HpkeSecretKey,
    mlkem_sk: &MlKemSecretKey,
) -> Result<(Vec<u8>, HpkePublicKey, Option<ReplySecret>), HpkeError> {
    let (inner, reply_pk) = match open_message_a(message_a, receiver_sk, INFO_A_PQ) {
        Ok(opened) => opened,
        Err(_) => {
            let (body, reply_pk) = crate::hpke::decrypt_message_a(message_a, receiver_sk)?;
            return Ok((body, reply_pk, None));
        }
    };
    let (mlkem_ct, ciphertext) =
        inner.split_at_checked(MLKEM_CT_BYTES).ok_or(HpkeError::PayloadTooShort)?;
    let enc = MlKemEncappedKey::from_bytes(mlkem_ct)?;
    let mut inner_ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, MlKem768>(
        &OpModeR::Base,
        &mlkem_sk.private_key(),
        &enc,
        INFO_INNER_A,
    )?;
    let body = inner_ctx.open(ciphertext, &[])?;
    let mut secret = [0u8; 32];
    inner_ctx.export(EXPORT_INNER_B, &mut secret)?;
    Ok((body, reply_pk, Some(ReplySecret { secret, mlkem_ciphertext: mlkem_ct.to_vec() })))
}

/// Encrypt a post-quantum Message B, the form every reply to a post-quantum Message A takes.
pub(crate) fn encrypt_message_b<R: CryptoRng + RngCore>(
    mut body: Vec<u8>,
    reply_secret: &ReplySecret,
    receiver_keypair: &HpkeKeyPair,
    reply_pk: &HpkePublicKey,
    rng: &mut R,
) -> Result<Vec<u8>, HpkeError> {
    pad_plaintext(&mut body, PQ_PLAINTEXT_B_LENGTH)?;
    let mut response_nonce = [0u8; NONCE_BYTES];
    rng.fill_bytes(&mut response_nonce);
    let (key, nonce) = reply_secret.reply_key(&response_nonce);
    let tag = aead_seal(&key, &nonce, &mut body);
    let mut inner = response_nonce.to_vec();
    inner.extend(body);
    inner.extend(tag);
    seal_message_b(&inner, receiver_keypair, reply_pk, INFO_B_PQ, rng)
}

/// Open a post-quantum Message B. A classic Message B never opens here, so a sender that sent a
/// post-quantum Message A rejects it.
pub(crate) fn decrypt_message_b(
    message_b: &[u8],
    reply_secret: &ReplySecret,
    receiver_pk: HpkePublicKey,
    reply_sk: &HpkeSecretKey,
) -> Result<Vec<u8>, HpkeError> {
    let inner = open_message_b(message_b, receiver_pk, reply_sk, INFO_B_PQ)?;
    if inner.len() < NONCE_BYTES + POLY1305_TAG_SIZE {
        return Err(HpkeError::PayloadTooShort);
    }
    let (response_nonce, rest) = inner.split_at(NONCE_BYTES);
    let (ciphertext, tag) = rest.split_at(rest.len() - POLY1305_TAG_SIZE);
    let response_nonce: [u8; NONCE_BYTES] =
        response_nonce.try_into().expect("split at the nonce length");
    let (key, nonce) = reply_secret.reply_key(&response_nonce);
    let mut body = ciphertext.to_vec();
    aead_open(&key, &nonce, &mut body, tag)
        .map_err(|_| HpkeError::Hpke(hpke::HpkeError::OpenError))?;
    Ok(body)
}

/// A deterministic RNG over a 32-byte seed: block `i` is `SHA256(seed || u64be(i))`.
///
/// A sender draws the ML-KEM randomness of its Message A from a seed stored with the session,
/// so a resumed or retried request produces the same inner ciphertext and the reply key still
/// matches whichever copy the receiver read. The plaintext is the same each time, so equal
/// ciphertexts reveal nothing.
pub(crate) struct SeededRng {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl SeededRng {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0, block: [0u8; 32], used: 32 }
    }
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.used == self.block.len() {
                let mut engine = sha256::Hash::engine();
                engine.input(&self.seed);
                engine.input(&self.counter.to_be_bytes());
                self.block = sha256::Hash::from_engine(engine).to_byte_array();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), hpke::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeededRng {}

/// HKDF-Extract with SHA-256 (RFC 5869 §2.2). An empty salt is the same HMAC key as 32 zeros.
fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut engine = HmacEngine::<sha256::Hash>::new(salt);
    engine.input(ikm);
    Hmac::from_engine(engine).to_byte_array()
}

/// HKDF-Expand with SHA-256 (RFC 5869 §2.3) for outputs of at most 32 bytes, the only lengths
/// used here.
fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    debug_assert!(out.len() <= 32);
    let mut engine = HmacEngine::<sha256::Hash>::new(prk);
    engine.input(info);
    engine.input(&[1u8]);
    let block = Hmac::from_engine(engine).to_byte_array();
    out.copy_from_slice(&block[..out.len()]);
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], content: &mut [u8]) -> [u8; POLY1305_TAG_SIZE] {
    chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(*key),
        chacha20_poly1305::Nonce::new(*nonce),
    )
    .encrypt(content, None)
}

fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    content: &mut [u8],
    tag: &[u8],
) -> Result<(), chacha20_poly1305::Error> {
    let tag: [u8; POLY1305_TAG_SIZE] = tag.try_into().expect("callers split off 16 bytes");
    chacha20_poly1305::ChaCha20Poly1305::new(
        chacha20_poly1305::Key::new(*key),
        chacha20_poly1305::Nonce::new(*nonce),
    )
    .decrypt(content, tag, None)
}

/// Why a key message or a post-quantum key configuration was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyMessageError {
    /// The key message is not 7168 bytes.
    #[cfg(feature = "pq")]
    Length(usize),
    /// The key message does not decrypt under the key derived from the commitment.
    #[cfg(feature = "pq")]
    Decryption,
    /// A length field overruns the key message, or a configuration is too long to fit one.
    FieldLength,
    /// The keys do not hash to the URI's commitment.
    #[cfg(feature = "pq")]
    CommitmentMismatch,
    /// The encapsulation key fails the FIPS 203 encapsulation key check.
    #[cfg(feature = "pq")]
    InvalidEncapsulationKey,
    /// The ML-KEM-768 configuration is malformed or lacks HKDF-SHA256 with ChaCha20Poly1305.
    Config,
}

impl fmt::Display for KeyMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use KeyMessageError::*;
        match self {
            #[cfg(feature = "pq")]
            Length(len) => write!(f, "key message is {len} bytes, expected {PADDED_MESSAGE_BYTES}"),
            #[cfg(feature = "pq")]
            Decryption => write!(f, "key message does not decrypt under the URI's commitment"),
            FieldLength => write!(f, "key message field overruns the message"),
            #[cfg(feature = "pq")]
            CommitmentMismatch => write!(f, "keys do not match the URI's commitment"),
            #[cfg(feature = "pq")]
            InvalidEncapsulationKey => write!(f, "invalid ML-KEM-768 encapsulation key"),
            Config => write!(
                f,
                "key configuration is not ML-KEM-768 with HKDF-SHA256 and ChaCha20Poly1305"
            ),
        }
    }
}

impl std::error::Error for KeyMessageError {}

#[cfg(all(test, feature = "pq"))]
mod vectors;
