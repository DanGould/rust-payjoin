use std::io;
use std::sync::Arc;

use lazy_static::lazy_static;
use payjoin_test_utils::bitcoind::AddressType;
use payjoin_test_utils::relay_scenarios::{self, ReceiverSetup};
use payjoin_test_utils::{
    bitcoind, EXAMPLE_URL, INVALID_PSBT, ORIGINAL_PSBT, PAYJOIN_PROPOSAL,
    PAYJOIN_PROPOSAL_WITH_SENDER_INFO, QUERY_PARAMS, RECEIVER_INPUT_CONTRIBUTION,
};
use serde_json::Value;
use tokio::runtime::Runtime;
use tokio::sync::{oneshot, Mutex};
use tokio::task::AbortHandle;

lazy_static! {
    static ref RUNTIME: Arc<std::sync::Mutex<Runtime>> =
        Arc::new(std::sync::Mutex::new(Runtime::new().expect("Failed to create Tokio runtime")));
}

#[derive(uniffi::Object)]
pub struct BitcoindEnv {
    pub bitcoind: Arc<BitcoindInstance>,
    pub receiver: Arc<RpcClient>,
    pub sender: Arc<RpcClient>,
}

#[uniffi::export]
impl BitcoindEnv {
    pub fn get_receiver(&self) -> Arc<RpcClient> { self.receiver.clone() }

    pub fn get_sender(&self) -> Arc<RpcClient> { self.sender.clone() }

    pub fn get_bitcoind(&self) -> Arc<BitcoindInstance> { self.bitcoind.clone() }
}

#[derive(uniffi::Object)]
pub struct BitcoindInstance {
    _inner: bitcoind::BitcoinD,
}

#[derive(uniffi::Object)]
pub struct RpcClient {
    inner: bitcoind::Client,
}

#[uniffi::export]
impl RpcClient {
    pub fn call(&self, method: String, params: Vec<Option<String>>) -> Result<String, FfiError> {
        let parsed_params: Vec<Value> = params
            .into_iter()
            .map(|param| match param {
                Some(p) => serde_json::from_str(&p).unwrap_or(Value::String(p)),
                None => Value::Null,
            })
            .collect();

        let result = self
            .inner
            .call::<Value>(&method, &parsed_params)
            .map_err(|e| FfiError::new(format!("RPC call failed: {e}")))?;

        serde_json::to_string(&result)
            .map_err(|e| FfiError::new(format!("Serialization error: {e}")))
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, uniffi::Error)]
pub enum FfiError {
    #[error("Init error: {0}")]
    InitError(String),
    #[error("Rpc error: {0}")]
    RpcError(String),
    #[error("{0}")]
    Message(String),
}

impl FfiError {
    pub fn new(msg: impl Into<String>) -> Self { FfiError::Message(msg.into()) }
}

#[derive(Debug, thiserror::Error, uniffi::Object)]
#[uniffi::export(Debug, Display)]
#[error(transparent)]
pub struct BoxSendSyncError(#[from] payjoin_test_utils::BoxSendSyncError);

impl From<io::Error> for BoxSendSyncError {
    fn from(err: io::Error) -> Self { payjoin_test_utils::BoxSendSyncError::from(err).into() }
}

#[uniffi::export]
pub fn init_tracing() { payjoin_test_utils::init_tracing(); }

#[derive(uniffi::Object)]
pub struct JoinHandle(
    #[allow(dead_code)]
    Arc<tokio::task::JoinHandle<Result<(), payjoin_test_utils::BoxSendSyncError>>>,
);

#[derive(uniffi::Object)]
pub struct TestServices(pub(crate) Mutex<payjoin_test_utils::TestServices>);

impl From<payjoin_test_utils::TestServices> for TestServices {
    fn from(value: payjoin_test_utils::TestServices) -> Self { Self(Mutex::new(value)) }
}

impl From<TestServices> for payjoin_test_utils::TestServices {
    fn from(value: TestServices) -> Self { value.0.into_inner() }
}

#[uniffi::export]
impl TestServices {
    #[uniffi::constructor]
    pub fn initialize() -> Result<Self, BoxSendSyncError> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        let service = runtime.block_on(async {
            payjoin_test_utils::TestServices::initialize().await.map_err(|e| {
                eprintln!("Initialization failed: {e}");
                BoxSendSyncError::from(e)
            })
        })?;
        Ok(TestServices(Mutex::new(service)))
    }

    pub fn cert(&self) -> Vec<u8> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.cert() })
    }

    pub fn directory_url(&self) -> String {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.directory_url() })
    }

    pub fn take_directory_handle(&self) -> JoinHandle {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime
            .block_on(async { JoinHandle(Arc::new(self.0.lock().await.take_directory_handle())) })
    }

    pub fn ohttp_relay_url(&self) -> String {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.ohttp_relay_url() })
    }

    pub fn ohttp_gateway_url(&self) -> String {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async { self.0.lock().await.ohttp_gateway_url() })
    }

    pub fn take_ohttp_relay_handle(&self) -> JoinHandle {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime
            .block_on(async { JoinHandle(Arc::new(self.0.lock().await.take_ohttp_relay_handle())) })
    }

    pub fn wait_for_services_ready(&self) -> Result<(), BoxSendSyncError> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async {
            self.0
                .lock()
                .await
                .wait_for_services_ready()
                .await
                .map_err(|e| payjoin_test_utils::BoxSendSyncError::from(e).into())
        })
    }

    pub fn fetch_ohttp_keys(&self) -> Result<crate::OhttpKeys, BoxSendSyncError> {
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        runtime.block_on(async {
            self.0
                .lock()
                .await
                .fetch_ohttp_keys()
                .await
                .map(Into::into)
                .map_err(|e| payjoin_test_utils::BoxSendSyncError::from(e).into())
        })
    }
}

/// A way for relays to fail while a receiver polls through them. See
/// `payjoin_test_utils::relay_scenarios` for what each one checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RelayScenario {
    /// The relay in use stops answering but keeps connections open. Fails a
    /// receiver whose relay requests have no timeout.
    RelayStallsMidSession,
    /// The first relay fails, then recovers as the second one fails. Fails a
    /// receiver that never tries a failed relay again.
    FailedRelayRecovers,
    /// Every relay answers just after the longest time a directory holds a
    /// poll. Fails a receiver whose relay timeout is shorter than that.
    SlowRelayIsNotAbandoned,
}

/// What to configure the receiver under test with.
#[derive(uniffi::Record)]
pub struct RelayScenarioSetup {
    /// The directory to create the session with.
    pub directory: String,
    /// The relays to poll through.
    pub relays: Vec<String>,
    /// The directory's OHTTP keys.
    pub ohttp_keys: Arc<crate::OhttpKeys>,
    /// The DER certificate the directory serves, for a receiver that fetches
    /// the OHTTP keys itself.
    pub cert: Vec<u8>,
}

/// A [`RelayScenario`] running against a receiver written in the calling
/// language.
///
/// Start one, start a receiver with its [`setup`](Self::setup) within a
/// minute, then await the [`verdict`](Self::verdict) while the receiver polls.
/// The directory and relays stop with the scenario.
#[derive(uniffi::Object)]
pub struct RelayScenarioRun {
    setup: ReceiverSetup,
    verdict: Mutex<Option<oneshot::Receiver<Result<(), String>>>>,
    task: AbortHandle,
}

#[uniffi::export]
impl RelayScenarioRun {
    /// Start a directory and two relays on 127.0.0.1 and begin the scenario.
    #[uniffi::constructor]
    pub fn start(scenario: RelayScenario) -> Result<Self, FfiError> {
        let (setup_tx, setup_rx) = oneshot::channel();
        let (verdict_tx, verdict_rx) = oneshot::channel();
        let runtime = RUNTIME.lock().expect("Lock should not be poisoned");
        let task = runtime
            .spawn(async move {
                let start = |setup| async move {
                    setup_tx.send(setup).map_err(|_| "the scenario was dropped while starting")?;
                    Ok(())
                };
                let result = match scenario {
                    RelayScenario::RelayStallsMidSession =>
                        relay_scenarios::relay_stalls_mid_session(start).await,
                    RelayScenario::FailedRelayRecovers =>
                        relay_scenarios::failed_relay_recovers(start).await,
                    RelayScenario::SlowRelayIsNotAbandoned =>
                        relay_scenarios::slow_relay_is_not_abandoned(start).await,
                };
                let _ = verdict_tx.send(result.map_err(|e| e.to_string()));
            })
            .abort_handle();
        match runtime.block_on(setup_rx) {
            Ok(setup) => Ok(Self { setup, verdict: Mutex::new(Some(verdict_rx)), task }),
            // The scenario ended before it had a setup to give out.
            Err(_) => {
                let reason = match runtime.block_on(verdict_rx) {
                    Ok(Err(reason)) => reason,
                    _ => "the scenario stopped while starting".to_string(),
                };
                Err(FfiError::InitError(reason))
            }
        }
    }

    pub fn setup(&self) -> Result<RelayScenarioSetup, FfiError> {
        let ohttp_keys = crate::OhttpKeys::decode(self.setup.ohttp_keys.clone())
            .map_err(|e| FfiError::new(e.to_string()))?;
        Ok(RelayScenarioSetup {
            directory: self.setup.directory.clone(),
            relays: self.setup.relays.clone(),
            ohttp_keys: Arc::new(ohttp_keys),
            cert: self.setup.cert_der.clone(),
        })
    }

    /// Wait for the scenario to finish. Returns an error if the receiver
    /// misbehaved, saying what was expected of it and listing the requests
    /// each relay saw. Can be called once.
    pub async fn verdict(&self) -> Result<(), FfiError> {
        let verdict = self
            .verdict
            .lock()
            .await
            .take()
            .ok_or_else(|| FfiError::new("the verdict was already taken"))?;
        verdict
            .await
            .map_err(|_| FfiError::new("the scenario stopped before its verdict"))?
            .map_err(FfiError::Message)
    }
}

impl Drop for RelayScenarioRun {
    fn drop(&mut self) { self.task.abort(); }
}

#[uniffi::export]
pub fn init_bitcoind_sender_receiver() -> Result<Arc<BitcoindEnv>, FfiError> {
    let (bitcoind, receiver, sender) = payjoin_test_utils::init_bitcoind_sender_receiver(
        Some(AddressType::Bech32),
        Some(AddressType::Bech32),
    )
    .map_err(|e| FfiError::InitError(e.to_string()))?;

    Ok(Arc::new(BitcoindEnv {
        bitcoind: Arc::new(BitcoindInstance { _inner: bitcoind }),
        receiver: Arc::new(RpcClient { inner: receiver }),
        sender: Arc::new(RpcClient { inner: sender }),
    }))
}

/// Like [`init_bitcoind_sender_receiver`], but both wallets are funded with
/// Taproot (P2TR) coins.
#[uniffi::export]
pub fn init_bitcoind_sender_receiver_taproot() -> Result<Arc<BitcoindEnv>, FfiError> {
    let (bitcoind, receiver, sender) = payjoin_test_utils::init_bitcoind_sender_receiver(
        Some(AddressType::Bech32m),
        Some(AddressType::Bech32m),
    )
    .map_err(|e| FfiError::InitError(e.to_string()))?;

    Ok(Arc::new(BitcoindEnv {
        bitcoind: Arc::new(BitcoindInstance { _inner: bitcoind }),
        receiver: Arc::new(RpcClient { inner: receiver }),
        sender: Arc::new(RpcClient { inner: sender }),
    }))
}

#[uniffi::export]
pub fn example_url() -> String { EXAMPLE_URL.to_string() }

#[uniffi::export]
pub fn query_params() -> String { QUERY_PARAMS.to_string() }

#[uniffi::export]
pub fn original_psbt() -> String { ORIGINAL_PSBT.to_string() }

#[uniffi::export]
pub fn invalid_psbt() -> String { INVALID_PSBT.to_string() }

#[uniffi::export]
pub fn payjoin_proposal() -> String { PAYJOIN_PROPOSAL.to_string() }

#[uniffi::export]
pub fn payjoin_proposal_with_sender_info() -> String {
    PAYJOIN_PROPOSAL_WITH_SENDER_INFO.to_string()
}

#[uniffi::export]
pub fn receiver_input_contribution() -> String { RECEIVER_INPUT_CONTRIBUTION.to_string() }
