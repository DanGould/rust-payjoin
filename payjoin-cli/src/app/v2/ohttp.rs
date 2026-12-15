//! OHTTP relay and payjoin directory selection / key bootstrapping for the payjoin-cli.
//!
//! `post_via_relay` has a [`RelayExchange`] send its request through the
//! configured relays with the library's relay loop, which tries them in the
//! session's order, moves on from a relay that fails, and stops at the
//! directory's answer. Every attempt is recorded in the database so
//! `payjoin-cli relay-stats` can show how often each relay has failed. A
//! relay that failed is left out of requests for [`RELAY_DEMOTION`], so a
//! relay that stalls costs one timeout and not one per poll, unless every
//! relay has failed recently. A transient rejection from the directory and
//! a request that every relay failed are handed back so the user can resume
//! the session later.
//!
//! Directories that fail are excluded from future selections for the lifetime
//! of the [`MailroomManager`].
//!
//! `unwrap_ohttp_keys_or_else_fetch_from_directory` returns user-supplied keys
//! when present, otherwise fetches OHTTP keys from the given directory through
//! the relays in random order. It fails when an `https` directory answers with
//! an error or unusable keys, which no other relay would change, or when every
//! relay fails, and the caller then drops the directory. Once a directory is
//! chosen for a session it must not change. The directory is embedded in the
//! BIP21 URI at session creation and recovered from the session event log on
//! resume.
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use payjoin::relay::{RelayError, RelayFault, RelayHttp, RelayHttpError};
use payjoin::Url;

use super::relay_exchange::{Processed, RelayExchange, RelayOutcome, RequestExpiry};
use super::Config;
use crate::app::relay_agent;
use crate::db::Database;

/// How long a relay that failed a request is left out of later requests.
const RELAY_DEMOTION: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone)]
pub struct MailroomManager {
    config: Config,
    db: Arc<Database>,
    failed_directories: Arc<Mutex<Vec<Url>>>,
    /// When each relay last failed a request.
    failed_relays: Arc<Mutex<HashMap<String, Instant>>>,
}

impl MailroomManager {
    pub fn new(config: Config, db: Arc<Database>) -> Self {
        MailroomManager {
            config,
            db,
            failed_directories: Arc::new(Mutex::new(Vec::new())),
            failed_relays: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn add_failed_directory(&self, directory: Url) {
        self.failed_directories.lock().expect("Lock should not be poisoned").push(directory);
    }

    /// The configured relays in a new random order.
    pub fn shuffled_relays(&self) -> Result<Vec<Url>> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;
        let mut relays = self.config.v2()?.ohttp_relays.clone();
        if relays.is_empty() {
            return Err(anyhow!("No OHTTP relays configured"));
        }
        relays.shuffle(&mut payjoin::bitcoin::key::rand::thread_rng());
        Ok(relays)
    }

    /// The configured relays that have not failed within
    /// [`RELAY_DEMOTION`].
    fn healthy_relays(&self) -> Result<Vec<Url>> {
        let relays = &self.config.v2()?.ohttp_relays;
        if relays.is_empty() {
            return Err(anyhow!("No OHTTP relays configured"));
        }
        let failed = self.failed_relays.lock().expect("Lock should not be poisoned");
        Ok(relays
            .iter()
            .filter(|relay| {
                failed.get(relay.as_str()).is_none_or(|at| at.elapsed() >= RELAY_DEMOTION)
            })
            .cloned()
            .collect())
    }

    /// Send `state`'s request through the relays until the directory
    /// answers or every relay fails, and save the session's transition.
    ///
    /// The relays that failed recently are left out, unless that leaves
    /// none the session can use. A transient rejection and a request that
    /// every relay failed both return [`RelayOutcome::Transient`] with the
    /// reason, to be retried later. Returns an error only if building the
    /// request fails for a reason other than expiry, or if no relay can
    /// reach the session's directory.
    pub(crate) async fn post_via_relay<S: RelayExchange>(
        &self,
        state: S,
        persister: &S::Persister,
    ) -> Result<RelayOutcome<S>> {
        let http = RecordingHttp { client: relay_agent(&self.config)?, manager: self };
        let mut result = state.send(&self.healthy_relays()?, &http).await;
        if matches!(result, Err(RelayError::NoRelay)) {
            result = state.send(&self.config.v2()?.ohttp_relays, &http).await;
        }
        match result {
            Ok(transition) => Ok(match S::save(transition, persister) {
                Processed::Done(output) => RelayOutcome::Done(output),
                Processed::Transient(current, message) => {
                    tracing::debug!("Directory response rejected: {message}");
                    RelayOutcome::Transient(current, message)
                }
                Processed::Fatal(e) | Processed::Storage(e) => RelayOutcome::Failed(e),
            }),
            Err(RelayError::Request(e)) if e.expired() => Ok(RelayOutcome::Expired),
            Err(RelayError::Request(e)) => Err(e.into()),
            Err(e @ RelayError::NoRelay) => Err(anyhow!("{e}")),
            Err(e @ RelayError::AllFailed(_)) => Ok(RelayOutcome::Transient(state, e.to_string())),
        }
    }

    /// Record a request that `relay` forwarded. A database error is logged
    /// and otherwise ignored so that it cannot fail the request.
    pub fn record_relay_success(&self, relay: &Url) {
        if let Err(e) = self.db.record_relay_success(relay.as_str()) {
            tracing::warn!("Failed to record success for relay {relay}: {e}");
        }
    }

    /// Record a request that failed at `relay`. A database error is logged
    /// and otherwise ignored so that it cannot fail the request.
    pub fn record_relay_failure(&self, relay: &Url, error: impl fmt::Display) {
        if let Err(e) = self.db.record_relay_failure(relay.as_str(), &error.to_string()) {
            tracing::warn!("Failed to record failure for relay {relay}: {e}");
        }
    }

    pub fn choose_directory(&self) -> Result<Url> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;
        let directories = &self.config.v2()?.pj_directories;
        let failed_directories =
            self.failed_directories.lock().expect("Lock should not be poisoned");
        let remaining_directories: Vec<_> =
            directories.iter().filter(|d| !failed_directories.contains(d)).cloned().collect();

        if remaining_directories.is_empty() {
            return Err(anyhow!("No valid directories available"));
        }

        remaining_directories
            .choose(&mut payjoin::bitcoin::key::rand::thread_rng())
            .cloned()
            .ok_or_else(|| anyhow!("Failed to select from remaining directories"))
    }

    pub(crate) async fn unwrap_ohttp_keys_or_else_fetch_from_directory(
        &self,
        directory: &Url,
    ) -> Result<ValidatedOhttpKeys> {
        if let Some(ohttp_keys) = self.config.v2()?.ohttp_keys.clone() {
            return Ok(ValidatedOhttpKeys { ohttp_keys });
        }
        self.fetch_ohttp_keys_from_directory(directory).await
    }

    async fn fetch_ohttp_keys_from_directory(&self, directory: &Url) -> Result<ValidatedOhttpKeys> {
        self.fetch_ohttp_keys_via(self.shuffled_relays()?, directory).await
    }

    /// Fetch OHTTP keys from `directory`, trying `relays` in the given order.
    async fn fetch_ohttp_keys_via(
        &self,
        relays: Vec<Url>,
        directory: &Url,
    ) -> Result<ValidatedOhttpKeys> {
        #[cfg(feature = "_manual-tls")]
        let cert_der = match self.config.root_certificate.as_ref() {
            Some(cert_path) => Some(std::fs::read(cert_path)?),
            None => None,
        };

        let relay_count = relays.len();
        let mut last_error = None;
        for relay in relays {
            let ohttp_keys = {
                #[cfg(feature = "_manual-tls")]
                {
                    if let Some(cert_der) = cert_der.as_ref() {
                        payjoin::io::fetch_ohttp_keys_with_cert(
                            relay.as_str(),
                            directory.as_str(),
                            cert_der,
                        )
                        .await
                    } else {
                        payjoin::io::fetch_ohttp_keys(relay.as_str(), directory.as_str()).await
                    }
                }
                #[cfg(not(feature = "_manual-tls"))]
                payjoin::io::fetch_ohttp_keys(relay.as_str(), directory.as_str()).await
            };

            match ohttp_keys {
                Ok(keys) => {
                    self.record_relay_success(&relay);
                    return Ok(ValidatedOhttpKeys { ohttp_keys: keys });
                }
                // The relay only tunnels TLS to an https directory, so it
                // delivered the directory's answer, and every other relay
                // would reach the same directory.
                Err(e) if directory.scheme() == "https" && e.is_directory_response_error() => {
                    tracing::debug!("Directory {directory} rejected OHTTP keys request: {e:?}");
                    self.record_relay_success(&relay);
                    return Err(anyhow!("Failed to fetch OHTTP keys from {directory}: {e}"));
                }
                // Any other failure counts against the relay and moves on to
                // the next one. That includes a directory answer over http,
                // which the relay could have changed.
                Err(e) => {
                    tracing::debug!("Failed to fetch OHTTP keys via relay {relay}: {e:?}");
                    self.record_relay_failure(&relay, &e);
                    last_error = Some(e);
                }
            }
        }
        Err(anyhow!(
            "Failed to fetch OHTTP keys from {directory} via all {relay_count} relays, last error: {}",
            last_error.map(|e| e.to_string()).unwrap_or_default()
        ))
    }
}

/// The CLI's HTTP client, recording each relay's result in the database.
struct RecordingHttp<'a> {
    client: reqwest::Client,
    manager: &'a MailroomManager,
}

impl RelayHttp for RecordingHttp<'_> {
    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
        timeout: Duration,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, RelayHttpError>> + Send {
        RelayHttp::post(&self.client, url, content_type, body, timeout, max_bytes)
    }

    fn record(&self, relay: &Url, fault: Option<&RelayFault>) {
        match fault {
            None => self.manager.record_relay_success(relay),
            Some(fault) => {
                tracing::debug!("Request through relay {relay} failed: {fault}");
                self.manager.record_relay_failure(relay, fault);
                self.manager
                    .failed_relays
                    .lock()
                    .expect("Lock should not be poisoned")
                    .insert(relay.to_string(), Instant::now());
            }
        }
    }
}

pub(crate) struct ValidatedOhttpKeys {
    pub(crate) ohttp_keys: payjoin::OhttpKeys,
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use clap::Parser;
    use payjoin::persist::OptionalTransitionOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::cli::Cli;
    use crate::db::v2::ReceiverPersister;

    /// Never contacted: the relay answers in its place.
    const DIRECTORY: &str = "http://directory.invalid/";

    struct MockRelay {
        url: Url,
        requests: Arc<AtomicUsize>,
    }

    impl MockRelay {
        fn requests(&self) -> usize { self.requests.load(Ordering::SeqCst) }
    }

    /// An HTTP response with `status` and `body` that closes the connection.
    fn http_response(status: &str, body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    /// Start an HTTP proxy that answers every request with `status` and `body`.
    async fn mock_relay(status: &'static str, body: Vec<u8>) -> MockRelay {
        mock_relay_raw(http_response(status, &body)).await
    }

    /// Start an HTTP proxy that reads each request and then writes `response`
    /// as is and closes the connection.
    async fn mock_relay_raw(response: Vec<u8>) -> MockRelay {
        mock_relay_with(move |_| response.clone()).await
    }

    /// Start an HTTP proxy that acts as the directory's OHTTP gateway. It
    /// decapsulates each request with the test keys and answers with an
    /// encapsulated response that has `status` and no content.
    async fn mock_gateway_relay(status: u16) -> MockRelay {
        mock_relay_with(move |request| {
            let body = payjoin_test_utils::ohttp_gateway_status_response(request, status);
            http_response("200 OK", &body)
        })
        .await
    }

    /// Start an HTTP proxy that reads each request, writes `respond` applied
    /// to the request body, and closes the connection.
    async fn mock_relay_with(
        respond: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> MockRelay {
        let respond = Arc::new(respond);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let respond = respond.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_len, request_len) = loop {
                        if let Some(head_len) = head_len(&buf) {
                            break (head_len, head_len + content_length(&buf[..head_len]));
                        }
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    while buf.len() < request_len {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let response = respond(&buf[head_len..request_len]);
                    let _ = stream.write_all(&response).await;
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}")).expect("relay URL should be valid");
        MockRelay { url, requests }
    }

    /// The length of the request head, including the blank line, once it has
    /// all arrived.
    fn head_len(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
    }

    /// The request's `Content-Length`, or 0 if it has none.
    fn content_length(head: &[u8]) -> usize {
        String::from_utf8_lossy(head)
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, value)| value.trim().parse().ok())
            .unwrap_or(0)
    }

    fn manager(relays: &[&MockRelay], db_dir: &Path) -> (MailroomManager, Arc<Database>) {
        manager_with_args(relays, db_dir, &[])
    }

    /// [`manager`], with `args` added to the command line.
    fn manager_with_args(
        relays: &[&MockRelay],
        db_dir: &Path,
        args: &[&str],
    ) -> (MailroomManager, Arc<Database>) {
        // `main` is not run in unit tests, and reqwest has no fallback
        // provider. Another test may have installed it already.
        let _ = crate::install_crypto_provider();
        let relays = relays.iter().map(|r| r.url.as_str()).collect::<Vec<_>>().join(",");
        let mut command_line =
            vec!["payjoin-cli", "--ohttp-relays", &relays, "--pj-directories", DIRECTORY];
        command_line.extend_from_slice(args);
        command_line.push("history");
        let cli = Cli::parse_from(command_line);
        let config = Config::new(&cli).expect("config should be valid");
        let db = Arc::new(
            Database::create(db_dir.join("payjoin.sqlite")).expect("database should open"),
        );
        (MailroomManager::new(config, db.clone()), db)
    }

    fn stats_for(db: &Database, relay: &MockRelay) -> Option<crate::db::v2::RelayStats> {
        db.get_relay_stats()
            .expect("query should succeed")
            .into_iter()
            .find(|s| s.relay_url == relay.url.as_str())
    }

    /// An error status from one relay does not stop the others being tried,
    /// and every relay that fails is counted.
    #[tokio::test]
    async fn error_status_falls_through_to_every_relay() {
        let a = mock_relay("503 Service Unavailable", vec![]).await;
        let b = mock_relay("503 Service Unavailable", vec![]).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&a, &b], tmp.path());
        let directory = Url::parse(DIRECTORY).expect("directory URL should be valid");

        let err = manager
            .fetch_ohttp_keys_from_directory(&directory)
            .await
            .err()
            .expect("every relay failed");
        assert!(err.to_string().contains("via all 2 relays"), "unexpected error: {err}");

        for relay in [&a, &b] {
            assert_eq!(relay.requests(), 1, "{}", relay.url);
            let stats = stats_for(&db, relay).expect("relay should be recorded");
            assert_eq!((stats.successes, stats.failures), (0, 1), "{}", relay.url);
            let last_error = stats.last_error.expect("failure should store its error");
            assert!(last_error.contains("503"), "unexpected error: {last_error}");
        }
    }

    /// Start a TLS server for `localhost`, like an `https` directory, that
    /// answers every request with `response`. Returns its port and the DER
    /// certificate to trust.
    #[cfg(feature = "_manual-tls")]
    async fn mock_tls_directory(response: Vec<u8>) -> (u16, Vec<u8>) {
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        // `ServerConfig::builder` needs the process-wide provider, which this
        // may be the first to use. Another test may have installed it already.
        let _ = crate::install_crypto_provider();
        let cert_key = payjoin_test_utils::local_cert_key();
        let cert_der = cert_key.cert.der().to_vec();
        let key = PrivateKeyDer::try_from(cert_key.signing_key.serialize_der())
            .expect("key should parse");
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .expect("TLS config should build");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let port = listener.local_addr().expect("listener should have an address").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let response = response.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else { return };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while head_len(&buf).is_none() {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (port, cert_der)
    }

    /// Start an HTTP proxy that accepts every CONNECT and tunnels it to the
    /// local `port`, the way a relay forwards a request for OHTTP keys. It
    /// answers any other request itself with an empty 200, the way a relay
    /// can forge a reply to a request it forwards in the clear.
    #[cfg(feature = "_manual-tls")]
    async fn mock_connect_relay(port: u16) -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind should succeed");
        let addr = listener.local_addr().expect("listener should have an address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_len = loop {
                        if let Some(head_len) = head_len(&buf) {
                            break head_len;
                        }
                        match client.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    if !buf.starts_with(b"CONNECT ") {
                        let _ = client.write_all(&http_response("200 OK", &[])).await;
                        return;
                    }
                    let Ok(mut upstream) =
                        tokio::net::TcpStream::connect(("127.0.0.1", port)).await
                    else {
                        return;
                    };
                    if client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err()
                        || upstream.write_all(&buf[head_len..]).await.is_err()
                    {
                        return;
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        let url = Url::parse(&format!("http://{addr}")).expect("relay URL should be valid");
        MockRelay { url, requests }
    }

    /// An `https` directory answers through a TLS tunnel the relay cannot
    /// change, so its error status is not retried through another relay, and
    /// the relay that delivered it counts as a success.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn https_directory_error_stops_at_the_relay() {
        let (port, cert_der) =
            mock_tls_directory(http_response("503 Service Unavailable", &[])).await;
        let first = mock_connect_relay(port).await;
        let second = mock_connect_relay(port).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let cert_path = tmp.path().join("directory.der");
        std::fs::write(&cert_path, cert_der).expect("certificate should be written");
        let cert_path = cert_path.to_str().expect("path should be UTF-8");
        let (manager, db) =
            manager_with_args(&[&first, &second], tmp.path(), &["--root-certificate", cert_path]);
        let directory = Url::parse(&format!("https://localhost:{port}/"))
            .expect("directory URL should be valid");

        let err = manager
            .fetch_ohttp_keys_via(urls(&[&first, &second]), &directory)
            .await
            .err()
            .expect("the directory returned an error");

        assert!(err.to_string().contains("503"), "unexpected error: {err}");
        assert_eq!((first.requests(), second.requests()), (1, 0));
        assert_eq!(counts(&db, &first), Some((1, 0)));
        assert_eq!(counts(&db, &second), None);
    }

    /// An `https` directory that redirects to `http` would let the relay
    /// answer in the clear, so the fetch refuses the redirect and the relay
    /// counts as a failure, not a source of the directory's answer.
    #[cfg(feature = "_manual-tls")]
    #[tokio::test]
    async fn https_directory_downgrade_counts_against_the_relay() {
        let response = b"HTTP/1.1 302 Found\r\n\
            Location: http://localhost/.well-known/ohttp-gateway\r\n\
            Content-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
        let (port, cert_der) = mock_tls_directory(response).await;
        let first = mock_connect_relay(port).await;
        let second = mock_connect_relay(port).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let cert_path = tmp.path().join("directory.der");
        std::fs::write(&cert_path, cert_der).expect("certificate should be written");
        let cert_path = cert_path.to_str().expect("path should be UTF-8");
        let (manager, db) =
            manager_with_args(&[&first, &second], tmp.path(), &["--root-certificate", cert_path]);
        let directory = Url::parse(&format!("https://localhost:{port}/"))
            .expect("directory URL should be valid");

        let err = manager
            .fetch_ohttp_keys_via(urls(&[&first, &second]), &directory)
            .await
            .err()
            .expect("every relay failed");

        assert!(err.to_string().contains("via all 2 relays"), "unexpected error: {err}");
        assert_eq!((first.requests(), second.requests()), (1, 1));
        assert_eq!(counts(&db, &first), Some((0, 1)));
        assert_eq!(counts(&db, &second), Some((0, 1)));
    }

    /// After a relay returns an error status, keys are fetched through the
    /// next relay.
    #[tokio::test]
    async fn error_status_does_not_prevent_fetch_via_another_relay() {
        let bad = mock_relay("503 Service Unavailable", vec![]).await;
        let good = mock_relay("200 OK", payjoin_test_utils::ohttp_key_config_bytes()).await;
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db) = manager(&[&bad, &good], tmp.path());
        let directory = Url::parse(DIRECTORY).expect("directory URL should be valid");

        // Try the bad relay first, so the fall-through always runs.
        let relays = vec![bad.url.clone(), good.url.clone()];
        manager.fetch_ohttp_keys_via(relays, &directory).await.expect("keys should be fetched");

        assert_eq!(bad.requests(), 1);
        assert_eq!(good.requests(), 1);
        let bad_stats = stats_for(&db, &bad).expect("bad relay should be recorded");
        assert_eq!((bad_stats.successes, bad_stats.failures), (0, 1));
        let good_stats = stats_for(&db, &good).expect("good relay should be recorded");
        assert_eq!((good_stats.successes, good_stats.failures), (1, 0));
    }

    fn urls(relays: &[&MockRelay]) -> Vec<Url> { relays.iter().map(|r| r.url.clone()).collect() }

    fn counts(db: &Database, relay: &MockRelay) -> Option<(u64, u64)> {
        stats_for(db, relay).map(|s| (s.successes, s.failures))
    }

    /// A receiver session polling `DIRECTORY` with the test OHTTP keys,
    /// expiring after `expiry`.
    fn receiver_session(
        db: &Arc<Database>,
        expiry: Duration,
    ) -> (payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>, ReceiverPersister)
    {
        let keys = payjoin::OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("test keys should decode");
        let address = payjoin::bitcoin::Address::p2wsh(
            &payjoin::bitcoin::ScriptBuf::new(),
            payjoin::bitcoin::Network::Regtest,
        );
        let persister = ReceiverPersister::new(db.clone()).expect("persister should open");
        let receiver = payjoin::receive::v2::ReceiverBuilder::new(address, DIRECTORY, keys)
            .expect("builder should accept the directory")
            .with_expiration(expiry)
            .build()
            .save(&persister)
            .expect("session should save");
        (receiver, persister)
    }

    /// How a scripted relay answers.
    enum Script {
        /// This HTTP response, as is.
        Raw(Vec<u8>),
        /// The directory's answer with this status, through the gateway.
        Gateway(u16),
    }

    /// A relay whose answer is set once a test knows its place in the
    /// session's relay order, which depends on the relay URLs.
    struct ScriptedRelay {
        relay: MockRelay,
        script: Arc<std::sync::OnceLock<Script>>,
    }

    async fn scripted_relays(count: usize) -> Vec<ScriptedRelay> {
        let mut relays = Vec::new();
        for _ in 0..count {
            let script = Arc::new(std::sync::OnceLock::<Script>::new());
            let answer = script.clone();
            let relay = mock_relay_with(move |request| {
                match answer.get().expect("the test scripts every relay it calls") {
                    Script::Raw(response) => response.clone(),
                    Script::Gateway(status) => http_response(
                        "200 OK",
                        &payjoin_test_utils::ohttp_gateway_status_response(request, *status),
                    ),
                }
            })
            .await;
            relays.push(ScriptedRelay { relay, script });
        }
        relays
    }

    /// Start a manager and a receiver session with `scripts.len()` relays,
    /// scripted in the session's relay order. Returns the relays in that
    /// order.
    async fn scripted_session(
        scripts: Vec<Script>,
        db_dir: &Path,
    ) -> (
        MailroomManager,
        Arc<Database>,
        payjoin::receive::v2::Receiver<payjoin::receive::v2::Initialized>,
        ReceiverPersister,
        Vec<MockRelay>,
    ) {
        let relays = scripted_relays(scripts.len()).await;
        let (manager, db) = manager(&relays.iter().map(|r| &r.relay).collect::<Vec<_>>(), db_dir);
        let (receiver, persister) = receiver_session(&db, Duration::from_secs(600));
        let order =
            receiver.relays(&relays.iter().map(|r| r.relay.url.clone()).collect::<Vec<_>>());
        let mut ordered = Vec::new();
        let mut relays: Vec<Option<ScriptedRelay>> = relays.into_iter().map(Some).collect();
        for (url, script) in order.iter().zip(scripts) {
            let relay = relays
                .iter_mut()
                .find(|r| r.as_ref().is_some_and(|r| &r.relay.url == url))
                .and_then(Option::take)
                .expect("every relay is in the order");
            assert!(relay.script.set(script).is_ok());
            ordered.push(relay.relay);
        }
        (manager, db, receiver, persister, ordered)
    }

    fn requests(relays: &[MockRelay]) -> Vec<usize> {
        relays.iter().map(MockRelay::requests).collect()
    }

    /// An error status, a truncated body and a response that fails OHTTP
    /// decapsulation each move on to the next relay in the session's order
    /// and count as failures.
    #[tokio::test]
    async fn post_falls_through_to_a_relay_that_works() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let truncated =
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nabc".to_vec();
        let forged =
            http_response("200 OK", &vec![0u8; payjoin::directory::ENCAPSULATED_MESSAGE_BYTES]);
        let (manager, db, receiver, persister, relays) = scripted_session(
            vec![
                Script::Raw(http_response("503 Service Unavailable", &[])),
                Script::Raw(truncated),
                Script::Raw(forged),
                Script::Gateway(202),
            ],
            tmp.path(),
        )
        .await;

        let outcome =
            manager.post_via_relay(receiver, &persister).await.expect("an outcome is returned");

        assert!(matches!(outcome, RelayOutcome::Done(OptionalTransitionOutcome::Stasis(_))));
        assert_eq!(requests(&relays), [1, 1, 1, 1]);
        let counts: Vec<_> = relays.iter().map(|r| counts(&db, r)).collect();
        assert_eq!(counts, [Some((0, 1)), Some((0, 1)), Some((0, 1)), Some((1, 0))]);
        let last_error = stats_for(&db, &relays[2]).and_then(|s| s.last_error).unwrap_or_default();
        assert!(last_error.contains("not the directory's"), "unexpected error: {last_error}");
    }

    /// A relay that redirects counts as failed, and the request is not sent
    /// on to the server it names.
    #[tokio::test]
    async fn redirecting_relay_counts_as_failed() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let elsewhere = mock_relay("202 Accepted", vec![]).await;
        let redirect = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n",
            elsewhere.url
        );
        let (manager, db, receiver, persister, relays) = scripted_session(
            vec![Script::Raw(redirect.into_bytes()), Script::Gateway(202)],
            tmp.path(),
        )
        .await;

        let outcome =
            manager.post_via_relay(receiver, &persister).await.expect("an outcome is returned");

        assert!(matches!(outcome, RelayOutcome::Done(OptionalTransitionOutcome::Stasis(_))));
        assert_eq!(elsewhere.requests(), 0);
        assert_eq!(counts(&db, &relays[0]), Some((0, 1)));
    }

    /// A relay that failed is left out of the next request, so a relay that
    /// stalls costs one timeout and not one per poll, unless every relay
    /// failed recently.
    #[tokio::test]
    async fn failed_relay_is_left_out_of_later_requests() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, _db, receiver, persister, relays) = scripted_session(
            vec![Script::Raw(http_response("503 Service Unavailable", &[])), Script::Gateway(202)],
            tmp.path(),
        )
        .await;

        for _ in 0..2 {
            let outcome = manager
                .post_via_relay(receiver.clone(), &persister)
                .await
                .expect("an outcome is returned");
            assert!(matches!(outcome, RelayOutcome::Done(_)));
        }
        assert_eq!(requests(&relays), [1, 2]);

        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let down = || Script::Raw(http_response("503 Service Unavailable", &[]));
        let (manager, _db, receiver, persister, relays) =
            scripted_session(vec![down(), down()], tmp.path()).await;
        for _ in 0..2 {
            let outcome = manager
                .post_via_relay(receiver.clone(), &persister)
                .await
                .expect("an outcome is returned");
            assert!(matches!(outcome, RelayOutcome::Transient(..)));
        }
        assert_eq!(requests(&relays), [2, 2]);
    }

    /// An error status inside a response that passed OHTTP decapsulation came
    /// from the directory. The session retries it later instead of through
    /// another relay, and the relay that delivered it counts as a success.
    #[tokio::test]
    async fn directory_error_status_stops_at_the_relay() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db, receiver, persister, relays) =
            scripted_session(vec![Script::Gateway(503), Script::Gateway(202)], tmp.path()).await;

        let outcome =
            manager.post_via_relay(receiver, &persister).await.expect("an outcome is returned");

        assert!(
            matches!(&outcome, RelayOutcome::Transient(_, reason) if reason.contains("503")),
            "unexpected outcome"
        );
        assert_eq!(requests(&relays), [1, 0]);
        assert_eq!(counts(&db, &relays[0]), Some((1, 0)));
        assert_eq!(counts(&db, &relays[1]), None);
    }

    /// A fatal rejection has already been persisted, so no other relay is
    /// tried. The relay delivered the directory's response, so it counts as a
    /// success.
    #[tokio::test]
    async fn post_stops_at_a_fatal_rejection() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let (manager, db, receiver, persister, relays) =
            scripted_session(vec![Script::Gateway(400), Script::Gateway(202)], tmp.path()).await;

        let outcome =
            manager.post_via_relay(receiver, &persister).await.expect("an outcome is returned");

        assert!(matches!(outcome, RelayOutcome::Failed(e) if e.is_fatal()));
        assert_eq!(requests(&relays), [1, 0]);
        assert_eq!(counts(&db, &relays[0]), Some((1, 0)));
    }

    /// When every relay fails, the session is handed back to retry later
    /// with each relay's error.
    #[tokio::test]
    async fn post_returns_the_session_when_every_relay_fails() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let down = || Script::Raw(http_response("503 Service Unavailable", &[]));
        let (manager, db, receiver, persister, relays) =
            scripted_session(vec![down(), down()], tmp.path()).await;

        let outcome =
            manager.post_via_relay(receiver, &persister).await.expect("an outcome is returned");

        let RelayOutcome::Transient(_, reason) = outcome else { panic!("unexpected outcome") };
        assert!(reason.contains("every OHTTP relay failed"), "{reason}");
        assert_eq!(reason.matches("503").count(), 2, "{reason}");
        assert_eq!(counts(&db, &relays[0]), Some((0, 1)));
        assert_eq!(counts(&db, &relays[1]), Some((0, 1)));
    }

    /// A relay run by the directory's operator is never used, so with no
    /// other the request fails.
    #[tokio::test]
    async fn post_fails_without_an_independent_relay() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let _ = crate::install_crypto_provider();
        let cli = Cli::parse_from([
            "payjoin-cli",
            "--ohttp-relays",
            "http://relay.directory.invalid",
            "--pj-directories",
            DIRECTORY,
            "history",
        ]);
        let config = Config::new(&cli).expect("config should be valid");
        let db = Arc::new(
            Database::create(tmp.path().join("payjoin.sqlite")).expect("database should open"),
        );
        let manager = MailroomManager::new(config, db.clone());
        let (receiver, persister) = receiver_session(&db, Duration::from_secs(600));

        let error = manager
            .post_via_relay(receiver, &persister)
            .await
            .map(|_| ())
            .expect_err("no relay may carry the request");
        assert!(error.to_string().contains("independent"), "{error}");
    }

    /// An expired session sends nothing and records nothing.
    #[tokio::test]
    async fn post_stops_when_the_session_has_expired() {
        let tmp = tempfile::tempdir().expect("tempdir should be created");
        let good = mock_gateway_relay(202).await;
        let (manager, db) = manager(&[&good], tmp.path());
        let (receiver, persister) = receiver_session(&db, Duration::ZERO);

        let outcome =
            manager.post_via_relay(receiver, &persister).await.expect("expiry is an outcome");

        assert!(matches!(outcome, RelayOutcome::Expired));
        assert_eq!(good.requests(), 0);
        assert_eq!(counts(&db, &good), None);
    }
}
