//! Relay fault scenarios to run against an integration's own receiver.
//!
//! Each scenario starts a directory and a working relay on 127.0.0.1, puts
//! two [`FaultRelay`]s in front of the relay, and calls the integration's
//! `start` function with a [`ReceiverSetup`]. `start` launches the
//! integration's receiver (a process, a task, a wallet under test) so that it
//! creates a session with that directory and keys and polls through the given
//! relays. The scenario then breaks relays and watches where the receiver's
//! requests go. Whatever `start` returns is kept until the scenario ends, so
//! a guard that stops the receiver on drop cleans up after it.
//!
//! A scenario returns `Ok(())` if the receiver behaved, and otherwise a
//! [`ScenarioFailure`] that says what was expected and lists every request
//! each relay saw.
//!
//! The directory holds each poll for 2 seconds, not the 30 seconds BIP 77
//! suggests, so that scenarios run quickly. [`slow_relay_is_not_abandoned`]
//! makes a relay answer after [`POLL_HOLD`] instead, to check that the
//! receiver waits as long as a real directory can hold a poll.

use std::fmt;
use std::future::Future;
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use tokio::task::JoinHandle;

use crate::fault_relay::{Exchange, Fault, FaultRelay, Outcome};
use crate::{init_directory, init_ohttp_relay, local_cert_key, BoxSendSyncError};

/// How long a directory may hold a poll open before answering (BIP 77).
pub const POLL_HOLD: Duration = Duration::from_secs(30);

/// How long a receiver may take to give up on a stalled relay and use
/// another: a relay timeout above [`POLL_HOLD`] plus slack.
pub const STALL_DEADLINE: Duration = Duration::from_secs(90);

/// How long a receiver may take to send a request through a relay that
/// works, once it is the only one that does.
pub const FAILOVER_DEADLINE: Duration = Duration::from_secs(20);

/// How long a scenario waits for the receiver to start polling and to touch
/// each relay before it breaks any.
const WARMUP_DEADLINE: Duration = Duration::from_secs(60);

/// What the integration's receiver must be configured with.
#[derive(Debug, Clone)]
pub struct ReceiverSetup {
    /// The directory to create the session with.
    pub directory: String,
    /// The relays to poll through, in no particular order.
    pub relays: Vec<String>,
    /// The directory's OHTTP keys, encoded as `OhttpKeys::encode` does.
    pub ohttp_keys: Vec<u8>,
    /// The DER certificate the directory serves, to trust instead of the
    /// system roots.
    pub cert_der: Vec<u8>,
}

/// Why a scenario failed.
pub struct ScenarioFailure {
    pub expected: String,
    pub relays: Vec<(String, Vec<Exchange>)>,
}

// A test that returns this error prints it with `Debug`, so print the
// readable form.
impl fmt::Debug for ScenarioFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

impl fmt::Display for ScenarioFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.expected)?;
        let start = self.relays.iter().flat_map(|(_, log)| log.first().map(|e| e.at)).min();
        for (name, log) in &self.relays {
            writeln!(f, "relay {name}:")?;
            for exchange in log {
                let at = start.map(|s| exchange.at.duration_since(s)).unwrap_or_default();
                writeln!(
                    f,
                    "  +{:>6.1}s {} {:?}",
                    at.as_secs_f32(),
                    exchange.method,
                    exchange.outcome
                )?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for ScenarioFailure {}

struct Bench {
    services: [JoinHandle<Result<(), BoxSendSyncError>>; 2],
    relays: [FaultRelay; 2],
}

impl Bench {
    async fn start() -> Result<(Self, ReceiverSetup), BoxSendSyncError> {
        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert_der.clone()))?;
        let (directory_port, directory) =
            init_directory((cert_der.clone(), cert.signing_key.serialize_der()), roots.clone())
                .await?;
        let (relay_port, relay) = init_ohttp_relay(roots, None).await?;
        let directory_url = format!("https://localhost:{directory_port}");
        let upstream = format!("http://localhost:{relay_port}");
        let ohttp_keys =
            payjoin::io::fetch_ohttp_keys_with_cert(&upstream, &directory_url, &cert_der)
                .await?
                .encode()?;
        let relays = [FaultRelay::start(&upstream).await?, FaultRelay::start(&upstream).await?];
        let setup = ReceiverSetup {
            directory: directory_url,
            relays: relays.iter().map(FaultRelay::url).collect(),
            ohttp_keys,
            cert_der,
        };
        Ok((Self { services: [directory, relay], relays }, setup))
    }

    fn fail(&self, expected: impl Into<String>) -> BoxSendSyncError {
        let names = ["A", "B"];
        Box::new(ScenarioFailure {
            expected: expected.into(),
            relays: self
                .relays
                .iter()
                .zip(names)
                .map(|(r, n)| (format!("{n} {}", r.url()), r.exchanges()))
                .collect(),
        })
    }

    /// Wait until any relay has passed a request through, and return the
    /// index of the first that did.
    async fn first_used(&self, since: Instant) -> Result<usize, BoxSendSyncError> {
        let deadline = Instant::now() + WARMUP_DEADLINE;
        while Instant::now() < deadline {
            if let Some(i) = self.relays.iter().position(|r| r.forwarded_since(since) > 0) {
                return Ok(i);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(self.fail(format!(
            "the receiver sent no request through any relay within {WARMUP_DEADLINE:?}"
        )))
    }
}

/// A relay the receiver has been using stops answering, keeping each
/// connection open. Once the receiver has sent a request into the stall, it
/// must send one through the other relay within [`STALL_DEADLINE`].
///
/// Catches a missing relay timeout and polling that stays on one relay.
pub async fn relay_stalls_mid_session<F, Fut, G>(start: F) -> Result<(), BoxSendSyncError>
where
    F: FnOnce(ReceiverSetup) -> Fut,
    Fut: Future<Output = Result<G, BoxSendSyncError>>,
{
    let (bench, setup) = Bench::start().await?;
    let began = Instant::now();
    let _receiver = start(setup).await?;
    let stalled = bench.first_used(began).await?;
    let other = &bench.relays[1 - stalled];
    bench.relays[stalled].set_fault(Fault::Stall);

    let stuck = &bench.relays[stalled];
    let Some(stuck_at) = wait_for(WARMUP_DEADLINE, || stuck.first_injected(&Fault::Stall)).await
    else {
        return Err(bench.fail("the receiver stopped polling before it reached the stalled relay"));
    };
    if !other.wait_until(STALL_DEADLINE, |r| r.forwarded_since(stuck_at) > 0).await {
        return Err(bench.fail(format!(
            "after a request stalled at one relay, no request went through the other within \
             {STALL_DEADLINE:?}"
        )));
    }
    Ok(())
}

/// The relay the receiver has been using fails with `502` while the other
/// works. Then the first recovers and the second fails. The receiver must use
/// the recovered relay within [`FAILOVER_DEADLINE`].
///
/// The relay that fails first is the one in use because a receiver that
/// keeps each session on one relay never reaches a relay it has no need of.
///
/// Catches a list of failed relays that is never cleared, so that a relay
/// which failed once is never tried again.
pub async fn failed_relay_recovers<F, Fut, G>(start: F) -> Result<(), BoxSendSyncError>
where
    F: FnOnce(ReceiverSetup) -> Fut,
    Fut: Future<Output = Result<G, BoxSendSyncError>>,
{
    let (bench, setup) = Bench::start().await?;
    let began = Instant::now();
    let _receiver = start(setup).await?;
    let used = bench.first_used(began).await?;
    let (first, second) = (&bench.relays[used], &bench.relays[1 - used]);
    first.set_fault(Fault::Status(502));

    let failing = Fault::Status(502);
    let Some(failed_at) = wait_for(WARMUP_DEADLINE, || first.first_injected(&failing)).await else {
        return Err(bench.fail("the receiver stopped polling before it reached the failing relay"));
    };
    if !second.wait_until(WARMUP_DEADLINE, |r| r.forwarded_since(failed_at) > 0).await {
        return Err(bench.fail("after one relay failed, the receiver did not use the other"));
    }

    // Recover the first relay a second before failing the second, so that no
    // single request finds every relay failing. A receiver may reasonably
    // give up on a session when that happens.
    first.set_fault(Fault::None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    second.set_fault(Fault::Status(502));
    let swapped = Instant::now();
    if !first.wait_until(FAILOVER_DEADLINE, |r| r.forwarded_since(swapped) > 0).await {
        return Err(bench.fail(format!(
            "after the failed relay recovered and the other failed, no request went through the \
             recovered relay within {FAILOVER_DEADLINE:?}"
        )));
    }
    Ok(())
}

/// Every relay answers only after [`POLL_HOLD`] plus one second, as relays
/// do when the directory holds a poll for the whole time BIP 77 allows and
/// the answer then crosses the network. The receiver must wait for the
/// answer: giving up early means it treats a healthy relay as dead whenever
/// no message is waiting.
///
/// A receiver gives up by hanging up, or by sending its next request before
/// the answer comes. Some HTTP clients leave the connection of a request that
/// timed out open, so a hang-up alone would miss those.
///
/// Catches a relay timeout at or under the directory's poll hold.
pub async fn slow_relay_is_not_abandoned<F, Fut, G>(start: F) -> Result<(), BoxSendSyncError>
where
    F: FnOnce(ReceiverSetup) -> Fut,
    Fut: Future<Output = Result<G, BoxSendSyncError>>,
{
    let (bench, setup) = Bench::start().await?;
    let began = Instant::now();
    let _receiver = start(setup).await?;
    let used = bench.first_used(began).await?;
    let delay = POLL_HOLD + Duration::from_secs(1);
    for relay in &bench.relays {
        relay.set_fault(Fault::Delay(delay));
    }
    let slowed = Instant::now();

    let deadline = delay * 2 + Duration::from_secs(10);
    let answered = wait_for(deadline, || {
        let unanswered: usize = bench.relays.iter().map(|r| r.unanswered_since(slowed)).sum();
        let hung_up = bench
            .relays
            .iter()
            .flat_map(FaultRelay::exchanges)
            .find(|e| e.at >= slowed && matches!(e.outcome, Outcome::ClientHungUp(_)));
        if let Some(e) = hung_up {
            return Some(Err(format!("{:?}", e.outcome)));
        }
        if bench.relays.iter().any(|r| r.forwarded_since(slowed) > 0) {
            return Some(Ok(()));
        }
        (unanswered > 1).then(|| Err("it sent another request before the answer came".to_string()))
    })
    .await;
    match answered {
        Some(Ok(())) => Ok(()),
        Some(Err(how)) => Err(bench.fail(format!(
            "the receiver gave up on a relay that answers after {delay:?} ({how}); a directory \
             may hold a poll for {POLL_HOLD:?}"
        ))),
        None => Err(bench.fail(format!(
            "no slowed relay answered a request within {deadline:?} (first relay used: {})",
            ["A", "B"][used]
        ))),
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        for service in &self.services {
            service.abort();
        }
    }
}

async fn wait_for<T>(timeout: Duration, mut check: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(found) = check() {
            return Some(found);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use payjoin::persist::InMemoryPersister;
    use payjoin::receive::v2::ReceiverBuilder;
    use payjoin::OhttpKeys;
    use tokio::task::JoinSet;

    use super::*;

    /// A receiver that moves on from a request after `patience` without
    /// closing its connection, as `Future.timeout` in Dart does.
    async fn start_impatient_receiver(
        setup: ReceiverSetup,
        patience: Duration,
    ) -> Result<JoinSet<()>, BoxSendSyncError> {
        let address =
            payjoin::bitcoin::Address::from_str("tb1q6d3a2w975yny0asuvd9a67ner4nks58ff0q8g4")?
                .assume_checked();
        let keys = OhttpKeys::decode(&setup.ohttp_keys)?;
        let receiver = ReceiverBuilder::new(address, setup.directory.as_str(), keys)?
            .build()
            .save(&InMemoryPersister::default())?;
        // reqwest is built without a default TLS provider, and needs one
        // installed even for plain HTTP.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = reqwest::Client::builder().no_proxy().build()?;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut requests = JoinSet::new();
            for relay in setup.relays.iter().cycle() {
                let (request, _) = receiver.create_poll_request(relay.as_str()).expect("request");
                let post = http
                    .post(request.url)
                    .header("Content-Type", request.content_type)
                    .body(request.body);
                requests.spawn(post.send());
                let _ = tokio::time::timeout(patience, requests.join_next()).await;
            }
        });
        Ok(tasks)
    }

    #[tokio::test]
    async fn giving_up_without_hanging_up_is_caught() {
        // Longer than the test directory holds a poll, so that the receiver
        // works until its relays slow down.
        let start = |setup| start_impatient_receiver(setup, Duration::from_secs(5));
        let failure = slow_relay_is_not_abandoned(start).await.expect_err("gave up after 5 s");
        assert!(
            failure.to_string().contains("sent another request before the answer came"),
            "{failure}"
        );
    }
}
