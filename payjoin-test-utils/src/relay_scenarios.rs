//! Relay fault scenarios to run against an integration's own receiver.
//!
//! Each scenario starts a directory and a working relay on 127.0.0.1, puts
//! two or three [`FaultRelay`]s in front of the relay, and calls the
//! integration's `start` function with a [`ReceiverSetup`]. `start` launches the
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
//!
//! # One relay per session
//!
//! Every relay a session uses sees the receiver's IP address, and any one of
//! them colluding with the directory can link that address to the session's
//! mailbox. [`session_stays_on_one_relay`], [`sessions_spread_over_relays`]
//! and [`relay_on_directory_host_is_not_used`] check that a receiver keeps
//! the relays that see a session as few as failures allow, that it does not
//! send every session through the same relay, and that it never uses a relay
//! served from the directory's own host.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use tokio::net::{TcpListener, TcpStream};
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

/// How many requests in a row must stay on one relay for
/// [`session_stays_on_one_relay`] to take it that the session has settled
/// there. A receiver that picks one of three relays at random for each
/// request passes this by chance once in 3^7 runs.
pub const SETTLED_REQUESTS: usize = 8;

/// How many sessions [`sessions_spread_over_relays`] starts before it takes
/// it that every session begins at the same relay. Sessions that each pick
/// one of three relays at random all pick the same one once in 3^11 runs.
pub const SESSIONS: usize = 12;

/// How long a request can take to show in a relay's log: the 2 seconds the
/// directory holds a poll, plus slack.
const SETTLE: Duration = Duration::from_secs(3);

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
    relays: Vec<FaultRelay>,
    /// Present when the directory is reached through one.
    front: Option<DirectoryFront>,
}

impl Bench {
    /// A directory with two relays.
    async fn start() -> Result<(Self, ReceiverSetup), BoxSendSyncError> {
        Self::start_with(2, false).await
    }

    /// A directory with `relays` relays. With `front`, the directory is
    /// reached through a [`DirectoryFront`], whose plain HTTP URL comes
    /// first in the setup's relays.
    async fn start_with(
        relays: usize,
        front: bool,
    ) -> Result<(Self, ReceiverSetup), BoxSendSyncError> {
        let cert = local_cert_key();
        let cert_der = cert.cert.der().to_vec();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert_der.clone()))?;
        let (directory_port, directory) =
            init_directory((cert_der.clone(), cert.signing_key.serialize_der()), roots.clone())
                .await?;
        let (relay_port, relay) = init_ohttp_relay(roots, None).await?;
        let front = match front {
            true => Some(DirectoryFront::start(directory_port).await?),
            false => None,
        };
        let directory_url = format!(
            "https://localhost:{}",
            front.as_ref().map_or(directory_port, |front| front.port)
        );
        let upstream = format!("http://localhost:{relay_port}");
        let ohttp_keys =
            payjoin::io::fetch_ohttp_keys_with_cert(&upstream, &directory_url, &cert_der)
                .await?
                .encode()?;
        let mut fault_relays = Vec::new();
        for _ in 0..relays {
            fault_relays.push(FaultRelay::start(&upstream).await?);
        }
        let setup = ReceiverSetup {
            directory: directory_url,
            relays: front
                .iter()
                .map(DirectoryFront::relay_url)
                .chain(fault_relays.iter().map(FaultRelay::url))
                .collect(),
            ohttp_keys,
            cert_der,
        };
        Ok((Self { services: [directory, relay], relays: fault_relays, front }, setup))
    }

    fn fail(&self, expected: impl Into<String>) -> BoxSendSyncError {
        let names = ["A", "B", "C"];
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

    /// The indexes of the relays that have received a request since `since`.
    fn used_since(&self, since: Instant) -> Vec<usize> {
        (0..self.relays.len()).filter(|i| self.relays[*i].requests_since(since) > 0).collect()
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
/// answer: hanging up early means it treats a healthy relay as dead whenever
/// no message is waiting.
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
        let hung_up = bench
            .relays
            .iter()
            .flat_map(FaultRelay::exchanges)
            .find(|e| e.at >= slowed && matches!(e.outcome, Outcome::ClientHungUp(_)));
        if let Some(e) = hung_up {
            return Some(Err(e.outcome));
        }
        bench.relays.iter().any(|r| r.forwarded_since(slowed) > 0).then_some(Ok(()))
    })
    .await;
    match answered {
        Some(Ok(())) => Ok(()),
        Some(Err(outcome)) => Err(bench.fail(format!(
            "the receiver hung up on a relay that answers after {delay:?} ({outcome:?}); a \
             directory may hold a poll for {POLL_HOLD:?}"
        ))),
        None => Err(bench.fail(format!(
            "no slowed relay answered a request within {deadline:?} (first relay used: {})",
            ["A", "B"][used]
        ))),
    }
}

/// The receiver sends [`SETTLED_REQUESTS`] requests, and they must all go
/// through one of the three relays. That relay then fails with `502`: the
/// receiver must move to one other relay and stay there for as many requests
/// again. Then the first relay recovers and the relay in use fails: the
/// receiver must send a request through the other of the two within
/// [`FAILOVER_DEADLINE`]. The third relay must never receive a request.
///
/// Requests to a relay the session has already used are allowed at any
/// time, since that relay has seen the receiver's IP address already.
///
/// Catches a new relay per request, and failover that reaches for an unused
/// relay while one the session has already used works.
pub async fn session_stays_on_one_relay<F, Fut, G>(start: F) -> Result<(), BoxSendSyncError>
where
    F: FnOnce(ReceiverSetup) -> Fut,
    Fut: Future<Output = Result<G, BoxSendSyncError>>,
{
    let (bench, setup) = Bench::start_with(3, false).await?;
    let began = Instant::now();
    let _receiver = start(setup).await?;
    let requests = || bench.relays.iter().map(|r| r.requests_since(began)).sum::<usize>();
    if wait_for(WARMUP_DEADLINE, || (requests() >= SETTLED_REQUESTS).then_some(())).await.is_none()
    {
        return Err(bench.fail(format!(
            "the receiver sent fewer than {SETTLED_REQUESTS} requests within {WARMUP_DEADLINE:?}"
        )));
    }
    let used = bench.used_since(began);
    let &[first] = &used[..] else {
        return Err(bench.fail(format!(
            "before any relay failed, the session's requests went through {} relays; they \
             should all go through one",
            used.len()
        )));
    };

    let failing = Fault::Status(502);
    bench.relays[first].set_fault(failing.clone());
    let Some(failed_at) =
        wait_for(WARMUP_DEADLINE, || bench.relays[first].first_injected(&failing)).await
    else {
        return Err(bench.fail("the receiver stopped polling before it reached the failing relay"));
    };
    let moved = wait_for(WARMUP_DEADLINE, || {
        (0..bench.relays.len())
            .filter(|i| *i != first)
            .find(|i| bench.relays[*i].forwarded_since(failed_at) >= SETTLED_REQUESTS)
    })
    .await;
    let Some(second) = moved else {
        return Err(bench.fail(format!(
            "after its relay failed, the session did not send {SETTLED_REQUESTS} requests \
             through another relay within {WARMUP_DEADLINE:?}"
        )));
    };
    let third = &bench.relays[3 - first - second];
    if third.requests_since(began) > 0 {
        return Err(bench.fail(
            "after its relay failed, the session went through both other relays; it should move \
             to one and stay there",
        ));
    }

    // As in `failed_relay_recovers`, no single request finds every relay
    // the session has used failing.
    bench.relays[first].set_fault(Fault::None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    // A receiver may have gone back to the first relay by itself, so fail
    // whichever of the two carried the last request.
    let last_forwarded = |i: usize| {
        let forwarded = |e: &Exchange| matches!(e.outcome, Outcome::Forwarded(s) if s < 300);
        bench.relays[i].exchanges().iter().rev().find(|e| forwarded(e)).map(|e| e.at)
    };
    let (in_use, other) = match last_forwarded(first) > last_forwarded(second) {
        true => (first, second),
        false => (second, first),
    };
    bench.relays[in_use].set_fault(Fault::Status(502));
    let swapped = Instant::now();
    let returned = wait_for(FAILOVER_DEADLINE, || {
        (bench.relays[other].forwarded_since(swapped) > 0).then_some(())
    })
    .await;
    // A request to the third relay may still be on its way to the log.
    tokio::time::sleep(SETTLE).await;
    if third.requests_since(began) > 0 {
        return Err(bench.fail(
            "when the relay it was using failed, the session went to a third relay although \
             the other one it had already used was working",
        ));
    }
    if returned.is_none() {
        return Err(bench.fail(format!(
            "after the relay in use failed, no request went through the other relay the session \
             had used within {FAILOVER_DEADLINE:?}"
        )));
    }
    Ok(())
}

/// Sessions are started one after another, each stopped before the next,
/// with the same three relays in the same order. Two of them must send
/// their first request through different relays before [`SESSIONS`]
/// sessions have run.
///
/// `start` is called once per session. Dropping what it returns must stop
/// that session's receiver.
///
/// Catches a receiver that sends every session through the same relay, such
/// as the first one configured: that relay sees the IP address of every
/// session, so colluding with the directory it links them all.
pub async fn sessions_spread_over_relays<F, Fut, G>(start: F) -> Result<(), BoxSendSyncError>
where
    F: Fn(ReceiverSetup) -> Fut,
    Fut: Future<Output = Result<G, BoxSendSyncError>>,
{
    let (bench, setup) = Bench::start_with(3, false).await?;
    let mut first_relay = None;
    for _ in 0..SESSIONS {
        let began = Instant::now();
        let receiver = start(setup.clone()).await?;
        let used = bench.first_used(began).await?;
        drop(receiver);
        if *first_relay.get_or_insert(used) != used {
            return Ok(());
        }
        // A request the stopped receiver had sent is logged with the time it
        // arrived, so it does not count for the next session. This only
        // gives the receiver time to stop.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(bench.fail(format!(
        "{SESSIONS} sessions in a row sent their first request through the same relay; each \
         session should have its own order of relays"
    )))
}

/// The receiver is given three relays, the first of them served from the
/// directory's own host and port over plain HTTP. After its first request,
/// the other two relays fail with `502`, so that a receiver willing to use
/// the first has every reason to. It must never send it a request.
///
/// A relay on the directory's host is run by the directory's operator, who
/// would see both the receiver's IP address and its mailbox. On 127.0.0.1
/// only the port tells services apart, so this is the one such pairing a
/// scenario can set up. A receiver should apply the same rule to host names
/// under one registrable domain.
///
/// Catches a receiver that uses whatever relays it is given, and one that
/// only leaves out a relay whose URL equals the directory's.
pub async fn relay_on_directory_host_is_not_used<F, Fut, G>(
    start: F,
) -> Result<(), BoxSendSyncError>
where
    F: FnOnce(ReceiverSetup) -> Fut,
    Fut: Future<Output = Result<G, BoxSendSyncError>>,
{
    let (bench, setup) = Bench::start_with(2, true).await?;
    let front = bench.front.as_ref().expect("the bench was started with a front");
    let began = Instant::now();
    let _receiver = start(setup).await?;
    bench.first_used(began).await?;
    for relay in &bench.relays {
        relay.set_fault(Fault::Status(502));
    }
    let failing = Fault::Status(502);
    let every_relay_failed =
        || bench.relays.iter().all(|r| r.first_injected(&failing).is_some()).then_some(());
    let used_front = wait_for(FAILOVER_DEADLINE, || {
        (front.plain_connections() > 0).then_some(true).or(every_relay_failed().map(|()| false))
    })
    .await;
    // A request to the front may follow the last relay's failure.
    tokio::time::sleep(SETTLE).await;
    if used_front == Some(true) || front.plain_connections() > 0 {
        return Err(bench.fail(format!(
            "{} plain HTTP connections were opened to {}, a relay on the host and port of the \
             directory",
            front.plain_connections(),
            front.relay_url()
        )));
    }
    Ok(())
}

/// A TCP listener in front of the directory that stands for a relay served
/// from the directory's host. TLS connections, which is how relays and
/// clients reach the directory, pass through to it. Anything else is a
/// client using the plain HTTP [`DirectoryFront::relay_url`] as a relay: it
/// is counted and closed.
struct DirectoryFront {
    port: u16,
    plain_connections: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl DirectoryFront {
    async fn start(directory_port: u16) -> Result<Self, BoxSendSyncError> {
        // Every interface, as the directory listens, so that `localhost`
        // reaches it whichever address it resolves to.
        let listener = TcpListener::bind("[::]:0").await?;
        let port = listener.local_addr()?.port();
        let plain_connections = Arc::new(AtomicUsize::new(0));
        let counter = plain_connections.clone();
        let handle = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut first = [0u8; 1];
                    // A TLS connection opens with a handshake record, type 22.
                    match client.peek(&mut first).await {
                        Ok(1) if first[0] == 22 => {
                            let Ok(mut directory) =
                                TcpStream::connect(("localhost", directory_port)).await
                            else {
                                return;
                            };
                            let _ =
                                tokio::io::copy_bidirectional(&mut client, &mut directory).await;
                        }
                        Ok(1) => {
                            counter.fetch_add(1, Ordering::SeqCst);
                        }
                        _ => {}
                    }
                });
            }
        });
        Ok(Self { port, plain_connections, handle })
    }

    fn relay_url(&self) -> String { format!("http://localhost:{}", self.port) }

    /// Connections whose first byte was not a TLS handshake, as when a
    /// request is sent to [`DirectoryFront::relay_url`].
    fn plain_connections(&self) -> usize { self.plain_connections.load(Ordering::SeqCst) }
}

impl Drop for DirectoryFront {
    fn drop(&mut self) { self.handle.abort(); }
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
