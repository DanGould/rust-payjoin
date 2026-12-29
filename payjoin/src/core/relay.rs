//! Choosing OHTTP relays for a directory.
//!
//! The OHTTP relay sees the client's IP address and the directory sees which
//! mailbox it reads or writes. An operator running both could link the two,
//! which is the correlation the relay exists to prevent, so a request should
//! only go through a relay run independently of the directory it reaches.
//!
//! Operators are told apart by host name alone. That is all a client knows
//! about a relay or directory before contacting it. Every session method
//! that builds a request through a relay refuses a relay that is not
//! [`is_independent`] of the session's directory, and so do the `io`
//! functions that fetch a directory's OHTTP keys through a relay.
//!
//! Every relay a session uses also sees the client's IP address, and any of
//! them colluding with the directory can link that address to the
//! session's mailbox. So a session keeps one order of relays for all of its
//! requests, including after it is resumed, and sends each request through
//! the first relay in it that works: it is exposed to a colluding relay
//! only if that relay comes first or every relay before it fails. A new
//! order per request would reach every relay within a few requests.
//! [`Receiver::relays`](crate::receive::v2::Receiver::relays) and
//! [`Sender::relays`](crate::send::v2::Sender::relays) give a session that
//! order. The exchange before a post-quantum session, which stores or
//! fetches the receiver's key message, gets the order of the session that
//! follows it from
//! [`PqReceiverBuilder::relays`](crate::receive::v2::PqReceiverBuilder::relays)
//! or [`PqKeyFetch::relays`](crate::send::v2::PqKeyFetch::relays).
//!
//! A relay has failed when the request through it does not complete, when
//! its response is longer than
//! [`ENCAPSULATED_MESSAGE_BYTES`](crate::directory::ENCAPSULATED_MESSAGE_BYTES),
//! or when the response fails OHTTP decapsulation. Any other response came
//! from the directory, which no other relay would change, so it is the
//! session's to handle. A directory holds a poll on an empty mailbox open
//! for up to 30 seconds, so a timeout must be longer than that, such as
//! [`RELAY_TIMEOUT`].
//!
//! When a session rejects a response, [`PersistedError::next_step`] says
//! which of these happened and what a relay loop does next.
//!
//! A relay that has failed is likely to fail again soon, so a
//! [`RelayPicker`] remembers a session's failures and orders its relays
//! around them for each request.

#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash, HashEngine};
#[cfg(target_arch = "wasm32")]
use web_time::{Duration, Instant};

use crate::persist::PersistedError;
use crate::Url;

/// How long a request through a relay may take, from connecting until the
/// whole response has arrived, before the relay counts as failed.
///
/// BIP 77 says a directory should hold a poll on an empty mailbox open for
/// 30 seconds, so this leaves room for that and for the relay's latency.
pub const RELAY_TIMEOUT: Duration = Duration::from_secs(60);

/// The relays in `relays` that may carry requests to `directory`, in the
/// order a session holding `secret` tries them.
///
/// Each relay's place comes from a hash of `secret` and the relay, so the
/// same secret always gives the same order, adding or removing one relay
/// leaves the others in the same order, and sessions with different secrets
/// spread evenly over the relays. Changing the hash would move resumed
/// sessions to other relays, so it must stay as it is.
pub(crate) fn relay_order(directory: &Url, relays: &[Url], secret: &[u8]) -> Vec<Url> {
    let rank = |relay: &Url| {
        let mut engine = sha256::Hash::engine();
        engine.input(b"payjoin relay order");
        engine.input(secret);
        engine.input(relay.as_str().as_bytes());
        sha256::Hash::from_engine(engine)
    };
    let mut relays: Vec<&Url> =
        relays.iter().filter(|relay| is_independent(relay, directory)).collect();
    relays.sort_by_cached_key(|relay| rank(relay));
    relays.into_iter().cloned().collect()
}

/// Whether `relay` and `directory` are run by independent operators, so
/// that `relay` may carry requests to `directory`.
///
/// They are not independent when their hosts end in the same two labels, so
/// `relay.example.com` never carries requests to `pj.example.com`. Hosts are
/// compared case-insensitively, since the directory in a Payjoin URI is
/// usually upper case. Two labels approximate the registrable domain without
/// a public suffix list and err toward one operator: `relay.a.co.uk` and
/// `pj.b.co.uk` are refused even when different operators run them.
///
/// An IP address or a single-label host such as `mailroom` has no operator
/// domain. Such a host is only matched by the same host, whatever the port,
/// except for a loopback host such as `localhost` or `127.0.0.1`: only the
/// client's own machine serves there, so local setups with the relay and
/// directory on different ports keep working. Two loopback hosts on the same
/// port are not independent however they are written, since `localhost`,
/// `127.0.0.1` and `[::1]` can all reach one listener.
///
/// ```
/// use payjoin::relay::is_independent;
/// use payjoin::Url;
///
/// let url = |s| Url::parse(s).unwrap();
/// let directory = url("https://PJ.EXAMPLE.COM/");
/// assert!(!is_independent(&url("https://relay.example.com"), &directory));
/// assert!(is_independent(&url("https://relay.example.org"), &directory));
/// assert!(is_independent(&url("http://localhost:3000"), &url("http://localhost:4000")));
/// assert!(!is_independent(&url("http://localhost:3000"), &url("http://localhost:3000")));
/// assert!(!is_independent(&url("http://127.0.0.1:3000"), &url("http://localhost:3000")));
/// assert!(!is_independent(&url("http://192.0.2.1:3000"), &url("http://192.0.2.1:4000")));
/// ```
pub fn is_independent(relay: &Url, directory: &Url) -> bool {
    match (operator_domain(relay), operator_domain(directory)) {
        (Some(relay), Some(directory)) => relay != directory,
        (None, None) => {
            let host = |url: &Url| url.host_str().trim_end_matches('.').to_ascii_lowercase();
            let (relay_host, directory_host) = (host(relay), host(directory));
            if is_loopback(&relay_host) && is_loopback(&directory_host) {
                port_or_default(relay) != port_or_default(directory)
            } else {
                relay_host != directory_host
            }
        }
        _ => true,
    }
}

/// The domain standing in for the operator of `url`'s host: its last two
/// labels, lower-cased, as in `example.com` for `https://pj.Example.COM`.
///
/// A registrable domain has at least two labels and ends in these two, so
/// two hosts under the same registrable domain always get the same result.
///
/// Returns `None` for an IP address or a single-label host such as
/// `localhost`.
fn operator_domain(url: &Url) -> Option<String> {
    // Empty labels are skipped rather than ending the domain: an HTTP client
    // may resolve `relay.example..com` or `example.com.` as `example.com`.
    let mut labels = url.domain()?.rsplit('.').filter(|label| !label.is_empty());
    let top = labels.next()?;
    let second = labels.next()?;
    Some(format!("{second}.{top}").to_ascii_lowercase())
}

fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn port_or_default(url: &Url) -> Option<u16> {
    url.port().or(match url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    })
}

/// What a relay loop does after a session rejects a directory's response.
///
/// Returned by [`PersistedError::next_step`] for the transitions that
/// process a response sent through a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    /// The response failed OHTTP decapsulation or was the wrong size, so the
    /// relay may have produced it. Send the request again through the next
    /// relay in the session's order.
    TryNextRelay,
    /// The directory answered and the session rejected the answer without
    /// persisting anything. Retry the same transition later. Another relay
    /// would reach the same directory, so do not move to one.
    RetryLater,
    /// The session failed and persisted the failure: it is closed or has
    /// moved to an error state, which [`PersistedError::fatal_state`] holds.
    /// Stop sending this request.
    Fatal,
    /// Persisting the outcome failed, so the session's state is unknown.
    /// Stop, and replay the session from storage once it works again.
    StorageFailed,
}

/// An error from a transition that processes a response sent through an
/// OHTTP relay, for which [`PersistedError::next_step`] is defined.
///
/// Sealed: implemented only by this crate's response errors.
pub trait RelayedResponseError: sealed::RelayedResponseError {}

mod sealed {
    pub trait RelayedResponseError {
        /// Whether the relay may have produced the response.
        fn relay_may_have_produced(&self) -> bool;
    }
}

macro_rules! impl_relayed_response_error {
    ($($error:ty),*) => {$(
        impl RelayedResponseError for $error {}
        impl sealed::RelayedResponseError for $error {
            fn relay_may_have_produced(&self) -> bool { self.is_ohttp_decapsulation_failure() }
        }
    )*};
}

impl_relayed_response_error!(
    crate::receive::ProtocolError,
    crate::send::ResponseError,
    crate::send::v2::DecapsulationError
);

impl<ApiErr, StorageErr, ErrorState, CurrentState>
    PersistedError<ApiErr, StorageErr, ErrorState, CurrentState>
where
    ApiErr: std::error::Error + RelayedResponseError,
    StorageErr: std::error::Error,
    ErrorState: std::fmt::Debug,
    CurrentState: std::fmt::Debug,
{
    /// What a relay loop does after this rejection of a directory's
    /// response. See [`NextStep`].
    ///
    /// Only a transient rejection can be the relay's fault, since a relay
    /// cannot produce a response that passes OHTTP decapsulation, and only
    /// such a response can fail a session.
    pub fn next_step(&self) -> NextStep {
        if self.storage_error_ref().is_some() {
            NextStep::StorageFailed
        } else if self.is_fatal() {
            NextStep::Fatal
        } else if self.api_error_ref().is_some_and(|e| e.relay_may_have_produced()) {
            NextStep::TryNextRelay
        } else {
            NextStep::RetryLater
        }
    }
}

/// How long a relay that failed a session is tried after the next one that
/// has not. Long enough that a relay that stalls costs [`RELAY_TIMEOUT`] once
/// rather than on every poll, short enough that a relay that recovers is
/// soon used again.
const DEMOTION: Duration = Duration::from_secs(10 * 60);

/// Remembers the relays that failed one session and orders the session's
/// relays around them for each request.
///
/// Keep one per session, for as long as the session runs. Pass each request's
/// relays in the session's order, from [`Receiver::relays`] or
/// [`Sender::relays`], to [`Self::order`], send the request through the first
/// relay that works, and report each relay tried with [`Self::relay_failed`]
/// or [`Self::relay_worked`]. A relay has failed when the request through it
/// does not complete within [`RELAY_TIMEOUT`], when its response is longer
/// than [`ENCAPSULATED_MESSAGE_BYTES`], or when
/// [`PersistedError::next_step`] is [`NextStep::TryNextRelay`]. A relay that
/// carried a response the session accepted, or any other rejection, worked.
///
/// A picker shared between sessions would move them all off a relay at the
/// same moment, which could let the directory tell that they belong to one
/// client. Failures are kept in memory only: after a restart the session's
/// order alone decides.
///
/// [`Receiver::relays`]: crate::receive::v2::Receiver::relays
/// [`Sender::relays`]: crate::send::v2::Sender::relays
/// [`ENCAPSULATED_MESSAGE_BYTES`]: crate::directory::ENCAPSULATED_MESSAGE_BYTES
#[derive(Debug, Clone, Default)]
pub struct RelayPicker {
    /// When each relay last failed, until it next works.
    failures: Vec<(Url, Instant)>,
}

impl RelayPicker {
    /// A picker for a session no relay has failed yet.
    pub fn new() -> Self { Self::default() }

    /// `relays`, the session's relays in its order, in the order to try them
    /// for the next request.
    ///
    /// A relay that failed within the last ten minutes goes behind the next
    /// relay that has not, keeping the order among the rest. Not to the back:
    /// the relays ahead of the first one that works are relays the session
    /// has already tried, so they have seen the client's IP address. If the
    /// one that works fails in turn, they are tried again before any relay
    /// the session has not used.
    pub fn order(&self, relays: &[Url]) -> Vec<Url> { self.order_at(relays, Instant::now()) }

    /// Record that the request through `relay` failed.
    pub fn relay_failed(&mut self, relay: &Url) { self.relay_failed_at(relay, Instant::now()) }

    /// Record that `relay` carried the directory's response, so it is tried
    /// in its place in the session's order again.
    pub fn relay_worked(&mut self, relay: &Url) { self.failures.retain(|(r, _)| r != relay); }

    fn order_at(&self, relays: &[Url], now: Instant) -> Vec<Url> {
        let recently_failed = |relay: &Url| {
            self.failures
                .iter()
                .any(|(r, at)| r == relay && now.saturating_duration_since(*at) < DEMOTION)
        };
        let mut failed = Vec::new();
        let mut ordered = Vec::with_capacity(relays.len());
        for relay in relays {
            if recently_failed(relay) {
                failed.push(relay.clone());
            } else {
                ordered.push(relay.clone());
                ordered.append(&mut failed);
            }
        }
        ordered.append(&mut failed);
        ordered
    }

    fn relay_failed_at(&mut self, relay: &Url, now: Instant) {
        self.relay_worked(relay);
        self.failures.push((relay.clone(), now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url { Url::parse(s).expect("URL should be valid") }

    fn domain(s: &str) -> Option<String> { operator_domain(&url(s)) }

    #[test]
    fn operator_domain_is_the_last_two_host_labels() {
        assert_eq!(
            domain("https://pj.pow.plan-b.foundation").as_deref(),
            Some("plan-b.foundation")
        );
        assert_eq!(domain("https://a.b.Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(domain("https://example.com").as_deref(), Some("example.com"));
        assert_eq!(domain("https://payjoin.example.co.uk").as_deref(), Some("co.uk"));
        assert_eq!(domain("https://localhost:8080"), None);
        assert_eq!(domain("https://localhost.:8080"), None);
        assert_eq!(domain("http://127.0.0.1:8080"), None);
        assert_eq!(domain("http://[::1]:8080"), None);
    }

    /// Mailrooms run by three operators, each serving as relay and
    /// directory from one URL: every directory may use exactly the other
    /// two operators' relays.
    #[test]
    fn mailrooms_pair_with_every_other_operator() {
        let mailrooms =
            ["https://pj.one.example", "https://payjoin.lab.two.example", "https://three.example"];
        for directory in mailrooms {
            let independent: Vec<_> =
                mailrooms.iter().filter(|r| is_independent(&url(r), &url(directory))).collect();
            assert_eq!(independent.len(), 2, "{directory}: {independent:?}");
            assert!(!independent.contains(&&directory), "{directory}: {independent:?}");
        }
    }

    #[test]
    fn same_operator_domain_is_not_independent() {
        let directory = url("https://pj.one.example");
        assert!(!is_independent(&url("https://ohttp.one.example"), &directory));
        assert!(!is_independent(&url("https://one.example"), &directory));
        assert!(!is_independent(&url("http://pj.one.example:8080/relay"), &directory));
        assert!(is_independent(&url("https://one.example.org"), &directory));
    }

    /// The directory a sender reads from a Payjoin URI is upper case.
    #[test]
    fn hosts_are_compared_case_insensitively() {
        let directory = url("https://PJ.ONE.EXAMPLE/");
        assert!(!is_independent(&url("https://pj.one.example"), &directory));
        assert!(!is_independent(&url("http://LOCALHOST"), &url("http://localhost:80")));
    }

    /// The approximation over-matches under a multi-label public suffix,
    /// which refuses a pairing instead of allowing a same-operator one.
    #[test]
    fn multi_label_public_suffix_fails_closed() {
        assert!(!is_independent(&url("https://relay.a.co.uk"), &url("https://pj.b.co.uk")));
    }

    #[test]
    fn hosts_without_an_operator_domain_match_the_same_host() {
        assert!(!is_independent(&url("http://192.0.2.1:3000"), &url("http://192.0.2.1:4000")));
        assert!(!is_independent(&url("http://[2001:db8::1]:1"), &url("http://[2001:DB8::1]:2")));
        assert!(!is_independent(&url("http://mailroom:3000"), &url("http://MAILROOM.:4000")));
        assert!(is_independent(&url("http://192.0.2.1:3000"), &url("http://192.0.2.2:3000")));
    }

    /// Only the client's own machine serves on a loopback host, so there the
    /// port tells the relay and the directory apart, however the host is
    /// written.
    #[test]
    fn loopback_hosts_match_on_the_same_port() {
        assert!(is_independent(&url("http://localhost:1234"), &url("https://localhost:4443")));
        assert!(is_independent(&url("http://127.0.0.1:1234"), &url("http://127.0.0.1:4443")));
        assert!(is_independent(&url("http://127.0.0.1:1234"), &url("https://one.example")));
        assert!(is_independent(&url("https://one.example"), &url("http://127.0.0.1:1234")));
        assert!(is_independent(&url("http://[::1]:1234"), &url("http://127.0.0.1:4443")));
        assert!(!is_independent(&url("http://[::1]:1234"), &url("http://127.0.0.1:1234")));
        assert!(!is_independent(&url("http://127.0.0.1:1234"), &url("https://localhost:1234")));
        assert!(is_independent(&url("http://192.0.2.1:1234"), &url("http://127.0.0.1:1234")));
        assert!(!is_independent(&url("http://127.0.0.1:1234"), &url("http://127.0.0.1:1234/")));
        assert!(!is_independent(&url("https://[::1]"), &url("https://[::1]:443")));
        assert!(!is_independent(&url("http://localhost"), &url("http://localhost/relay")));
        assert!(!is_independent(&url("http://localhost."), &url("http://LOCALHOST:80")));
    }

    fn order(directory: &str, relays: &[&str], secret: &[u8]) -> Vec<String> {
        let relays: Vec<Url> = relays.iter().map(|r| url(r)).collect();
        relay_order(&url(directory), &relays, secret).iter().map(Url::to_string).collect()
    }

    #[test]
    fn relay_order_holds_only_the_independent_relays() {
        let relays =
            ["https://relay.two.example", "https://ohttp.one.example", "https://three.example"];
        let mut ordered = order("https://pj.one.example", &relays, b"secret");
        ordered.sort();
        assert_eq!(ordered, ["https://relay.two.example/", "https://three.example/"]);
        assert!(order("https://pj.one.example", &relays[1..2], b"secret").is_empty());
    }

    /// A resumed session gets the same order, whatever order the relays are
    /// configured in, and a relay added later does not reorder the others.
    #[test]
    fn relay_order_depends_only_on_the_secret_and_the_relays() {
        let directory = "https://pj.one.example";
        let relays = ["https://two.example", "https://three.example", "https://four.example"];
        let ordered = order(directory, &relays, b"secret");
        let reversed: Vec<&str> = relays.iter().rev().copied().collect();
        assert_eq!(order(directory, &reversed, b"secret"), ordered);
        let mut more =
            order(directory, &[&relays[..], &["https://five.example"]].concat(), b"secret");
        more.retain(|relay| relay != "https://five.example/");
        assert_eq!(more, ordered);
    }

    /// The order for a given secret is fixed, so that a session resumed by a
    /// later version of this library keeps its relays.
    #[test]
    fn relay_order_is_pinned() {
        let relays = ["https://a.example", "https://b.example/Path", "https://b.example/path"];
        assert_eq!(
            order("https://pj.one.example", &relays, &[7; 32]),
            ["https://b.example/Path", "https://b.example/path", "https://a.example/"]
        );
    }

    /// No relay is favoured, so sessions spread across the relays.
    #[test]
    fn every_relay_leads_some_session() {
        let relays = ["https://two.example", "https://three.example", "https://four.example"];
        let firsts: std::collections::HashSet<String> = (0u8..64)
            .map(|secret| order("https://pj.one.example", &relays, &[secret]).remove(0))
            .collect();
        assert_eq!(firsts.len(), relays.len());
    }

    #[test]
    fn empty_labels_do_not_hide_the_operator_domain() {
        assert_eq!(domain("https://relay.example..com").as_deref(), Some("example.com"));
        assert_eq!(domain("https://.example.com..").as_deref(), Some("example.com"));
        assert!(!is_independent(
            &url("https://relay.example..com"),
            &url("https://pj.example.com")
        ));
    }

    /// A rejection whose outcome could not be persisted leaves the session's
    /// state unknown, whatever the response was.
    #[test]
    fn storage_failure_is_reported_first() {
        use crate::persist::InternalPersistedError;

        let err: PersistedError<crate::send::v2::DecapsulationError, std::io::Error> =
            InternalPersistedError::Storage(std::io::Error::other("disk full")).into();
        assert_eq!(err.next_step(), NextStep::StorageFailed);
    }

    fn relays(names: &[&str]) -> Vec<Url> {
        names.iter().map(|name| url(&format!("https://{name}.example/"))).collect()
    }

    /// A relay that failed goes behind the next relay that has not, ahead of
    /// the relays after that one, so when the relay in use fails too the
    /// session returns to one it has already used before trying a new one.
    #[test]
    fn failed_relay_stays_ahead_of_unused_relays() {
        let order = relays(&["a", "b", "c"]);
        let [a, b, c] = [&order[0], &order[1], &order[2]];
        let now = Instant::now();
        let mut picker = RelayPicker::new();

        assert_eq!(picker.order_at(&order, now), [a.clone(), b.clone(), c.clone()]);
        picker.relay_failed_at(a, now);
        assert_eq!(picker.order_at(&order, now), [b.clone(), a.clone(), c.clone()]);
        picker.relay_failed_at(b, now);
        assert_eq!(picker.order_at(&order, now), [c.clone(), a.clone(), b.clone()]);
        picker.relay_worked(a);
        assert_eq!(picker.order_at(&order, now), [a.clone(), c.clone(), b.clone()]);
        picker.relay_worked(b);
        assert_eq!(picker.order_at(&order, now), order);
    }

    /// Relays that have not failed keep the session's order, whatever the
    /// failures around them.
    #[test]
    fn working_relays_keep_the_session_order() {
        let order = relays(&["a", "b", "c", "d", "e"]);
        let now = Instant::now();
        let mut picker = RelayPicker::new();
        picker.relay_failed_at(&order[1], now);
        picker.relay_failed_at(&order[3], now);

        assert_eq!(
            picker.order_at(&order, now),
            [&order[0], &order[2], &order[1], &order[4], &order[3]].map(Clone::clone)
        );
        // Every relay failed: the session's order still decides.
        for relay in &order {
            picker.relay_failed_at(relay, now);
        }
        assert_eq!(picker.order_at(&order, now), order);
    }

    /// A relay that failed is tried in its place again once ten minutes have
    /// passed, so a relay that recovers is used again, and a failure moves
    /// that time forward.
    #[test]
    fn failure_is_forgotten_after_the_demotion() {
        let order = relays(&["a", "b"]);
        let start = Instant::now();
        let mut picker = RelayPicker::new();
        picker.relay_failed_at(&order[0], start);

        let almost = start + DEMOTION - Duration::from_secs(1);
        assert_eq!(picker.order_at(&order, almost)[0], order[1]);
        assert_eq!(picker.order_at(&order, start + DEMOTION), order);

        picker.relay_failed_at(&order[0], almost);
        assert_eq!(picker.order_at(&order, start + DEMOTION)[0], order[1]);
    }

    /// Relays the picker has never seen, such as a relay added to the
    /// configuration, come in the order given.
    #[test]
    fn unknown_relays_come_in_the_order_given() {
        let mut picker = RelayPicker::new();
        picker.relay_failed(&url("https://gone.example/"));
        let order = relays(&["a", "b"]);
        assert_eq!(picker.order(&order), order);
    }
}
