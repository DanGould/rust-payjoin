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
//! [`is_independent`] of the session's directory.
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
//! order.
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
//! Each session state that sends a request can also do all of this itself
//! over the client's HTTP client, a [`RelayHttp`]: `poll_via_relays` or
//! `post_via_relays` builds a fresh request for each relay in the session's
//! order, sends it with [`RELAY_TIMEOUT`] and [`MAX_RESPONSE_BYTES`], fails
//! over on a relay fault, and returns the transition for the directory's
//! answer. Every client then uses the same relays in the same order with the
//! same limits, so its retries don't tell relays which software it runs.

use core::fmt;
use core::future::Future;
use core::time::Duration;

use bitcoin::hashes::{sha256, Hash, HashEngine};

use crate::{OhttpResponse, Request, Url};

/// How long a request through a relay may take, from connecting until the
/// whole response has arrived, before the relay counts as failed.
///
/// BIP 77 says a directory should hold a poll on an empty mailbox open for
/// 30 seconds, so this leaves room for that and for the relay's latency.
pub const RELAY_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest body a relay may answer with before it counts as failed.
///
/// This is the size of the directory's response to a post-quantum nested
/// request, which is longer than the response to a classic one. A body of
/// any other length than the one a request expects fails OHTTP
/// decapsulation, so this only bounds what an HTTP client reads.
pub const MAX_RESPONSE_BYTES: usize = crate::directory::PQ_ENCAPSULATED_RESPONSE_BYTES;

/// The client's HTTP client, through which a session sends its requests to
/// OHTTP relays.
///
/// The session chooses the relay, the body, the timeout and the size limit,
/// so the client only carries out one HTTP POST. To look the same as every
/// other client, it should send only the `Content-Type` header it is given,
/// `Accept: */*`, `Host` and `Content-Length`: no `User-Agent`, cookies,
/// `Accept-Encoding` or other headers of its own. It must not follow a
/// redirect, which would send the request on to a server the session did not
/// choose: a redirect is a [`RelayHttpError::Status`].
pub trait RelayHttp {
    /// POST `body` to `url` with the `Content-Type` header `content_type`
    /// and return the body of a successful response.
    ///
    /// Give up with [`RelayHttpError::Timeout`] when the whole exchange,
    /// from connecting until the last byte of the response, takes longer
    /// than `timeout`, and with [`RelayHttpError::Oversize`] as soon as the
    /// response is longer than `max_bytes`, without reading the rest.
    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
        timeout: Duration,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, RelayHttpError>> + Send;

    /// Called after each attempt through `relay` with the fault that made the
    /// session move on, or `None` when the relay delivered the directory's
    /// answer. Does nothing unless the client wants to keep relay statistics.
    fn record(&self, relay: &Url, fault: Option<&RelayFault>) { let _ = (relay, fault); }
}

/// Why an HTTP POST through a relay failed.
#[derive(Debug)]
pub enum RelayHttpError {
    /// The exchange took longer than the timeout it was given.
    Timeout,
    /// The connection could not be made or broke off.
    Transport(Box<dyn std::error::Error + Send + Sync>),
    /// The response was longer than the limit it was given.
    Oversize,
    /// The relay answered with this non-success HTTP status.
    Status(u16),
}

impl fmt::Display for RelayHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(f, "the relay timed out"),
            Self::Transport(e) => write!(f, "the request through the relay failed: {e}"),
            Self::Oversize => write!(f, "the relay's response is too long"),
            Self::Status(status) => write!(f, "the relay answered with HTTP status {status}"),
        }
    }
}

impl std::error::Error for RelayHttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

/// Why a session moved on from a relay to the next one.
#[derive(Debug)]
pub enum RelayFault {
    /// The HTTP request through the relay failed.
    Http(RelayHttpError),
    /// The relay's response failed OHTTP decapsulation, so it did not come
    /// from the directory.
    Undecapsulated(String),
}

impl fmt::Display for RelayFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(e) => e.fmt(f),
            Self::Undecapsulated(e) =>
                write!(f, "the relay's response is not the directory's: {e}"),
        }
    }
}

/// Why a session's request got no answer from the directory.
///
/// `E` is the error of the state's method that builds a request.
#[derive(Debug)]
pub enum RelayError<E> {
    /// Building the request failed, as when the session has expired.
    Request(E),
    /// None of the configured relays is independent of the directory.
    NoRelay,
    /// Every relay failed, for the reasons given in the order they were
    /// tried. The session can try again later.
    AllFailed(Vec<(Url, RelayFault)>),
}

impl<E: fmt::Display> fmt::Display for RelayError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(e) => write!(f, "failed to build the request: {e}"),
            Self::NoRelay => write!(f, "no OHTTP relay is independent of the directory"),
            Self::AllFailed(failures) => {
                write!(f, "every OHTTP relay failed")?;
                for (relay, fault) in failures {
                    write!(f, "; {relay}: {fault}")?;
                }
                Ok(())
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RelayError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Request(e) => Some(e),
            _ => None,
        }
    }
}

/// Send a request through each relay in `relays` in turn until the
/// directory answers.
///
/// `build` makes a fresh request for a relay, since a request sent once must
/// not be sent again. `process` hands the response to the session and
/// returns its transition, along with the error if the response failed OHTTP
/// decapsulation and so could have come from the relay.
pub(crate) async fn exchange<T, E>(
    relays: Vec<Url>,
    http: &impl RelayHttp,
    build: impl Fn(&Url) -> Result<(Request, OhttpResponse), E>,
    process: impl Fn(&[u8], OhttpResponse) -> (T, Option<String>),
) -> Result<T, RelayError<E>> {
    let mut failures = Vec::new();
    for relay in relays {
        let (request, context) = build(&relay).map_err(RelayError::Request)?;
        let fault = match http
            .post(
                &request.url,
                request.content_type,
                request.body,
                RELAY_TIMEOUT,
                MAX_RESPONSE_BYTES,
            )
            .await
        {
            Err(e) => RelayFault::Http(e),
            Ok(body) if body.len() > MAX_RESPONSE_BYTES =>
                RelayFault::Http(RelayHttpError::Oversize),
            Ok(body) => match process(&body, context) {
                (transition, None) => {
                    http.record(&relay, None);
                    return Ok(transition);
                }
                (_, Some(e)) => RelayFault::Undecapsulated(e),
            },
        };
        http.record(&relay, Some(&fault));
        failures.push((relay, fault));
    }
    if failures.is_empty() {
        Err(RelayError::NoRelay)
    } else {
        Err(RelayError::AllFailed(failures))
    }
}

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
/// directory on different ports keep working.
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
/// assert!(!is_independent(&url("http://192.0.2.1:3000"), &url("http://192.0.2.1:4000")));
/// ```
pub fn is_independent(relay: &Url, directory: &Url) -> bool {
    match (operator_domain(relay), operator_domain(directory)) {
        (Some(relay), Some(directory)) => relay != directory,
        (None, None) => {
            let host = |url: &Url| url.host_str().trim_end_matches('.').to_ascii_lowercase();
            let relay_host = host(relay);
            relay_host != host(directory)
                || (is_loopback(&relay_host)
                    && port_or_default(relay) != port_or_default(directory))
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
    /// port tells the relay and the directory apart.
    #[test]
    fn loopback_hosts_match_only_the_same_host_and_port() {
        assert!(is_independent(&url("http://localhost:1234"), &url("https://localhost:4443")));
        assert!(is_independent(&url("http://127.0.0.1:1234"), &url("http://127.0.0.1:4443")));
        assert!(is_independent(&url("http://127.0.0.1:1234"), &url("https://one.example")));
        assert!(is_independent(&url("https://one.example"), &url("http://127.0.0.1:1234")));
        assert!(is_independent(&url("http://[::1]:1234"), &url("http://127.0.0.1:1234")));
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
}

/// A scripted [`RelayHttp`] for tests that answers each relay as told and
/// records what the session asked of it.
#[cfg(test)]
pub(crate) mod test_http {
    use std::sync::Mutex;

    use super::*;

    /// How a relay answers.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum Answer {
        Timeout,
        Status(u16),
        /// A body exactly as long as the limit that is not an OHTTP response.
        Garbage,
        /// A body longer than [`MAX_RESPONSE_BYTES`], whatever the limit.
        TooLong,
        /// The directory's answer with this status, through the gateway.
        Directory(u16),
    }

    /// One `post` call: the URL, its timeout and its size limit.
    pub(crate) type Call = (String, Duration, usize);

    pub(crate) struct ScriptedHttp {
        answers: Vec<(Url, Answer)>,
        pub(crate) calls: Mutex<Vec<Call>>,
        /// Each `record` call, with the fault shown as text.
        pub(crate) records: Mutex<Vec<(Url, Option<String>)>>,
    }

    impl ScriptedHttp {
        pub(crate) fn new(answers: impl IntoIterator<Item = (Url, Answer)>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                calls: Mutex::default(),
                records: Mutex::default(),
            }
        }

        /// The relays that were called, in order.
        pub(crate) fn called(&self) -> Vec<Url> {
            let calls = self.calls.lock().expect("lock");
            calls
                .iter()
                .map(|(url, ..)| self.relay_of(url).expect("every call goes to a known relay").0)
                .collect()
        }

        fn relay_of(&self, url: &str) -> Option<(Url, Answer)> {
            self.answers.iter().find(|(relay, _)| url.starts_with(relay.as_str())).cloned()
        }
    }

    impl RelayHttp for ScriptedHttp {
        async fn post(
            &self,
            url: &str,
            content_type: &str,
            body: Vec<u8>,
            timeout: Duration,
            max_bytes: usize,
        ) -> Result<Vec<u8>, RelayHttpError> {
            assert_eq!(content_type, "message/ohttp-req");
            self.calls.lock().expect("lock").push((url.to_string(), timeout, max_bytes));
            let (_, answer) = self.relay_of(url).expect("only known relays are called");
            match answer {
                Answer::Timeout => Err(RelayHttpError::Timeout),
                Answer::Status(status) => Err(RelayHttpError::Status(status)),
                Answer::Garbage => Ok(vec![0; MAX_RESPONSE_BYTES]),
                Answer::TooLong => Ok(vec![0; MAX_RESPONSE_BYTES + 1]),
                Answer::Directory(status) =>
                    Ok(payjoin_test_utils::ohttp_gateway_status_response(&body, status)),
            }
        }

        fn record(&self, relay: &Url, fault: Option<&RelayFault>) {
            self.records.lock().expect("lock").push((relay.clone(), fault.map(|f| f.to_string())));
        }
    }
}
