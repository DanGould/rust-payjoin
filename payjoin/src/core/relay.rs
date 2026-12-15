//! Choosing OHTTP relays for a directory.
//!
//! The OHTTP relay sees the client's IP address and the directory sees which
//! mailbox it reads or writes. An operator running both could link the two,
//! which is the correlation the relay exists to prevent, so a request should
//! only go through a relay run independently of the directory it reaches.
//!
//! Operators are told apart by host name alone. That is all a client knows
//! about a relay or directory before contacting it.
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

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::key::rand::seq::SliceRandom;
use bitcoin::key::rand::Rng;

use crate::Url;

/// How long a request through a relay may take, from connecting until the
/// whole response has arrived, before the relay counts as failed.
///
/// BIP 77 says a directory should hold a poll on an empty mailbox open for
/// 30 seconds, so this leaves room for that and for the relay's latency.
pub const RELAY_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(60);

/// The relays in `relays` that a session may use to reach `directory`, in a
/// random order to try them in.
///
/// Call this once per session, not per request. Send each of the session's
/// requests through the first relay in the order that works, and move on
/// to the next only when it fails. Every relay a session uses sees the
/// client's IP address, and any of them colluding with the directory can
/// link that address to the session's mailbox. A new order per request
/// would reach every relay within a few requests, while a session that
/// keeps one relay is exposed only if that relay colludes.
///
/// Relays that are not [`is_independent`] of `directory` are left out, so
/// the result is empty when none is.
///
/// ```
/// use payjoin::bitcoin::key::rand::thread_rng;
/// use payjoin::relay::session_relays;
/// use payjoin::Url;
///
/// let url = |s| Url::parse(s).unwrap();
/// let directory = url("https://pj.one.example");
/// let relays = [url("https://relay.one.example"), url("https://two.example")];
/// let session = session_relays(&directory, &relays, &mut thread_rng());
/// assert_eq!(session, [url("https://two.example")]);
/// ```
pub fn session_relays<R: Rng + ?Sized>(directory: &Url, relays: &[Url], rng: &mut R) -> Vec<Url> {
    let mut relays: Vec<Url> =
        relays.iter().filter(|relay| is_independent(relay, directory)).cloned().collect();
    relays.shuffle(rng);
    relays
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
/// They are not independent when their hosts share an [`operator_domain`],
/// so `relay.example.com` never carries requests to `pj.example.com`. Hosts
/// are compared case-insensitively, since the directory in a Payjoin URI is
/// usually upper case.
///
/// An IP address or a single-label host such as `localhost` has no operator
/// domain. Such a host is only matched by the same host and port, so a
/// server is never its own relay but local setups with the relay and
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
/// ```
pub fn is_independent(relay: &Url, directory: &Url) -> bool {
    match (operator_domain(relay), operator_domain(directory)) {
        (Some(relay), Some(directory)) => relay != directory,
        (None, None) =>
            !(relay
                .host_str()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(directory.host_str().trim_end_matches('.'))
                && port_or_default(relay) == port_or_default(directory)),
        _ => true,
    }
}

/// The domain standing in for the operator of `url`'s host: its last two
/// labels, lower-cased, as in `example.com` for `https://pj.Example.COM`.
///
/// This approximates the registrable domain without a public suffix list,
/// and errs toward treating hosts as one operator. A registrable domain has
/// at least two labels and ends in these two, so two hosts under the same
/// registrable domain always get the same result. Under a multi-label public
/// suffix it over-matches: `a.co.uk` and `b.co.uk` both give `co.uk`, so
/// [`is_independent`] refuses to pair them even when different operators run
/// them.
///
/// Returns `None` for an IP address or a single-label host such as
/// `localhost`.
pub fn operator_domain(url: &Url) -> Option<String> {
    // Empty labels are skipped rather than ending the domain: an HTTP client
    // may resolve `relay.example..com` or `example.com.` as `example.com`.
    let mut labels = url.domain()?.rsplit('.').filter(|label| !label.is_empty());
    let top = labels.next()?;
    let second = labels.next()?;
    Some(format!("{second}.{top}").to_ascii_lowercase())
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
    fn hosts_without_an_operator_domain_match_only_the_same_host_and_port() {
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

    #[test]
    fn session_relays_are_the_independent_relays() {
        use bitcoin::key::rand::thread_rng;

        let directory = url("https://pj.one.example");
        let relays = [
            url("https://relay.two.example"),
            url("https://ohttp.one.example"),
            url("https://three.example"),
        ];
        let mut session: Vec<String> = session_relays(&directory, &relays, &mut thread_rng())
            .iter()
            .map(|relay| relay.to_string())
            .collect();
        session.sort();
        assert_eq!(session, ["https://relay.two.example/", "https://three.example/"]);
        assert!(session_relays(&directory, &relays[1..2], &mut thread_rng()).is_empty());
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
