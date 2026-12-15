//! Choosing OHTTP relays for a directory. See [`payjoin::relay`].

use crate::uri::UrlParseError;

/// Whether the OHTTP relay at `relay` and the directory at `directory` are
/// run by independent operators, so that the relay may carry requests to
/// the directory. An operator running both could link a client's IP address
/// to its mailbox.
///
/// Hosts sharing their last two labels, compared case-insensitively, count
/// as one operator. An IP address or a single-label host only matches the
/// same host, and on a loopback host such as `localhost` the port tells the
/// two apart. See [`payjoin::relay::is_independent`].
#[uniffi::export]
pub fn relay_is_independent(relay: String, directory: String) -> Result<bool, UrlParseError> {
    let relay = payjoin::Url::parse(&relay)?;
    let directory = payjoin::Url::parse(&directory)?;
    Ok(payjoin::relay::is_independent(&relay, &directory))
}

/// How long, in seconds, a request through a relay may take before the
/// relay counts as failed. See [`payjoin::relay::RELAY_TIMEOUT`].
#[uniffi::export]
pub fn relay_timeout_seconds() -> u64 { payjoin::relay::RELAY_TIMEOUT.as_secs() }

/// The size in bytes of every OHTTP response from a directory. A relay that
/// sends a longer body has failed, so an HTTP client can stop reading there.
/// See [`payjoin::directory::ENCAPSULATED_MESSAGE_BYTES`].
#[uniffi::export]
pub fn max_relay_response_bytes() -> u64 { payjoin::directory::ENCAPSULATED_MESSAGE_BYTES as u64 }

/// Parse `relays`, put them in a session's order and print them again.
pub(crate) fn ordered(
    relays: Vec<String>,
    order: impl FnOnce(&[payjoin::Url]) -> Vec<payjoin::Url>,
) -> Result<Vec<String>, UrlParseError> {
    let relays =
        relays.iter().map(|relay| payjoin::Url::parse(relay)).collect::<Result<Vec<_>, _>>()?;
    Ok(order(&relays).into_iter().map(|relay| relay.to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_of_the_directory_operator_is_not_independent() {
        let independent = |relay: &str| {
            relay_is_independent(relay.to_string(), "https://PJ.ONE.EXAMPLE/".to_string())
                .expect("URLs should parse")
        };
        assert!(!independent("https://relay.one.example"));
        assert!(independent("https://relay.two.example"));
        assert!(relay_is_independent("not a url".to_string(), "https://one.example".to_string())
            .is_err());
    }

    #[test]
    fn relay_limits_are_the_library_limits() {
        assert_eq!(relay_timeout_seconds(), 60);
        assert_eq!(max_relay_response_bytes(), 8192);
    }

    /// Both a receiver and a sender on its Payjoin URI leave out the
    /// directory's operator and give the same order on every call.
    #[cfg(feature = "_test-utils")]
    #[test]
    fn sender_and_receiver_relays_leave_out_the_directory_operator() {
        use payjoin::bitcoin::{Address, FeeRate};

        let address: Address<_> =
            "2N47mmrWXsNBvQR6k78hWJoTji57zXwNcU7".parse().expect("address should parse");
        let keys = payjoin::OhttpKeys::decode(&payjoin_test_utils::ohttp_key_config_bytes())
            .expect("keys should decode");
        let receiver = payjoin::receive::v2::ReceiverBuilder::new(
            address.assume_checked(),
            "https://PJ.ONE.EXAMPLE",
            keys,
        )
        .expect("builder should accept the directory")
        .build()
        .save(&crate::InMemoryPersister::default())
        .expect("in-memory save should not fail");
        #[allow(deprecated)]
        let sender = payjoin::send::v2::SenderBuilder::new(
            payjoin_test_utils::PARSED_ORIGINAL_PSBT.clone(),
            receiver.pj_uri(),
        )
        .build_recommended(FeeRate::BROADCAST_MIN)
        .expect("build on test vector should succeed")
        .save(&crate::InMemoryPersister::default())
        .expect("in-memory save should not fail");
        let receiver = crate::receive::Initialized::from(receiver);
        let sender = crate::send::WithReplyKey::from(sender);
        let relays: Vec<String> =
            ["https://relay.one.example", "https://two.example", "https://three.example"]
                .map(String::from)
                .to_vec();

        let not_a_url = || vec!["not a url".to_string()];
        for (ordered, again, invalid) in [
            (
                receiver.relays(relays.clone()),
                receiver.relays(relays.clone()),
                receiver.relays(not_a_url()),
            ),
            (
                sender.relays(relays.clone()),
                sender.relays(relays.clone()),
                sender.relays(not_a_url()),
            ),
        ] {
            let ordered = ordered.expect("URLs should parse");
            let mut sorted = ordered.clone();
            sorted.sort();
            assert_eq!(sorted, ["https://three.example/", "https://two.example/"]);
            assert_eq!(again.expect("URLs should parse"), ordered);
            assert!(invalid.is_err());
        }
    }
}
