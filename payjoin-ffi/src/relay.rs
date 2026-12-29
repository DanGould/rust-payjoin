//! Choosing OHTTP relays for a directory. See [`payjoin::relay`].

use crate::receive::error::{ReceiverError, ReceiverPersistedError};
use crate::send::error::{ResponseError, SenderError, SenderPersistedError};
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

/// What a relay loop does after a session rejects a directory's response.
/// See [`payjoin::relay::NextStep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RelayNextStep {
    /// The response failed OHTTP decapsulation or was the wrong size, so the
    /// relay may have produced it. Send the request again through the next
    /// relay in the session's order.
    TryNextRelay,
    /// The directory answered and the session rejected the answer without
    /// persisting anything. Retry the same call later. Another relay would
    /// reach the same directory, so do not move to one.
    RetryLater,
    /// The session failed and persisted the failure: it is closed or has
    /// moved to an error state. Stop sending this request.
    Fatal,
    /// Persisting the outcome failed, so the session's state is unknown.
    /// Stop, and replay the session from storage once it works again.
    StorageFailed,
}

impl From<payjoin::relay::NextStep> for RelayNextStep {
    fn from(value: payjoin::relay::NextStep) -> Self {
        use payjoin::relay::NextStep;

        match value {
            NextStep::TryNextRelay => RelayNextStep::TryNextRelay,
            NextStep::RetryLater => RelayNextStep::RetryLater,
            NextStep::Fatal => RelayNextStep::Fatal,
            NextStep::StorageFailed => RelayNextStep::StorageFailed,
        }
    }
}

/// What a relay loop does after `error` from saving a receiver transition
/// that processed a directory's response: `process_response` or
/// `process_error_response`. See [`RelayNextStep`].
#[uniffi::export]
pub fn receiver_next_step(error: ReceiverPersistedError) -> RelayNextStep {
    match error {
        ReceiverPersistedError::Storage(_) => RelayNextStep::StorageFailed,
        ReceiverPersistedError::Fatal(_) => RelayNextStep::Fatal,
        ReceiverPersistedError::Transient(ReceiverError::Protocol(e))
            if e.is_ohttp_decapsulation_failure() =>
            RelayNextStep::TryNextRelay,
        ReceiverPersistedError::Transient(_) => RelayNextStep::RetryLater,
    }
}

/// What a relay loop does after `error` from saving a sender transition
/// that processed a directory's response: `process_response` after posting
/// the original PSBT or after polling for the proposal. See
/// [`RelayNextStep`].
#[uniffi::export]
pub fn sender_next_step(error: SenderPersistedError) -> RelayNextStep {
    match error {
        SenderPersistedError::Storage(_) => RelayNextStep::StorageFailed,
        SenderPersistedError::Fatal(_) => RelayNextStep::Fatal,
        SenderPersistedError::Transient(SenderError::Decapsulation(e))
            if e.is_ohttp_decapsulation_failure() =>
            RelayNextStep::TryNextRelay,
        SenderPersistedError::Transient(SenderError::Response(ResponseError::Validation(e)))
            if e.is_ohttp_decapsulation_failure() =>
            RelayNextStep::TryNextRelay,
        SenderPersistedError::Transient(_) => RelayNextStep::RetryLater,
    }
}

/// Remembers the relays that failed one session and orders the session's
/// relays around them for each request. See [`payjoin::relay::RelayPicker`].
///
/// Keep one per session. For each request, pass the session's `relays` to
/// [`Self::order`], send the request through the first relay that works,
/// and report each relay tried with [`Self::relay_failed`] or
/// [`Self::relay_worked`]. A relay failed when the request through it did
/// not complete within [`relay_timeout_seconds`], its response was longer
/// than [`max_relay_response_bytes`], or the session's next step is
/// [`RelayNextStep::TryNextRelay`].
#[derive(Debug, Default, uniffi::Object)]
pub struct RelayPicker(std::sync::Mutex<payjoin::relay::RelayPicker>);

#[uniffi::export]
impl RelayPicker {
    /// A picker for a session no relay has failed yet.
    #[uniffi::constructor]
    pub fn new() -> Self { Self::default() }

    /// `relays`, the session's relays in its order, in the order to try them
    /// for the next request. A relay that failed within the last ten minutes
    /// goes behind the next relay that has not.
    pub fn order(&self, relays: Vec<String>) -> Result<Vec<String>, UrlParseError> {
        ordered(relays, |relays| self.picker().order(relays))
    }

    /// Record that the request through `relay` failed.
    pub fn relay_failed(&self, relay: String) -> Result<(), UrlParseError> {
        self.picker().relay_failed(&payjoin::Url::parse(&relay)?);
        Ok(())
    }

    /// Record that `relay` carried the directory's response.
    pub fn relay_worked(&self, relay: String) -> Result<(), UrlParseError> {
        self.picker().relay_worked(&payjoin::Url::parse(&relay)?);
        Ok(())
    }
}

impl RelayPicker {
    fn picker(&self) -> std::sync::MutexGuard<'_, payjoin::relay::RelayPicker> {
        // A panic while holding the lock leaves the failures as they were.
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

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

    /// The binding picker orders relays as the library's does.
    #[test]
    fn relay_picker_follows_the_library() {
        let relays: Vec<String> =
            ["https://a.example/", "https://b.example/", "https://c.example/"]
                .map(String::from)
                .to_vec();
        let picker = RelayPicker::new();
        assert_eq!(picker.order(relays.clone()).expect("URLs should parse"), relays);
        picker.relay_failed(relays[0].clone()).expect("URL should parse");
        assert_eq!(
            picker.order(relays.clone()).expect("URLs should parse"),
            [&relays[1], &relays[0], &relays[2]].map(Clone::clone)
        );
        picker.relay_worked(relays[0].clone()).expect("URL should parse");
        assert_eq!(picker.order(relays.clone()).expect("URLs should parse"), relays);
        assert!(picker.order(vec!["not a url".to_string()]).is_err());
        assert!(picker.relay_failed("not a url".to_string()).is_err());
    }

    /// A persister whose every write fails, as a full disk would.
    #[cfg(feature = "_test-utils")]
    struct FailingPersister<E>(std::marker::PhantomData<E>);

    #[cfg(feature = "_test-utils")]
    impl<E> FailingPersister<E> {
        fn new() -> Self { Self(std::marker::PhantomData) }
    }

    #[cfg(feature = "_test-utils")]
    impl<E: 'static> payjoin::persist::SessionPersister for FailingPersister<E> {
        type InternalStorageError = std::io::Error;
        type SessionEvent = E;

        fn save_event(&self, _: E) -> Result<(), std::io::Error> {
            Err(std::io::Error::other("disk full"))
        }

        fn load(&self) -> Result<Box<dyn Iterator<Item = E>>, std::io::Error> {
            Ok(Box::new(std::iter::empty()))
        }

        fn close(&self) -> Result<(), std::io::Error> { Err(std::io::Error::other("disk full")) }
    }

    /// The binding functions give the library's next step for every way a
    /// session can reject a directory's response, including both errors a
    /// sender's failed decapsulation can arrive in.
    #[cfg(feature = "_test-utils")]
    #[test]
    fn next_step_follows_the_library() {
        use payjoin::bitcoin::{Address, FeeRate};
        use payjoin::directory::ENCAPSULATED_MESSAGE_BYTES;
        use payjoin::relay::NextStep;
        use payjoin_test_utils::ohttp_gateway_status_response;

        /// Check that `$err`, a library error, and its binding error give
        /// `$expected` through `$next_step`.
        macro_rules! assert_next_step {
            ($err:expr, $next_step:ident, $expected:expr) => {{
                let err = $err;
                assert_eq!(err.next_step(), $expected);
                assert_eq!($next_step(err.into()), RelayNextStep::from($expected));
            }};
        }

        const RELAY: &str = "https://relay.two.example";
        let garbage = [0u8; ENCAPSULATED_MESSAGE_BYTES];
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

        let poll = |body: &dyn Fn(&[u8]) -> Vec<u8>| {
            let (req, ctx) = receiver.create_poll_request(RELAY).expect("valid poll request");
            (receiver.clone(), body(&req.body), ctx)
        };
        let (r, body, ctx) = poll(&|_| garbage.to_vec());
        assert_next_step!(
            r.process_response(&body, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("garbage should be rejected"),
            receiver_next_step,
            NextStep::TryNextRelay
        );
        let (r, body, ctx) = poll(&|req| ohttp_gateway_status_response(req, 500));
        assert_next_step!(
            r.process_response(&body, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("a server error should be rejected"),
            receiver_next_step,
            NextStep::RetryLater
        );
        let (r, body, ctx) = poll(&|req| ohttp_gateway_status_response(req, 400));
        assert_next_step!(
            r.process_response(&body, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("a client error should be rejected"),
            receiver_next_step,
            NextStep::Fatal
        );
        let (r, body, ctx) = poll(&|req| ohttp_gateway_status_response(req, 400));
        assert_next_step!(
            r.process_response(&body, ctx)
                .save(&FailingPersister::new())
                .expect_err("the failure should not be persisted"),
            receiver_next_step,
            NextStep::StorageFailed
        );

        #[allow(deprecated)]
        let sender = payjoin::send::v2::SenderBuilder::new(
            payjoin_test_utils::PARSED_ORIGINAL_PSBT.clone(),
            receiver.pj_uri(),
        )
        .build_recommended(FeeRate::BROADCAST_MIN)
        .expect("build on test vector should succeed")
        .save(&crate::InMemoryPersister::default())
        .expect("in-memory save should not fail");

        // Posting the original PSBT: a failed decapsulation is a
        // `SenderError::Decapsulation`.
        let (_, ctx) = sender.create_v2_post_request(RELAY).expect("valid post request");
        assert_next_step!(
            sender
                .clone()
                .process_response(&garbage, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("garbage should be rejected"),
            sender_next_step,
            NextStep::TryNextRelay
        );
        let (req, ctx) = sender.create_v2_post_request(RELAY).expect("valid post request");
        let polling = sender
            .process_response(&ohttp_gateway_status_response(&req.body, 200), ctx)
            .save(&crate::InMemoryPersister::default())
            .expect("the directory accepted the original PSBT");

        // Polling for the proposal: a failed decapsulation is a
        // `ResponseError::Validation`.
        let poll = |body: &dyn Fn(&[u8]) -> Vec<u8>| {
            let (req, ctx) = polling.create_poll_request(RELAY).expect("valid poll request");
            (polling.clone(), body(&req.body), ctx)
        };
        let (s, body, ctx) = poll(&|_| garbage.to_vec());
        assert_next_step!(
            s.process_response(&body, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("garbage should be rejected"),
            sender_next_step,
            NextStep::TryNextRelay
        );
        let (s, body, ctx) = poll(&|req| ohttp_gateway_status_response(req, 500));
        assert_next_step!(
            s.process_response(&body, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("a server error should be rejected"),
            sender_next_step,
            NextStep::RetryLater
        );
        let (s, body, ctx) = poll(&|req| ohttp_gateway_status_response(req, 400));
        assert_next_step!(
            s.process_response(&body, ctx)
                .save(&crate::InMemoryPersister::default())
                .expect_err("a client error should be rejected"),
            sender_next_step,
            NextStep::Fatal
        );
        let (s, body, ctx) = poll(&|req| ohttp_gateway_status_response(req, 400));
        assert_next_step!(
            s.process_response(&body, ctx)
                .save(&FailingPersister::new())
                .expect_err("the failure should not be persisted"),
            sender_next_step,
            NextStep::StorageFailed
        );
    }
}
