//! Sending a session's requests through OHTTP relays over the application's
//! HTTP client. See [`payjoin::relay`].

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// Why an HTTP POST through a relay failed.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RelayHttpError {
    /// The exchange took longer than `timeout_ms`.
    #[error("the relay timed out")]
    Timeout,
    /// The connection could not be made or broke off.
    #[error("the request through the relay failed: {message}")]
    Transport { message: String },
    /// The response was longer than `max_bytes`.
    #[error("the relay's response is too long")]
    Oversize,
    /// The relay answered with a non-success HTTP status.
    #[error("the relay answered with HTTP status {status}")]
    Status { status: u16 },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for RelayHttpError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        RelayHttpError::Transport { message: format!("unexpected callback error: {}", e.reason) }
    }
}

impl From<RelayHttpError> for payjoin::relay::RelayHttpError {
    fn from(e: RelayHttpError) -> Self {
        match e {
            RelayHttpError::Timeout => Self::Timeout,
            RelayHttpError::Transport { message } => Self::Transport(message.into()),
            RelayHttpError::Oversize => Self::Oversize,
            RelayHttpError::Status { status } => Self::Status(status),
        }
    }
}

/// The application's HTTP client, through which a session sends its
/// requests to OHTTP relays.
///
/// The session chooses the relay, the body, the timeout and the size limit.
/// To look the same as every other client, send only the `Content-Type`
/// header given, an `Accept` header that accepts any media type, `Host` and
/// `Content-Length`: no `User-Agent`, cookies, `Accept-Encoding` or other
/// headers of your own.
/// Do not follow redirects, which would send the request on to a server the
/// session did not choose; fail with `Status` instead.
#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait RelayHttp: Send + Sync {
    /// POST `body` to `url` with the `Content-Type` header `content_type` and
    /// return the body of a successful response.
    ///
    /// Fail with `Timeout` when the whole exchange, from connecting until the
    /// last byte of the response, takes longer than `timeout_ms`, and with
    /// `Oversize` as soon as the response is longer than `max_bytes`,
    /// without reading the rest. Fail with `Status` for a non-success status.
    async fn post(
        &self,
        url: String,
        content_type: String,
        body: Vec<u8>,
        timeout_ms: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, RelayHttpError>;
}

/// The application's [`RelayHttp`] seen as the library's.
pub(crate) struct ForeignRelayHttp(pub(crate) Arc<dyn RelayHttp>);

impl payjoin::relay::RelayHttp for ForeignRelayHttp {
    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
        timeout: Duration,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, payjoin::relay::RelayHttpError>> + Send {
        let post = self.0.post(
            url.to_string(),
            content_type.to_string(),
            body,
            u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            max_bytes as u64,
        );
        async move { post.await.map_err(Into::into) }
    }
}

/// Stops a session's request through its relays from the application's
/// side, including the attempt in flight.
///
/// Python and JavaScript can cancel the call itself. C# and Dart can only
/// stop waiting for it, which would leave it running through the remaining
/// relays, so pass one of these and call [`RelayCancel::cancel`] instead.
#[derive(Default, uniffi::Object)]
pub struct RelayCancel {
    state: Mutex<(bool, Option<Waker>)>,
}

#[uniffi::export]
impl RelayCancel {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> { Arc::new(Self::default()) }

    /// Stop the request. The in-flight [`RelayHttp::post`] is dropped, and
    /// the call fails with `RelayError::Cancelled`.
    ///
    /// As with a timeout, a request that was already sent may still reach
    /// the directory. The session has not changed, so sending its request
    /// again later is safe.
    pub fn cancel(&self) {
        let waker = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.0 = true;
            state.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl RelayCancel {
    fn poll_cancelled(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 {
            Poll::Ready(())
        } else {
            state.1 = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

/// What kind of fault made a session move on from a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RelayFaultKind {
    Timeout,
    Transport,
    Oversize,
    Status,
    /// The response failed OHTTP decapsulation, so it was not the
    /// directory's.
    Undecapsulated,
}

/// A relay that failed, and why.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayFailure {
    pub relay: String,
    pub kind: RelayFaultKind,
    pub message: String,
}

impl From<(payjoin::Url, payjoin::relay::RelayFault)> for RelayFailure {
    fn from((relay, fault): (payjoin::Url, payjoin::relay::RelayFault)) -> Self {
        use payjoin::relay::{RelayFault, RelayHttpError};
        let kind = match &fault {
            RelayFault::Http(RelayHttpError::Timeout) => RelayFaultKind::Timeout,
            RelayFault::Http(RelayHttpError::Transport(_)) => RelayFaultKind::Transport,
            RelayFault::Http(RelayHttpError::Oversize) => RelayFaultKind::Oversize,
            RelayFault::Http(RelayHttpError::Status(_)) => RelayFaultKind::Status,
            RelayFault::Undecapsulated(_) => RelayFaultKind::Undecapsulated,
        };
        Self { relay: relay.to_string(), kind, message: fault.to_string() }
    }
}

/// Why a session's request got no answer from the directory.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RelayError {
    /// A relay URL does not parse.
    #[error("invalid relay URL {relay}: {message}")]
    InvalidRelay { relay: String, message: String },
    /// The session has expired, so no request was sent.
    #[error("session expired")]
    Expired,
    /// Building the request failed.
    #[error("failed to build the request: {message}")]
    Request { message: String },
    /// None of the relays is independent of the session's directory.
    #[error("no OHTTP relay is independent of the directory")]
    NoRelay,
    /// Every relay failed. The session can try again later.
    #[error("every OHTTP relay failed")]
    AllFailed { failures: Vec<RelayFailure> },
    /// The application cancelled the request through a [`RelayCancel`].
    #[error("cancelled")]
    Cancelled,
}

/// A request-building error that tells whether the session has expired.
pub(crate) trait Expiry: std::fmt::Display {
    fn is_expired(&self) -> bool;
}

impl Expiry for payjoin::receive::v2::CreateRequestError {
    fn is_expired(&self) -> bool { self.is_expired() }
}

impl Expiry for payjoin::send::v2::CreateRequestError {
    fn is_expired(&self) -> bool { self.is_expired() }
}

impl<E: Expiry> From<payjoin::relay::RelayError<E>> for RelayError {
    fn from(e: payjoin::relay::RelayError<E>) -> Self {
        use payjoin::relay::RelayError as Core;
        match e {
            Core::Request(e) if e.is_expired() => Self::Expired,
            Core::Request(e) => Self::Request { message: e.to_string() },
            Core::NoRelay => Self::NoRelay,
            Core::AllFailed(failures) =>
                Self::AllFailed { failures: failures.into_iter().map(Into::into).collect() },
        }
    }
}

pub(crate) fn parse_relays(relays: Vec<String>) -> Result<Vec<payjoin::Url>, RelayError> {
    relays
        .into_iter()
        .map(|relay| {
            payjoin::Url::parse(&relay)
                .map_err(|e| RelayError::InvalidRelay { message: e.to_string(), relay })
        })
        .collect()
}

/// Run `send`, a session's request through its relays, until it ends or
/// `cancel` fires. Cancelling drops the request in flight.
pub(crate) async fn send_via_relays<T, E: Expiry>(
    relays: Vec<String>,
    http: Arc<dyn RelayHttp>,
    cancel: Option<Arc<RelayCancel>>,
    send: impl AsyncFnOnce(
        &[payjoin::Url],
        &ForeignRelayHttp,
    ) -> Result<T, payjoin::relay::RelayError<E>>,
) -> Result<T, RelayError> {
    let relays = parse_relays(relays)?;
    let http = ForeignRelayHttp(http);
    let mut sending = std::pin::pin!(send(&relays, &http));
    std::future::poll_fn(|cx| {
        if cancel.as_ref().is_some_and(|cancel| cancel.poll_cancelled(cx).is_ready()) {
            return Poll::Ready(Err(RelayError::Cancelled));
        }
        sending.as_mut().poll(cx).map(|result| result.map_err(Into::into))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_faults_keep_their_kind_over_ffi() {
        use payjoin::relay::{RelayFault, RelayHttpError as Core};
        let relay = payjoin::Url::parse("https://relay.example").expect("valid URL");
        let kinds: Vec<RelayFaultKind> = [
            RelayFault::Http(Core::Timeout),
            RelayFault::Http(Core::Transport("refused".into())),
            RelayFault::Http(Core::Oversize),
            RelayFault::Http(Core::Status(502)),
            RelayFault::Undecapsulated("bad".into()),
        ]
        .into_iter()
        .map(|fault| RelayFailure::from((relay.clone(), fault)).kind)
        .collect();
        assert_eq!(
            kinds,
            [
                RelayFaultKind::Timeout,
                RelayFaultKind::Transport,
                RelayFaultKind::Oversize,
                RelayFaultKind::Status,
                RelayFaultKind::Undecapsulated,
            ]
        );
    }

    #[test]
    fn a_relay_that_does_not_parse_is_named() {
        let err = parse_relays(vec!["not a url".into()]).expect_err("invalid URL");
        assert!(matches!(err, RelayError::InvalidRelay { relay, .. } if relay == "not a url"));
    }
}
