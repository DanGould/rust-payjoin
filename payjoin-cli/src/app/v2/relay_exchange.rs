//! One request through the OHTTP relays and the processing of the
//! directory's response.
//!
//! [`RelayExchange`] is implemented for each session state that talks to
//! the directory. `MailroomManager::post_via_relay` has the session send its
//! request through its relays with the library's relay loop, saves the
//! transition for the directory's answer, and hands the state back on a
//! transient rejection so the request can be retried.
use std::fmt;
use std::future::Future;

use payjoin::bitcoin::Psbt;
use payjoin::persist::{OptionalTransitionOutcome, PersistedError};
use payjoin::receive::v2::{
    HasReplyableError, Initialized, Monitor, PayjoinProposal, PendingFallback, Receiver,
    UncheckedOriginalPayload,
};
use payjoin::relay::{RelayError, RelayHttp};
use payjoin::send::v2::{PollingForProposal, Sender, WithReplyKey};
use payjoin::Url;

use crate::db::v2::{ReceiverPersister, SenderPersister};

/// A request-construction error that can report whether it was caused by
/// session expiry. Implemented by the sender/receiver request-building error
/// types so `post_via_relay` can hand expiry back to the caller (which owns the
/// typestate needed to react) instead of flattening it into `anyhow::Error`.
pub(crate) trait RequestExpiry {
    fn expired(&self) -> bool;
}

impl RequestExpiry for payjoin::send::v2::CreateRequestError {
    fn expired(&self) -> bool { self.is_expired() }
}

impl RequestExpiry for payjoin::receive::v2::CreateRequestError {
    fn expired(&self) -> bool { self.is_expired() }
}

/// The result of saving the transition for the directory's answer.
pub(crate) enum Processed<S, T, E> {
    /// The session accepted the response.
    Done(T),
    /// The session rejected the directory's response but can be retried from
    /// `S` later.
    Transient(S, String),
    /// The session rejected the response and persisted a fatal outcome.
    Fatal(E),
    /// Persisting the outcome failed, so the session state is unknown.
    Storage(E),
}

impl<S, T, A, St, Es> From<Result<T, PersistedError<A, St, Es, S>>>
    for Processed<S, T, PersistedError<A, St, Es, S>>
where
    A: std::error::Error,
    St: std::error::Error,
    Es: fmt::Debug,
    S: fmt::Debug,
{
    fn from(result: Result<T, PersistedError<A, St, Es, S>>) -> Self {
        match result {
            Ok(output) => Processed::Done(output),
            Err(e) if e.is_transient() => {
                let message = e.to_string();
                let state = e.transient_state().expect("transient error carries current state");
                Processed::Transient(state, message)
            }
            Err(e) if e.is_fatal() => Processed::Fatal(e),
            Err(e) => Processed::Storage(e),
        }
    }
}

/// A session state that sends one request through OHTTP relays and
/// processes the directory's response.
pub(crate) trait RelayExchange: Sized {
    type Persister;
    /// The transition the state returns for the directory's answer.
    type Transition;
    type Output;
    type Error: fmt::Display;
    type BuildError: RequestExpiry + Into<anyhow::Error> + fmt::Display;

    fn send(
        &self,
        relays: &[Url],
        http: &impl RelayHttp,
    ) -> impl Future<Output = Result<Self::Transition, RelayError<Self::BuildError>>>;

    fn save(
        transition: Self::Transition,
        persister: &Self::Persister,
    ) -> Processed<Self, Self::Output, Self::Error>;
}

/// The outcome of [`MailroomManager::post_via_relay`](super::ohttp::MailroomManager::post_via_relay).
pub(crate) enum RelayOutcome<S: RelayExchange> {
    /// The session accepted a response.
    Done(S::Output),
    /// The session rejected the directory's response transiently, or every
    /// relay failed. Retry later from this state. The message says why.
    Transient(S, String),
    /// The session expired before a request could be built.
    Expired,
    /// The session failed fatally, or persisting its outcome failed.
    Failed(S::Error),
}

/// Implement [`RelayExchange`] for a session state whose `$send` method
/// sends the request through the relays. `$transition` is the type `$send`
/// returns, and `$api_error` and `$error_state` are the error and fatal
/// state it yields when saved.
macro_rules! impl_relay_exchange {
    (
        $state:ty,
        $persister:ty,
        $transition:ty,
        $output:ty,
        $api_error:ty,
        $error_state:ty,
        $build_error:ty,
        $send:ident
    ) => {
        impl RelayExchange for $state {
            type Persister = $persister;
            type Transition = $transition;
            type Output = $output;
            type Error = PersistedError<$api_error, crate::db::error::Error, $error_state, $state>;
            type BuildError = $build_error;

            fn send(
                &self,
                relays: &[Url],
                http: &impl RelayHttp,
            ) -> impl Future<Output = Result<$transition, RelayError<$build_error>>> {
                self.$send(relays, http)
            }

            fn save(
                transition: $transition,
                persister: &$persister,
            ) -> Processed<Self, Self::Output, Self::Error> {
                transition.save(persister).into()
            }
        }
    };
}

impl_relay_exchange!(
    Sender<WithReplyKey>,
    SenderPersister,
    payjoin::persist::MaybeFatalTransition<
        payjoin::send::v2::SessionEvent,
        Sender<PollingForProposal>,
        payjoin::send::v2::DecapsulationError,
        (),
        Sender<WithReplyKey>,
    >,
    Sender<PollingForProposal>,
    payjoin::send::v2::DecapsulationError,
    (),
    payjoin::send::v2::CreateRequestError,
    post_via_relays
);
impl_relay_exchange!(
    Sender<PollingForProposal>,
    SenderPersister,
    payjoin::persist::MaybeSuccessTransitionWithNoResults<
        payjoin::send::v2::SessionEvent,
        Psbt,
        Sender<PollingForProposal>,
        payjoin::send::ResponseError,
    >,
    OptionalTransitionOutcome<Psbt, Sender<PollingForProposal>>,
    payjoin::send::ResponseError,
    (),
    payjoin::send::v2::CreateRequestError,
    poll_via_relays
);
impl_relay_exchange!(
    Receiver<Initialized>,
    ReceiverPersister,
    payjoin::persist::MaybeFatalTransitionWithNoResults<
        payjoin::receive::v2::SessionEvent,
        Receiver<UncheckedOriginalPayload>,
        Receiver<Initialized>,
        payjoin::receive::ProtocolError,
    >,
    OptionalTransitionOutcome<Receiver<UncheckedOriginalPayload>, Receiver<Initialized>>,
    payjoin::receive::ProtocolError,
    (),
    payjoin::receive::v2::CreateRequestError,
    poll_via_relays
);
impl_relay_exchange!(
    Receiver<PayjoinProposal>,
    ReceiverPersister,
    payjoin::persist::MaybeFatalTransition<
        payjoin::receive::v2::SessionEvent,
        Receiver<Monitor>,
        payjoin::receive::ProtocolError,
        Receiver<PendingFallback>,
        Receiver<PayjoinProposal>,
    >,
    Receiver<Monitor>,
    payjoin::receive::ProtocolError,
    Receiver<PendingFallback>,
    payjoin::receive::v2::CreateRequestError,
    post_via_relays
);
impl_relay_exchange!(
    Receiver<HasReplyableError>,
    ReceiverPersister,
    payjoin::persist::MaybeTerminalSuccessTransition<
        payjoin::receive::v2::SessionEvent,
        Receiver<PendingFallback>,
        payjoin::receive::ProtocolError,
        Receiver<HasReplyableError>,
    >,
    Option<Receiver<PendingFallback>>,
    payjoin::receive::ProtocolError,
    Receiver<PendingFallback>,
    payjoin::receive::v2::CreateRequestError,
    post_error_via_relays
);
