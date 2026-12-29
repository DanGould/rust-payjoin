### Features

- Add `PersistedError::next_step`, which returns a `relay::NextStep` for
  a rejected directory response: `TryNextRelay` when the relay may have
  produced it, `RetryLater` when the directory answered and the session
  can retry, `Fatal` when the session failed, and `StorageFailed` when
  the outcome could not be persisted. It is defined for the errors of
  every transition that processes a response sent through a relay.
