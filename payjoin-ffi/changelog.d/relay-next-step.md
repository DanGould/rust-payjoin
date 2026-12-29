### Features

- Add `receiver_next_step` and `sender_next_step`, which take a
  `ReceiverPersistedError` or `SenderPersistedError` and return a
  `RelayNextStep`: `TryNextRelay`, `RetryLater`, `Fatal` or
  `StorageFailed`. A relay loop can branch on it in place of unwrapping
  the error to call `is_ohttp_decapsulation_failure`, which a sender's
  errors carry in two places.
