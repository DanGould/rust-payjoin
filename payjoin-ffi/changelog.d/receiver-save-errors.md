### Bug Fixes

- A receiver transition's `save` reports a protocol rejection as
  `ReceiverPersistedError.Fatal` or `Transient` carrying the
  `ReceiverError`, the way the sender's `save` does. It used to wrap every
  error in `ReceiverPersistedError.Storage`, so a rejected Original PSBT
  looked like a failure of the application's persister. A failure of the
  `ProcessPsbt` signing callback is now `Transient` with
  `ReceiverError.Implementation`.
