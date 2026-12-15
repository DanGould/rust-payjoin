### Features

- Add `relays` to each sender and receiver state that sends a request
  (`WithReplyKey`, `PollingForProposal`, `Initialized`, `PayjoinProposal`,
  `HasReplyableError`), exposing `Receiver::relays` and `Sender::relays`,
  and to `PqReceiverBuilder` and `PqKeyFetch`, whose order is that of the
  session that follows.
- Add `relay_is_independent`, exposing `payjoin::relay::is_independent`,
  for choosing a relay before a session exists, as when fetching a
  directory's OHTTP keys.
- Add `relay_timeout_seconds` and `max_relay_response_bytes`: the timeout
  and the body size at which an HTTP client should give up on a relay.
