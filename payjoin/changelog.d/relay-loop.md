### Features

- Add `poll_via_relays` and `post_via_relays` to each sender and receiver
  state that sends a request, and `post_error_via_relays` to
  `Receiver<HasReplyableError>`. Each sends the state's request through
  the session's relays in order over a client-supplied `relay::RelayHttp`,
  with the library's timeout and response size limit, moves on from a
  relay that fails, and returns the transition for the directory's
  answer. Clients that use them send, retry and fail over the same way.
- Add `relay::RelayHttp`, `relay::RelayHttpError`, `relay::RelayFault`,
  `relay::RelayError` and `relay::MAX_RESPONSE_BYTES`.
