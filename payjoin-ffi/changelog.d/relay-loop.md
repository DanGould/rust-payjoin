### Features

- Add `poll_via_relays` and `post_via_relays` to each sender and receiver
  state that sends a request, and `post_error_via_relays` to
  `HasReplyableError`. The application implements `RelayHttp`, one async
  `post`, with its own HTTP client, and the library chooses the relays,
  their order, the timeout and the size limit, fails over from a relay
  that fails, and returns the transition for the directory's answer.
  Failures come back as `RelayError`. Pass a `RelayCancel` to stop a call
  from languages that cannot cancel it, such as C# and Dart.
