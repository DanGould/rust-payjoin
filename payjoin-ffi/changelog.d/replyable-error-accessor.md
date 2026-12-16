### Features

- Add `HasReplyableError.error_reply`, which returns the `JsonReply` the
  receiver sends back, and `JsonReply.error_code` and `JsonReply.message`
  to read it. Reading the `GotReplyableError` event out of the session
  event log is no longer needed.
