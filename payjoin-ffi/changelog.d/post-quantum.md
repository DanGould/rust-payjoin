- Receivers and senders follow BIP 77's post-quantum layer.
  `OhttpKeys.decode` also reads the key configuration list a directory
  serves at `/.well-known/ohttp-gateway?config_list`, and the fetch
  helpers in the Python, Dart and C# packages now request it. A receiver
  built from keys that include a post-quantum configuration commits its
  Payjoin URI to it, and its first `create_poll_request` in each process
  stores the session's key message at the directory instead of polling.
- Breaking: a sender whose URI offers the layer fetches the receiver's
  keys before it posts the Original PSBT, in a new `FetchingPqKeys`
  state. `save` on the transition from `SenderBuilder`'s build methods
  now returns `InitialSender`, which is `FetchingPqKeys` or
  `WithReplyKey`, and `SendSession` has a `FetchingPqKeys` variant.
  `FetchingPqKeys.create_pq_key_request` builds each request, and saving
  `process_response` yields `Stasis` with the next `FetchingPqKeys`
  until the keys arrive, then `Progress` with the `WithReplyKey` that
  posts the Original PSBT. The keys are persisted, so a session replayed
  from storage after that resumes in `WithReplyKey`.
