### API Additions

- Add BIP 77's post-quantum layer behind the `pq` feature. A receiver
  enables it with
  `ReceiverBuilder::with_post_quantum`, which commits the Payjoin URI to
  a fresh ML-KEM-768 key and to the directory's post-quantum OHTTP key
  configuration, then stores the key message with
  `Receiver<Initialized>::create_pq_key_request` before sharing the URI.
  A sender enables it with `SenderBuilder::post_quantum`. The session it
  builds fetches the key message with
  `Sender<WithReplyKey>::create_pq_key_request` and
  `Sender<WithReplyKey>::process_pq_key_response`, checks it against the
  URI and stores the keys in its event log before it posts the Original
  PSBT, so every message carries the ML-KEM-768 layer. While the key
  mailbox is empty the sender keeps polling it and never sends the
  classic form. When the receiver committed to a suite this crate
  doesn't implement, the session continues classic. Senders that don't
  call it ignore the URI's `PQ` parameter, and receivers keep accepting
  classic messages. Adds `PqOhttpKeys` and
  `Sender<WithReplyKey>::needs_pq_keys`.
- Add `directory::PQ_ENCAPSULATED_REQUEST_BYTES` and
  `directory::PQ_ENCAPSULATED_RESPONSE_BYTES` with `pq`, the sizes of a
  nested post-quantum OHTTP request and response.
- A post-quantum session sends every request through the directory's
  ML-KEM-768 OHTTP key, nested inside its secp256k1 key: requests are 9728
  bytes and responses 8320. A receiver learns whether its directory offers
  that with `ReceiverBuilder::create_pq_config_request` and
  `ReceiverBuilder::process_pq_config_response`.
- Add `OhttpKeys::from_config_list` with `pq`, which reads the
  secp256k1 configuration from a directory's key configuration list.
