### API Additions

- Add BIP 77's post-quantum layer to the `v2` receiver, for callers
  that ask for it. `ReceiverBuilder::create_pq_config_request` and
  `ReceiverBuilder::process_pq_config_response` learn whether the
  directory offers a post-quantum OHTTP key configuration,
  `PqOhttpKeys`. `ReceiverBuilder::with_post_quantum` tweaks the
  receiver key in the Payjoin URI to commit to it and to a fresh
  ML-KEM-768 key, and returns a `PqReceiverBuilder`, which stores the
  receiver's key message at the directory and then gives back a
  `ReceiverBuilder<PostQuantum>` in a `PqKeyPostStep`. `ReceiverBuilder`
  takes a mode parameter, `Classic` by default, so that only a classic
  builder can be asked for the post-quantum layer. A session that offers the
  layer still accepts and answers classic BIP 77 messages, and refuses
  a plaintext BIP 78 Original PSBT and closes.
- Add BIP 77's post-quantum layer to the `v2` sender, for callers that
  ask for it. Two steps fetch the keys of a receiver whose URI offers
  the layer, before a session exists: `send::v2::PqConfigFetch` asks
  the directory for the configurations it lists and returns the second
  step, `send::v2::PqKeyFetch`, which fetches the receiver's key
  message and checks it against the URI, with the outcome in a
  `PqKeyFetchStep`. `SenderBuilder::with_pq_keys` takes the
  resulting `PqKeys`, and every message of the session it builds
  carries the ML-KEM-768 layer. A sender that does not call it pays a
  URI that offers the layer as classic BIP 77.
- A session that uses the post-quantum layer sends nested requests of
  9728 bytes and gets responses of 8320, where classic ones are 8192
  bytes each, so a relay or HTTP client that caps messages at 8192
  bytes fails it. A post-quantum Message A carries the Original PSBT in
  BIP 174 binary form, where a classic one carries it in base64.
  Classic sessions keep their sizes and format.
- Add `directory::PQ_ENCAPSULATED_REQUEST_BYTES` and
  `directory::PQ_ENCAPSULATED_RESPONSE_BYTES`, the sizes of a
  nested post-quantum OHTTP request and response.
- Add `OhttpKeys::from_config_list`, which reads the secp256k1
  configuration from a directory's key configuration list.
- Session logs saved by payjoin 1.3.0 still replay.
