### Changed

- Every v2 `create_*_request` method on `Sender` and `Receiver`, and
  `PqReceiverBuilder::create_key_request` and `PqKeyFetch::create_request`, now
  returns an error instead of a request when the OHTTP relay is not
  `relay::is_independent` of the session's directory, for example relay
  `https://relay.example.com` with directory `https://PJ.EXAMPLE.COM`. An
  operator running both could link the client's IP address to its
  mailbox. Choose relays with the `relays` method of the same type to
  never get this error.
- `io::fetch_ohttp_keys` and `io::fetch_ohttp_keys_with_cert` now fail
  without sending a request when the OHTTP relay is not
  `relay::is_independent` of the directory, since the directory's operator
  would see the client's IP address fetching its keys.
