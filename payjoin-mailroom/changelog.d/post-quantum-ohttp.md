- Serve BIP 77's post-quantum OHTTP. The gateway holds an ML-KEM-768 key
  configuration beside the secp256k1 one and accepts a request to the
  ML-KEM key nested inside a request to the secp256k1 key. Each ML-KEM key
  is stored as `<key id>.ikm` in the OHTTP key directory; one is created on
  the first start after upgrading. After a rotation the replaced key keeps
  working for the mailbox TTL, then is deleted.
- Serve the key configuration list at
  `/.well-known/ohttp-gateway?config_list`, directly and through OHTTP.
  The bare path still serves the secp256k1 configuration alone.
- Count mailbox requests by OHTTP layering in `ohttp_requests_total`
  (`layer` = `classic` or `nested`), and export the settled-week counts as
  `ohttp_classic_requests_weekly` and `ohttp_nested_requests_weekly`.
