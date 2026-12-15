### Features

- With the `io` feature, `reqwest::Client` implements `relay::RelayHttp`,
  so a Rust client can pass one to `poll_via_relays` and
  `post_via_relays`. `io::relay_client` builds one with the same TLS
  settings as the OHTTP key fetch, no default headers, and no redirects,
  so a relay cannot send a request on to another server.
