- Add an `ohttp-gateway` binary that serves `gateway::upstream`, so an
  operator can put an existing HTTP API behind OHTTP relays with
  `ohttp-gateway --upstream http://127.0.0.1:<port> --purpose <purpose>`.
  `ohttp-gateway/README.md` has nginx, systemd and NixOS examples and
  shows how a relay operator accepts the purpose. `payjoin-mailroom`
  stays the package's default binary for `cargo run`.

### API Additions

- Add `gateway::upstream::serve` and
  `key_config::read_or_create_server_config`.
