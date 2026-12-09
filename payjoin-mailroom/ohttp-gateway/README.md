# Running ohttp-gateway

`ohttp-gateway` puts an existing HTTP API behind OHTTP relays. It is a second
binary of this crate and ships in the same package as `payjoin-mailroom`.
[SPEC.md](SPEC.md) says what it accepts, forwards and refuses, and what the
relay, the gateway and the upstream each learn.

```sh
ohttp-gateway \
  --upstream http://127.0.0.1:8999 \
  --purpose "Example explorer v0 0a3c7f0e-8a43-4c5e-9d0b-2f8f7f9b1c11" \
  --keys-dir /var/lib/ohttp-gateway-explorer \
  --listen 127.0.0.1:8081 \
  --allow-path-prefix /api
```

`ohttp-gateway --help` lists every flag and its default. By default it
forwards only `GET`, any path, and the `Accept` header. It answers on
`/.well-known/ohttp-gateway` only, so it can share a host name with the API
it fronts. Run one gateway per upstream, each with its own keys directory.

The gateway connects to the upstream directly. It does not use
`HTTP_PROXY`, `HTTPS_PROXY` or `NO_PROXY`.

Every encapsulated answer is at least 8 KiB on the wire, whatever the
upstream sent, so that small answers look like Payjoin mailbox traffic to
relays. Size `--max-concurrent-requests` and `--max-response-bytes`
together: each request in flight can hold a few copies of the largest
response, and an answer still being sent holds one more.

## Choosing a purpose

Relays forward to a gateway only if the gateway's `allowed_purposes` answer
lists a purpose the relay's operator accepts. Use a name, a version and a
random UUID, so the string means your API and nothing else:

```sh
echo "Example explorer v0 $(uuidgen | tr A-Z a-z)"
```

The gateway refuses BIP 77's purpose. Relays accept that purpose for Payjoin
mailbox traffic only, and their operators have not agreed to carry anything
else.

## nginx

Route the well-known path on the API's existing server block to the gateway.
An exact-match location keeps the rest of the API as it was, and nginx passes
the `?allowed_purposes` query through unchanged.

```nginx
location = /.well-known/ohttp-gateway {
    proxy_pass http://127.0.0.1:8081;
    proxy_http_version 1.1;
    # Match --max-request-bytes.
    client_max_body_size 64k;
}
```

nginx's usual `limit_req` and `limit_conn` apply here as for any location.
They count relays, not clients, since relays make the connections.

The gateway ignores `X-Forwarded-For` and every other header nginx adds, so
there is nothing to strip. The address nginx logs for these requests is the
relay's, not the client's.

## systemd

```ini
[Unit]
Description=OHTTP gateway for the explorer API
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ohttp-gateway \
  --upstream http://127.0.0.1:8999 \
  --purpose "Example explorer v0 0a3c7f0e-8a43-4c5e-9d0b-2f8f7f9b1c11" \
  --keys-dir ${STATE_DIRECTORY} \
  --listen 127.0.0.1:8081
Environment=RUST_LOG=info
DynamicUser=true
StateDirectory=ohttp-gateway-explorer
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
```

The key is created in the state directory on first start. To rotate it, stop
the service, delete `1.ikm` and start it again. Clients that cached the old
key configuration get a key-rejection `400` and must fetch the new one.

## NixOS

The flake's `payjoin-mailroom` package contains `bin/ohttp-gateway`.

```nix
{ pkgs, inputs, ... }:
let
  payjoin-mailroom = inputs.rust-payjoin.packages.${pkgs.system}.payjoin-mailroom;
in
{
  systemd.services.ohttp-gateway-explorer = {
    description = "OHTTP gateway for the explorer API";
    wantedBy = [ "multi-user.target" ];
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    environment.RUST_LOG = "info";
    serviceConfig = {
      ExecStart = builtins.concatStringsSep " " [
        "${payjoin-mailroom}/bin/ohttp-gateway"
        "--upstream http://127.0.0.1:8999"
        "--purpose 'Example explorer v0 0a3c7f0e-8a43-4c5e-9d0b-2f8f7f9b1c11'"
        "--keys-dir /var/lib/ohttp-gateway-explorer"
        "--listen 127.0.0.1:8081"
      ];
      DynamicUser = true;
      StateDirectory = "ohttp-gateway-explorer";
      Restart = "on-failure";
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
    };
  };

  services.nginx.virtualHosts."explorer.example.com".locations."= /.well-known/ohttp-gateway" = {
    proxyPass = "http://127.0.0.1:8081";
    extraConfig = "client_max_body_size 64k;";
  };
}
```

## Adding the purpose to a relay

A payjoin-mailroom relay operator accepts the gateway's purpose in
`config.toml`:

```toml
[ohttp_relay]
extra_allowed_purposes = ["Example explorer v0 0a3c7f0e-8a43-4c5e-9d0b-2f8f7f9b1c11"]
```

or with `PJ_OHTTP_RELAY__EXTRA_ALLOWED_PURPOSES` (purposes separated by
commas), and restarts the mailroom.

The relay asks for the gateway's `allowed_purposes` answer the first time a
client names the gateway, and remembers the result for a week: a yes, and
also a no, whether that is a `404` or a `200` page without the purpose
(such as a web app's fallback page). Set up the gateway and the nginx
location before any client uses the relay for it. A relay that asked too
early keeps refusing the gateway until the week is up or the relay
restarts.

## Clients

A client fetches the key configuration from
`https://explorer.example.com/.well-known/ohttp-gateway`, or through the
relay's bootstrap, and posts each encapsulated request (`message/ohttp-req`)
to `https://<relay>/https://explorer.example.com`. The inner request's path
is the API path, such as `/api/blocks/tip/height`. Its scheme and authority
must be present but are ignored.
