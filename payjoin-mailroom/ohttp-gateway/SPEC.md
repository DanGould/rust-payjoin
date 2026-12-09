# ohttp-gateway

An OHTTP gateway ([RFC 9458]) that forwards every request it decapsulates to
one upstream HTTP server, such as a block explorer or silent payments index
API. A client sends its requests through an OHTTP relay. The relay learns who
is asking but not what. The upstream learns what is asked but not by whom.

Each line below is checked by the test in `tests/ohttp_gateway.rs` whose name
starts with the line's label.

[RFC 9458]: https://www.rfc-editor.org/rfc/rfc9458
[RFC 9540]: https://www.rfc-editor.org/rfc/rfc9540

## Accepts

All routes are under the [RFC 9540] path `/.well-known/ohttp-gateway`.

- **a1** `GET /.well-known/ohttp-gateway` returns the gateway's key
  configuration as `application/ohttp-keys`.
- **a2** `GET /.well-known/ohttp-gateway?allowed_purposes` returns the one
  configured purpose as `application/x-ohttp-allowed-purposes`.
- **a3** `POST /.well-known/ohttp-gateway` with an encapsulated request is
  answered with an encapsulated response (`200`, `message/ohttp-res`). A
  payjoin-mailroom relay forwards to the gateway only if the relay's
  operator lists the gateway's purpose in `extra_allowed_purposes`.
- **a4** Every other path is `404`.

## Forwards

- **f1** The inner request goes to the configured upstream URL, with the inner
  path and query appended to the upstream URL's path. The inner request's
  scheme and authority are ignored, though bhttp requires them to be present.
  The query is forwarded as sent, so the allowlists assume an upstream that
  takes its method and path from the request line, not from the query (such
  as a `_method` override).
- **f2** Only allowlisted request headers are copied (default `Accept`). The
  gateway refuses to start with `Cookie`, `Authorization`, `Host`,
  `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, `Via`, a hop-by-hop or framing
  header, or a method or URL override header (`X-HTTP-Method-Override`,
  `X-Original-URL` and the like) on the allowlist. It adds no header naming
  the client or the relay.
- **f3** The answer carries the upstream's status, body and `Content-Type`,
  and no other upstream header.
- **f4** The encapsulated answer is padded to the next power of two bytes,
  at least 8192 (the size of every BIP 77 mailbox response).
- **f5** Redirects are returned, not followed.
- **f6** Nothing is cached: every request reaches the upstream.

## Refuses

Before decapsulating, there is no key to encrypt an answer with, so these
are sent in the clear:

- **r1** An encapsulated request larger than the request cap (default
  64 KiB) is `413`.
- **r2** A request the gateway cannot decapsulate is `400` with the
  `application/problem+json` key-rejection body.
- **r10** A request arriving while the concurrency cap (default 32) is
  reached is `503`. The cap bounds memory: each request in flight can hold
  a few copies of a response up to the response cap, and an answer still
  being sent holds one more.
- **r11** A request body not received within the timeout is `408`.

After decapsulating, refusals are encapsulated like any other answer:

- **r3** A method not on the allowlist is `405`. The default allows only
  `GET`.
- **r4** A path not under an allowlisted prefix is `403`. Prefixes match on
  whole segments: `/api` allows `/api` and `/api/blocks`, not `/apiary`.
  The default prefix is `/`.
- **r5** A path is `400` if the upstream might resolve it to a path outside
  the allowlist: one with a character other than RFC 3986's unencoded path
  characters (so any percent-encoding, a backslash or non-ASCII), a `.` or
  `..` segment (also with `;` parameters, as in `..;`), or an empty segment.
- **r6** An upstream body larger than the response cap (default 4 MiB)
  is replaced by an empty `502`.
- **r7** An upstream that has not sent its whole answer within the timeout
  (default 10 s) is `504`.
- **r8** An upstream that cannot be reached is `502`.
- **r9** The gateway refuses to start with a purpose that is empty, longer
  than 255 bytes, or BIP 77's own. It also refuses an upstream URL that is
  not an absolute `http` or `https` URL or that has credentials or a query,
  an empty method or prefix allowlist, a prefix that does not start with `/`
  or that r5 would refuse, a zero timeout or size cap, or a concurrency cap
  of zero or beyond what the gateway can count.
- **r12** An inner request whose scheme, authority and path cannot form a
  URI, such as one with an empty authority, is `500`. The mailbox directory
  answers these the same way.

## What each party learns

- **Relay**: the client's IP address, the gateway's origin, when each
  request is made, the size of the encapsulated request, and the size
  class of the answer (f4). Not the method, path, headers or body, and not
  the answer.
- **Gateway**: the inner request (method, path, query, headers, body), the
  upstream's answer, and the relay's IP address. Not the client's IP
  address.
- **Upstream**: the forwarded request, coming from the gateway. Not the
  client's or the relay's IP address, and no cookies or credentials.

What the gateway and upstream learn can still identify a client through the
request itself, such as a lookup of the client's own addresses or
transactions, and a relay that colludes with the gateway can join the
client's IP address to the request by timing. OHTTP removes the network
identifier, not what the request says.
