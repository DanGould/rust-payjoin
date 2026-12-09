### API Additions

- Add `gateway::upstream`, an OHTTP gateway that forwards each request it
  decapsulates to one upstream HTTP server, such as a block explorer API.
  It forwards only allowlisted methods, path prefixes and request headers,
  caps request and response sizes and concurrent requests, times out slow
  clients and upstreams, and declares a configured purpose in
  `allowed_purposes`. `ohttp-gateway/SPEC.md`
  describes what it accepts, forwards and refuses.
