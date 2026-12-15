- A v2 session sends all of its requests through one OHTTP relay, the
  first that works in an order derived from the session's secret key, and
  moves on only when it fails. A resumed session keeps the same order.
  Before, every request picked a relay at random, so over a session's
  polls every configured relay saw the client's IP address.
