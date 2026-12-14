- A v2 session sends all of its requests through one OHTTP relay, the
  first in a random order that works, and moves on only when it fails.
  Before, every request picked a relay at random, so over a session's
  polls every configured relay saw the client's IP address.
