### Changed

- Each session sends every request through its own order of relays, the
  same after a resume, instead of a new random order per request, so only
  the first working relay sees your IP address. A relay that failed is
  tried after the next one that works for ten minutes, and before any
  relay the session has not used.
- A request, an OHTTP key fetch or a receiver's choice of directory only
  uses a relay run independently of the directory, judged by the last two
  labels of their host names. If every configured relay is run by a
  directory's operator, payjoin-cli says so instead of sending.
