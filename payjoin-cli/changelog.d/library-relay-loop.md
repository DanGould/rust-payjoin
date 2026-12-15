### Changed

- Send each session request through the library's relay loop, which tries
  the relays in the session's own order, so every request of a session
  goes through the same relay while it works, and leaves out relays run by
  the directory's operator.
- Leave a relay that failed out of requests for 10 minutes, unless every
  relay has failed, so a relay that stalls costs one timeout and not one
  per poll.
- Do not follow a redirect from a relay. A relay that redirects counts as
  failed, and the request goes to the next relay instead of the server the
  redirect names.
