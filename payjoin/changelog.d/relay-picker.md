### Features

- Add `relay::RelayPicker`, which remembers the relays that failed a
  session and orders the session's relays around them for each request:
  a relay that failed within the last ten minutes goes behind the next
  relay that has not, so it costs the relay timeout once rather than on
  every poll, and the session returns to a relay it has already used
  before it tries a new one. It sends nothing itself.
