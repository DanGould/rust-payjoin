### Features

- Add `RelayPicker`, exposing `payjoin::relay::RelayPicker`: `order`
  puts a session's relays in the order to try them for the next request,
  and `relay_failed` and `relay_worked` record what happened. Keep one
  per session.
