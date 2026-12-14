### Features

- Add `relay::session_relays`, which returns the relays a session may use
  to reach a directory, independent of it per `relay::is_independent`, in
  random order. Call it once per session and keep using the first relay
  that works, so that only that relay sees the client's IP address.
