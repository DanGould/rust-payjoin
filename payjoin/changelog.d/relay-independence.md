### Features

- Add `relay::is_independent` and `relay::operator_domain` to tell
  whether an OHTTP relay and a directory are run by independent
  operators, judged by the last two labels of their host names. An
  operator running both could link a client's IP address to its mailbox.
  Both are pure functions with no I/O, for clients that choose a relay
  for each directory.
