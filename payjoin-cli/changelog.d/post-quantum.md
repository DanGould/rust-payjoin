- `receive` offers BIP 77's post-quantum layer when its directory serves
  a post-quantum OHTTP configuration. The Payjoin URI then carries a `PQ`
  parameter, and the receiver stores its key message at the directory
  before it prints the URI. A directory that serves none leaves the
  session classic. A directory whose key configuration list can't be
  read through any relay is skipped like one whose OHTTP keys can't be
  fetched.
- `send` follows a URI's `PQ` parameter. Before it posts the Original
  PSBT it fetches the receiver's keys from the directory and saves them
  with the session, so `resume` continues a session stopped partway
  through without falling back to the classic form.
