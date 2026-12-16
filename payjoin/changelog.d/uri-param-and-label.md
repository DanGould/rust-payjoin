### API Additions

- Add `Uri::param` and `PjUri::param`, which read any query parameter,
  such as `lightning` or `sp`, percent-decoded. Keys match the way BIP 321
  compares them: case-insensitively, with a `req-` prefix ignored.
- Add `PjUri::set_label` and `PjUri::set_message`, so a receiver can put a
  label and message on the URI it shares.
