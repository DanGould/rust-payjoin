### API Additions

- Add `is_post_quantum` to each `v2` receiver state from
  `MaybeInputsOwned` on that has `cancel`. It returns whether the
  sender's Message A used BIP 77's post-quantum layer, so the session's
  replies are post-quantum. A session that offers the layer still
  answers a classic Message A, so a receiver that requires the layer can
  check this and, when it is `false`, cancel the session and broadcast
  the fallback transaction before posting the Payjoin proposal.
