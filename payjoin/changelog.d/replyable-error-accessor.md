### API Additions

- Add `Receiver<HasReplyableError>::error_reply`, the error the receiver
  replies to the sender with, and `JsonReply::error_code` and
  `JsonReply::message` to read it. A receiver that restores a session in
  this state can record why it rejected the Original PSBT.
- Re-export `ErrorCode` from `payjoin::receive`.
