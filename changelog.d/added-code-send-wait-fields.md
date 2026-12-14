- The risk policy section `code_guessing` has two optional fields: `free_codes`
  (default 3, from 0 to 1000000) and `max_code_wait_seconds` (default 7200, from 0
  to 86400, 0 gives no wait). They set the wait between the codes of one identifier.
- The Flow API message `error.code_wait` (context `minutes`). The message
  `error.resend_limit` can have the context `minutes`.
