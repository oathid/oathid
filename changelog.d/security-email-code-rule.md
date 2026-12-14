- Anybody who knew an email address could lock the email codes of its owner for 15
  minutes with 5 incorrect codes. The risk engine does not lock an identifier:
  - An email code stops after 5 incorrect tries. Then the flow has the state
    `failed`, as before.
  - After 3 incorrect codes for an email address in `lock_seconds` (default 15
    minutes), each code submit for that address gets the action `delay`. The cause
    code is `code_guessing`. The delay starts at `delay_ms` and doubles for each more
    incorrect code, to a maximum of 10 seconds. The owner can continue to sign in.
  - After `max_failures` incorrect codes from one IP address in `lock_seconds`
    (default 10 in 15 minutes), the risk engine blocks that IP address for
    `lock_seconds`. After 3 x `max_failures` incorrect codes from one network (the /24
    of an IPv4 address, the /64 of an IPv6 address), it blocks that network. The
    block applies to each code submit and each resend of a code from that source:
    `429` `rate_limited` with `Retry-After`. The start of a flow, the identifier step,
    passkeys and the other methods stay possible. The decision has the cause code
    `code_guessing`, and its audit event has `details.blocked_until`. Other sources
    stay possible for the same email address.
- Each identifier (an email address, known or unknown) gets 3 codes in 24 hours
  without a wait. Before each more code, a wait applies after the previous code: 2,
  4, 8, 16, 32 and 64 minutes, then 120 minutes:
  - The wait applies to the code of a new flow and to each resend. It also applies
    to a code as a second factor and to the code of a change of the email address.
  - During the wait, the request gets `400` with the message `error.code_wait` (or
    `error.resend_limit` for a resend), and OathID sends no email. Passkeys stay
    possible.
  - One identifier gets at most 19 codes in 24 hours. With 5 tries for each code, a
    person can guess at most 95 times in 24 hours, from 1,000,000 possible codes.
  - When an identifier gets more than the free number of codes, the risk engine
    records the action `delay` with the new cause code `code_send_velocity`.
