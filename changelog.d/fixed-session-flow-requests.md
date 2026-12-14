- The Flow API contract gives the real rule of the `settings` and `step_up` flows. Each
  read, submit and cancel of these flows must also send the session of the flow. In
  native mode, this is the bearer access token, together with the flow token. A flow
  token alone never changes an account. `flow.yaml` gives the rule and the `401`
  response. The contract test vectors send the bearer token for these flows.
