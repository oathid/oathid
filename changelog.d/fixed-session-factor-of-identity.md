- Each operation of a flow on a session must have a factor of the identity of that
  session. The session must also belong to the identity of the flow. Else the flow
  gives `flow_not_active` and makes no session and no change of a session. These are
  the operations:
  - A new session: the sign-in, the registration, the recovery and the sign-in
    through a connection
  - A higher level of a session: the `step_up` flow and the step-up of the
    `settings` flow
  - The authorization code of a native flow
- The level, the AMR values and the methods of the session come only from the factors
  of its identity. The rule of each flow, the methods that a step offers, the profile
  step and the `recovery_code` step also count only these factors. The methods in the
  events and in the audit records of a flow also come only from these factors.
- A factor of an earlier release has no identity. Thus a flow that started before the
  upgrade cannot make or raise a session or give an authorization code. Each submit
  of such a flow gives `flow_not_active`. The person must start a new flow.
