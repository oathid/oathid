- Each step of a flow that adds, replaces or removes a credential requires that the
  flow authenticated the identity. One of these conditions must be true:
  - The person completed a factor of that identity in the flow.
  - The flow belongs to a session of the identity (the `settings` flow).
  - The flow made the identity (a registration or a sign-up through a connection).
- Without this, the step gives its error and writes no credential.
- Each factor of a flow records its identity. A factor of an earlier release has no
  identity. Thus a flow that started before the upgrade must authenticate again
  before it adds a credential.
