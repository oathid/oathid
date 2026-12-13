# End-to-end tests

These tests are the release gates of OathId release 1. Each gate is a Playwright
project:

- `quickstart`: the sample app signs in with an email code and with a passkey
- `oidc-client`: a standard OIDC client library (openid-client) signs in
- `a11y`: axe-core finds no WCAG 2.2 AA violation on each screen of the account app
- `attacks`: the attack simulator
- `load/run.mjs`: the load test of the flow steps, with vegeta. It writes
  `baseline.json`.

To run the tests, read [Run the end-to-end tests](../../docs/how-to/run-the-e2e-tests.md).
