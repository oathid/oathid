# Run the end-to-end tests

The end-to-end tests in [`test/e2e`](../../test/e2e) are the release gates of release
1. This guide runs them against the Compose stack on your
computer. CI runs the same tests on a clean runner.

| Gate | Command | File |
|---|---|---|
| The quickstart: the sample app signs in with an email code and with a passkey | `pnpm -C test/e2e test:quickstart` | `specs/quickstart.spec.ts` |
| A standard OIDC client library (openid-client) signs in | `pnpm -C test/e2e test:oidc` | `specs/oidc-client.spec.ts` |
| axe-core finds no WCAG 2.2 AA violation on each screen of the account app | `pnpm -C test/e2e test:a11y` | `specs/a11y.spec.ts` |
| The attack simulator: email code guesses, refresh token reuse, many identifiers from one IP address | `pnpm -C test/e2e test:attacks` | `specs/attacks.spec.ts` |
| The load test of the flow steps writes the p95 baseline | `pnpm -C test/e2e load` | `load/run.mjs` |

## Prerequisites

- The prerequisites of the [quickstart](quickstart.md)
- Node.js 26 and pnpm (the version in the `packageManager` field of
  `test/e2e/package.json`)
- Go, for the load test only. The load test runs vegeta with `go run` if vegeta is not
  installed.

## Procedure

1. Start the stack:

   ```bash
   docker compose -f deploy/compose.yaml up --build --detach --wait
   ```

2. Install the test tools and the Chromium browser:

   ```bash
   pnpm -C test/e2e install
   ```

   ```bash
   pnpm -C test/e2e exec playwright install chromium
   ```

3. Run all gates in sequence:

   ```bash
   pnpm -C test/e2e test
   ```

4. If a test does not pass, open the report:

   ```bash
   pnpm -C test/e2e exec playwright show-report
   ```

The attack simulator runs last. Its last attack blocks the IP address of your computer
for some minutes. To run the tests again immediately, restart the stack:

```bash
docker compose -f deploy/compose.yaml restart oathid
```

## Load test

The load test sends the requests of each flow step at a constant rate with
[vegeta](https://github.com/tsenart/vegeta). It records the 95th percentile (p95) of
the latency of each step in [`test/e2e/baseline.json`](../../test/e2e/baseline.json),
for each environment.

The test sends many requests from one IP address. Thus the risk engine can stop it.
Set `LOAD_RISK_POLICY_FILE` to a policy that only records the decisions. The script
restores the original policy after the run.

1. Restart the stack, thus the counters of the risk engine are empty:

   ```bash
   docker compose -f deploy/compose.yaml restart oathid
   ```

2. Run the load test:

   ```bash
   LOAD_RISK_POLICY_FILE=test/e2e/load/risk-policy-log-only.json pnpm -C test/e2e load
   ```

| Mode | Function |
|---|---|
| `--mode=auto` (default) | Compares with the baseline of this environment. If there is no baseline for this environment, it records one. |
| `--mode=record` | Writes the result to `baseline.json` |
| `--mode=check` | Stops with an error if the p95 of a step is more than the baseline plus `LOAD_TOLERANCE` (default 25 %) |

Set `LOAD_ENV` to the name of the environment. CI uses `ci-ubuntu-24.04`. Compare
results only from the same environment.

## Environment variables

Each test reads these variables. The default values agree with `deploy/compose.yaml`.

| Variable | Default |
|---|---|
| `OATHID_ISSUER` | `http://localhost:8000` |
| `OATHID_ADMIN_URL` | `http://localhost:8001` |
| `OATHID_SAMPLE_URL` | `http://localhost:3001` |
| `OATHID_MAILPIT_URL` | `http://localhost:8025` |
| `OATHID_DEV_ADMIN_KEY` | `oak_dev_local_only_0000000000000000` |
| `OATHID_CLIENT_ID` | `cli_sample` |
| `OATHID_REDIRECT_URI` | `http://localhost:3001/callback` |

## Change the tests after a UI change

All selectors of the account app are in
[`test/e2e/support/account-ui.ts`](../../test/e2e/support/account-ui.ts). The selectors
use the accessible names of the elements: the node labels of the Flow API. If a label
changes, change it in that file only.

The expected actions and cause codes of the risk engine are in
[`test/e2e/support/risk.ts`](../../test/e2e/support/risk.ts).
