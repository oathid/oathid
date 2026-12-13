import { expect, test } from '@playwright/test';
import * as ui from '../support/account-ui.ts';
import { uniqueEmail } from '../support/env.ts';
import { FlowClient, type Flow } from '../support/flow-api.ts';
import { Inbox } from '../support/mailpit.ts';
import { authorize, client, discover } from '../support/oidc.ts';
import {
  decisionFromProblem,
  expectDecision,
  expectRiskEvent,
  expected,
  riskEventIds,
} from '../support/risk.ts';

// Gate: the attack simulator (a gate of release 1). Each
// attack must cause the expected action of the risk engine, with cause codes,
// in the API response and in an oathid.risk.decision audit event.
//
// The tests run in this sequence. The last attack blocks the IP address of
// the test runner, thus it must be the last test of the suite.

test.describe.configure({ mode: 'serial' });

const MAX_CODE_GUESSES = Number(process.env.OATHID_ATTACK_MAX_CODE_GUESSES ?? 20);
const MAX_IDENTIFIERS = Number(process.env.OATHID_ATTACK_MAX_IDENTIFIERS ?? 60);

/** Gives a 6-digit code that is not the correct code. */
function wrongCode(correct: string, n: number): string {
  let guess = String((Number(correct) + 1 + n * 7919) % 1_000_000).padStart(6, '0');
  if (guess === correct) guess = String((Number(guess) + 1) % 1_000_000).padStart(6, '0');
  return guess;
}

test('guesses of an email code: the engine stops the guesses', async () => {
  const before = await riskEventIds();
  const email = uniqueEmail('atk-code');
  const inbox = await Inbox.open(email);
  const api = new FlowClient();

  const started = await api.start('sign_in');
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const sent = await api.submit(started.body, { identifier: email, method: 'email_code' });
  expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  let flow: Flow = sent.body;
  const correct = await inbox.nextCode();

  let stopped: { status: number; body: Record<string, unknown> } | undefined;
  for (let n = 0; n < MAX_CODE_GUESSES; n++) {
    const res = await api.submit(flow, { code: wrongCode(correct, n) });
    if (res.status === 429 || (res.body as Flow).state === 'failed') {
      stopped = res;
      break;
    }
    expect(res.status, `guess ${n + 1}: ${JSON.stringify(res.body)}`).toBe(400);
    flow = res.body;
  }
  expect(stopped, `the engine did not stop ${MAX_CODE_GUESSES} guesses`).toBeDefined();
  if (stopped!.status === 429) {
    expect(stopped!.body.code).toBe('rate_limited');
    expectDecision(decisionFromProblem(stopped!.body), expected.codeGuessing);
  }

  // After the block, the correct code also does not sign in.
  const late = await api.submit(flow, { code: correct });
  expect(late.status, JSON.stringify(late.body)).not.toBe(200);

  await expectRiskEvent(expected.codeGuessing, before);
});

test('reuse of a refresh token: the engine revokes the session', async ({ page }) => {
  const before = await riskEventIds();
  const config = await discover();
  const email = uniqueEmail('atk-refresh');
  const inbox = await Inbox.open(email);
  const { tokens } = await authorize(page, config, async (p) => {
    await ui.signInWithEmailCode(p, email, inbox);
    await ui.answerPasskeyOffer(p, false);
  });
  const stolen = tokens.refresh_token!;
  expect(stolen).toBeTruthy();

  // The real app refreshes, and gets a new refresh token.
  const legit = await client.refreshTokenGrant(config, stolen);
  expect(legit.refresh_token).toBeTruthy();

  // The attacker uses the stolen refresh token, which is used at this time.
  await expect(client.refreshTokenGrant(config, stolen)).rejects.toMatchObject({ error: 'invalid_grant' });

  // OathId revoked all tokens of the session. The new refresh token of the
  // real app also fails.
  await expect(client.refreshTokenGrant(config, legit.refresh_token!)).rejects.toMatchObject({
    error: 'invalid_grant',
  });

  await expectRiskEvent(expected.refreshTokenReuse, before);
});

test('many identifiers from one IP address: the engine stops the source', async () => {
  const before = await riskEventIds();
  let stopped: { status: number; body: Record<string, unknown> } | undefined;
  let attempts = 0;

  for (let n = 0; n < MAX_IDENTIFIERS && !stopped; n++) {
    attempts++;
    const api = new FlowClient();
    const started = await api.start('sign_in');
    if (started.status === 429) {
      stopped = { status: started.status, body: started.body as unknown as Record<string, unknown> };
      break;
    }
    expect(started.status, JSON.stringify(started.body)).toBe(200);
    const res = await api.submit(started.body, { identifier: uniqueEmail(`atk-ip${n}`), method: 'email_code' });
    if (res.status === 429) stopped = res;
    else expect(res.status, `identifier ${n + 1}: ${JSON.stringify(res.body)}`).toBe(200);
  }

  expect(stopped, `the engine did not stop ${MAX_IDENTIFIERS} identifiers from one IP address`).toBeDefined();
  expect(stopped!.body.code).toBe('rate_limited');
  expectDecision(decisionFromProblem(stopped!.body), expected.identifiersFromOneIp);
  test.info().annotations.push({ type: 'attempts', description: String(attempts) });

  await expectRiskEvent(expected.identifiersFromOneIp, before);
});
