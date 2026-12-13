import { expect, test, type Page } from '@playwright/test';
import * as ui from '../support/account-ui.ts';
import { env, uniqueEmail } from '../support/env.ts';
import { Inbox } from '../support/mailpit.ts';
import { addVirtualAuthenticator } from '../support/webauthn.ts';

// Gate: the quickstart. The Compose stack runs, and the sample app signs in
// with an email code and with a passkey (a gate of release 1).

interface Claims {
  iss: string;
  sub: string;
  aud: string | string[];
  amr?: string[];
  email?: string;
  [claim: string]: unknown;
}

/** Makes sure that the sample app shows a signed-in user, and gives the ID token claims. */
async function expectSignedIn(page: Page, email: string): Promise<Claims> {
  await expect(page).toHaveURL(`${env.sampleUrl}/`);
  await expect(page.locator('#signed-in')).toBeVisible();
  const claims = JSON.parse((await page.locator('#claims').textContent()) ?? '{}') as Claims;
  expect(claims.iss).toBe(env.issuer);
  expect(claims.sub).toBeTruthy();
  expect([claims.aud].flat()).toContain(env.clientId);

  // The sample app calls userinfo after the callback.
  await expect(page.locator('#userinfo')).toContainText('"status": 200');
  const userinfo = JSON.parse((await page.locator('#userinfo').textContent()) ?? '{}');
  expect(userinfo.body.sub).toBe(claims.sub);
  expect(userinfo.body.email).toBe(email);
  return claims;
}

async function signOut(page: Page): Promise<void> {
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.waitForURL(`${env.sampleUrl}/**`);
  await expect(page.locator('#signed-out')).toBeVisible();
}

test('the sample app signs in with an email code', async ({ page }) => {
  const email = uniqueEmail('qs-code');
  const inbox = await Inbox.open(email);

  await page.goto('/');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await ui.signInWithEmailCode(page, email, inbox);
  await ui.answerPasskeyOffer(page, false);

  const claims = await expectSignedIn(page, email);

  // A second sign-in of the same person gives the same subject.
  await signOut(page);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await ui.signInWithEmailCode(page, email, inbox);
  await ui.answerPasskeyOffer(page, false);
  const again = await expectSignedIn(page, email);
  expect(again.sub).toBe(claims.sub);
});

test('the sample app signs in with a passkey', async ({ page, context }) => {
  const authenticator = await addVirtualAuthenticator(page);
  const email = uniqueEmail('qs-passkey');
  const inbox = await Inbox.open(email);

  // 1. Register with an email code, and add a passkey.
  await page.goto('/');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await ui.signInWithEmailCode(page, email, inbox);
  expect(await ui.answerPasskeyOffer(page, true), 'the account app offers a passkey').toBe(true);
  const first = await expectSignedIn(page, email);
  expect(await authenticator.credentialCount()).toBe(1);

  // 2. Sign out. Remove the cookies too, thus the next sign-in cannot use
  //    the session of step 1.
  await signOut(page);
  await context.clearCookies();

  // 3. Sign in with the passkey only. No email code is necessary.
  await page.getByRole('button', { name: 'Sign in' }).click();
  await ui.signInWithPasskey(page, email);
  const second = await expectSignedIn(page, email);
  expect(second.sub).toBe(first.sub);
  // RFC 8176: a passkey is a proof of possession of a hardware-secured key.
  expect(second.amr ?? []).toEqual(expect.arrayContaining(['hwk']));
});
