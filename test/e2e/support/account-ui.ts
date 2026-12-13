import { expect, type Page } from '@playwright/test';
import type { Inbox } from './mailpit.ts';

// The screens of the account app (ui/apps/account). All selectors of the
// account app are in this file. The selectors use accessible names: the
// labels that the Flow API gives in each node (label.text). Playwright finds
// elements in open shadow roots, thus the Lit components need no test IDs.

export const labels = {
  identifier: 'Email address',
  emailCodeButton: 'Email me a code',
  code: /^(code|verification code|email code)$/i,
  submitCode: /^(continue|sign in|verify|submit)$/i,
  passkeyButton: /passkey/i,
  createPasskey: /(create|add|save) (a )?passkey/i,
  skipPasskey: /^(skip|not now|later)$/i,
  continue: /^continue$/i,
};

/** Waits for the first step of the sign_in flow. */
export async function expectSignInScreen(page: Page): Promise<void> {
  await expect(page.getByLabel(labels.identifier)).toBeVisible();
}

/** Signs in or registers with an email code. */
export async function signInWithEmailCode(page: Page, email: string, inbox: Inbox): Promise<void> {
  await expectSignInScreen(page);
  await page.getByLabel(labels.identifier).fill(email);
  await page.getByRole('button', { name: labels.emailCodeButton }).click();
  const code = await inbox.nextCode();
  const codeField = page.getByLabel(labels.code);
  await expect(codeField).toBeVisible();
  await codeField.fill(code);
  await page.getByRole('button', { name: labels.submitCode }).click();
}

/**
 * After a sign-in with an email code, the account app offers to add a
 * passkey. With `create` true, the test adds the passkey. The virtual
 * authenticator answers the WebAuthn request.
 */
export async function answerPasskeyOffer(page: Page, create: boolean): Promise<boolean> {
  const createButton = page.getByRole('button', { name: labels.createPasskey });
  const offered = await createButton.isVisible({ timeout: 5_000 }).catch(() => false);
  if (!offered) return false;
  if (create) await createButton.click();
  else await page.getByRole('button', { name: labels.skipPasskey }).click();
  return true;
}

/** Signs in with a passkey: identifier first, then the passkey method. */
export async function signInWithPasskey(page: Page, email: string): Promise<void> {
  await expectSignInScreen(page);
  await page.getByLabel(labels.identifier).fill(email);
  await page.getByRole('button', { name: labels.passkeyButton }).first().click();
}
