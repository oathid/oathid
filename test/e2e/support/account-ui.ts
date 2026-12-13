import { expect, type Page } from '@playwright/test';
import { env } from './env.ts';
import type { Inbox } from './mailpit.ts';

// The screens of the account app (ui/apps/account). All selectors of the
// account app are in this file. The selectors use accessible names: the
// labels that the Flow API gives in each node (label.text), or the default
// texts of the components (ui/packages/elements/src/i18n.ts). Playwright
// finds elements in open shadow roots, thus the components need no test IDs.
//
// The steps of the sign_in flow (api/openapi/flow.yaml):
//   identifier      values identifier and method (email_code), or passkey
//   code            values code, or action resend
//   passkey_enroll  values passkey, or action skip

export const labels = {
  identifier: 'Email address',
  emailCodeButton: 'Email me a code',
  code: /^(code|verification code|email code|one-time code)$/i,
  submitCode: /^(continue|sign in|verify|submit)$/i,
  /** The modal passkey button of the identifier step. Default text: "Sign in with a passkey". */
  passkeyButton: /passkey/i,
  /** The passkey button of the passkey_enroll step. Default text: "Add a passkey". */
  createPasskey: /(create|add|save) (a )?passkey/i,
  skipPasskey: /^(skip|not now|later|maybe later|skip for now)$/i,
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
  const submit = page.getByRole('button', { name: labels.submitCode });
  if (await submit.count()) await submit.first().click();
  else await codeField.press('Enter');
}

/**
 * After a sign-in with an email code, the account app offers to add a
 * passkey. With `create` true, the test adds the passkey. The virtual
 * authenticator answers the WebAuthn request.
 */
export async function answerPasskeyOffer(page: Page, create: boolean): Promise<boolean> {
  // After the code step, the page shows the offer, or it leaves the account
  // app for the redirect URI. Wait for the first of the two.
  const createButton = page.getByRole('button', { name: labels.createPasskey });
  const accountOrigin = new URL(env.issuer).origin;
  const offer = createButton.waitFor({ state: 'visible', timeout: 30_000 }).then(
    () => true,
    () => false,
  );
  const left = page.waitForURL((url) => url.origin !== accountOrigin, { timeout: 30_000 }).then(
    () => false,
    () => false,
  );
  const offered = await Promise.race([offer, left]);
  if (!offered) return false;
  if (create) await createButton.click();
  else await page.getByRole('button', { name: labels.skipPasskey }).click();
  return true;
}

/**
 * Signs in with a passkey. The identifier step has a passkey node with
 * conditional mediation. The account app shows it in the autofill of the
 * field, and also as a modal button. A test cannot select an autofill entry,
 * thus the test clicks the modal button. The virtual authenticator answers.
 */
export async function signInWithPasskey(page: Page): Promise<void> {
  await expectSignInScreen(page);
  await page.getByRole('button', { name: labels.passkeyButton }).first().click();
}
