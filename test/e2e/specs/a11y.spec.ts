import { expect, test, type Page } from '@playwright/test';
import * as ui from '../support/account-ui.ts';
import { axeViolations } from '../support/axe.ts';
import { env, personEmail } from '../support/env.ts';
import { Inbox } from '../support/mailpit.ts';

// Gate: axe-core finds no WCAG 2.2 level AA violation on each screen of the
// account app (a gate of release 1). Each screen is examined
// in the light color scheme and in the dark color scheme.

// All screens use one person, thus the risk engine does not stop the suite.
const email = personEmail('person-c');

// The injection of axe-core must not depend on the Content Security Policy
// of the account app.
test.use({ bypassCSP: true });

interface Screen {
  name: string;
  open: (page: Page) => Promise<void>;
}

async function openSignIn(page: Page): Promise<void> {
  await page.goto(env.sampleUrl);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await ui.expectSignInScreen(page);
}

const screens: Screen[] = [
  { name: 'sign-in, identifier step', open: openSignIn },
  {
    name: 'sign-in, email code step',
    open: async (page) => {
      await openSignIn(page);
      await page.getByLabel(ui.labels.identifier).fill(email);
      await page.getByRole('button', { name: ui.labels.emailCodeButton }).click();
      await expect(page.getByLabel(ui.labels.code)).toBeVisible();
    },
  },
  {
    name: 'sign-in, email code step with an error message',
    open: async (page) => {
      const inbox = await Inbox.open(email);
      await openSignIn(page);
      await page.getByLabel(ui.labels.identifier).fill(email);
      await page.getByRole('button', { name: ui.labels.emailCodeButton }).click();
      const code = await inbox.nextCode();
      const wrong = code === '000000' ? '111111' : '000000';
      await page.getByLabel(ui.labels.code).fill(wrong);
      await page.getByRole('button', { name: ui.labels.submitCode }).click();
      await expect(page.getByRole('alert').or(page.locator('[aria-invalid="true"]')).first()).toBeVisible();
    },
  },
  {
    name: 'registration',
    open: async (page) => {
      await page.goto(`${env.issuer}/registration?client_id=${env.clientId}`);
      await expect(page.getByLabel(ui.labels.identifier)).toBeVisible();
    },
  },
  {
    name: 'verification',
    open: async (page) => {
      await page.goto(`${env.issuer}/verification?client_id=${env.clientId}`);
      await expect(page.locator('main, [role="main"]').first()).toBeVisible();
      await page.waitForLoadState('networkidle');
    },
  },
  {
    name: 'error page (expired flow)',
    open: async (page) => {
      await page.goto(`${env.issuer}/error?code=flow_expired`);
      await expect(page.getByRole('heading').first()).toBeVisible();
    },
  },
  {
    name: 'error page (unknown flow)',
    open: async (page) => {
      await page.goto(`${env.issuer}/sign-in?flow=flw_doesnotexist`);
      await expect(page.locator('main, [role="main"]').first()).toBeVisible();
      await page.waitForLoadState('networkidle');
    },
  },
];

for (const colorScheme of ['light', 'dark'] as const) {
  test.describe(`${colorScheme} color scheme`, () => {
    test.use({ colorScheme });

    for (const screen of screens) {
      test(`axe: ${screen.name}`, async ({ page }) => {
        await screen.open(page);
        const violations = await axeViolations(page);
        expect(violations, `WCAG 2.2 AA violations on "${screen.name}"`).toEqual([]);
      });
    }
  });
}
