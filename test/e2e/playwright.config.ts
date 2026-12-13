import { defineConfig, devices } from '@playwright/test';
import { env } from './support/env.ts';

// The release gates of OathId 0.1. Each project is one gate. The projects run
// one after the other, in this sequence, with one worker. The attack
// simulator runs last, because its last attack blocks the IP address of the
// test runner.
export default defineConfig({
  testDir: './specs',
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  // A gate does not retry. A retry hides a test that does not give the same
  // result each time.
  retries: 0,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  outputDir: './test-results',
  reporter: process.env.CI
    ? [['list'], ['github'], ['html', { open: 'never', outputFolder: 'playwright-report' }]]
    : [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  globalSetup: './support/global-setup.ts',
  use: {
    ...devices['Desktop Chrome'],
    baseURL: env.sampleUrl,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
  },
  projects: [
    { name: 'quickstart', testMatch: /quickstart\.spec\.ts/ },
    { name: 'oidc-client', testMatch: /oidc-client\.spec\.ts/ },
    { name: 'a11y', testMatch: /a11y\.spec\.ts/ },
    { name: 'attacks', testMatch: /attacks\.spec\.ts/ },
  ],
});
