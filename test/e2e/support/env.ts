// The addresses and the development values of the Compose stack in
// deploy/compose.yaml. Each value has an environment variable, thus the tests
// can also run against a different stack.

function value(name: string, fallback: string): string {
  const v = process.env[name];
  return v && v.length > 0 ? v : fallback;
}

export const env = {
  /** The issuer of the dev tenant. The public site of the proxy. */
  issuer: value('OATHID_ISSUER', 'http://localhost:8000'),
  /** The admin site of the proxy. The Admin API is at /admin/v1. */
  adminUrl: value('OATHID_ADMIN_URL', 'http://localhost:8001'),
  /** The sample app. */
  sampleUrl: value('OATHID_SAMPLE_URL', 'http://localhost:3001'),
  /** The Mailpit API. */
  mailpitUrl: value('OATHID_MAILPIT_URL', 'http://localhost:8025'),
  /** The API key of the dev stack (OATHID_DEV_ADMIN_KEY in compose.yaml). */
  adminKey: value('OATHID_DEV_ADMIN_KEY', 'oak_dev_local_only_0000000000000000'),
  /** The slug of the dev tenant. */
  tenantSlug: value('OATHID_TENANT_SLUG', 'dev'),
  /** The public first-party client of the dev seed. */
  clientId: value('OATHID_CLIENT_ID', 'cli_sample'),
  /** The redirect URI of the client of the dev seed. */
  redirectUri: value('OATHID_REDIRECT_URI', 'http://localhost:3001/callback'),
  /** A text that is different for each test run. */
  runId: value('OATHID_E2E_RUN_ID', `local${Date.now().toString(36)}`),
};

/** Makes an email address that no earlier test run used. */
export function uniqueEmail(tag: string): string {
  const rand = Math.random().toString(36).slice(2, 8);
  return `${tag}-${env.runId}-${rand}@example.com`;
}
