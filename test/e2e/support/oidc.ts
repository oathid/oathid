import { expect, type Page } from '@playwright/test';
import * as client from 'openid-client';
import { env } from './env.ts';

// A standard OIDC client library (openid-client) against oathid. The library
// does discovery, PKCE, the token request, the ID token validation and the
// userinfo request. The test uses a browser only for the sign-in screens.

export async function discover(): Promise<client.Configuration> {
  return client.discovery(
    new URL(env.issuer),
    env.clientId,
    { redirect_uris: [env.redirectUri], token_endpoint_auth_method: 'none' },
    client.None(),
    // The dev stack uses http on localhost. A production issuer uses https.
    { execute: [client.allowInsecureRequests] },
  );
}

export interface AuthorizationResult {
  tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers;
  nonce: string;
}

/**
 * Sends the page to the authorize endpoint, lets `signIn` complete the
 * sign-in screens, catches the redirect to the redirect URI, and exchanges
 * the code for tokens.
 */
export async function authorize(
  page: Page,
  config: client.Configuration,
  signIn: (page: Page) => Promise<void>,
  scope = 'openid profile email offline_access',
): Promise<AuthorizationResult> {
  const verifier = client.randomPKCECodeVerifier();
  const challenge = await client.calculatePKCECodeChallenge(verifier);
  const state = client.randomState();
  const nonce = client.randomNonce();
  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: env.redirectUri,
    scope,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
    nonce,
  });

  // The redirect to the redirect URI ends the sign-in. The test reads the
  // code from that request. The sample app then shows an error, because it
  // did not start this sign-in. That is correct and has no effect.
  const callback = page.waitForRequest((req) => req.url().startsWith(env.redirectUri), { timeout: 60_000 });
  await page.goto(url.href);
  await signIn(page);
  const callbackUrl = new URL((await callback).url());
  expect(callbackUrl.searchParams.get('error'), 'authorization error').toBeNull();

  const tokens = await client.authorizationCodeGrant(config, callbackUrl, {
    pkceCodeVerifier: verifier,
    expectedState: state,
    expectedNonce: nonce,
    idTokenExpected: true,
  });
  return { tokens, nonce };
}

export { client };
