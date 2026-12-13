import { expect, test } from '@playwright/test';
import * as ui from '../support/account-ui.ts';
import { env, personEmail } from '../support/env.ts';
import { Inbox } from '../support/mailpit.ts';
import { authorize, client, discover } from '../support/oidc.ts';

// Gate: a standard OIDC client library signs in against oathid
// (a gate of release 1). The library is openid-client. It
// validates the discovery document, the ID token (signature, iss, aud, nonce,
// exp) and the userinfo response itself.

test('openid-client signs in with authorization code and PKCE', async ({ page }) => {
  const config = await discover();
  const meta = config.serverMetadata();
  expect(meta.issuer).toBe(env.issuer);
  expect(meta.code_challenge_methods_supported).toContain('S256');
  expect(meta.response_types_supported).toContain('code');

  const email = personEmail('person-a');
  const inbox = await Inbox.open(email);
  const { tokens } = await authorize(page, config, async (p) => {
    await ui.signInWithEmailCode(p, email, inbox);
    await ui.answerPasskeyOffer(p, false);
  });

  expect(tokens.token_type.toLowerCase()).toBe('bearer');
  expect(tokens.access_token).toBeTruthy();
  expect(tokens.refresh_token, 'refresh token for offline_access').toBeTruthy();

  const idClaims = tokens.claims();
  expect(idClaims?.iss).toBe(env.issuer);
  expect(idClaims?.sub).toBeTruthy();

  // The access token is a JWT with the type at+jwt (RFC 9068).
  const header = JSON.parse(Buffer.from(tokens.access_token.split('.')[0], 'base64url').toString());
  expect(header.typ?.toLowerCase()).toBe('at+jwt');

  const userinfo = await client.fetchUserInfo(config, tokens.access_token, idClaims!.sub);
  expect(userinfo.sub).toBe(idClaims!.sub);
  expect(userinfo.email).toBe(email);

  // A refresh gives new tokens for the same subject.
  const refreshed = await client.refreshTokenGrant(config, tokens.refresh_token!);
  expect(refreshed.access_token).not.toBe(tokens.access_token);
  expect(refreshed.refresh_token, 'refresh token rotation').not.toBe(tokens.refresh_token);
  expect(refreshed.claims()?.sub ?? idClaims!.sub).toBe(idClaims!.sub);

  // Revocation (RFC 7009) of the new refresh token.
  await client.tokenRevocation(config, refreshed.refresh_token!, { token_type_hint: 'refresh_token' });
  await expect(client.refreshTokenGrant(config, refreshed.refresh_token!)).rejects.toMatchObject({
    error: 'invalid_grant',
  });
});
