// Sample app for OathId. It uses only oidc-client-ts and the standard OIDC
// endpoints. It does not use an OathId SDK.
//
// Flow:
//   1. "Sign in" sends the browser to the authorize endpoint, with PKCE (S256).
//   2. OathId shows its sign-in UI, and then sends the browser back to
//      /callback with an authorization code.
//   3. oidc-client-ts gets the tokens at the token endpoint, and validates
//      the ID token.
//   4. The app shows the ID token claims, and can call the userinfo endpoint.

import { Log, UserManager, WebStorageStateStore } from 'oidc-client-ts';

const $ = (id) => document.getElementById(id);

function show(sectionId) {
  for (const id of ['signed-out', 'signed-in', 'error']) {
    $(id).hidden = id !== sectionId;
  }
}

function setStatus(text) {
  $('status').textContent = text;
}

function showError(err) {
  show('error');
  setStatus('Error');
  $('error-text').textContent = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
}

// Decode the payload of a JWT. The app shows the claims only. oidc-client-ts
// validated the ID token before this step.
function decodeJwt(token) {
  const payload = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  const json = new TextDecoder().decode(Uint8Array.from(atob(payload), (c) => c.charCodeAt(0)));
  return JSON.parse(json);
}

async function loadConfig() {
  const res = await fetch('/config.json', { cache: 'no-store' });
  if (!res.ok) throw new Error(`Cannot read /config.json (HTTP ${res.status})`);
  return res.json();
}

function makeUserManager(config) {
  return new UserManager({
    authority: config.issuer,
    client_id: config.client_id,
    redirect_uri: `${window.location.origin}/callback`,
    post_logout_redirect_uri: `${window.location.origin}/`,
    response_type: 'code',
    scope: 'openid profile email offline_access',
    // Keep the tokens in the tab only. A real app keeps tokens in memory, or
    // uses a backend for frontend.
    userStore: new WebStorageStateStore({ store: window.sessionStorage }),
    loadUserInfo: false,
    automaticSilentRenew: false,
  });
}

function renderUser(user) {
  show('signed-in');
  setStatus('Signed in');
  const claims = decodeJwt(user.id_token);
  $('subject').textContent = claims.sub;
  $('claims').textContent = JSON.stringify(claims, null, 2);
}

async function callUserinfo(mgr) {
  const user = await mgr.getUser();
  if (!user) throw new Error('No session');
  const endpoint = await mgr.metadataService.getUserInfoEndpoint();
  const res = await fetch(endpoint, { headers: { Authorization: `Bearer ${user.access_token}` } });
  const body = await res.json().catch(() => ({}));
  $('userinfo').textContent = JSON.stringify({ status: res.status, body }, null, 2);
  setStatus(res.ok ? 'Userinfo received' : `Userinfo failed (HTTP ${res.status})`);
}

async function main() {
  Log.setLogger(console);
  Log.setLevel(Log.WARN);

  const config = await loadConfig();
  const mgr = makeUserManager(config);

  $('sign-in').addEventListener('click', () => mgr.signinRedirect().catch(showError));
  $('try-again').addEventListener('click', () => mgr.signinRedirect().catch(showError));
  $('sign-out').addEventListener('click', async () => {
    const user = await mgr.getUser();
    await mgr.removeUser();
    if (user?.id_token) {
      await mgr.signoutRedirect({ id_token_hint: user.id_token }).catch(showError);
    } else {
      window.location.assign('/');
    }
  });
  $('call-userinfo').addEventListener('click', () => callUserinfo(mgr).catch(showError));
  $('refresh').addEventListener('click', async () => {
    try {
      const user = await mgr.signinSilent();
      if (user) renderUser(user);
      setStatus('Tokens refreshed');
    } catch (err) {
      showError(err);
    }
  });

  if (window.location.pathname === '/callback') {
    const user = await mgr.signinRedirectCallback();
    window.history.replaceState({}, '', '/');
    renderUser(user);
    await callUserinfo(mgr);
    return;
  }

  const user = await mgr.getUser();
  if (user && !user.expired) {
    renderUser(user);
  } else {
    show('signed-out');
    setStatus('Signed out');
  }
}

main().catch(showError);
