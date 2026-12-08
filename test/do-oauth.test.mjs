import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createDoOAuth, grantFrom } from '../src/do-oauth.mjs';
import { signClaims } from '../src/session.mjs';

const secret = 's'.repeat(32);
const base = { clientId: 'cid', clientSecret: 'csecret', redirectUri: 'https://app.example.com/oauth/do/callback', secret };
const tokenBody = (over = {}) => ({
  access_token: 'doo_v1_accessAAAA', refresh_token: 'dor_v1_refreshBBBB', token_type: 'bearer', expires_in: 2592000, scope: 'app:read',
  info: { name: 'Sam', email: 'sam@example.com', uuid: 'user-uuid', team_uuid: 'team-uuid-1', team_name: 'Example Team' }, ...over,
});

function fakeDo(handler) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, init, params: Object.fromEntries(new URLSearchParams(init.body || '')) });
    return handler(url, init);
  };
  return { fetch, calls };
}
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

test('start builds the authorize URL: confidential client, explicit scope, PKCE S256, signed state, team hint', () => {
  const o = createDoOAuth({ ...base, scope: 'app:read regions:read' });
  const { url } = o.start({ actor: 'alice', team: 'example', teamHint: 'abcdef12-3456' });
  const u = new URL(url);
  assert.equal(u.origin + u.pathname, 'https://cloud.digitalocean.com/v1/oauth/authorize');
  assert.equal(u.searchParams.get('client_id'), 'cid');
  assert.equal(u.searchParams.get('response_type'), 'code');
  assert.equal(u.searchParams.get('redirect_uri'), base.redirectUri);
  assert.equal(u.searchParams.get('scope'), 'app:read regions:read');
  assert.equal(u.searchParams.get('code_challenge_method'), 'S256');
  assert.match(u.searchParams.get('code_challenge'), /^[A-Za-z0-9_-]{43}$/);
  assert.equal(u.searchParams.get('i'), 'abcdef');
  assert.ok(!url.includes('csecret'), 'the client secret never goes to the browser');
  assert.equal(o.checkState(u.searchParams.get('state'), { actor: 'alice' }).team, 'example');
});

test('not configured: start refuses, nothing throws', async () => {
  const o = createDoOAuth({ ...base, clientSecret: '' });
  assert.ok(o.start({ actor: 'a', team: 't' }).error);
  assert.equal((await o.exchange({ actor: 'a', code: 'c', state: 'x' })).ok, false);
  assert.equal((await o.refresh('r')).ok, false);
});

test('state: tampered, foreign-signed, expired, wrong actor and wrong kind are all refused', () => {
  let t = 1_000_000;
  const o = createDoOAuth({ ...base, now: () => t });
  const state = new URL(o.start({ actor: 'alice', team: 'example' }).url).searchParams.get('state');
  assert.equal(o.checkState(state, { actor: 'alice' }).ok, true);
  const [p, s] = state.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url')), t: 'other-team' })).toString('base64url');
  assert.equal(o.checkState(`${forged}.${s}`, { actor: 'alice' }).ok, false, 'team swapped');
  assert.equal(o.checkState(state + 'x', { actor: 'alice' }).ok, false, 'bad signature');
  const foreign = new URL(createDoOAuth({ ...base, secret: 'other'.repeat(8) }).start({ actor: 'alice', team: 'example' }).url).searchParams.get('state');
  assert.equal(o.checkState(foreign, { actor: 'alice' }).ok, false, 'signed with another key');
  assert.match(o.checkState(state, { actor: 'mallory' }).error, /someone else/);
  assert.equal(o.checkState(state, {}).ok, false, 'no actor');
  // A session-style token signed with the raw secret is not a state.
  assert.equal(o.checkState(signClaims({ u: 'alice', e: t + 1e6 }, secret), { actor: 'alice' }).ok, false);
  t += 11 * 60 * 1000;
  assert.match(o.checkState(state, { actor: 'alice' }).error, /expired/);
});

test('exchange: posts the code with client secret and the PKCE verifier matching the challenge', async () => {
  const d = fakeDo(() => json(tokenBody()));
  const o = createDoOAuth({ ...base, fetch: d.fetch, now: () => 1000 });
  const u = new URL(o.start({ actor: 'alice', team: 'example' }).url);
  const r = await o.exchange({ actor: 'alice', code: 'the-code', state: u.searchParams.get('state') });
  assert.equal(r.ok, true);
  assert.equal(r.team, 'example');
  assert.equal(r.grant.refreshToken, 'dor_v1_refreshBBBB');
  assert.equal(r.grant.expiresAt, 1000 + 2592000 * 1000);
  assert.equal(r.grant.info.team_uuid, 'team-uuid-1');
  const call = d.calls[0];
  assert.equal(call.url, 'https://cloud.digitalocean.com/v1/oauth/token');
  assert.equal(call.init.method, 'POST');
  assert.equal(call.params.grant_type, 'authorization_code');
  assert.equal(call.params.client_secret, 'csecret');
  assert.equal(call.params.redirect_uri, base.redirectUri);
  const challenge = crypto.createHash('sha256').update(call.params.code_verifier).digest('base64url');
  assert.equal(challenge, u.searchParams.get('code_challenge'));
});

test('exchange refuses a bad state before calling DigitalOcean', async () => {
  const d = fakeDo(() => json(tokenBody()));
  const o = createDoOAuth({ ...base, fetch: d.fetch });
  const state = new URL(o.start({ actor: 'alice', team: 'example' }).url).searchParams.get('state');
  assert.equal((await o.exchange({ actor: 'mallory', code: 'c', state })).ok, false);
  assert.equal(d.calls.length, 0);
});

test('refresh: a 4xx is definitive, a 5xx or network error is not; errors carry no token or body', async () => {
  const echo = 'dor_v1_SHOULD_NOT_LEAK';
  let mode = 'ok';
  const d = fakeDo(() => {
    if (mode === 'ok') return json(tokenBody({ access_token: 'doo_v1_new', refresh_token: 'dor_v1_new' }));
    if (mode === '400') return json({ error: 'invalid_grant', error_description: `token ${echo} is spent` }, 400);
    if (mode === '500') return new Response(`oops ${echo}`, { status: 500 });
    throw new Error(`socket ${echo}`);
  });
  const o = createDoOAuth({ ...base, fetch: d.fetch });
  const ok = await o.refresh('dor_v1_old');
  assert.equal(ok.ok, true);
  assert.equal(d.calls[0].params.grant_type, 'refresh_token');
  assert.equal(d.calls[0].params.refresh_token, 'dor_v1_old');
  mode = '400';
  const bad = await o.refresh('dor_v1_old');
  assert.deepEqual([bad.ok, bad.definitive, bad.error], [false, true, 'invalid_grant']);
  mode = '500';
  const flaky = await o.refresh('dor_v1_old');
  assert.deepEqual([flaky.ok, flaky.definitive], [false, false]);
  mode = 'throw';
  const down = await o.refresh('dor_v1_old');
  assert.deepEqual([down.ok, down.definitive, down.error], [false, false, 'token endpoint unreachable']);
  for (const r of [bad, flaky, down]) assert.ok(!JSON.stringify(r).includes(echo));
});

test('a 200 without a token pair is not a grant', async () => {
  const o = createDoOAuth({ ...base, fetch: async () => json({ access_token: 'only-access' }) });
  assert.equal((await o.refresh('r')).ok, false);
  assert.equal(grantFrom({ access_token: 'a' }, 0), null);
});

test('revoke posts the token with a Bearer header and never throws', async () => {
  const d = fakeDo(() => json({}));
  const o = createDoOAuth({ ...base, fetch: d.fetch });
  assert.deepEqual(await o.revoke('doo_v1_x'), { ok: true, status: 200 });
  assert.equal(d.calls[0].url, 'https://cloud.digitalocean.com/v1/oauth/revoke');
  assert.equal(d.calls[0].init.headers.authorization, 'Bearer doo_v1_x');
  const o2 = createDoOAuth({ ...base, fetch: async () => { throw new Error('down'); } });
  assert.equal((await o2.revoke('t')).ok, false);
});

test('definitive means 400 invalid_grant only', async () => {
  const cases = [[400, 'invalid_grant', true], [400, 'invalid_request', false], [401, 'invalid_client', false], [429, 'slow_down', false], [503, '', false]];
  for (const [status, error, definitive] of cases) {
    const o = createDoOAuth({ ...base, fetch: async () => json(error ? { error } : {}, status) });
    const r = await o.refresh('dor_v1_x');
    assert.deepEqual([r.ok, r.definitive], [false, definitive], `${status} ${error}`);
  }
});

test('revokeGrant revokes the refresh token under the access token, then the access token', async () => {
  const d = fakeDo(() => json({}));
  const o = createDoOAuth({ ...base, fetch: d.fetch });
  await o.revokeGrant({ accessToken: 'doo_v1_a', refreshToken: 'dor_v1_r' });
  assert.deepEqual(d.calls.map((c) => [c.params.token, c.init.headers.authorization]), [['dor_v1_r', 'Bearer doo_v1_a'], ['doo_v1_a', 'Bearer doo_v1_a']]);
  await o.revokeGrant({ refreshToken: 'dor_v1_only' });
  assert.equal(d.calls.at(-1).init.headers.authorization, 'Bearer dor_v1_only');
});
