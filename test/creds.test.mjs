import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createCreds, createDoOAuth, memoryBackend, seal, unseal, parseKey, generateEncryptionKey, redact, ConflictError, CREDS_ACTIONS,
} from '../src/creds.mjs';

const KEY = generateEncryptionKey();
const DAY = 86400e3;
const T0 = Date.UTC(2026, 0, 1);
const INFO = { name: 'Sam', email: 'sam@example.com', uuid: 'do-user-1', team_uuid: 'team-uuid-1', team_name: 'Example Team' };

// A fake DigitalOcean: issues numbered token pairs, enforces single-use refresh tokens and the
// death of the previous access token, and answers the verify call for live access tokens.
function fakeDo({ info: info0 = INFO } = {}) {
  let info = info0;
  let n = 0;
  const live = { refresh: new Set(), access: new Set() };
  const pairOf = new Map(); // refresh → access issued with it
  const calls = [];
  const mode = { token: 'ok', verify: 'ok' };
  const revoked = [];
  const issue = () => {
    n++;
    const access = `doo_v1_access${n}`;
    const refresh = `dor_v1_refresh${n}`;
    live.access.add(access); live.refresh.add(refresh); pairOf.set(refresh, access);
    return { access_token: access, refresh_token: refresh, token_type: 'bearer', expires_in: 30 * 86400, scope: 'app:read', info };
  };
  const json = (b, s = 200) => new Response(JSON.stringify(b), { status: s });
  const fetch = async (url, init = {}) => {
    const p = Object.fromEntries(new URLSearchParams(init.body || ''));
    calls.push({ url, grant: p.grant_type });
    if (url.endsWith('/oauth/token')) {
      if (mode.token === 'down') throw new Error('network down dor_v1_x');
      if (mode.token === '500') return json({ error: 'server_error' }, 500);
      if (mode.token === '429') return json({ error: 'rate_limited' }, 429);
      if (mode.token === 'invalid_client') return json({ error: 'invalid_client' }, 401);
      if (mode.token === 'invalid_request') return json({ error: 'invalid_request' }, 400);
      if (p.grant_type === 'authorization_code') return p.code === 'good' ? json(issue()) : json({ error: 'invalid_grant' }, 400);
      if (!live.refresh.has(p.refresh_token)) return json({ error: 'invalid_grant' }, 400);
      live.refresh.delete(p.refresh_token);
      live.access.delete(pairOf.get(p.refresh_token));
      return json(issue());
    }
    if (url.endsWith('/oauth/revoke')) { revoked.push(p.token); live.access.delete(p.token); live.refresh.delete(p.token); return json({}); }
    if (url.startsWith('https://api.digitalocean.com/v2/apps')) {
      const tok = String(init.headers?.authorization || '').replace('Bearer ', '');
      if (mode.verify === 'hang') return new Promise((_, rej) => init.signal?.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
      return mode.verify === 'ok' && live.access.has(tok) ? json({ apps: [] }) : json({ id: 'unauthorized' }, 401);
    }
    return json({}, 404);
  };
  return { fetch, calls, live, mode, revoked, issued: () => n, setInfo: (i) => { info = i; } };
}

const teamsCfg = () => ([
  { key: 'alpha', name: 'Alpha', teamName: 'Example Team', destinations: [
    { id: 'org', kind: 'github-org-secret', org: 'example-org', name: 'DO_TOKEN' },
    { id: 'repo', kind: 'github-repo-secret', owner: 'example-org', repo: 'example-repo', name: 'DO_TOKEN' },
  ] },
  { key: 'beta', name: 'Beta', teamUuid: 'team-uuid-2', destinations: [] },
]);

// Policy: alice is admin of everything; bob may only view; the machine actor may only rotate.
const policy = (actor, action) => actor === 'alice' || (actor === 'bob' && action === 'creds.view') || (actor === 'machine:rotate' && action === 'creds.rotate');

function harness({ backend = memoryBackend(), pushFail = () => false, info, now, can = policy, alertsOn = true, opts = {} } = {}) {
  const d = fakeDo({ info });
  let t = T0;
  const clock = now || (() => t);
  const pushes = [];
  const sentAlerts = [];
  const log = [];
  const pusher = (kind) => async (dest, token) => {
    log.push({ step: 'push', id: dest.id });
    pushes.push({ id: dest.id, token });
    if (pushFail(dest)) { const e = new Error(`GitHub refused (${token}) ghs_secret`); e.status = 403; throw e; }
    return { ok: true, kind };
  };
  const tracked = {
    get: (p) => backend.get(p),
    put: async (p, v, o) => { log.push({ step: 'put', refresh: v.refresh || null }); return backend.put(p, v, o); },
  };
  const oauth = createDoOAuth({ clientId: 'cid', clientSecret: 'csecret', redirectUri: 'https://app.example.com/oauth/do/callback', secret: 'x'.repeat(32), fetch: d.fetch, now: clock });
  const creds = createCreds({
    teams: teamsCfg(), backend: tracked, encryptionKey: KEY, oauth, can, fetch: d.fetch, now: clock,
    pushers: { 'github-org-secret': pusher('org'), 'github-repo-secret': pusher('repo') },
    alerts: alertsOn ? { recipients: async () => ['alice'], send: async (a) => { sentAlerts.push(a); } } : null,
    ...opts,
  });
  return { creds, d, backend, pushes, sentAlerts, log, advance: (ms) => { t += ms; }, at: () => t };
}

async function connect(h, actor = 'alice', team = 'alpha') {
  const s = await h.creds.connectStart(actor, team);
  assert.equal(s.ok, true, JSON.stringify(s));
  const state = new URL(s.url).searchParams.get('state');
  return h.creds.connectCallback(actor, { code: 'good', state });
}

const rec = async (h, team = 'alpha') => (await h.backend.get(`creds/${team}.json`))?.value;
const openRefresh = (r, team = 'alpha') => unseal(r.refresh, [KEY], `pwa-kit/creds:creds/${team}.json:refresh`);

test('connect: stores an encrypted grant with who granted it, then pushes at once', async () => {
  const h = harness();
  const r = await connect(h);
  assert.equal(r.ok, true);
  assert.equal(r.rotation.ok, true);
  assert.equal(r.rotation.refreshed, false, 'a fresh grant is pushed, not refreshed');
  assert.deepEqual(h.pushes.map((p) => [p.id, p.token]), [['org', 'doo_v1_access1'], ['repo', 'doo_v1_access1']]);
  const stored = await rec(h);
  assert.equal(stored.state, 'connected');
  assert.deepEqual(stored.grantedBy.doUser, { uuid: 'do-user-1', email: 'sam@example.com', name: 'Sam' });
  assert.equal(stored.grantedBy.actor, 'alice');
  assert.equal(stored.team.uuid, 'team-uuid-1');
  assert.equal(openRefresh(stored), 'dor_v1_refresh1');
  const raw = JSON.stringify([...h.backend.map.values()]);
  assert.ok(!raw.includes('dor_v1_') && !raw.includes('doo_v1_'), 'no token in the clear at rest');
  assert.deepEqual(stored.events.map((e) => e.type), ['connected', 'pushed']);
});

test('the callback only accepts the actor who started it, and only with permission', async () => {
  const h = harness({ can: (a, action) => a === 'alice' || (a === 'carol' && action !== 'creds.disconnect') });
  const s = await h.creds.connectStart('alice', 'alpha');
  const state = new URL(s.url).searchParams.get('state');
  const r = await h.creds.connectCallback('carol', { code: 'good', state });
  assert.deepEqual([r.ok, r.reason], [false, 'bad_state']);
  assert.equal(h.d.issued(), 0, 'no token was requested');
  assert.equal((await h.creds.connectCallback('alice', { error: 'access_denied', state })).reason, 'denied');
  const bob = harness();
  assert.equal((await bob.creds.connectStart('bob', 'alpha')).reason, 'forbidden');
});

test('a consent for the wrong DigitalOcean team is refused and the token revoked', async () => {
  const h = harness({ info: { ...INFO, team_name: 'Someone Else' } });
  const r = await connect(h);
  assert.deepEqual([r.ok, r.reason], [false, 'wrong_team']);
  assert.equal(h.d.live.access.size, 0, 'revoked');
  assert.equal(await rec(h), undefined);
  const b = harness();
  const s = await b.creds.connectStart('alice', 'beta'); // beta pins teamUuid team-uuid-2
  assert.equal((await b.creds.connectCallback('alice', { code: 'good', state: new URL(s.url).searchParams.get('state') })).reason, 'wrong_team');
});

test('rotate: skipped while the token is fresh, refreshed within the threshold or when forced', async () => {
  const h = harness();
  await connect(h);
  const skip = await h.creds.rotate('machine:rotate', 'alpha');
  assert.deepEqual([skip.ok, skip.refreshed, skip.pushed.length], [true, false, 0]);
  h.advance(21 * DAY);
  const due = await h.creds.rotate('machine:rotate', 'alpha');
  assert.deepEqual([due.ok, due.refreshed], [true, true]);
  assert.deepEqual(h.pushes.slice(-2).map((p) => p.token), ['doo_v1_access2', 'doo_v1_access2']);
  const forced = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.equal(forced.refreshed, true);
  assert.equal(openRefresh(await rec(h)), 'dor_v1_refresh3');
  assert.ok(!h.d.live.access.has('doo_v1_access2'), 'refreshing killed the previous access token (as DO does)');
});

test('chain safety: the new refresh token is saved BEFORE any push', async () => {
  const h = harness();
  await connect(h);
  h.log.length = 0;
  await h.creds.rotate('alice', 'alpha', { force: true });
  const firstPush = h.log.findIndex((l) => l.step === 'push');
  const saved = h.log.slice(0, firstPush).filter((l) => l.step === 'put' && l.refresh).map((l) => unseal(l.refresh, [KEY], 'pwa-kit/creds:creds/alpha.json:refresh'));
  assert.ok(firstPush > 0);
  assert.ok(saved.includes('dor_v1_refresh2'), 'refresh2 was persisted before the first push');
});

test('chain safety: a push failure after a refresh still keeps the new refresh token', async () => {
  let failing = false;
  const h = harness({ pushFail: (d) => failing && d.id === 'repo' });
  await connect(h);
  failing = true;
  const r = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.equal(r.ok, false);
  assert.deepEqual(r.pushed.map((p) => [p.id, p.ok]), [['org', true], ['repo', false]]);
  const stored = await rec(h);
  assert.equal(openRefresh(stored), 'dor_v1_refresh2');
  assert.equal(stored.state, 'connected');
  assert.equal(stored.consecutiveFailures, 1);
  assert.equal(h.sentAlerts.length, 1);
  assert.equal(h.sentAlerts[0].type, 'rotation_failed');
  // The next run retries only the failed destination with the stored token, without a refresh.
  failing = false;
  const before = h.d.issued();
  const again = await h.creds.rotate('machine:rotate', 'alpha');
  assert.deepEqual([again.ok, again.refreshed, again.pushed.map((p) => p.id)], [true, false, ['repo']]);
  assert.equal(h.pushes.at(-1).token, 'doo_v1_access2');
  assert.equal(h.d.issued(), before);
  assert.equal((await rec(h)).consecutiveFailures, 0);
  // And the chain still works.
  assert.equal((await h.creds.rotate('alice', 'alpha', { force: true })).refreshed, true);
});

test('chain safety: if the new refresh token cannot be saved, the access token is still pushed and the team flagged', async () => {
  // Every write that would replace the stored refresh token fails; other writes succeed.
  const inner = memoryBackend();
  let breakTokenWrites = false;
  const flaky = {
    map: inner.map,
    get: (p) => inner.get(p),
    put: async (p, v, o) => {
      const cur = inner.map.get(p)?.value;
      if (breakTokenWrites && v.refresh && cur?.refresh && v.refresh.ct !== cur.refresh.ct) throw new Error('bucket down');
      return inner.put(p, v, o);
    },
  };
  const h = harness({ backend: flaky });
  await connect(h);
  breakTokenWrites = true;
  const r = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.deepEqual([r.refreshed, r.persisted, r.state], [true, false, 'needs_reconnect']);
  assert.ok(h.pushes.slice(-2).every((p) => p.token === 'doo_v1_access2'), 'CI got the working token');
  assert.equal(h.sentAlerts.at(-1).type, 'needs_reconnect');
  const stored = await rec(h);
  assert.equal(stored.state, 'needs_reconnect');
  assert.equal(stored.lease, null);
});

test('a refused refresh marks the team needs_reconnect and alerts the recipients once a day', async () => {
  const h = harness();
  await connect(h);
  h.d.live.refresh.clear(); // the grant was revoked on DO's side
  const r = await h.creds.rotate('machine:rotate', 'alpha', { force: true });
  assert.deepEqual([r.ok, r.state], [false, 'needs_reconnect']);
  assert.equal(h.sentAlerts.length, 1);
  assert.deepEqual(h.sentAlerts[0].recipients, ['alice']);
  assert.equal(h.sentAlerts[0].type, 'needs_reconnect');
  const calls = h.d.calls.length;
  assert.equal((await h.creds.rotate('machine:rotate', 'alpha', { force: true })).reason, 'needs_reconnect');
  assert.equal(h.d.calls.length, calls, 'nothing is spent on a dead chain');
  assert.equal(h.sentAlerts.length, 1, 'deduped');
  h.advance(DAY + 1);
  await h.creds.rotate('machine:rotate', 'alpha');
  assert.equal(h.sentAlerts.length, 2, 'repeated after a day');
  // Any admin can reconnect; it starts a fresh chain and pushes.
  const re = await connect(h);
  assert.deepEqual([re.ok, re.reconnected, re.rotation.ok], [true, true, true]);
  assert.equal((await rec(h)).state, 'connected');
});

test('a transient refresh failure keeps the team connected and retries next time', async () => {
  const h = harness();
  await connect(h);
  h.d.mode.token = '500';
  const r = await h.creds.rotate('machine:rotate', 'alpha', { force: true });
  assert.deepEqual([r.ok, r.state, r.refreshed], [false, 'connected', false]);
  assert.equal(h.sentAlerts.at(-1).type, 'rotation_failed');
  h.d.mode.token = 'down';
  assert.equal((await h.creds.rotate('machine:rotate', 'alpha', { force: true })).state, 'connected');
  h.d.mode.token = 'ok';
  assert.equal((await h.creds.rotate('machine:rotate', 'alpha', { force: true })).ok, true);
});

test('a refreshed token that fails verification, or belongs to another team, is never pushed', async () => {
  const h = harness();
  await connect(h);
  const n = h.pushes.length;
  h.d.mode.verify = 'fail';
  const r = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.equal(r.ok, false);
  assert.equal(h.pushes.length, n);
  assert.equal(openRefresh(await rec(h)), 'dor_v1_refresh2', 'but the chain was still saved');
  const stored1 = await rec(h);
  assert.equal(stored1.accessVerified, false);
  assert.ok(stored1.verifyFailedAt);
  // The next (not due) run re-checks the stored token before it may be pushed: still failing → no push.
  const again = await h.creds.rotate('machine:rotate', 'alpha');
  assert.deepEqual([again.ok, again.refreshed, again.pushed.length], [false, false, 0]);
  assert.equal(h.pushes.length, n);
  // Once it verifies, it is pushed (without a refresh).
  h.d.mode.verify = 'ok';
  const ok = await h.creds.rotate('machine:rotate', 'alpha');
  assert.deepEqual([ok.ok, ok.refreshed, ok.pushed.map((p) => p.id)], [true, false, ['org', 'repo']]);
  assert.ok(h.pushes.slice(-2).every((p) => p.token === 'doo_v1_access2'));
  assert.equal((await rec(h)).accessVerified, true);
  assert.equal((await rec(h)).verifyFailedAt, undefined);

  const m = harness();
  await connect(m);
  const stored = await rec(m);
  await m.backend.put('creds/alpha.json', { ...stored, team: { ...stored.team, uuid: 'team-uuid-OTHER' } }, {});
  const p = m.pushes.length;
  const r2 = await m.creds.rotate('alice', 'alpha', { force: true });
  assert.match(r2.error, /verification/);
  assert.equal(m.pushes.length, p);
});

test('concurrency: two rotations at once refresh exactly once; a held lease is busy', async () => {
  const h = harness();
  await connect(h);
  const before = h.d.issued();
  const [a, b] = await Promise.all([h.creds.rotate('alice', 'alpha', { force: true }), h.creds.rotate('alice', 'alpha', { force: true })]);
  assert.equal(h.d.issued() - before, 1);
  assert.deepEqual([a.ok || b.ok, [a.reason, b.reason].includes('busy')], [true, true]);
  const stored = await rec(h);
  await h.backend.put('creds/alpha.json', { ...stored, lease: { id: 'someone', until: h.at() + 30e3 } }, {});
  assert.equal((await h.creds.rotate('alice', 'alpha', { force: true })).reason, 'busy');
  assert.equal((await h.creds.disconnect('alice', 'alpha')).reason, 'busy');
  h.advance(31e3);
  assert.equal((await h.creds.rotate('alice', 'alpha', { force: true })).ok, true, 'an expired lease is taken over');
});

test('policy: every entry point asks; status shows only permitted teams; refusals are uniform', async () => {
  const asked = [];
  const h = harness({ can: async (actor, action, team) => { asked.push([actor, action, team.key]); return policy(actor, action); } });
  await connect(h);
  assert.equal((await h.creds.rotate('bob', 'alpha')).reason, 'forbidden');
  assert.equal((await h.creds.disconnect('machine:rotate', 'alpha')).reason, 'forbidden');
  assert.equal((await h.creds.connectStart('machine:rotate', 'alpha')).reason, 'forbidden');
  assert.equal((await h.creds.status('nobody')).teams.length, 0);
  assert.equal((await h.creds.status('nobody', 'alpha')).reason, 'forbidden');
  assert.equal((await h.creds.rotate(null, 'alpha')).reason, 'forbidden', 'no actor, no access');
  const bobView = await h.creds.status('bob');
  assert.equal(bobView.teams.length, 2);
  assert.deepEqual(bobView.teams[0].can, { connect: false, reconnect: false, disconnect: false, rotate: false });
  for (const action of CREDS_ACTIONS) assert.ok(asked.some((a) => a[1] === action), `asked for ${action}`);
  const throwing = harness({ can: () => { throw new Error('policy bug'); } });
  assert.equal((await throwing.creds.connectStart('alice', 'alpha')).reason, 'forbidden', 'a throwing policy denies');
  const all = await h.creds.rotateAll('machine:rotate');
  assert.deepEqual(all.results.map((r) => r.team), ['alpha', 'beta']);
  assert.equal(all.ok, true, 'a never-connected team does not fail the run');
});

test('status: grantor, expiry, destinations and the audit trail; never a token anywhere', async () => {
  let failing = true;
  const h = harness({ pushFail: () => failing });
  await connect(h);
  failing = false;
  await h.creds.rotate('machine:rotate', 'alpha');
  h.advance(25 * DAY);
  await h.creds.rotate('machine:rotate', 'alpha');
  h.d.live.refresh.clear();
  await h.creds.rotate('machine:rotate', 'alpha', { force: true });
  const s = await h.creds.status('alice');
  const a = s.teams.find((t) => t.key === 'alpha');
  assert.equal(a.state, 'needs_reconnect');
  assert.equal(a.grantedBy.doUser.email, 'sam@example.com');
  assert.equal(a.doTeam.name, 'Example Team');
  assert.equal(a.destinations.length, 2);
  assert.equal(a.destinations[0].label, 'example-org (organization) DO_TOKEN');
  assert.deepEqual(a.events.map((e) => e.type).reverse(), ['connected', 'failed', 'pushed', 'rotated', 'pushed', 'needs_reconnect']);
  assert.ok(a.events.every((e) => e.actor && e.at));
  assert.equal(s.teams.find((t) => t.key === 'beta').state, 'not_connected');
  const everything = JSON.stringify({ s, alerts: h.sentAlerts, backend: [...h.backend.map.values()] });
  for (const bad of ['doo_v1_', 'dor_v1_', 'ghs_', 'csecret', KEY]) assert.ok(!everything.includes(bad), `found ${bad}`);
});

test('audit trail is capped', async () => {
  const backend = memoryBackend();
  const h = harness({ backend });
  await connect(h);
  const stored = await rec(h);
  const events = Array.from({ length: 250 }, (_, i) => ({ at: new Date(T0).toISOString(), type: 'pushed', actor: 'x', detail: String(i) }));
  await backend.put('creds/alpha.json', { ...stored, events }, {});
  await h.creds.rotate('alice', 'alpha', { force: true });
  const after = (await rec(h)).events;
  assert.equal(after.length, 200);
  assert.equal(after.at(-1).type, 'pushed');
});

test('disconnect revokes the access token, wipes both tokens and keeps the history', async () => {
  const h = harness();
  await connect(h);
  const r = await h.creds.disconnect('alice', 'alpha');
  assert.equal(r.ok, true);
  assert.ok(!h.d.live.access.has('doo_v1_access1'));
  const stored = await rec(h);
  assert.equal(stored.state, 'disconnected');
  assert.equal(stored.refresh, undefined);
  assert.equal(stored.access, undefined);
  assert.equal(stored.events.at(-1).type, 'disconnected');
  assert.equal((await h.creds.rotate('alice', 'alpha')).reason, 'not_connected');
  assert.equal((await connect(h)).ok, true, 'and it can be connected again');
});

test('envelopes: bound to their record and field, readable with a previous key, tamper-evident', () => {
  const k2 = generateEncryptionKey();
  const env = seal('dor_v1_x', KEY, 'creds/a.json:refresh');
  assert.equal(unseal(env, [k2, KEY], 'creds/a.json:refresh'), 'dor_v1_x');
  assert.throws(() => unseal(env, [KEY], 'creds/b.json:refresh'), /does not decrypt/);
  assert.throws(() => unseal(env, [k2], 'creds/a.json:refresh'), /no key/);
  assert.throws(() => unseal({ ...env, ct: env.ct.slice(0, -2) + 'AA' }, [KEY], 'creds/a.json:refresh'), (e) => !e.message.includes('dor_v1_x'));
  assert.throws(() => parseKey('c2hvcnQ='), /32 bytes/);
  assert.equal(parseKey(Buffer.alloc(32).toString('base64url')).length, 32);
});

test('a record swapped from another team does not decrypt there (AAD binds the path)', async () => {
  const h = harness();
  await connect(h);
  const alpha = await rec(h);
  await h.backend.put('creds/beta.json', { ...alpha, team: { ...alpha.team, key: 'beta', uuid: '' } }, {});
  const r = await h.creds.rotate('alice', 'beta', { force: true });
  assert.equal(r.ok, false);
  assert.equal((await rec(h, 'beta')).state, 'needs_reconnect');
});

test('redact strips token-shaped text', () => {
  assert.equal(redact('bad dor_v1_abc123 and ghs_XYZ and eyJhbGciOi.eyJzdWIi.sig'), 'bad [redacted] and [redacted] and [redacted]');
  assert.equal(redact('x'.repeat(50)), '[redacted]');
  assert.equal(redact('HTTP 403 from GitHub'), 'HTTP 403 from GitHub');
});

test('memoryBackend does compare-and-set', async () => {
  const b = memoryBackend();
  const { etag } = await b.put('k', { a: 1 }, { ifNoneMatch: '*' });
  await assert.rejects(b.put('k', { a: 2 }, { ifNoneMatch: '*' }), ConflictError);
  await assert.rejects(b.put('k', { a: 2 }, { ifMatch: '"nope"' }), ConflictError);
  await b.put('k', { a: 3 }, { ifMatch: etag });
  assert.deepEqual((await b.get('k')).value, { a: 3 });
});

test('config errors are caught at creation', () => {
  const base = { backend: memoryBackend(), can: () => true, encryptionKey: KEY, oauth: {} };
  assert.throws(() => createCreds({ ...base, teams: [{ key: 'Bad Key' }] }), /bad team key/);
  assert.throws(() => createCreds({ ...base, teams: [{ key: 'a', destinations: [{ id: 'x', kind: 'nowhere' }] }] }), /no pusher/);
  assert.throws(() => createCreds({ ...base, can: undefined }), /policy/);
  assert.throws(() => createCreds({ ...base, backend: {} }), /backend/);
});

// --- security review follow-ups ---------------------------------------------------------------

test('deadline: a refresh is never started with too little time left; nothing is spent or leased', async () => {
  const h = harness();
  await connect(h);
  const before = h.d.issued();
  const r = await h.creds.rotate('machine:rotate', 'alpha', { force: true, deadline: h.at() + 15e3 });
  assert.deepEqual([r.ok, r.reason, r.deferred], [false, 'no_time', true]);
  assert.equal(h.d.issued(), before, 'the refresh token was not spent');
  assert.equal((await rec(h)).lease, null);
  const all = await h.creds.rotateAll('machine:rotate', { force: true, deadline: h.at() + 5e3 });
  assert.deepEqual(all.results.map((x) => x.reason ?? 'ok'), ['no_time', 'not_connected']);
  assert.equal((await h.creds.rotate('machine:rotate', 'alpha', { force: true, deadline: h.at() + 60e3 })).refreshed, true);
});

test('deadline: secret writes stop when time runs short and resume next run, without a refresh', async () => {
  const h = harness({ opts: { minPushWindowMs: 30e3 } });
  await connect(h);
  const r = await h.creds.rotate('alice', 'alpha', { force: true, deadline: h.at() + 25e3 });
  assert.deepEqual([r.refreshed, r.pushed.length, r.deferred, r.ok], [true, 0, 2, true]);
  assert.equal(openRefresh(await rec(h)), 'dor_v1_refresh2', 'the refresh was saved');
  const n = h.d.issued();
  const next = await h.creds.rotate('alice', 'alpha');
  assert.deepEqual([next.refreshed, next.pushed.map((p) => p.id)], [false, ['org', 'repo']]);
  assert.ok(h.pushes.slice(-2).every((p) => p.token === 'doo_v1_access2'));
  assert.equal(h.d.issued(), n);
});

test('only 400 invalid_grant ends the chain: 429, invalid_client and other 400s keep it connected', async () => {
  for (const mode of ['429', 'invalid_client', 'invalid_request']) {
    const h = harness();
    await connect(h);
    h.d.mode.token = mode;
    const r = await h.creds.rotate('machine:rotate', 'alpha', { force: true });
    assert.deepEqual([r.ok, r.state], [false, 'connected'], mode);
    assert.equal(h.sentAlerts.at(-1).type, 'rotation_failed', mode);
    h.d.mode.token = 'ok';
    assert.equal((await h.creds.rotate('machine:rotate', 'alpha', { force: true })).ok, true, `${mode}: retried fine`);
  }
});

test('a timed-out verify call fails closed (no push) instead of hanging', async () => {
  const h = harness({ opts: { requestTimeoutMs: 20 } });
  await connect(h);
  const n = h.pushes.length;
  h.d.mode.verify = 'hang';
  const r = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.equal(r.ok, false);
  assert.equal(h.pushes.length, n);
  assert.match((await rec(h)).events.at(-1).detail, /timed out/);
});

test('the DO team uuid recorded at first connect stays binding across a disconnect', async () => {
  const h = harness();
  await connect(h);
  await h.creds.disconnect('alice', 'alpha');
  h.d.setInfo({ ...INFO, team_uuid: 'team-uuid-IMPOSTOR' }); // same team NAME, different team
  const r = await connect(h);
  assert.deepEqual([r.ok, r.reason], [false, 'wrong_team']);
  assert.match(r.error, /first connected/);
  assert.equal((await rec(h)).team.uuid, 'team-uuid-1');
  h.d.setInfo(INFO);
  assert.equal((await connect(h)).ok, true, 'the original team reconnects');
});

test('revocation covers both tokens: wrong team, disconnect, and the grant a reconnect replaces', async () => {
  const w = harness({ info: { ...INFO, team_name: 'Someone Else' } });
  await connect(w);
  assert.deepEqual(w.d.revoked.sort(), ['doo_v1_access1', 'dor_v1_refresh1']);

  const h = harness();
  await connect(h);
  const re = await connect(h); // reconnect: grant 2 replaces grant 1
  assert.equal(re.ok, true);
  assert.ok(h.d.revoked.includes('dor_v1_refresh1'), 'old refresh token revoked at once');
  assert.ok(h.d.revoked.includes('doo_v1_access1'), 'old access token revoked once every secret holds the new one');
  await h.creds.disconnect('alice', 'alpha');
  assert.ok(h.d.revoked.includes('dor_v1_refresh2') && h.d.revoked.includes('doo_v1_access2'));

  // When a secret write fails on reconnect, the old access token is left alone (CI may still use it).
  let failing = false;
  const f = harness({ pushFail: () => failing });
  await connect(f);
  failing = true;
  await connect(f);
  assert.ok(f.d.revoked.includes('dor_v1_refresh1'));
  assert.ok(!f.d.revoked.includes('doo_v1_access1'));
});

test('an ambiguous save (the write landed, the answer was lost) is recognised, not treated as a failure', async () => {
  const inner = memoryBackend();
  let loseNextAnswer = false;
  const lossy = {
    map: inner.map,
    get: (p) => inner.get(p),
    put: async (p, v, o) => {
      const r = await inner.put(p, v, o);
      if (loseNextAnswer && v.refresh && inner.map.get(p).value.lastRefresh?.ok && v.lease) { loseNextAnswer = false; throw new Error('socket hang up'); }
      return r;
    },
  };
  const h = harness({ backend: lossy, opts: { sleep: async () => {} } });
  await connect(h);
  loseNextAnswer = true;
  const r = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.deepEqual([r.ok, r.persisted, r.state], [true, true, 'connected']);
  assert.equal(openRefresh(await rec(h)), 'dor_v1_refresh2');
});

test('transient save errors are retried with a backoff inside the deadline', async () => {
  const inner = memoryBackend();
  let fail = 0;
  const flaky = { map: inner.map, get: (p) => inner.get(p), put: async (p, v, o) => { if (fail > 0) { fail--; throw new Error('503'); } return inner.put(p, v, o); } };
  const waits = [];
  const h = harness({ backend: flaky, opts: { sleep: async (ms) => { waits.push(ms); } } });
  await connect(h);
  fail = 2;
  const r = await h.creds.rotate('alice', 'alpha', { force: true });
  assert.equal(r.ok, true);
  assert.deepEqual(waits, [250, 500]);
  // No sleeping past the deadline: the clock advances with each sleep; the 16 s backoff would
  // cross it (deadline − 1 s), so it is skipped.
  let h2;
  waits.length = 0;
  h2 = harness({ backend: flaky, opts: { saveAttempts: 8, sleep: async (ms) => { waits.push(ms); h2.advance(ms); } } });
  await connect(h2);
  fail = 8; // every one of the 8 attempts fails
  const r2 = await h2.creds.rotate('alice', 'alpha', { force: true, deadline: h2.at() + 21e3 });
  assert.deepEqual(waits, [250, 500, 1000, 2000, 4000, 8000]);
  assert.equal(r2.reason, 'store', 'the lease could not be written, so nothing was spent');
});
