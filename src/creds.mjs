// Rotating API credentials into CI secrets: DigitalOcean OAuth grants, kept encrypted, refreshed
// on a schedule and pushed to GitHub Actions secrets.
//
// DigitalOcean has no API to mint personal access tokens, but its OAuth API hands a confidential
// app 30-day access tokens and single-use refresh tokens. One human consent per DO team starts a
// chain; after that, `rotate` keeps it alive and copies each new access token to wherever CI
// reads it.
//
//   const creds = createCreds({ teams, backend, encryptionKey, oauth, pushers, can, alerts });
//   creds.connectStart(actor, teamKey)            → { ok, url }      (redirect the browser there)
//   creds.connectCallback(actor, { code, state }, { deadline }) → { ok, team, rotation }
//   creds.rotate(actor, teamKey, { force, deadline })   → { ok, team, refreshed, pushed, state }
//   creds.rotateAll(actor, { force, deadline })         → { ok, results }
//   creds.disconnect(actor, teamKey)              → { ok, team }
//   creds.status(actor, teamKey?)                 → { ok, teams }    (never a token)
//
// MULTI-USER BY DESIGN. Every entry point takes the `actor` (the app's session subject, or a machine
// actor for a scheduled rotation) and asks the injected policy `can(actor, action, team)` first;
// actions are CREDS_ACTIONS. The kit ships no roles: each app maps its users to what they may do.
// The connect state is bound to the actor who started it.
//
// One record per configured team, at `<prefix><team key>.json` in the backend:
//   { v, team: { key, name, uuid, doName }, state: connected | needs_reconnect | disconnected,
//     scope, grantedBy: { actor, doUser: { uuid, email, name }, at },
//     refresh: <envelope>, access: <envelope>, accessId (random, per access token), accessIssuedAt, accessExpiresAt,
//     accessTeamUuid, accessVerified, verifyFailedAt?, saveId,
//     lastRefresh: { at, ok, error? }, lastPush: { at, ok, results },
//     pushed: { <dest id>: { at, ok, token: <accessId of the token written>, error? } },
//     consecutiveFailures, alert: { type, at } | null, lease: { id, until } | null,
//     events: [{ at, type, actor, detail? }] (append-only, capped), updatedAt }
// Tokens are AES-256-GCM envelopes bound to their record path and field; the key comes from the
// caller (an env secret), never from the backend.
//
// Rotation order matters, because a DO refresh token works once and refreshing kills the
// previous access token: lease the record → refresh → PERSIST the new pair → verify the new
// access token → push to every destination → record the outcome → release. Losing a freshly
// issued refresh token breaks the chain for good, so it is written before anything else is
// attempted, and a later failure (verify, push) never loses it. Only a token that passed
// verification (team match + the API) is ever pushed; a stored one that didn't is re-checked.
//
// Deadlines: pass `deadline` (epoch ms, when the runtime kills the invocation). A refresh is
// never started with less than `minRefreshWindowMs` left (reason 'no_time'), every network call
// has a timeout, and secret writes stop when time runs short (they resume next run). Rotate one
// team per invocation where you can.
//
// Concurrency: the backend does compare-and-set (`put(path, value, { ifMatch | ifNoneMatch })`
// throwing ConflictError), and a rotation takes a short lease on the record with it. A second
// rotation, a connect or a disconnect during the lease is refused as busy.
//
// No secret is ever returned, logged or put in an error, an event or an alert.

import crypto from 'node:crypto';

export const CREDS_ACTIONS = Object.freeze(['creds.view', 'creds.connect', 'creds.reconnect', 'creds.disconnect', 'creds.rotate']);
export const CREDS_EVENTS = Object.freeze(['connected', 'reconnected', 'rotated', 'pushed', 'failed', 'needs_reconnect', 'disconnected']);
export const DEFAULT_VERIFY_URL = 'https://api.digitalocean.com/v2/apps?per_page=1';

const DAY = 86400e3;
const iso = (ms) => new Date(ms).toISOString();
const val = (v) => (typeof v === 'function' ? v() : v);

// --- redaction ---------------------------------------------------------------------------

// Token-shaped runs (DO doo_/dor_/dop_, GitHub ghs_/ghp_/github_pat_, JWTs, long opaque runs)
// are cut from any text this module stores or returns: a second guard behind never putting a
// value in a message in the first place.
const TOKENISH = /\b(?:do[a-z]_v1_[A-Za-z0-9]+|gh[a-z]_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+|[A-Za-z0-9+/_-]{40,}={0,2})/g;
export const redact = (s, max = 200) => String(s ?? '').replace(TOKENISH, '[redacted]').slice(0, max);

// --- encryption at rest --------------------------------------------------------------------

/** A 32-byte key from base64 or base64url text (or a Buffer). Throws otherwise. */
export function parseKey(k) {
  const b = Buffer.isBuffer(k) ? k : Buffer.from(String(k || '').trim().replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (b.length !== 32) throw new Error('the credentials encryption key must be 32 bytes, base64');
  return b;
}

const kidOf = (key) => crypto.createHash('sha256').update(key).digest('hex').slice(0, 8);

/** A fresh key, base64 (generate once, keep it in the function env). */
export const generateEncryptionKey = () => crypto.randomBytes(32).toString('base64');

/** Encrypt `plaintext` under `key`, bound to `aad` → { v, kid, iv, ct, tag } (base64url). */
export function seal(plaintext, key, aad) {
  const k = parseKey(key);
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', k, iv);
  c.setAAD(Buffer.from(String(aad)));
  const ct = Buffer.concat([c.update(String(plaintext), 'utf8'), c.final()]);
  return { v: 1, kid: kidOf(k), iv: iv.toString('base64url'), ct: ct.toString('base64url'), tag: c.getAuthTag().toString('base64url') };
}

/** Decrypt an envelope with whichever of `keys` it names. Throws a value-free error on failure. */
export function unseal(env, keys, aad) {
  if (!env || env.v !== 1) throw new Error('not a credentials envelope');
  const k = [].concat(keys).filter(Boolean).map(parseKey).find((x) => kidOf(x) === env.kid);
  if (!k) throw new Error('no key for this envelope (was the encryption key rotated away?)');
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', k, Buffer.from(env.iv, 'base64url'));
    d.setAAD(Buffer.from(String(aad)));
    d.setAuthTag(Buffer.from(env.tag, 'base64url'));
    return Buffer.concat([d.update(Buffer.from(env.ct, 'base64url')), d.final()]).toString('utf8');
  } catch { throw new Error('the envelope does not decrypt (wrong key or tampered record)'); }
}

// --- backends ------------------------------------------------------------------------------

export class ConflictError extends Error {
  constructor(message = 'the record changed underneath this write') { super(message); this.code = 'conflict'; }
}

/**
 * The backend contract: get(path) → { value, etag } | null; put(path, value, { ifMatch,
 * ifNoneMatch: '*' }) → { etag }, throwing ConflictError when the precondition fails.
 * This one keeps records in memory (tests, local dev).
 */
export function memoryBackend(map = new Map()) {
  let n = 0;
  return {
    map,
    async get(path) {
      const e = map.get(path);
      return e ? { value: JSON.parse(JSON.stringify(e.value)), etag: e.etag } : null;
    },
    async put(path, value, { ifMatch, ifNoneMatch } = {}) {
      const e = map.get(path);
      if (ifNoneMatch === '*' && e) throw new ConflictError();
      if (ifMatch != null && (!e || e.etag !== ifMatch)) throw new ConflictError();
      const etag = `"m${++n}"`;
      map.set(path, { value: JSON.parse(JSON.stringify(value)), etag });
      return { etag };
    },
  };
}

// --- the orchestrator ----------------------------------------------------------------------

const refusal = (reason, error, extra = {}) => ({ ok: false, reason, error, ...extra });
const newId = () => crypto.randomBytes(9).toString('base64url');

export function createCreds({
  teams = [],                  // [{ key, name, teamUuid?, teamName?, destinations: [{ id, kind, ... }] }]
  backend,
  prefix = 'creds/',
  encryptionKey,               // string or () => string: 32 bytes, base64
  previousKeys = [],           // array or () => array: older keys still accepted for reading
  oauth,                       // createDoOAuth(...)
  pushers = {},                // { <dest kind>: async (dest, accessToken) => any } (throw on failure)
  can,                         // async (actor, action, team) => boolean
  alerts = null,               // { recipients(team) → actors[], send({ team, type, id, title, body, recipients }) }
  verify,                      // async (accessToken, record) => { ok, error? }; default GET DEFAULT_VERIFY_URL
  fetch: fetchImpl = (...a) => globalThis.fetch(...a),
  now = () => Date.now(),
  refreshWithinMs = 10 * DAY,  // refresh once the access token has this little left
  leaseMs = 60e3,
  maxEvents = 200,
  alertRepeatMs = DAY,         // the same alert again only after this long
  saveAttempts = 3,
  requestTimeoutMs = 10e3,     // the verify call (DO's token calls and GitHub's have their own)
  minRefreshWindowMs = 20e3,   // never START a refresh with less time than this before the deadline
  minPushWindowMs = 10e3,      // don't start a secret write with less than this left
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
} = {}) {
  if (!backend || typeof backend.get !== 'function' || typeof backend.put !== 'function') throw new Error('createCreds needs a backend { get, put }');
  if (typeof can !== 'function') throw new Error('createCreds needs a policy can(actor, action, team)');
  const byKey = new Map();
  for (const t of teams) {
    if (!t?.key || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(t.key)) throw new Error(`bad team key ${t?.key}`);
    if (byKey.has(t.key)) throw new Error(`duplicate team ${t.key}`);
    const ids = new Set();
    for (const d of t.destinations || []) {
      if (!d?.id || ids.has(d.id)) throw new Error(`team ${t.key}: each destination needs a unique id`);
      if (typeof pushers[d.kind] !== 'function') throw new Error(`team ${t.key}: no pusher for destination kind ${d.kind}`);
      ids.add(d.id);
    }
    byKey.set(t.key, t);
  }

  const pathOf = (team) => `${prefix}${team.key}.json`;
  const keys = () => [val(encryptionKey), ...([].concat(val(previousKeys) || []))];
  const sealField = (team, field, v) => seal(v, val(encryptionKey), `pwa-kit/creds:${pathOf(team)}:${field}`);
  const openField = (team, rec, field) => unseal(rec[field], keys(), `pwa-kit/creds:${pathOf(team)}:${field}`);
  const allowed = async (actor, action, team) => {
    if (!actor) return false;
    try { return (await can(actor, action, team)) === true; } catch { return false; }
  };
  const leased = (rec, t) => !!(rec?.lease && rec.lease.until > t);
  const teamName = (team) => team.name || team.key;

  function addEvent(rec, type, actor, detail) {
    const e = { at: iso(now()), type, actor: String(actor).slice(0, 80) };
    if (detail) e.detail = redact(detail);
    rec.events = [...(Array.isArray(rec.events) ? rec.events : []), e].slice(-maxEvents);
  }

  // Write with compare-and-set. A transient error is retried with a short backoff (inside the
  // deadline). On a conflict, re-read: carry on only while the lease is still ours (`leaseId`),
  // so a write never lands on a record someone else now owns. Each save stamps a fresh `saveId`,
  // so when every attempt threw but one of them actually landed (the answer was lost), the
  // re-read recognises it and the save counts as done rather than failed.
  async function save(team, rec, etag, { leaseId, create = false, deadline = Infinity } = {}) {
    let tag = etag;
    let lastErr = null;
    rec.saveId = crypto.randomBytes(9).toString('base64url');
    for (let i = 0; i < saveAttempts; i++) {
      try {
        const opts = create && tag == null ? { ifNoneMatch: '*' } : { ifMatch: tag };
        rec.updatedAt = iso(now());
        return (await backend.put(pathOf(team), rec, opts)).etag;
      } catch (e) {
        lastErr = e;
        if (e?.code === 'conflict') {
          const fresh = await backend.get(pathOf(team)).catch(() => null);
          if (fresh?.value?.saveId === rec.saveId) return fresh.etag; // an earlier attempt landed
          if (!leaseId || !fresh || fresh.value?.lease?.id !== leaseId) throw e;
          tag = fresh.etag;
          continue;
        }
        const wait = 250 * 2 ** i;
        if (i < saveAttempts - 1 && now() + wait < deadline - 1000) await sleep(wait);
      }
    }
    const fresh = await backend.get(pathOf(team)).catch(() => null);
    if (fresh?.value?.saveId === rec.saveId) return fresh.etag;
    throw lastErr || new Error('save failed');
  }

  const destLabel = (d) => (d.kind === 'github-org-secret' ? `${d.org} (organization) ${d.name}`
    : d.kind === 'github-repo-secret' ? `${d.owner}/${d.repo} ${d.name}` : d.label || d.id);

  /** The public view of one team: nothing secret, nothing a client could replay. */
  function view(team, rec) {
    const pushed = rec?.pushed || {};
    return {
      key: team.key,
      name: teamName(team),
      state: rec?.state || 'not_connected',
      connected: rec?.state === 'connected',
      doTeam: rec?.team?.uuid ? { uuid: rec.team.uuid, name: rec.team.doName || '' } : null,
      scope: rec?.scope || null,
      grantedBy: rec?.grantedBy || null,
      accessIssuedAt: rec?.accessIssuedAt ? iso(rec.accessIssuedAt) : null,
      accessExpiresAt: rec?.accessExpiresAt ? iso(rec.accessExpiresAt) : null,
      lastRefresh: rec?.lastRefresh || null,
      lastPush: rec?.lastPush || null,
      consecutiveFailures: rec?.consecutiveFailures || 0,
      busy: leased(rec, now()),
      destinations: (team.destinations || []).map((d) => ({
        id: d.id, kind: d.kind, label: destLabel(d),
        lastAt: pushed[d.id]?.at || null, ok: pushed[d.id] ? !!pushed[d.id].ok : null,
        current: !!(rec?.accessId && pushed[d.id]?.ok && pushed[d.id].token === rec.accessId),
        ...(pushed[d.id]?.error ? { error: pushed[d.id].error } : {}),
      })),
      events: (rec?.events || []).slice().reverse(),
      updatedAt: rec?.updatedAt || null,
    };
  }

  // Alerts go to the app's chosen recipients for the team, deduped per type for alertRepeatMs.
  // Updates rec.alert and returns the alert to send once the record is saved (or null).
  function planAlert(team, rec, type, title, body) {
    if (!alerts) return null;
    const t = now();
    const last = rec.alert;
    if (last && last.type === type && t - Date.parse(last.at) < alertRepeatMs) return null;
    rec.alert = { type, at: iso(t) };
    return { team: team.key, type, id: `creds:${team.key}:${type}`, title: redact(title, 120), body: redact(body, 400) };
  }
  async function sendAlert(team, alert) {
    if (!alert) return;
    try {
      const recipients = await alerts.recipients(team);
      if (Array.isArray(recipients) && recipients.length) await alerts.send({ ...alert, recipients });
    } catch { /* an alert failure never fails the rotation */ }
  }
  const reconnectAlert = (team, body) => ({ type: 'needs_reconnect', title: `Reconnect ${teamName(team)} to DigitalOcean`, body });

  async function verifyToken(accessToken, rec) {
    if (verify) {
      try { const r = await verify(accessToken, rec); return r?.ok ? { ok: true } : { ok: false, error: redact(r?.error || 'verification failed') }; }
      catch (e) { return { ok: false, error: redact(e?.message || 'verification failed') }; }
    }
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), requestTimeoutMs);
    try {
      const r = await fetchImpl(DEFAULT_VERIFY_URL, { headers: { authorization: `Bearer ${accessToken}`, accept: 'application/json' }, signal: ac.signal });
      return r.ok ? { ok: true } : { ok: false, error: `the new token was refused by the DigitalOcean API (${r.status})` };
    } catch (e) { return { ok: false, error: e?.name === 'AbortError' ? 'the DigitalOcean API timed out' : 'the DigitalOcean API was unreachable' }; }
    finally { clearTimeout(t); }
  }

  // Team match first (the grant's team, recorded at issue, against the record's), then the API.
  async function checkAccess(accessToken, rec) {
    const want = rec.team?.uuid;
    const got = rec.accessTeamUuid;
    if (want && got && want !== got) return { ok: false, error: 'the token belongs to a different DigitalOcean team' };
    return verifyToken(accessToken, rec);
  }

  // Write the token to each destination, oldest-first, but only while there's time to finish
  // one (`minPushWindowMs`); the rest stay pending and the next run writes them.
  async function pushAll(rec, accessToken, which, deadline) {
    const results = [];
    let deferred = 0;
    for (const d of which) {
      if (deadline - now() < minPushWindowMs) { deferred++; continue; }
      try {
        await pushers[d.kind](d, accessToken);
        results.push({ id: d.id, ok: true });
      } catch (e) {
        results.push({ id: d.id, ok: false, status: e?.status || 0, error: redact(e?.message || 'push failed') });
      }
    }
    const at = iso(now());
    rec.pushed = { ...(rec.pushed || {}) };
    for (const r of results) {
      rec.pushed[r.id] = r.ok ? { at, ok: true, token: rec.accessId } : { at, ok: false, token: rec.pushed[r.id]?.token ?? null, error: r.error };
    }
    if (results.length) rec.lastPush = { at, ok: results.every((r) => r.ok), results };
    return { results, deferred };
  }

  // The rotation itself, without the policy check (connectCallback reuses it for the first push).
  //
  // `deadline` (epoch ms) is when the runtime will kill this invocation. A refresh is never
  // STARTED with less than `minRefreshWindowMs` left: it spends the old refresh token, and the
  // new one must be saved before the process dies. Every network call it then makes has its own
  // timeout, so refresh (≤ 10 s) + save fit inside that window. Secret writes also stop when time
  // runs short; they are idempotent and resume on the next run.
  async function rotateTeam(actor, team, { force = false, deadline = Infinity } = {}) {
    const cur = await backend.get(pathOf(team));
    if (!cur) return refusal('not_connected', 'not connected', { team: team.key, state: 'not_connected' });
    if (cur.value.state === 'needs_reconnect') {
      // The refresh token is known dead: remind (deduped), don't spend anything.
      const alert = planAlert(team, cur.value, 'needs_reconnect', reconnectAlert(team).title, 'The DigitalOcean grant stopped working. An admin must reconnect it in Settings.');
      if (alert) { try { await save(team, cur.value, cur.etag, { deadline }); } catch { /* reminder bookkeeping only */ } await sendAlert(team, alert); }
      return refusal('needs_reconnect', 'needs reconnect', { team: team.key, state: 'needs_reconnect' });
    }
    if (cur.value.state !== 'connected') return refusal('not_connected', 'not connected', { team: team.key, state: cur.value.state });
    const t0 = now();
    if (leased(cur.value, t0)) return refusal('busy', 'a rotation is already running', { team: team.key, state: cur.value.state });
    const due = force || !cur.value.access || !cur.value.accessExpiresAt || cur.value.accessExpiresAt - t0 <= refreshWithinMs;
    if (due && deadline - t0 < minRefreshWindowMs) {
      return refusal('no_time', 'not enough time left in this invocation to refresh safely; run it again', { team: team.key, state: cur.value.state, deferred: true });
    }

    const leaseId = crypto.randomBytes(9).toString('base64url');
    const rec = { ...cur.value, lease: { id: leaseId, until: t0 + leaseMs } };
    let etag;
    try { etag = await save(team, rec, cur.etag, { deadline }); }
    catch (e) { return e?.code === 'conflict' ? refusal('busy', 'a rotation is already running', { team: team.key }) : refusal('store', 'could not lease the record', { team: team.key }); }

    let refreshed = false;
    let persisted = true;
    let failure = null; // { type, title, body } for the alert, or null
    let pushed = [];
    let deferred = 0;
    let accessToken = null;
    try {
      if (due) {
        let refreshToken = null;
        try { refreshToken = openField(team, rec, 'refresh'); } catch { refreshToken = null; }
        const r = refreshToken ? await oauth.refresh(refreshToken) : { ok: false, definitive: true, error: 'no readable refresh token' };
        if (!r.ok) {
          rec.lastRefresh = { at: iso(now()), ok: false, error: redact(r.error) };
          rec.consecutiveFailures = (rec.consecutiveFailures || 0) + 1;
          if (r.definitive) {
            rec.state = 'needs_reconnect';
            addEvent(rec, 'needs_reconnect', actor, `refresh refused: ${r.error}`);
            failure = reconnectAlert(team, `DigitalOcean refused the refresh (${redact(r.error)}). An admin must reconnect it in Settings.`);
          } else {
            addEvent(rec, 'failed', actor, `refresh failed: ${r.error}`);
            failure = { type: 'rotation_failed', title: `${teamName(team)}: token refresh failed`, body: `${redact(r.error)}. It will be retried on the next run.` };
          }
        } else {
          // PERSIST FIRST. The old refresh token is spent and the old access token is dead.
          const g = r.grant;
          refreshed = true;
          accessToken = g.accessToken;
          rec.refresh = sealField(team, 'refresh', g.refreshToken);
          rec.access = sealField(team, 'access', g.accessToken);
          rec.accessId = newId();
          rec.accessIssuedAt = now();
          rec.accessExpiresAt = g.expiresAt;
          rec.accessTeamUuid = g.info?.team_uuid || '';
          rec.accessVerified = false;
          if (g.scope) rec.scope = g.scope;
          rec.lastRefresh = { at: iso(now()), ok: true };
          addEvent(rec, 'rotated', actor, `expires ${iso(g.expiresAt)}`);
          try { etag = await save(team, rec, etag, { leaseId, deadline }); }
          catch {
            // The new refresh token could not be stored: the chain ends after this access
            // token. Still verify and push it (the deployed one is already dead), and say so.
            persisted = false;
            rec.state = 'needs_reconnect';
            addEvent(rec, 'needs_reconnect', actor, 'the new refresh token could not be saved');
            failure = reconnectAlert(team, 'A refreshed token could not be saved, so the next rotation will fail. Reconnect in Settings.');
          }
        }
      } else {
        try { accessToken = openField(team, rec, 'access'); }
        catch (e) { failure = { type: 'rotation_failed', title: `${teamName(team)}: stored token unreadable`, body: redact(e.message) }; }
      }

      // Never push a token that hasn't passed verification, fresh or stored. A stored token that
      // failed (or was never checked, e.g. right after connect) is checked again first.
      if (accessToken && !rec.accessVerified) {
        const v = await checkAccess(accessToken, rec);
        rec.accessVerified = v.ok;
        if (!v.ok) {
          rec.verifyFailedAt = iso(now());
          rec.consecutiveFailures = (rec.consecutiveFailures || 0) + 1;
          addEvent(rec, 'failed', actor, `verify: ${v.error}`);
          failure = failure || { type: 'rotation_failed', title: `${teamName(team)}: token failed verification`, body: v.error };
          accessToken = null;
        } else delete rec.verifyFailedAt;
      }

      if (accessToken) {
        const which = (team.destinations || []).filter((d) => refreshed || !(rec.pushed?.[d.id]?.ok && rec.pushed[d.id].token === rec.accessId));
        if (which.length) {
          ({ results: pushed, deferred } = await pushAll(rec, accessToken, which, deadline));
          const bad = pushed.filter((p) => !p.ok);
          if (bad.length) {
            rec.consecutiveFailures = (rec.consecutiveFailures || 0) + 1;
            addEvent(rec, 'failed', actor, `push failed: ${bad.map((b) => `${b.id} (${b.error})`).join('; ')}`);
            failure = failure || { type: 'rotation_failed', title: `${teamName(team)}: secret push failed`, body: bad.map((b) => `${b.id}: ${b.error}`).join('; ') };
          }
          if (pushed.some((p) => p.ok)) addEvent(rec, 'pushed', actor, pushed.filter((p) => p.ok).map((p) => p.id).join(', '));
        }
        if (!failure) rec.consecutiveFailures = 0;
      }
    } finally {
      const alert = failure ? planAlert(team, rec, failure.type, failure.title, failure.body) : null;
      if (!failure) rec.alert = null;
      rec.lease = null;
      if (persisted) {
        try { await save(team, rec, etag, { leaseId, deadline }); } catch { /* the lease expires on its own */ }
      } else {
        // Best effort: record the outcome over whatever is there now, without the tokens (they
        // could not be written a moment ago either).
        try {
          const f = await backend.get(pathOf(team));
          if (f) {
            await backend.put(pathOf(team), {
              ...f.value, state: rec.state, events: rec.events, lastRefresh: rec.lastRefresh, lastPush: rec.lastPush,
              pushed: rec.pushed, alert: rec.alert, lease: null, updatedAt: iso(now()),
            }, { ifMatch: f.etag });
          }
        } catch { /* nothing more to do */ }
      }
      await sendAlert(team, alert);
    }

    return {
      ok: !failure,
      team: team.key,
      state: rec.state,
      refreshed,
      persisted,
      accessExpiresAt: rec.accessExpiresAt ? iso(rec.accessExpiresAt) : null,
      pushed: pushed.map(({ id, ok, error }) => ({ id, ok, ...(error ? { error } : {}) })),
      ...(deferred ? { deferred } : {}),
      ...(failure ? { error: failure.title } : {}),
    };
  }

  // --- entry points --------------------------------------------------------------------------

  async function connectStart(actor, teamKey) {
    const team = byKey.get(teamKey);
    if (!team) return refusal('not_found', 'unknown team');
    const cur = await backend.get(pathOf(team));
    const action = cur && ['connected', 'needs_reconnect'].includes(cur.value.state) ? 'creds.reconnect' : 'creds.connect';
    if (!(await allowed(actor, action, team))) return refusal('forbidden', 'not allowed');
    const s = oauth.start({ actor, team: team.key, teamHint: team.teamUuid || cur?.value?.team?.uuid || '' });
    return s.error ? refusal('not_configured', s.error) : { ok: true, url: s.url };
  }

  // The previous grant's tokens, when a reconnect replaces it (null when unreadable or absent).
  function previousGrant(team, rec) {
    if (!rec?.access && !rec?.refresh) return null;
    let accessToken = null;
    let refreshToken = null;
    try { accessToken = rec.access ? openField(team, rec, 'access') : null; } catch { accessToken = null; }
    try { refreshToken = rec.refresh ? openField(team, rec, 'refresh') : null; } catch { refreshToken = null; }
    return accessToken || refreshToken ? { accessToken, refreshToken } : null;
  }

  async function connectCallback(actor, { code, state, error } = {}, { deadline = Infinity } = {}) {
    if (error) return refusal('denied', 'DigitalOcean consent was not given');
    const s = oauth.checkState(state, { actor });
    if (!s.ok) return refusal('bad_state', s.error);
    const team = byKey.get(s.team);
    if (!team) return refusal('not_found', 'unknown team');
    const cur = await backend.get(pathOf(team));
    const reconnect = !!cur && ['connected', 'needs_reconnect'].includes(cur.value.state);
    if (!(await allowed(actor, reconnect ? 'creds.reconnect' : 'creds.connect', team))) return refusal('forbidden', 'not allowed');
    if (leased(cur?.value, now())) return refusal('busy', 'a rotation is running; try again in a minute');

    const ex = await oauth.exchange({ actor, code, state });
    if (!ex.ok) return refusal('exchange', `DigitalOcean did not issue a token (${redact(ex.error)})`, { team: team.key });
    const g = ex.grant;
    const info = g.info || {};
    const norm = (x) => String(x || '').trim().toLowerCase();
    // Which DO team this record belongs to: the configured teamUuid when set; otherwise the uuid
    // recorded at the first connect, which stays binding across a disconnect (to move a record
    // to another DO team, pin teamUuid in config or delete the record); otherwise, before the
    // first connect, the configured teamName.
    const boundUuid = team.teamUuid || cur?.value?.team?.uuid || '';
    let wrongTeam = '';
    if (boundUuid && info.team_uuid !== boundUuid) wrongTeam = team.teamUuid ? 'a different DigitalOcean team than the one configured' : 'a different DigitalOcean team than the one this record was first connected to';
    else if (!boundUuid && team.teamName && norm(info.team_name) !== norm(team.teamName)) wrongTeam = `the DigitalOcean team "${redact(info.team_name, 80)}", not "${team.teamName}"`;
    if (wrongTeam) {
      await oauth.revokeGrant({ accessToken: g.accessToken, refreshToken: g.refreshToken });
      return refusal('wrong_team', `That consent was for ${wrongTeam}. Pick the right team on the DigitalOcean page.`, { team: team.key });
    }

    const previous = previousGrant(team, cur?.value);
    const rec = {
      ...(cur?.value || {}),
      v: 1,
      team: { key: team.key, name: teamName(team), uuid: info.team_uuid || boundUuid, doName: info.team_name || '' },
      state: 'connected',
      scope: g.scope || null,
      grantedBy: { actor: String(actor), doUser: { uuid: info.uuid || '', email: info.email || '', name: info.name || '' }, at: iso(now()) },
      refresh: sealField(team, 'refresh', g.refreshToken),
      access: sealField(team, 'access', g.accessToken),
      accessId: newId(),
      accessIssuedAt: now(),
      accessExpiresAt: g.expiresAt,
      accessTeamUuid: info.team_uuid || '',
      accessVerified: false,
      lastRefresh: { at: iso(now()), ok: true },
      pushed: {},
      consecutiveFailures: 0,
      alert: null,
      lease: null,
    };
    delete rec.verifyFailedAt;
    addEvent(rec, reconnect ? 'reconnected' : 'connected', actor, `by DigitalOcean user ${info.email || info.uuid || 'unknown'}`);
    // Saved BEFORE anything is pushed: if the invocation dies after this, the next rotation
    // pushes the stored (verified-on-use) token.
    try { await save(team, rec, cur?.etag ?? null, { create: !cur, deadline }); }
    catch (e) {
      // The grant can't be kept: give it back rather than leave a live token nobody holds.
      await oauth.revokeGrant({ accessToken: g.accessToken, refreshToken: g.refreshToken });
      return refusal(e?.code === 'conflict' ? 'busy' : 'store', e?.code === 'conflict' ? 'the record changed; try again' : 'could not save the grant', { team: team.key });
    }
    // The replaced chain is retired at once (its refresh token); its access token only once every
    // destination holds the new one, since CI may still be using it until then.
    if (previous?.refreshToken) await oauth.revoke(previous.refreshToken, { bearer: previous.accessToken || previous.refreshToken });
    const rotation = await rotateTeam(actor, team, { force: false, deadline });
    if (previous?.accessToken) {
      const after = await backend.get(pathOf(team)).catch(() => null);
      const all = (team.destinations || []).every((d) => after?.value?.pushed?.[d.id]?.ok && after.value.pushed[d.id].token === after.value.accessId);
      if (all) await oauth.revoke(previous.accessToken);
    }
    return { ok: true, team: team.key, reconnected: reconnect, rotation };
  }

  async function rotate(actor, teamKey, { force = false, deadline = Infinity } = {}) {
    const team = byKey.get(teamKey);
    if (!team) return refusal('not_found', 'unknown team');
    if (!(await allowed(actor, 'creds.rotate', team))) return refusal('forbidden', 'not allowed', { team: team.key });
    return rotateTeam(actor, team, { force, deadline });
  }

  // Every permitted team in turn, within one deadline. Prefer one team per invocation (rotate);
  // a team that no longer fits comes back as reason 'no_time' / deferred, never half-done.
  async function rotateAll(actor, { force = false, deadline = Infinity } = {}) {
    const results = [];
    for (const team of byKey.values()) {
      if (!(await allowed(actor, 'creds.rotate', team))) continue;
      try { results.push(await rotateTeam(actor, team, { force, deadline })); }
      catch (e) { results.push(refusal('error', redact(e?.message || 'rotation failed'), { team: team.key })); }
    }
    const live = results.filter((r) => r.reason !== 'not_connected');
    return { ok: live.every((r) => r.ok), results };
  }

  async function disconnect(actor, teamKey) {
    const team = byKey.get(teamKey);
    if (!team) return refusal('not_found', 'unknown team');
    if (!(await allowed(actor, 'creds.disconnect', team))) return refusal('forbidden', 'not allowed', { team: team.key });
    const cur = await backend.get(pathOf(team));
    if (!cur || cur.value.state === 'disconnected') return { ok: true, team: team.key, state: 'disconnected' };
    if (leased(cur.value, now())) return refusal('busy', 'a rotation is running; try again in a minute', { team: team.key });
    const previous = previousGrant(team, cur.value);
    // Keeps team (and its uuid, which stays binding) and the event history; drops the tokens.
    const rec = { ...cur.value, state: 'disconnected', grantedBy: null, pushed: {}, alert: null, lease: null };
    for (const f of ['refresh', 'access', 'accessId', 'accessIssuedAt', 'accessExpiresAt', 'accessTeamUuid', 'accessVerified', 'verifyFailedAt']) delete rec[f];
    addEvent(rec, 'disconnected', actor);
    await save(team, rec, cur.etag);
    if (previous) await oauth.revokeGrant(previous);
    return { ok: true, team: team.key, state: 'disconnected' };
  }

  async function status(actor, teamKey) {
    const list = teamKey ? [byKey.get(teamKey)].filter(Boolean) : [...byKey.values()];
    if (teamKey && !list.length) return refusal('not_found', 'unknown team');
    const out = [];
    for (const team of list) {
      if (!(await allowed(actor, 'creds.view', team))) continue;
      const cur = await backend.get(pathOf(team));
      const v = view(team, cur?.value);
      v.can = {};
      for (const a of ['connect', 'reconnect', 'disconnect', 'rotate']) v.can[a] = await allowed(actor, `creds.${a}`, team);
      out.push(v);
    }
    if (teamKey && !out.length) return refusal('forbidden', 'not allowed');
    return { ok: true, teams: out };
  }

  return { connectStart, connectCallback, rotate, rotateAll, disconnect, status, teams: () => [...byKey.keys()] };
}

export { createDoOAuth, grantFrom, DO_AUTHORIZE_URL, DO_TOKEN_URL, DO_REVOKE_URL } from './do-oauth.mjs';
export { createGithubSecretWriter, githubPushers, githubAppJwt, pemFromEnv, GithubError } from './github-secrets.mjs';
export { sealedBox, openSealedBox, githubEncryptSecret, boxKeyPair, boxPublicKey, blake2b } from './sealedbox.mjs';
