// DigitalOcean OAuth (authorization-code flow) for a confidential client, with no server-side
// state between the two legs.
//
//   start({ actor, team, teamHint? })    → { url } the DO consent page
//   exchange({ actor, code, state })     → { ok, team, grant } or { ok: false, error }
//   refresh(refreshToken)                → { ok, grant } or { ok: false, error, definitive }
//   revoke(token, { bearer })            → { ok }
//   revokeGrant({ accessToken, refreshToken }) → revoke both (best effort)
//
// `state` is an HMAC-signed claim set { kind, actor, team, nonce, expiry }: the callback only
// accepts it from the same actor (the app's session subject) that started the connect, for the
// team it was started for, within `stateTtlMs`. The PKCE verifier is derived from the state
// nonce with a key only the server holds, so nothing needs storing between the legs.
//
// A grant is { accessToken, refreshToken, expiresAt, scope, info } where `info` is DO's
// { name, email, uuid, team_uuid, team_name } for the user who consented. DO access tokens for
// confidential clients last 30 days; each refresh token works exactly ONCE and refreshing
// invalidates the access token it came with, so the caller must persist the new pair before
// doing anything else (creds.mjs does).
//
// Token values never appear in an error, a log line or a thrown message from this module.

import crypto from 'node:crypto';
import { signClaims, verifySigned } from './session.mjs';

export const DO_AUTHORIZE_URL = 'https://cloud.digitalocean.com/v1/oauth/authorize';
export const DO_TOKEN_URL = 'https://cloud.digitalocean.com/v1/oauth/token';
export const DO_REVOKE_URL = 'https://cloud.digitalocean.com/v1/oauth/revoke';
const STATE_KIND = 'do-oauth';

const val = (v) => (typeof v === 'function' ? v() : v) || '';
const subkey = (secret, label) => crypto.createHmac('sha256', val(secret)).update(`pwa-kit/creds/${label}`).digest();

/** A grant from a DO token response → { accessToken, refreshToken, expiresAt, scope, info }. */
export function grantFrom(body, now) {
  if (!body || typeof body.access_token !== 'string' || typeof body.refresh_token !== 'string') return null;
  const ttl = Number(body.expires_in);
  const info = body.info && typeof body.info === 'object' ? body.info : {};
  return {
    accessToken: body.access_token,
    refreshToken: body.refresh_token,
    expiresAt: now + (Number.isFinite(ttl) && ttl > 0 ? ttl : 30 * 86400) * 1000,
    scope: typeof body.scope === 'string' ? body.scope : '',
    info: {
      name: String(info.name || ''), email: String(info.email || ''), uuid: String(info.uuid || ''),
      team_uuid: String(info.team_uuid || ''), team_name: String(info.team_name || ''),
    },
  };
}

export function createDoOAuth({
  clientId,                    // string or () => string
  clientSecret,                // string or () => string
  redirectUri,                 // string or () => string: must match the app's registered callback
  secret,                      // string or () => string: signs the state, derives the PKCE verifier
  scope = 'app:read',          // space-separated DO scopes; '' lets the user pick on the consent page
  fetch: fetchImpl = (...a) => globalThis.fetch(...a),
  stateTtlMs = 10 * 60 * 1000,
  timeoutMs = 10000,
  now = () => Date.now(),
  urls = {},
} = {}) {
  const U = { authorize: DO_AUTHORIZE_URL, token: DO_TOKEN_URL, revoke: DO_REVOKE_URL, ...urls };
  const configured = () => !!(val(clientId) && val(clientSecret) && val(redirectUri) && val(secret));
  const stateSecret = () => subkey(secret, 'state');
  const verifierFor = (nonce) => crypto.createHmac('sha256', subkey(secret, 'pkce')).update(nonce).digest('base64url');
  const challengeFor = (verifier) => crypto.createHash('sha256').update(verifier).digest('base64url');

  /** The DO consent URL for `actor` connecting `team` (the app's key for a DO team). */
  function start({ actor, team, teamHint } = {}) {
    if (!configured()) return { error: 'DigitalOcean OAuth is not configured.' };
    if (!actor || !team) throw new Error('start needs an actor and a team');
    const nonce = crypto.randomBytes(16).toString('base64url');
    const state = signClaims({ k: STATE_KIND, a: String(actor), t: String(team), n: nonce, e: now() + stateTtlMs }, stateSecret());
    const q = new URLSearchParams({
      client_id: val(clientId), redirect_uri: val(redirectUri), response_type: 'code', state,
      code_challenge: challengeFor(verifierFor(nonce)), code_challenge_method: 'S256',
    });
    if (scope) q.set('scope', scope);
    if (teamHint) q.set('i', String(teamHint).replace(/[^0-9a-f-]/gi, '').slice(0, 6));
    return { url: `${U.authorize}?${q}` };
  }

  /** Check a callback's state → { ok, team, nonce } or { ok: false, error }. */
  function checkState(state, { actor } = {}) {
    const c = verifySigned(state, stateSecret());
    if (!c || c.k !== STATE_KIND || typeof c.n !== 'string' || typeof c.t !== 'string') return { ok: false, error: 'invalid state' };
    if (!(c.e > now())) return { ok: false, error: 'state expired' };
    if (!actor || c.a !== String(actor)) return { ok: false, error: 'state was issued to someone else' };
    return { ok: true, team: c.t, nonce: c.n };
  }

  async function tokenCall(params) {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const r = await fetchImpl(U.token, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: new URLSearchParams(params).toString(),
        signal: ac.signal,
      });
      let body = null;
      try { body = await r.json(); } catch { body = null; }
      const grant = r.ok ? grantFrom(body, now()) : null;
      if (grant) return { ok: true, grant };
      // Only DO's short error code is kept (e.g. invalid_grant), never the body.
      const code = body && typeof body.error === 'string' ? body.error.replace(/[^a-z_]/gi, '').slice(0, 40) : '';
      // Only 400 invalid_grant means the grant itself is gone (spent, revoked or expired refresh
      // token, bad code): retrying can't help. Everything else (429, 5xx, invalid_client, a
      // malformed 2xx) may be transient or a config problem, so the chain is kept and retried.
      return { ok: false, status: r.status, error: code || `token endpoint answered ${r.status}`, definitive: r.status === 400 && code === 'invalid_grant' };
    } catch (e) {
      return { ok: false, status: 0, error: e?.name === 'AbortError' ? 'token endpoint timed out' : 'token endpoint unreachable', definitive: false };
    } finally { clearTimeout(t); }
  }

  /** Callback leg: state check, then code → grant. */
  async function exchange({ actor, code, state } = {}) {
    if (!configured()) return { ok: false, error: 'DigitalOcean OAuth is not configured.' };
    const s = checkState(state, { actor });
    if (!s.ok) return s;
    if (!code || typeof code !== 'string') return { ok: false, error: 'missing code' };
    const r = await tokenCall({
      grant_type: 'authorization_code', code, client_id: val(clientId), client_secret: val(clientSecret),
      redirect_uri: val(redirectUri), code_verifier: verifierFor(s.nonce),
    });
    return r.ok ? { ok: true, team: s.team, grant: r.grant } : { ok: false, team: s.team, error: r.error };
  }

  /** Spend a refresh token → a new pair. The old access token stops working. */
  async function refresh(refreshToken) {
    if (!configured()) return { ok: false, error: 'DigitalOcean OAuth is not configured.', definitive: false };
    if (!refreshToken) return { ok: false, error: 'no refresh token', definitive: true };
    return tokenCall({ grant_type: 'refresh_token', refresh_token: refreshToken, client_id: val(clientId), client_secret: val(clientSecret) });
  }

  /**
   * Revoke a token (best effort, never throws). → { ok, status }. DO documents revoking an access
   * token, authenticated by itself; `bearer` lets a refresh token be revoked under its access
   * token (RFC 7009 style; DO doesn't document refresh-token revocation, so this may be a no-op).
   */
  async function revoke(token, { bearer = token } = {}) {
    if (!token || !bearer) return { ok: false, status: 0 };
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const r = await fetchImpl(U.revoke, {
        method: 'POST',
        headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token }).toString(),
        signal: ac.signal,
      });
      return { ok: r.ok, status: r.status };
    } catch { return { ok: false, status: 0 }; } finally { clearTimeout(t); }
  }

  /** Revoke a whole grant: the refresh token first (under the access token), then the access token. */
  async function revokeGrant({ accessToken, refreshToken } = {}) {
    const out = { refresh: { ok: false, status: 0 }, access: { ok: false, status: 0 } };
    if (refreshToken) out.refresh = await revoke(refreshToken, { bearer: accessToken || refreshToken });
    if (accessToken) out.access = await revoke(accessToken);
    return out;
  }

  return { configured, start, checkState, exchange, refresh, revoke, revokeGrant };
}
