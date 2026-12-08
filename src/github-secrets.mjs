// Write GitHub Actions secrets as a GitHub App, on node:crypto only.
//
//   const gh = createGithubSecretWriter({ appId, privateKey, fetch });
//   await gh.putRepoSecret({ owner, repo, name, value });           → { ok, status, created? }
//   await gh.putOrgSecret({ org, name, value, repositories? });     → { ok, status, visibility, repositories }
//
// Auth: an RS256 app JWT (10 minutes, backdated a minute for clock skew) → the installation for
// the owner (discovered, or `installationId`) → an installation token narrowed to the one
// permission the write needs (`secrets` for a repository, `organization_secrets` for an org).
// Tokens are cached per installation and permission until shortly before they expire.
//
// Values are encrypted with a libsodium sealed box to the repository's or organization's public
// key (sealedbox.mjs) before they leave the process.
//
// Org secrets: an existing secret keeps its visibility. When it is `selected`, the current list
// of repositories is read first and sent back unchanged, so a rotation never widens (or drops)
// who can read it; if the list can't be read in full, nothing is written. A secret that doesn't exist yet is created `selected` with the configured
// `repositories` (names in the org), and refused when none are configured.
//
// Nothing here logs. Errors carry a status and a short reason, never a token or a value.

import crypto from 'node:crypto';
import { githubEncryptSecret } from './sealedbox.mjs';

const b64u = (s) => Buffer.from(s).toString('base64url');
const val = (v) => (typeof v === 'function' ? v() : v) || '';
const seg = (s) => encodeURIComponent(String(s));
const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,199}$/;

/** A private key from env: a PEM, with literal "\n" sequences restored to newlines. */
export const pemFromEnv = (s) => String(s || '').replace(/\\n/g, '\n').trim();

/** The app JWT (RS256) GitHub wants for app-level calls. */
export function githubAppJwt({ appId, privateKey, now = Date.now() }) {
  if (!val(appId) || !val(privateKey)) throw new Error('GitHub App id and private key are required');
  const iat = Math.floor(now / 1000) - 60;
  const head = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64u(JSON.stringify({ iat, exp: iat + 600, iss: String(val(appId)) }));
  const key = crypto.createPrivateKey(pemFromEnv(val(privateKey)));
  const sig = crypto.sign('sha256', Buffer.from(`${head}.${body}`), key);
  return `${head}.${body}.${b64u(sig)}`;
}

export class GithubError extends Error {
  constructor(message, status = 0) { super(message); this.status = status; }
}

export function createGithubSecretWriter({
  appId,                         // string or () => string
  privateKey,                    // PEM string or () => string
  installationId,                // optional: string/number or () => …; discovered per owner when unset
  fetch: fetchImpl = (...a) => globalThis.fetch(...a),
  apiBase = 'https://api.github.com',
  userAgent = 'pwa-kit',
  timeoutMs = 10000,             // per GitHub request
  now = () => Date.now(),
} = {}) {
  const configured = () => !!(val(appId) && val(privateKey));
  const tokens = new Map(); // `${installation}:${permission}` → { token, exp }
  const installs = new Map(); // owner path → installation id

  async function call(method, path, { token, body, app = false } = {}) {
    const headers = {
      accept: 'application/vnd.github+json', 'user-agent': userAgent, 'x-github-api-version': '2022-11-28',
      authorization: `Bearer ${app ? githubAppJwt({ appId, privateKey, now: now() }) : token}`,
    };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), timeoutMs);
    try {
      let r;
      try {
        r = await fetchImpl(`${apiBase}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ac.signal });
      } catch (e) { throw new GithubError(`GitHub ${e?.name === 'AbortError' ? 'timed out' : 'unreachable'} (${method} ${path.split('?')[0]})`, 0); }
      let data = null;
      if (r.status !== 204) { try { data = await r.json(); } catch { data = null; } }
      return { status: r.status, ok: r.ok, data };
    } finally { clearTimeout(t); }
  }

  async function installationFor(kind, owner, repo) {
    const fixed = val(installationId);
    if (fixed) return String(fixed);
    const path = kind === 'org' ? `/orgs/${seg(owner)}/installation` : `/repos/${seg(owner)}/${seg(repo)}/installation`;
    if (installs.has(path)) return installs.get(path);
    const r = await call('GET', path, { app: true });
    if (!r.ok || !r.data?.id) throw new GithubError(`the GitHub App is not installed for ${kind === 'org' ? owner : `${owner}/${repo}`}`, r.status);
    installs.set(path, String(r.data.id));
    return String(r.data.id);
  }

  async function tokenFor(kind, owner, repo) {
    const id = await installationFor(kind, owner, repo);
    const permission = kind === 'org' ? 'organization_secrets' : 'secrets';
    const cacheKey = `${id}:${permission}`;
    const hit = tokens.get(cacheKey);
    if (hit && hit.exp - now() > 5 * 60 * 1000) return hit.token;
    const r = await call('POST', `/app/installations/${seg(id)}/access_tokens`, { app: true, body: { permissions: { [permission]: 'write' } } });
    if (!r.ok || typeof r.data?.token !== 'string') throw new GithubError(`could not get an installation token (needs ${permission}: write)`, r.status);
    const exp = Date.parse(r.data.expires_at || '') || now() + 50 * 60 * 1000;
    tokens.set(cacheKey, { token: r.data.token, exp });
    return r.data.token;
  }

  async function publicKey(path, token) {
    const r = await call('GET', `${path}/actions/secrets/public-key`, { token });
    if (!r.ok || !r.data?.key || !r.data?.key_id) throw new GithubError('could not read the secrets public key', r.status);
    return r.data;
  }

  /** Create or replace a repository Actions secret. */
  async function putRepoSecret({ owner, repo, name, value }) {
    if (!NAME.test(String(name || ''))) throw new GithubError('bad secret name');
    const token = await tokenFor('repo', owner, repo);
    const base = `/repos/${seg(owner)}/${seg(repo)}`;
    const pk = await publicKey(base, token);
    const r = await call('PUT', `${base}/actions/secrets/${seg(name)}`, {
      token, body: { encrypted_value: githubEncryptSecret(value, pk.key), key_id: pk.key_id },
    });
    if (r.status !== 201 && r.status !== 204) throw new GithubError(`GitHub refused the repository secret (${r.status})`, r.status);
    return { ok: true, status: r.status, created: r.status === 201 };
  }

  // The full current list, or an error. If GitHub reports more repositories than it lists (an
  // installation may not see all of them), refuse: writing back a shorter list would narrow it.
  async function selectedRepoIds(org, name, token) {
    const ids = [];
    let total = null;
    for (let page = 1; page <= 50; page++) {
      const r = await call('GET', `/orgs/${seg(org)}/actions/secrets/${seg(name)}/repositories?per_page=100&page=${page}`, { token });
      if (!r.ok || !Array.isArray(r.data?.repositories)) throw new GithubError('could not read the secret\'s selected repositories', r.status);
      if (Number.isSafeInteger(r.data.total_count)) total = r.data.total_count;
      for (const repo of r.data.repositories) if (Number.isSafeInteger(repo?.id)) ids.push(repo.id);
      if (r.data.repositories.length < 100 || (total != null && ids.length >= total)) break;
    }
    if (total == null || ids.length !== total) {
      throw new GithubError(`could not list every repository selected for ${name} (${ids.length} of ${total ?? '?'}); install the GitHub App on all of them`, 0);
    }
    return ids;
  }

  async function repoIds(org, names, token) {
    const ids = [];
    for (const n of names) {
      const r = await call('GET', `/repos/${seg(org)}/${seg(n)}`, { token });
      if (!r.ok || !Number.isSafeInteger(r.data?.id)) throw new GithubError(`repository ${org}/${n} is not visible to the GitHub App`, r.status);
      ids.push(r.data.id);
    }
    return ids;
  }

  /**
   * Create or replace an organization Actions secret, preserving its visibility (and, for
   * `selected`, its repositories). `repositories` (names) is used only to create a new one.
   */
  async function putOrgSecret({ org, name, value, repositories = [] }) {
    if (!NAME.test(String(name || ''))) throw new GithubError('bad secret name');
    const token = await tokenFor('org', org);
    const base = `/orgs/${seg(org)}`;
    const cur = await call('GET', `${base}/actions/secrets/${seg(name)}`, { token });
    let visibility;
    let ids = null;
    if (cur.ok) {
      visibility = cur.data?.visibility;
      if (!['all', 'private', 'selected'].includes(visibility)) throw new GithubError('unexpected visibility on the existing secret', cur.status);
      if (visibility === 'selected') ids = await selectedRepoIds(org, name, token);
    } else if (cur.status === 404) {
      if (!repositories.length) throw new GithubError(`organization secret ${name} does not exist and no repositories are configured for it`, 404);
      visibility = 'selected';
      ids = await repoIds(org, repositories, token);
    } else {
      throw new GithubError(`could not read the organization secret (${cur.status})`, cur.status);
    }
    // Known race: GitHub has no compare-and-set for secrets, so a repository someone adds to (or
    // removes from) the selection between the read above and the PUT below is overwritten by
    // the list read here. The window is a second or two; if it matters, change the selection
    // only when no rotation is running.
    const pk = await publicKey(base, token);
    const body = { encrypted_value: githubEncryptSecret(value, pk.key), key_id: pk.key_id, visibility };
    if (visibility === 'selected') body.selected_repository_ids = ids;
    const r = await call('PUT', `${base}/actions/secrets/${seg(name)}`, { token, body });
    if (r.status !== 201 && r.status !== 204) throw new GithubError(`GitHub refused the organization secret (${r.status})`, r.status);
    return { ok: true, status: r.status, created: r.status === 201, visibility, repositories: ids ? ids.length : null };
  }

  return { configured, putRepoSecret, putOrgSecret };
}

/**
 * Pushers for creds.mjs destinations, backed by one writer:
 *   { kind: 'github-repo-secret', owner, repo, name }
 *   { kind: 'github-org-secret', org, name, repositories? }
 */
export function githubPushers(writer) {
  return {
    'github-repo-secret': (dest, value) => writer.putRepoSecret({ owner: dest.owner, repo: dest.repo, name: dest.name, value }),
    'github-org-secret': (dest, value) => writer.putOrgSecret({ org: dest.org, name: dest.name, value, repositories: dest.repositories || [] }),
  };
}
