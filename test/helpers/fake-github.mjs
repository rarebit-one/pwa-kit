// A fake GitHub API for the secrets writer: app JWT → installation → token → public key → PUT.
// It checks every JWT signature, decrypts every secret it receives, and records each call.
import crypto from 'node:crypto';
import { boxKeyPair, openSealedBox } from '../../src/sealedbox.mjs';

export function rsaKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { publicKey, pem: privateKey.export({ type: 'pkcs1', format: 'pem' }) };
}

export function fakeGithub({
  appPublicKey,
  appId = '12345',
  org = 'example-org',
  installed = ['example-org'],     // owners the app is installed on (org or repo owner)
  orgSecrets = {},                 // name → { visibility, repos: [ids] }
  repos = { 'example-repo': 101, 'other-repo': 102, 'third-repo': 103 },
  failPut = null,                  // (path) => status | null
} = {}) {
  const repoBox = boxKeyPair();
  const orgBox = boxKeyPair();
  const calls = [];
  const received = {};             // path → decrypted value
  const state = { orgSecrets: JSON.parse(JSON.stringify(orgSecrets)) };
  const tokens = new Set();
  const json = (body, status = 200) => new Response(status === 204 ? null : JSON.stringify(body), { status });

  function checkJwt(auth) {
    const [h, b, s] = String(auth).replace(/^Bearer /, '').split('.');
    const ok = crypto.verify('sha256', Buffer.from(`${h}.${b}`), appPublicKey, Buffer.from(s || '', 'base64url'));
    const claims = JSON.parse(Buffer.from(b || '', 'base64url').toString() || '{}');
    return ok && claims.iss === appId && claims.exp - claims.iat <= 600;
  }

  const fetch = async (url, init = {}) => {
    const u = new URL(url);
    const path = u.pathname;
    const method = init.method || 'GET';
    const auth = init.headers?.authorization || '';
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ method, path: path + u.search, body, auth });

    let m;
    if ((m = /^\/orgs\/([^/]+)\/installation$/.exec(path)) || (m = /^\/repos\/([^/]+)\/[^/]+\/installation$/.exec(path))) {
      if (!checkJwt(auth)) return json({ message: 'bad jwt' }, 401);
      return installed.includes(m[1]) ? json({ id: 777 }) : json({ message: 'Not Found' }, 404);
    }
    if ((m = /^\/app\/installations\/(\d+)\/access_tokens$/.exec(path))) {
      if (!checkJwt(auth)) return json({ message: 'bad jwt' }, 401);
      const token = `ghs_fake${tokens.size}`;
      tokens.add(token);
      return json({ token, expires_at: new Date(Date.now() + 3600e3).toISOString(), permissions: body?.permissions }, 201);
    }
    // Everything else needs an installation token.
    if (!tokens.has(auth.replace(/^Bearer /, ''))) return json({ message: 'Bad credentials' }, 401);

    if (/^\/repos\/[^/]+\/[^/]+\/actions\/secrets\/public-key$/.test(path)) return json({ key_id: 'rk1', key: repoBox.publicKey.toString('base64') });
    if (path === `/orgs/${org}/actions/secrets/public-key`) return json({ key_id: 'ok1', key: orgBox.publicKey.toString('base64') });
    if ((m = /^\/repos\/([^/]+)\/([^/]+)$/.exec(path)) && method === 'GET') {
      return repos[m[2]] ? json({ id: repos[m[2]], name: m[2] }) : json({ message: 'Not Found' }, 404);
    }
    if ((m = /^\/repos\/([^/]+)\/([^/]+)\/actions\/secrets\/([A-Z_0-9]+)$/.exec(path)) && method === 'PUT') {
      const f = failPut?.(path);
      if (f) return json({ message: 'nope' }, f);
      if (body.key_id !== 'rk1') return json({ message: 'bad key id' }, 422);
      received[path] = String(openSealedBox(body.encrypted_value, repoBox.publicKey, repoBox.secretKey));
      return json(null, 204);
    }
    if ((m = new RegExp(`^/orgs/${org}/actions/secrets/([A-Z_0-9]+)/repositories$`).exec(path))) {
      const s = state.orgSecrets[m[1]];
      if (!s) return json({ message: 'Not Found' }, 404);
      const per = Number(u.searchParams.get('per_page') || 30);
      const page = Number(u.searchParams.get('page') || 1);
      // `hidden` repositories count in total_count but are not listed (not visible to the app).
      const all = s.repos.filter((id) => !(s.hidden || []).includes(id)).map((id) => ({ id }));
      return json({ total_count: s.repos.length, repositories: all.slice((page - 1) * per, page * per) });
    }
    if ((m = new RegExp(`^/orgs/${org}/actions/secrets/([A-Z_0-9]+)$`).exec(path))) {
      const name = m[1];
      if (method === 'GET') {
        const s = state.orgSecrets[name];
        return s ? json({ name, visibility: s.visibility }) : json({ message: 'Not Found' }, 404);
      }
      if (method === 'PUT') {
        const f = failPut?.(path);
        if (f) return json({ message: 'nope' }, f);
        if (body.key_id !== 'ok1') return json({ message: 'bad key id' }, 422);
        received[path] = String(openSealedBox(body.encrypted_value, orgBox.publicKey, orgBox.secretKey));
        const existed = !!state.orgSecrets[name];
        state.orgSecrets[name] = { visibility: body.visibility, repos: body.visibility === 'selected' ? body.selected_repository_ids : [] };
        return json(null, existed ? 204 : 201);
      }
    }
    return json({ message: `unhandled ${method} ${path}` }, 404);
  };
  return { fetch, calls, received, state, repoBox, orgBox };
}
