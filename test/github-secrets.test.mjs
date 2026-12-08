import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createGithubSecretWriter, githubAppJwt, githubPushers, pemFromEnv } from '../src/github-secrets.mjs';
import { fakeGithub, rsaKeyPair } from './helpers/fake-github.mjs';

const app = rsaKeyPair();
const writer = (gh, over = {}) => createGithubSecretWriter({ appId: '12345', privateKey: app.pem, fetch: gh.fetch, ...over });

test('the app JWT is RS256, issued by the app, ≤10 minutes, backdated for skew', () => {
  const now = 1_700_000_000_000;
  const jwt = githubAppJwt({ appId: '12345', privateKey: app.pem, now });
  const [h, b, s] = jwt.split('.');
  assert.deepEqual(JSON.parse(Buffer.from(h, 'base64url')), { alg: 'RS256', typ: 'JWT' });
  const c = JSON.parse(Buffer.from(b, 'base64url'));
  assert.equal(c.iss, '12345');
  assert.equal(c.iat, now / 1000 - 60);
  assert.equal(c.exp - c.iat, 600);
  assert.ok(crypto.verify('sha256', Buffer.from(`${h}.${b}`), app.publicKey, Buffer.from(s, 'base64url')));
  // A PEM pasted into env with literal \n sequences still works.
  assert.ok(githubAppJwt({ appId: 1, privateKey: app.pem.replace(/\n/g, '\\n') }));
  assert.equal(pemFromEnv('a\\nb'), 'a\nb');
});

test('repo secret: discovers the installation, narrows the token to secrets:write, encrypts to the repo key', async () => {
  const gh = fakeGithub({ appPublicKey: app.publicKey });
  const r = await writer(gh).putRepoSecret({ owner: 'example-org', repo: 'example-repo', name: 'DO_TOKEN', value: 'value-123' });
  assert.equal(r.ok, true);
  assert.equal(gh.received['/repos/example-org/example-repo/actions/secrets/DO_TOKEN'], 'value-123');
  const tokenCall = gh.calls.find((c) => c.path.endsWith('/access_tokens'));
  assert.deepEqual(tokenCall.body, { permissions: { secrets: 'write' } });
  assert.ok(gh.calls.some((c) => c.path === '/repos/example-org/example-repo/installation'));
  assert.ok(!gh.calls.some((c) => JSON.stringify(c.body || {}).includes('value-123')), 'the value never travels in the clear');
});

test('installation tokens are cached per installation and permission', async () => {
  const gh = fakeGithub({ appPublicKey: app.publicKey });
  const w = writer(gh, { installationId: '777' });
  await w.putRepoSecret({ owner: 'example-org', repo: 'example-repo', name: 'A', value: '1' });
  await w.putRepoSecret({ owner: 'example-org', repo: 'other-repo', name: 'A', value: '2' });
  assert.equal(gh.calls.filter((c) => c.path.endsWith('/access_tokens')).length, 1);
  assert.ok(!gh.calls.some((c) => c.path.endsWith('/installation')), 'a fixed installation id skips discovery');
});

test('org secret with selected visibility: the current repositories are read and sent back unchanged', async () => {
  const many = Array.from({ length: 130 }, (_, i) => 1000 + i); // two pages
  const gh = fakeGithub({ appPublicKey: app.publicKey, orgSecrets: { DO_TOKEN: { visibility: 'selected', repos: many } } });
  const r = await writer(gh).putOrgSecret({ org: 'example-org', name: 'DO_TOKEN', value: 'v2', repositories: ['example-repo'] });
  assert.deepEqual([r.ok, r.visibility, r.repositories, r.created], [true, 'selected', 130, false]);
  const put = gh.calls.find((c) => c.method === 'PUT');
  assert.equal(put.body.visibility, 'selected');
  assert.deepEqual(put.body.selected_repository_ids, many, 'not replaced by the configured list, not dropped');
  assert.deepEqual(gh.state.orgSecrets.DO_TOKEN.repos, many);
  assert.equal(gh.received['/orgs/example-org/actions/secrets/DO_TOKEN'], 'v2');
  assert.deepEqual(gh.calls.find((c) => c.path.endsWith('/access_tokens')).body, { permissions: { organization_secrets: 'write' } });
});

test('org secret: when GitHub lists fewer selected repositories than it counts, nothing is written', async () => {
  const gh = fakeGithub({ appPublicKey: app.publicKey, orgSecrets: { DO_TOKEN: { visibility: 'selected', repos: [101, 102, 103], hidden: [103] } } });
  await assert.rejects(writer(gh).putOrgSecret({ org: 'example-org', name: 'DO_TOKEN', value: 'v' }), /2 of 3.*install the GitHub App/);
  assert.ok(!gh.calls.some((c) => c.method === 'PUT'));
  assert.deepEqual(gh.state.orgSecrets.DO_TOKEN.repos, [101, 102, 103]);
});

test('org secret with private or all visibility keeps it (never widened, never narrowed)', async () => {
  for (const visibility of ['private', 'all']) {
    const gh = fakeGithub({ appPublicKey: app.publicKey, orgSecrets: { DO_TOKEN: { visibility, repos: [] } } });
    const r = await writer(gh).putOrgSecret({ org: 'example-org', name: 'DO_TOKEN', value: 'v' });
    assert.equal(r.visibility, visibility);
    const put = gh.calls.find((c) => c.method === 'PUT');
    assert.equal(put.body.visibility, visibility);
    assert.equal(put.body.selected_repository_ids, undefined);
  }
});

test('a missing org secret is created selected with the configured repositories, or refused without any', async () => {
  const gh = fakeGithub({ appPublicKey: app.publicKey });
  const r = await writer(gh).putOrgSecret({ org: 'example-org', name: 'NEW_ONE', value: 'v', repositories: ['example-repo', 'third-repo'] });
  assert.deepEqual([r.visibility, r.created], ['selected', true]);
  assert.deepEqual(gh.state.orgSecrets.NEW_ONE, { visibility: 'selected', repos: [101, 103] });
  const gh2 = fakeGithub({ appPublicKey: app.publicKey });
  await assert.rejects(writer(gh2).putOrgSecret({ org: 'example-org', name: 'NEW_ONE', value: 'v' }), /no repositories are configured/);
  assert.ok(!gh2.calls.some((c) => c.method === 'PUT'));
});

test('failures are errors with a status and no token or value', async () => {
  const notInstalled = fakeGithub({ appPublicKey: app.publicKey, installed: [] });
  await assert.rejects(writer(notInstalled).putRepoSecret({ owner: 'example-org', repo: 'example-repo', name: 'A', value: 'v' }), (e) => e.status === 404 && /not installed/.test(e.message));
  const refused = fakeGithub({ appPublicKey: app.publicKey, failPut: () => 403 });
  await assert.rejects(writer(refused).putRepoSecret({ owner: 'example-org', repo: 'example-repo', name: 'A', value: 'value-xyz' }), (e) => {
    assert.equal(e.status, 403);
    assert.ok(!/value-xyz|ghs_/.test(e.message));
    return true;
  });
  await assert.rejects(writer(refused).putRepoSecret({ owner: 'o', repo: 'r', name: 'bad-name', value: 'v' }), /bad secret name/);
  const down = createGithubSecretWriter({ appId: '1', privateKey: app.pem, fetch: async () => { throw new Error('ECONNRESET ghs_leak'); } });
  await assert.rejects(down.putRepoSecret({ owner: 'o', repo: 'r', name: 'A', value: 'v' }), (e) => e.status === 0 && !/ghs_leak/.test(e.message));
});

test('githubPushers maps destinations to the writer', async () => {
  const gh = fakeGithub({ appPublicKey: app.publicKey, orgSecrets: { T: { visibility: 'selected', repos: [101] } } });
  const p = githubPushers(writer(gh));
  await p['github-repo-secret']({ owner: 'example-org', repo: 'example-repo', name: 'T' }, 'tok-1');
  await p['github-org-secret']({ org: 'example-org', name: 'T' }, 'tok-2');
  assert.equal(gh.received['/repos/example-org/example-repo/actions/secrets/T'], 'tok-1');
  assert.equal(gh.received['/orgs/example-org/actions/secrets/T'], 'tok-2');
});

test('a GitHub request that hangs times out as a GithubError', async () => {
  const hang = (url, init) => new Promise((_, rej) => init.signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
  const w = createGithubSecretWriter({ appId: '1', privateKey: app.pem, fetch: hang, timeoutMs: 20 });
  await assert.rejects(w.putRepoSecret({ owner: 'o', repo: 'r', name: 'A', value: 'v' }), (e) => e.status === 0 && /timed out/.test(e.message));
});
