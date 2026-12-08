import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealedBox, openSealedBox, githubEncryptSecret, boxKeyPair, boxPublicKey, blake2b } from '../src/sealedbox.mjs';

const hex = (b) => Buffer.from(b).toString('hex');

test('blake2b wrapper: output length and bounds (the sealed-box nonce is 24 bytes)', () => {
  assert.equal(blake2b(Buffer.from('abc'), 24).length, 24);
  assert.equal(blake2b(Buffer.from('abc')).length, 64);
  assert.throws(() => blake2b(Buffer.from('x'), 65));
});

// Produced by libsodium (libsodium-wrappers 0.7.15): crypto_box_seal / crypto_box_seed_keypair,
// recipient seed = 32 × 0x01, ephemeral seed = 32 × 0x02, message "example-secret-value".
const V = {
  pk: 'GxtY3VDqFLYNoXt5DNAnVNlwybq4ZOuzwPMBb+UdP1c=',
  sk: 'XOhu+3X6TixBD0bhben2rK4aFwNShlG2m8F2wIi+8+4=',
  ephPk: 'YDRufJEaX2uhVBKRdMr+dbKUrDu9VUljL0jOxiZvhBA=',
  ephSk: 'qjxia8nDjIwgGHjrsdWwtQrEDomGx4eT2x1O82n8oc4=',
  sodiumSealed: 'PKpTTA7ZeJAfqclfUGg30dLvDVxLXsml7s8FUwmsZzKVweApKLESOCjcte9QDAw2gPXLL2sZaAHJCDXI0DZCF7ZH4vo=',
  // libsodium opens this one (checked when the vector was made).
  fixedSealed: 'YDRufJEaX2uhVBKRdMr+dbKUrDu9VUljL0jOxiZvhBCYYZbU5GBx026pMYEUSMEFkX5u/EOqm8poFxTiI288I0zqhNo=',
  msg: 'example-secret-value',
};

test('opens a sealed box made by libsodium', () => {
  assert.equal(String(openSealedBox(V.sodiumSealed, V.pk, V.sk)), V.msg);
});

test('seals byte-for-byte like libsodium for a fixed ephemeral key', () => {
  const sealed = sealedBox(V.msg, V.pk, { ephemeral: { publicKey: V.ephPk, secretKey: V.ephSk } });
  assert.equal(sealed.toString('base64'), V.fixedSealed);
});

test('round trip with fresh keys; tampering and the wrong key fail closed', () => {
  const kp = boxKeyPair();
  assert.deepEqual(boxPublicKey(kp.secretKey), kp.publicKey);
  assert.equal(boxPublicKey(Buffer.from(V.sk, 'base64')).toString('base64'), V.pk);
  for (const m of ['', 'x', 'a'.repeat(300)]) {
    const s = sealedBox(m, kp.publicKey);
    assert.equal(s.length, 48 + m.length);
    assert.equal(String(openSealedBox(s, kp.publicKey, kp.secretKey)), m);
  }
  const s = sealedBox('secret', kp.publicKey);
  for (const i of [0, 33, 47, s.length - 1]) {
    const t = Buffer.from(s); t[i] ^= 1;
    assert.equal(openSealedBox(t, kp.publicKey, kp.secretKey), null, `flip at ${i}`);
  }
  const other = boxKeyPair();
  assert.equal(openSealedBox(s, other.publicKey, other.secretKey), null);
  assert.equal(openSealedBox(Buffer.alloc(10), kp.publicKey, kp.secretKey), null);
});

test('githubEncryptSecret takes the API\'s base64 key and returns base64', () => {
  const kp = boxKeyPair();
  const enc = githubEncryptSecret('value-1', kp.publicKey.toString('base64'));
  assert.match(enc, /^[A-Za-z0-9+/]+=*$/);
  assert.equal(String(openSealedBox(enc, kp.publicKey, kp.secretKey)), 'value-1');
  assert.throws(() => githubEncryptSecret('v', 'c2hvcnQ='), /32 bytes/);
});
