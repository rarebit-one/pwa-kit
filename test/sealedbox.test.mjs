import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealedBox, openSealedBox, githubEncryptSecret, boxKeyPair, boxPublicKey, blake2b, poly1305, hsalsa20 } from '../src/sealedbox.mjs';

const hex = (b) => Buffer.from(b).toString('hex');

test('BLAKE2b matches RFC 7693 (abc, 512-bit) and the empty-input digest', () => {
  assert.equal(hex(blake2b(Buffer.from('abc'))),
    'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923');
  assert.equal(hex(blake2b(Buffer.alloc(0))).slice(0, 32), '786a02f742015903c6c6fd852552d272');
  assert.equal(blake2b(Buffer.from('abc'), 24).length, 24);
  assert.throws(() => blake2b(Buffer.from('x'), 65));
});

test('Poly1305 matches RFC 8439 §2.5.2', () => {
  const key = Buffer.from('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b', 'hex');
  assert.equal(hex(poly1305(Buffer.from('Cryptographic Forum Research Group'), key)), 'a8061dc1305136c6c22b8baf0c0127a9');
});

test('HSalsa20 matches the NaCl reference (crypto_core_hsalsa20 test vector)', () => {
  // From NaCl's tests/core1.c: the shared secret of the Alice/Bob example → firstkey.
  const shared = Buffer.from('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742', 'hex');
  assert.equal(hex(hsalsa20(shared, Buffer.alloc(16))), '1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389');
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
