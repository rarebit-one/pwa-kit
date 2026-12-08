// libsodium sealed boxes (crypto_box_seal / crypto_box_seal_open) without a dependency.
//
// GitHub encrypts Actions secrets this way: the API hands out a repository's or organization's
// X25519 public key, and a secret must arrive as base64(crypto_box_seal(value, publicKey)).
//
//   sealed = ephemeralPublicKey(32) || crypto_box(message, nonce, recipientPublicKey, ephemeralSecretKey)
//   nonce  = BLAKE2b-192(ephemeralPublicKey || recipientPublicKey)
//
// node:crypto provides X25519, but not XSalsa20, Poly1305 or BLAKE2b with a 24-byte output,
// so those three are written out here, small and unoptimised (the messages are tokens of a
// few hundred bytes). They follow the NaCl / libsodium definitions and are tested against the
// published RFC vectors and against sealed boxes produced by libsodium itself.

import crypto from 'node:crypto';

const MASK32 = 0xffffffff;
const rotl = (x, n) => (x << n) | (x >>> (32 - n));
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

// --- Salsa20 / HSalsa20 / XSalsa20 ---------------------------------------------------------

const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]; // "expand 32-byte k"

function salsaInput(key, in16) {
  const x = new Uint32Array(16);
  x[0] = SIGMA[0]; x[5] = SIGMA[1]; x[10] = SIGMA[2]; x[15] = SIGMA[3];
  for (let i = 0; i < 4; i++) { x[1 + i] = u32le(key, 4 * i); x[11 + i] = u32le(key, 16 + 4 * i); x[6 + i] = u32le(in16, 4 * i); }
  return x;
}

function salsaRounds(input) {
  const x = input.slice();
  const qr = (a, b, c, d) => {
    x[b] ^= rotl((x[a] + x[d]) | 0, 7);
    x[c] ^= rotl((x[b] + x[a]) | 0, 9);
    x[d] ^= rotl((x[c] + x[b]) | 0, 13);
    x[a] ^= rotl((x[d] + x[c]) | 0, 18);
  };
  for (let i = 0; i < 20; i += 2) {
    qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11); // columns
    qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14); // rows
  }
  return x;
}

/** HSalsa20(key 32, input 16) → 32-byte subkey. */
export function hsalsa20(key, in16) {
  const x = salsaRounds(salsaInput(key, in16));
  const out = Buffer.alloc(32);
  [0, 5, 10, 15, 6, 7, 8, 9].forEach((w, i) => out.writeUInt32LE(x[w] >>> 0, 4 * i));
  return out;
}

/** The Salsa20 keystream for (key 32, nonce 8), `len` bytes from block 0. */
function salsa20Stream(key, nonce8, len) {
  const out = Buffer.alloc(len);
  const in16 = Buffer.alloc(16);
  nonce8.copy(in16, 0);
  for (let block = 0, off = 0; off < len; block++, off += 64) {
    in16.writeUInt32LE(block & MASK32, 8);
    in16.writeUInt32LE(Math.floor(block / 2 ** 32), 12);
    const input = salsaInput(key, in16);
    const x = salsaRounds(input);
    const b = Buffer.alloc(64);
    for (let i = 0; i < 16; i++) b.writeUInt32LE((x[i] + input[i]) >>> 0, 4 * i);
    b.copy(out, off, 0, Math.min(64, len - off));
  }
  return out;
}

// --- Poly1305 (RFC 8439 §2.5), BigInt -------------------------------------------------------

const P1305 = (1n << 130n) - 5n;
const leBig = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };

/** Poly1305 one-time authenticator: (message, key 32) → tag 16. */
export function poly1305(msg, key) {
  const r = leBig(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leBig(key.subarray(16, 32));
  let acc = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const block = msg.subarray(i, i + 16);
    acc = ((acc + leBig(block) + (1n << BigInt(8 * block.length))) * r) % P1305;
  }
  let tag = (acc + s) & ((1n << 128n) - 1n);
  const out = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) { out[i] = Number(tag & 0xffn); tag >>= 8n; }
  return out;
}

// --- BLAKE2b (RFC 7693), BigInt, unkeyed ----------------------------------------------------

const M64 = (1n << 64n) - 1n;
const B2_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const B2_SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const rotr64 = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64;

function b2compress(h, block, t, last) {
  const v = [...h, ...B2_IV];
  v[12] ^= t & M64;
  v[13] ^= t >> 64n;
  if (last) v[14] ^= M64;
  const m = Array.from({ length: 16 }, (_, i) => block.readBigUInt64LE(8 * i));
  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = (v[c] + v[d]) & M64; v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & M64; v[b] = rotr64(v[b] ^ v[c], 63);
  };
  for (let r = 0; r < 12; r++) {
    const s = B2_SIGMA[r % 10];
    g(0, 4, 8, 12, m[s[0]], m[s[1]]); g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

/** BLAKE2b(data) with an output of `outLen` bytes (1-64), unkeyed. */
export function blake2b(data, outLen = 64) {
  if (!(outLen >= 1 && outLen <= 64)) throw new Error('blake2b output length must be 1-64');
  const input = Buffer.from(data);
  const h = B2_IV.slice();
  h[0] ^= 0x01010000n ^ BigInt(outLen);
  const blocks = Math.max(1, Math.ceil(input.length / 128));
  for (let i = 0; i < blocks; i++) {
    const block = Buffer.alloc(128);
    input.copy(block, 0, 128 * i, Math.min(input.length, 128 * (i + 1)));
    const last = i === blocks - 1;
    b2compress(h, block, BigInt(last ? input.length : 128 * (i + 1)), last);
  }
  const out = Buffer.alloc(64);
  h.forEach((w, i) => out.writeBigUInt64LE(w, 8 * i));
  return out.subarray(0, outLen);
}

// --- crypto_box over X25519 ----------------------------------------------------------------

const ZERO16 = Buffer.alloc(16);

const x25519Public = (raw) => crypto.createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(raw).toString('base64url') } });
// A raw 32-byte X25519 secret key as a KeyObject (PKCS#8 DER: a fixed prefix + the key).
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const x25519Private = (rawSecret) => crypto.createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.concat([PKCS8_X25519, rawSecret]) });
const rawPublicOf = (keyObject) => Buffer.from(keyObject.export({ format: 'jwk' }).x, 'base64url');

/** A fresh X25519 key pair as raw 32-byte Buffers: { publicKey, secretKey }. */
export function boxKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return { publicKey: rawPublicOf(publicKey), secretKey: Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url') };
}

/** The X25519 public key (raw 32 bytes) for a raw 32-byte secret key. */
export const boxPublicKey = (secretKey) => rawPublicOf(crypto.createPublicKey(x25519Private(toKey(secretKey, 'secret key'))));

// crypto_box_beforenm: HSalsa20 over the X25519 shared secret.
const boxKey = (privateKey, publicKey) => hsalsa20(crypto.diffieHellman({ privateKey, publicKey }), ZERO16);

function secretboxSeal(msg, nonce24, key) {
  const sub = hsalsa20(key, nonce24.subarray(0, 16));
  const stream = salsa20Stream(sub, nonce24.subarray(16, 24), 32 + msg.length);
  const c = Buffer.alloc(msg.length);
  for (let i = 0; i < msg.length; i++) c[i] = msg[i] ^ stream[32 + i];
  return Buffer.concat([poly1305(c, stream.subarray(0, 32)), c]);
}

function secretboxOpen(boxed, nonce24, key) {
  if (boxed.length < 16) return null;
  const tag = boxed.subarray(0, 16);
  const c = boxed.subarray(16);
  const sub = hsalsa20(key, nonce24.subarray(0, 16));
  const stream = salsa20Stream(sub, nonce24.subarray(16, 24), 32 + c.length);
  if (!crypto.timingSafeEqual(tag, poly1305(c, stream.subarray(0, 32)))) return null;
  const m = Buffer.alloc(c.length);
  for (let i = 0; i < c.length; i++) m[i] = c[i] ^ stream[32 + i];
  return m;
}

const toKey = (k, what) => {
  const b = typeof k === 'string' ? Buffer.from(k, 'base64') : Buffer.from(k || []);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes (raw, or base64)`);
  return b;
};

/**
 * crypto_box_seal: encrypt `message` (string or bytes) to a recipient's X25519 public key
 * (32 raw bytes, or base64 as GitHub returns it). → Buffer (48 + message length bytes).
 * `ephemeral` ({ publicKey, secretKey }) exists for test vectors only; leave it unset.
 */
export function sealedBox(message, recipientPublicKey, { ephemeral } = {}) {
  const pk = toKey(recipientPublicKey, 'public key');
  const eph = ephemeral ? { publicKey: toKey(ephemeral.publicKey, 'ephemeral public key'), secretKey: toKey(ephemeral.secretKey, 'ephemeral secret key') } : boxKeyPair();
  const k = boxKey(x25519Private(eph.secretKey), x25519Public(pk));
  const nonce = blake2b(Buffer.concat([eph.publicKey, pk]), 24);
  return Buffer.concat([eph.publicKey, secretboxSeal(Buffer.from(message), nonce, k)]);
}

/** crypto_box_seal_open → the message (Buffer), or null when it doesn't authenticate. */
export function openSealedBox(sealed, recipientPublicKey, recipientSecretKey) {
  const box = typeof sealed === 'string' ? Buffer.from(sealed, 'base64') : Buffer.from(sealed);
  if (box.length < 48) return null;
  const pk = toKey(recipientPublicKey, 'public key');
  const epk = box.subarray(0, 32);
  const k = boxKey(x25519Private(toKey(recipientSecretKey, 'secret key')), x25519Public(epk));
  return secretboxOpen(box.subarray(32), blake2b(Buffer.concat([epk, pk]), 24), k);
}

/** The value GitHub's secrets API wants: base64(sealedBox(value, base64PublicKey)). */
export const githubEncryptSecret = (value, base64PublicKey) => sealedBox(Buffer.from(String(value), 'utf8'), base64PublicKey).toString('base64');
