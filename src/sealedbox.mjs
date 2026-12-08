// libsodium sealed boxes (crypto_box_seal / crypto_box_seal_open) on tweetnacl + blakejs.
//
// GitHub encrypts Actions secrets this way: the API hands out a repository's or organization's
// X25519 public key, and a secret must arrive as base64(crypto_box_seal(value, publicKey)).
//
//   sealed = ephemeralPublicKey(32) || crypto_box(message, nonce, recipientPublicKey, ephemeralSecretKey)
//   nonce  = BLAKE2b-192(ephemeralPublicKey || recipientPublicKey)
//
// crypto_box (X25519 + XSalsa20-Poly1305) is tweetnacl's `box`; the nonce is blakejs's BLAKE2b
// with a 24-byte output. Both are small, widely used packages with no dependencies, pinned
// exactly. The tests keep sealed boxes produced by libsodium itself as regression fixtures.

import nacl from 'tweetnacl';
import blake from 'blakejs';

const NONCE_BYTES = 24;

const toKey = (k, what) => {
  const b = typeof k === 'string' ? Buffer.from(k, 'base64') : Buffer.from(k || []);
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes (raw, or base64)`);
  return new Uint8Array(b);
};

/** BLAKE2b(data) with an output of `outLen` bytes (1-64), unkeyed. → Buffer */
export function blake2b(data, outLen = 64) {
  if (!(outLen >= 1 && outLen <= 64)) throw new Error('blake2b output length must be 1-64');
  return Buffer.from(blake.blake2b(new Uint8Array(Buffer.from(data)), undefined, outLen));
}

const nonceFor = (epk, pk) => new Uint8Array(blake2b(Buffer.concat([Buffer.from(epk), Buffer.from(pk)]), NONCE_BYTES));

/** A fresh X25519 key pair as raw 32-byte Buffers: { publicKey, secretKey }. */
export function boxKeyPair() {
  const kp = nacl.box.keyPair();
  return { publicKey: Buffer.from(kp.publicKey), secretKey: Buffer.from(kp.secretKey) };
}

/** The X25519 public key (raw 32 bytes) for a raw 32-byte secret key. */
export const boxPublicKey = (secretKey) => Buffer.from(nacl.box.keyPair.fromSecretKey(toKey(secretKey, 'secret key')).publicKey);

/**
 * crypto_box_seal: encrypt `message` (string or bytes) to a recipient's X25519 public key
 * (32 raw bytes, or base64 as GitHub returns it). → Buffer (48 + message length bytes).
 * `ephemeral` ({ publicKey, secretKey }) exists for test vectors only; leave it unset.
 */
export function sealedBox(message, recipientPublicKey, { ephemeral } = {}) {
  const pk = toKey(recipientPublicKey, 'public key');
  const eph = ephemeral
    ? { publicKey: toKey(ephemeral.publicKey, 'ephemeral public key'), secretKey: toKey(ephemeral.secretKey, 'ephemeral secret key') }
    : nacl.box.keyPair();
  const boxed = nacl.box(new Uint8Array(Buffer.from(message)), nonceFor(eph.publicKey, pk), pk, eph.secretKey);
  return Buffer.concat([Buffer.from(eph.publicKey), Buffer.from(boxed)]);
}

/** crypto_box_seal_open → the message (Buffer), or null when it doesn't authenticate. */
export function openSealedBox(sealed, recipientPublicKey, recipientSecretKey) {
  const box = typeof sealed === 'string' ? Buffer.from(sealed, 'base64') : Buffer.from(sealed);
  if (box.length < 48) return null;
  const pk = toKey(recipientPublicKey, 'public key');
  const epk = new Uint8Array(box.subarray(0, 32));
  const m = nacl.box.open(new Uint8Array(box.subarray(32)), nonceFor(epk, pk), epk, toKey(recipientSecretKey, 'secret key'));
  return m ? Buffer.from(m) : null;
}

/** The value GitHub's secrets API wants: base64(sealedBox(value, base64PublicKey)). */
export const githubEncryptSecret = (value, base64PublicKey) => sealedBox(Buffer.from(String(value), 'utf8'), base64PublicKey).toString('base64');
