import {
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
} from 'node:crypto';

import { hkdf } from '../utils/hkdf';

/**
 * Data encrypted so that only chosen key holders can open it.
 *
 * Data is sealed once with a fresh data key (AES-256-GCM). The data key, or
 * XOR shares of it, are then wrapped for each key holder: ECIES with an
 * ephemeral key on the recipient's curve (X25519 or P-256), ECDH,
 * HKDF-SHA256 and AES-256-GCM. P-256 lets a key holder keep its private key
 * in an HSM or cloud KMS, which typically support P-256 key agreement but
 * not X25519.
 *
 * Every seal and wrap takes a `context` naming the row it belongs to. It is
 * bound as AAD, so ciphertexts and wraps can't be moved between rows.
 */
export const KEY_WRAP_VERSION = 'air-key-wrap-v1';

const CIPHER = 'aes-256-gcm';

export type Sealed = { iv: string; tag: string; ct: string };
export type KeyWrap = Sealed & { v: typeof KEY_WRAP_VERSION; epk: string };

/** Accepts an X25519 or P-256 public key (SPKI DER). */
export function parseRecipientKey(spkiDer: Buffer, name: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  } catch {
    throw new Error(`${name} is not a valid SPKI DER public key`);
  }
  const p256 = key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
  if (key.asymmetricKeyType !== 'x25519' && !p256) {
    throw new Error(`${name} must be an X25519 or P-256 public key`);
  }
  return key;
}

const aad = (context: string, epk = '') => Buffer.from(`${KEY_WRAP_VERSION}.${epk}.${context}`, 'utf-8');

export function seal(plaintext: Buffer, key: Buffer, context: string): Sealed {
  const iv = randomBytes(12);
  const cipher = createCipheriv(CIPHER, key, iv).setAAD(aad(context));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: iv.toString('base64url'), tag: cipher.getAuthTag().toString('base64url'), ct: ct.toString('base64url') };
}

export function open(sealed: Sealed, key: Buffer, context: string, epk = ''): Buffer {
  const decipher = createDecipheriv(CIPHER, key, Buffer.from(sealed.iv, 'base64url')).setAAD(aad(context, epk));
  decipher.setAuthTag(Buffer.from(sealed.tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(sealed.ct, 'base64url')), decipher.final()]);
}

const kekFrom = async (sharedSecret: Buffer) =>
  Buffer.from(await hkdf({ seed: sharedSecret, info: KEY_WRAP_VERSION, length: 32 }));

export async function wrapKey(key: Buffer, recipient: KeyObject, context: string): Promise<KeyWrap> {
  const ephemeral =
    recipient.asymmetricKeyType === 'x25519'
      ? generateKeyPairSync('x25519')
      : generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const kek = await kekFrom(diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient }));
  const epk = ephemeral.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  try {
    const iv = randomBytes(12);
    const cipher = createCipheriv(CIPHER, kek, iv).setAAD(aad(context, epk));
    const ct = Buffer.concat([cipher.update(key), cipher.final()]);
    return {
      v: KEY_WRAP_VERSION,
      epk,
      iv: iv.toString('base64url'),
      tag: cipher.getAuthTag().toString('base64url'),
      ct: ct.toString('base64url'),
    };
  } finally {
    kek.fill(0);
  }
}

/** Opens a wrap given the ECDH shared secret of the recipient key and the wrap's ephemeral key (SPKI DER). */
export async function unwrapKeyWithSharedSecret(wrap: KeyWrap, sharedSecret: Buffer, context: string): Promise<Buffer> {
  if (wrap.v !== KEY_WRAP_VERSION) throw new Error('Unsupported key wrap version');
  const kek = await kekFrom(sharedSecret);
  try {
    return open(wrap, kek, context, wrap.epk);
  } finally {
    kek.fill(0);
  }
}

export async function unwrapKey(wrap: KeyWrap, privateKey: KeyObject, context: string): Promise<Buffer> {
  const epk = createPublicKey({ key: Buffer.from(wrap.epk, 'base64url'), format: 'der', type: 'spki' });
  return unwrapKeyWithSharedSecret(wrap, diffieHellman({ privateKey, publicKey: epk }), context);
}

/**
 * Re-wraps one key share for an auditor. `deriveSharedSecret` does the ECDH of
 * the share's recipient key with the wrap's ephemeral key (SPKI DER), e.g. in
 * an HSM or KMS, so that private key never leaves it.
 */
export async function rewrapShare(
  wrap: KeyWrap,
  deriveSharedSecret: (ephemeralSpkiDer: Buffer) => Promise<Buffer>,
  auditor: KeyObject,
  context: string,
): Promise<KeyWrap> {
  const secret = await deriveSharedSecret(Buffer.from(wrap.epk, 'base64url'));
  const share = await unwrapKeyWithSharedSecret(wrap, secret, context);
  try {
    return await wrapKey(share, auditor, context);
  } finally {
    share.fill(0);
  }
}

/** Splits a key into two XOR shares; both are needed to rebuild it. */
export function splitKey(key: Buffer): [Buffer, Buffer] {
  const a = randomBytes(key.length);
  const b = Buffer.alloc(key.length);
  for (let i = 0; i < key.length; i++) b[i] = key[i] ^ a[i];
  return [a, b];
}

export function joinKey(a: Buffer, b: Buffer): Buffer {
  if (a.length !== b.length) throw new Error('Key shares differ in length');
  const key = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) key[i] = a[i] ^ b[i];
  return key;
}

/**
 * Data sealed under a fresh key: two XOR shares of it are wrapped to two key
 * holders, who can open it only together; optionally the whole key is also
 * wrapped to a third holder (e.g. the data subject), who can open it alone.
 */
export type SplitSealed = { record: Sealed; shares: [KeyWrap, KeyWrap]; wholeKey?: KeyWrap };

export async function sealWithShares(
  plaintext: Buffer,
  shareHolders: [KeyObject, KeyObject],
  context: string,
  wholeKeyHolder?: KeyObject,
): Promise<SplitSealed> {
  const dek = randomBytes(32);
  const [a, b] = splitKey(dek);
  try {
    return {
      record: seal(plaintext, dek, context),
      shares: [await wrapKey(a, shareHolders[0], context), await wrapKey(b, shareHolders[1], context)],
      ...(wholeKeyHolder ? { wholeKey: await wrapKey(dek, wholeKeyHolder, context) } : {}),
    };
  } finally {
    for (const secret of [dek, a, b]) secret.fill(0);
  }
}
