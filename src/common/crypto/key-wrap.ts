import {
  createCipheriv,
  createDecipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
} from 'node:crypto';

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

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
 * A wrap can also be hybrid post-quantum: given the recipient's ML-KEM-768
 * public key, the key-encryption key is HKDF over the ML-KEM and ECDH shared
 * secrets and both public keys, like the credential envelope v2
 * (docs/credential-envelope-v2.md), so it stays closed while either holds.
 *
 * Every seal and wrap takes a `context` naming the row it belongs to. It is
 * bound as AAD, so ciphertexts and wraps can't be moved between rows.
 */
export const KEY_WRAP_VERSION = 'air-key-wrap-v1';
const HYBRID_INFO = 'air-key-wrap-mlkem768-v1';
export const MLKEM768_PUBLIC_KEY_BYTES = 1184;

const CIPHER = 'aes-256-gcm';

export type Sealed = { iv: string; tag: string; ct: string };
/** `kem`: ML-KEM-768 ciphertext, present when the wrap is hybrid post-quantum. */
export type KeyWrap = Sealed & { v: typeof KEY_WRAP_VERSION; epk: string; kem?: string };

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

/** A holder's ML-KEM-768 public key as realm publishes it: hex (0x optional) of the raw 1184 bytes. */
export function parseKemPublicKey(hex: string, name: string): Uint8Array {
  const str = hex.replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]*$/.test(str) || str.length !== MLKEM768_PUBLIC_KEY_BYTES * 2) {
    throw new Error(`${name} must be hex of exactly ${MLKEM768_PUBLIC_KEY_BYTES} bytes`);
  }
  return Buffer.from(str, 'hex');
}

const spkiOf = (key: KeyObject) => key.export({ format: 'der', type: 'spki' });

/** Classical: HKDF(ss_ecdh). Hybrid: HKDF(ss_kem ‖ ss_ecdh ‖ E ‖ R) with its own label. */
const kekFrom = async (ecdh: Buffer, hybrid?: { kem: Uint8Array; epk: Buffer; recipient: Buffer }) =>
  Buffer.from(
    hybrid
      ? await hkdf({
          seed: Buffer.concat([hybrid.kem, ecdh, hybrid.epk, hybrid.recipient]),
          info: HYBRID_INFO,
          length: 32,
        })
      : await hkdf({ seed: ecdh, info: KEY_WRAP_VERSION, length: 32 }),
  );

export async function wrapKey(
  key: Buffer,
  recipient: KeyObject,
  context: string,
  recipientKem?: Uint8Array,
): Promise<KeyWrap> {
  const ephemeral =
    recipient.asymmetricKeyType === 'x25519'
      ? generateKeyPairSync('x25519')
      : generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ecdh = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient });
  const kem = recipientKem ? ml_kem768.encapsulate(recipientKem) : undefined;
  const kek = await kekFrom(
    ecdh,
    kem && { kem: kem.sharedSecret, epk: spkiOf(ephemeral.publicKey), recipient: spkiOf(recipient) },
  );
  const epk = spkiOf(ephemeral.publicKey).toString('base64url');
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
      ...(kem ? { kem: Buffer.from(kem.cipherText).toString('base64url') } : {}),
    };
  } finally {
    kek.fill(0);
    kem?.sharedSecret.fill(0);
  }
}

/**
 * Opens a classical wrap given the ECDH shared secret of the recipient key and
 * the wrap's ephemeral key (SPKI DER), e.g. computed in an HSM or KMS.
 */
export async function unwrapKeyWithSharedSecret(wrap: KeyWrap, sharedSecret: Buffer, context: string): Promise<Buffer> {
  if (wrap.v !== KEY_WRAP_VERSION) throw new Error('Unsupported key wrap version');
  if (wrap.kem) throw new Error('A hybrid wrap needs the recipient ML-KEM key (unwrapKey)');
  const kek = await kekFrom(sharedSecret);
  try {
    return open(wrap, kek, context, wrap.epk);
  } finally {
    kek.fill(0);
  }
}

/** `kemSecretKey` (ML-KEM-768, 2400 bytes) is required for a hybrid wrap. */
export async function unwrapKey(
  wrap: KeyWrap,
  privateKey: KeyObject,
  context: string,
  kemSecretKey?: Uint8Array,
): Promise<Buffer> {
  const epk = createPublicKey({ key: Buffer.from(wrap.epk, 'base64url'), format: 'der', type: 'spki' });
  const ecdh = diffieHellman({ privateKey, publicKey: epk });
  if (!wrap.kem) return unwrapKeyWithSharedSecret(wrap, ecdh, context);
  if (!kemSecretKey) throw new Error('This wrap is hybrid: the recipient ML-KEM key is required');
  if (wrap.v !== KEY_WRAP_VERSION) throw new Error('Unsupported key wrap version');
  const kemSecret = ml_kem768.decapsulate(Buffer.from(wrap.kem, 'base64url'), kemSecretKey);
  const kek = await kekFrom(ecdh, {
    kem: kemSecret,
    epk: Buffer.from(wrap.epk, 'base64url'),
    recipient: spkiOf(createPublicKey(privateKey)),
  });
  try {
    return open(wrap, kek, context, wrap.epk);
  } finally {
    kek.fill(0);
    kemSecret.fill(0);
  }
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
  wholeKeyHolderKem?: Uint8Array,
): Promise<SplitSealed> {
  // One key holding both shares could open the record alone.
  if (shareHolders[0].equals(shareHolders[1])) throw new Error('The two share holders must have different keys');
  const dek = randomBytes(32);
  const [a, b] = splitKey(dek);
  try {
    return {
      record: seal(plaintext, dek, context),
      shares: [await wrapKey(a, shareHolders[0], context), await wrapKey(b, shareHolders[1], context)],
      ...(wholeKeyHolder ? { wholeKey: await wrapKey(dek, wholeKeyHolder, context, wholeKeyHolderKem) } : {}),
    };
  } finally {
    for (const secret of [dek, a, b]) secret.fill(0);
  }
}
