import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  KeyObject,
  randomBytes,
} from 'crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from './hkdf';
import { hexStrToBuffer } from './string';

const CIPHER = 'aes-256-gcm';
const DIGEST = 'sha256';
const HKDF_INFO = 'data-enc-aes-256-gcm';
/** HKDF info for the hybrid X25519 + ML-KEM-768 envelope (v2). */
const HKDF_INFO_V2 = 'data-enc-aes-256-gcm-mlkem768-v1';

export const MLKEM768_PUBLIC_KEY_BYTES = 1184;
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

export type EncryptionBufferPackage = {
  encryptedData: Buffer<ArrayBuffer>;
  iv: Buffer<ArrayBuffer>;
  authTag: Buffer<ArrayBuffer>;
  publicKey: Buffer<ArrayBuffer>;
};

/**
 * @param publicKey createPublicKey({ key: publicKey, format: 'der', type: 'spki' })
 */
export async function encrypt(data: Buffer<ArrayBuffer>, publicKey: KeyObject): Promise<EncryptionBufferPackage> {
  const dataEncKey = generateKeyPairSync('x25519');
  const sharedSecret = diffieHellman({
    privateKey: dataEncKey.privateKey,
    publicKey,
  });
  const symmetricKey = await hkdf({
    digest: DIGEST,
    info: HKDF_INFO,
    seed: Buffer.from(sharedSecret),
    length: 32,
  }).then((e) => Buffer.from(e));

  const iv = randomBytes(12);
  const cipher = createCipheriv(CIPHER, symmetricKey, iv);

  const encryptedDataP1 = cipher.update(data);
  const encryptedDataP2 = cipher.final();
  const encryptedData = Buffer.concat([encryptedDataP1, encryptedDataP2]);

  const authTag = cipher.getAuthTag();
  const dataEncPublicKey = dataEncKey.publicKey.export({ format: 'der', type: 'spki' }).buffer;

  return {
    encryptedData,
    iv,
    authTag,
    publicKey: Buffer.from(dataEncPublicKey),
  };
}

/**
 *  @param privateKey createPrivateKey({ key: masterPrivateKeyRaw, format: 'der', type: 'pkcs8' });
 */

export async function decrypt(payload: EncryptionBufferPackage, privateKey: KeyObject): Promise<Buffer<ArrayBuffer>> {
  const { encryptedData, iv, authTag, publicKey } = payload;

  const dataEncPublicKey = createPublicKey({
    key: publicKey,
    format: 'der',
    type: 'spki',
  });

  const sharedSecret = diffieHellman({
    privateKey,
    publicKey: dataEncPublicKey,
  });
  const symmetricKey = await hkdf({
    digest: DIGEST,
    info: HKDF_INFO,
    seed: Buffer.from(sharedSecret),
    length: 32,
  }).then((e) => Buffer.from(e));

  const decipher = createDecipheriv(CIPHER, symmetricKey, iv);
  decipher.setAuthTag(authTag);

  const decryptedP1 = decipher.update(encryptedData);
  const decryptedP2 = decipher.final();

  return Buffer.concat([decryptedP1, decryptedP2]);
}

export type EncryptionPackage = {
  encryptedData: string;
  iv: string;
  authTag: string;
  dataEncPublicKey: string;
  /** Present only for hybrid (v2) envelopes: ML-KEM-768 ciphertext (1088 bytes), same encoding as the other fields. */
  kemCiphertext?: string;
};

/** Fixed randomness for {@link encryptTextWithRandomness} (test vectors). Unset values are CSPRNG-random. */
export type EncryptionRandomness = {
  /** 32-byte raw X25519 ephemeral private key. */
  ephemeralPrivateKey?: Buffer;
  /** 32-byte ML-KEM-768 encapsulation message (FIPS 203 `m`). */
  kemMessage?: Uint8Array;
  /** 12-byte AES-GCM IV. */
  iv?: Buffer;
};

export type EncryptTextOptions = {
  encoding?: 'hex' | 'base64';
  /** Holder's raw 1184-byte ML-KEM-768 public key. When present the envelope is hybrid (v2). */
  kemPublicKey?: Uint8Array;
};

/** Hex of the raw ML-KEM-768 public key, optionally `0x`-prefixed (lowercase `0x`, as realm sends it). */
export const KEM_PUBLIC_KEY_HEX_PATTERN = new RegExp(`^(0x)?[0-9a-fA-F]{${MLKEM768_PUBLIC_KEY_BYTES * 2}}$`);
export const KEM_PUBLIC_KEY_HEX_MESSAGE = `kemEncryptionKey must be hex of exactly ${MLKEM768_PUBLIC_KEY_BYTES} bytes`;

/**
 * Parses the holder's `kemEncryptionKey` (0x-prefixed or bare hex of the raw 1184-byte ML-KEM-768
 * public key). Throws if it is not valid hex or not exactly 1184 bytes.
 */
export function parseKemPublicKey(hex: string): Buffer {
  if (!KEM_PUBLIC_KEY_HEX_PATTERN.test(hex)) throw new Error(KEM_PUBLIC_KEY_HEX_MESSAGE);
  return Buffer.from(hex.replace(/^0x/, ''), 'hex');
}

/**
 * The `kemPublicKey` option for {@link encryptText}: undefined (v1 envelope) when the holder has no ML-KEM
 * key (`null` / `undefined`), otherwise the validated raw key. Any other value, `''` included, throws rather
 * than silently downgrading to v1.
 */
export function resolveKemPublicKey(kemEncryptionKey: string | null | undefined): Buffer | undefined {
  if (kemEncryptionKey === undefined || kemEncryptionKey === null) return undefined;
  return parseKemPublicKey(kemEncryptionKey);
}

function rawX25519(spki: Buffer): Buffer {
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    throw new Error('Holder encryption key is not an X25519 SPKI public key');
  }
  return spki.subarray(12);
}

export function encryptText(
  text: string,
  masterPublicKeyRaw: Buffer<ArrayBuffer>,
  opts?: EncryptTextOptions,
): Promise<EncryptionPackage> {
  return encryptTextWithRandomness(text, masterPublicKeyRaw, opts ?? {}, {});
}

/** {@link encryptText} with fixed randomness. Test vectors only: production code calls `encryptText`. */
export async function encryptTextWithRandomness(
  text: string,
  masterPublicKeyRaw: Buffer<ArrayBuffer>,
  opts: EncryptTextOptions,
  random: EncryptionRandomness,
): Promise<EncryptionPackage> {
  const encoding = opts.encoding ?? 'hex';
  const masterPublicKey = createPublicKey({
    key: masterPublicKeyRaw,
    format: 'der',
    type: 'spki',
  });

  const ephemeralPrivateKey = random.ephemeralPrivateKey
    ? createPrivateKey({
        key: Buffer.concat([X25519_PKCS8_PREFIX, random.ephemeralPrivateKey]),
        format: 'der',
        type: 'pkcs8',
      })
    : generateKeyPairSync('x25519').privateKey;
  const ephemeralPublicDer = createPublicKey(ephemeralPrivateKey).export({ format: 'der', type: 'spki' });
  const sharedSecret = Buffer.from(
    diffieHellman({
      privateKey: ephemeralPrivateKey,
      publicKey: masterPublicKey,
    }),
  );

  let info = HKDF_INFO;
  let seed = sharedSecret;
  let kemCiphertext: Uint8Array | undefined;
  if (opts.kemPublicKey) {
    if (opts.kemPublicKey.length !== MLKEM768_PUBLIC_KEY_BYTES) {
      throw new Error(`ML-KEM-768 public key must be ${MLKEM768_PUBLIC_KEY_BYTES} bytes`);
    }
    const kem = ml_kem768.encapsulate(opts.kemPublicKey, random.kemMessage);
    kemCiphertext = kem.cipherText;
    info = HKDF_INFO_V2;
    seed = Buffer.concat([
      kem.sharedSecret,
      sharedSecret,
      rawX25519(Buffer.from(ephemeralPublicDer)),
      rawX25519(Buffer.from(masterPublicKeyRaw)),
    ]);
  }
  const symmetricKey = await hkdf({ digest: DIGEST, info, seed, length: 32 }).then((e) => Buffer.from(e));

  const iv = random.iv ?? randomBytes(12);
  const cipher = createCipheriv(CIPHER, symmetricKey, iv);
  let encryptedData = cipher.update(text, 'utf8', encoding);
  encryptedData += cipher.final(encoding);

  const authTag = cipher.getAuthTag().toString(encoding);
  const dataEncPublicKey = ephemeralPublicDer.toString(encoding);

  return {
    encryptedData,
    iv: iv.toString(encoding),
    authTag,
    dataEncPublicKey,
    ...(kemCiphertext ? { kemCiphertext: Buffer.from(kemCiphertext).toString(encoding) } : {}),
  };
}

export async function decryptText(
  payload: EncryptionPackage,
  masterPrivateKeyRaw: Buffer<ArrayBuffer>,
): Promise<string> {
  const { encryptedData } = payload;

  const dataEncPublicKeyHex = hexStrToBuffer(payload.dataEncPublicKey);
  const iv = hexStrToBuffer(payload.iv);
  const authTag = hexStrToBuffer(payload.authTag);

  const masterPrivateKey = createPrivateKey({
    key: masterPrivateKeyRaw,
    format: 'der',
    type: 'pkcs8',
  });

  const dataEncPublicKey = createPublicKey({
    key: dataEncPublicKeyHex,
    format: 'der',
    type: 'spki',
  });

  const sharedSecret = diffieHellman({
    privateKey: masterPrivateKey,
    publicKey: dataEncPublicKey,
  });
  const symmetricKey = await hkdf({
    digest: DIGEST,
    info: HKDF_INFO,
    seed: Buffer.from(sharedSecret),
    length: 32,
  }).then((e) => Buffer.from(e));

  const decipher = createDecipheriv(CIPHER, symmetricKey, iv);
  decipher.setAuthTag(authTag);

  let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
  decrypted += decipher.final('utf8');

  return decrypted;
}
