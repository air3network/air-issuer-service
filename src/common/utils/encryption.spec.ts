import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import {
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
} from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';

import {
  decryptText,
  encryptText,
  isHybridEnvelopeEnabled,
  parseKemPublicKey,
  resolveKemPublicKey,
} from './encryption';
import { hexStrToBuffer } from './string';

type Vector = {
  inputs: {
    issuerEphemeralX25519PrivateHex: string;
    mlKemEncapsRandomness32Hex: string;
    ivHex: string;
    plaintext: string;
  };
  derived: {
    holderX25519PrivateHex: string;
    holderX25519PublicSpkiHex: string;
    holderMlKemSeed64Hex: string;
    holderMlKemPublicHex: string;
    ssX25519Hex: string;
    envelopeKeyHex: string;
  };
  envelope: { data: string; iv: string; authTag: string; encryptedKey: string; kemCiphertext: string };
};

const vector = JSON.parse(readFileSync(join(__dirname, '__fixtures__', 'envelope-v2-vector.json'), 'utf8')) as Vector;
const hex = (s: string) => Buffer.from(s, 'hex');
const PKCS8_X25519 = hex('302e020100300506032b656e04220420');

const holderSpki = hexStrToBuffer(vector.derived.holderX25519PublicSpkiHex);
const holderKemPublic = parseKemPublicKey(vector.derived.holderMlKemPublicHex);

/** Reference holder-side v2 decrypt (spec section 5), independent of the encryptor. */
function decryptV2(
  env: { data: string; iv: string; authTag: string; encryptedKey: string; kemCiphertext: string },
  xPrivRaw: Buffer,
  kemSecretKey: Uint8Array,
) {
  const ephSpki = Buffer.from(env.encryptedKey, 'base64');
  const ssX = diffieHellman({
    privateKey: createPrivateKey({ key: Buffer.concat([PKCS8_X25519, xPrivRaw]), format: 'der', type: 'pkcs8' }),
    publicKey: createPublicKey({ key: ephSpki, format: 'der', type: 'spki' }),
  });
  const ssK = ml_kem768.decapsulate(Buffer.from(env.kemCiphertext, 'base64'), kemSecretKey);
  const xPub = createPublicKey(
    createPrivateKey({ key: Buffer.concat([PKCS8_X25519, xPrivRaw]), format: 'der', type: 'pkcs8' }),
  )
    .export({ format: 'der', type: 'spki' })
    .subarray(12);
  const key = Buffer.from(
    hkdfSync(
      'sha256',
      Buffer.concat([ssK, ssX, ephSpki.subarray(12), xPub]),
      Buffer.alloc(0),
      Buffer.from('data-enc-aes-256-gcm-mlkem768-v1'),
      32,
    ),
  );
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(env.iv, 'base64'));
  d.setAuthTag(Buffer.from(env.authTag, 'base64'));
  const plaintext = Buffer.concat([d.update(Buffer.from(env.data, 'base64')), d.final()]).toString('utf8');
  return { plaintext, key };
}

describe('encryptText', () => {
  describe('hybrid v2 envelope', () => {
    it('reproduces the cross-repo test vector byte for byte', async () => {
      const out = await encryptText(vector.inputs.plaintext, holderSpki, {
        encoding: 'base64',
        kemPublicKey: holderKemPublic,
        random: {
          ephemeralPrivateKey: hex(vector.inputs.issuerEphemeralX25519PrivateHex),
          kemMessage: hex(vector.inputs.mlKemEncapsRandomness32Hex),
          iv: hex(vector.inputs.ivHex),
        },
      });

      expect(out.encryptedData).toBe(vector.envelope.data);
      expect(out.iv).toBe(vector.envelope.iv);
      expect(out.authTag).toBe(vector.envelope.authTag);
      expect(out.dataEncPublicKey).toBe(vector.envelope.encryptedKey);
      expect(out.kemCiphertext).toBe(vector.envelope.kemCiphertext);
    });

    it('derives the vector envelope key (checked via the reference holder-side decrypt)', () => {
      const kem = ml_kem768.keygen(hex(vector.derived.holderMlKemSeed64Hex));
      expect(Buffer.from(kem.publicKey).equals(holderKemPublic)).toBe(true);
      const { plaintext, key } = decryptV2(vector.envelope, hex(vector.derived.holderX25519PrivateHex), kem.secretKey);
      expect(key.toString('hex')).toBe(vector.derived.envelopeKeyHex);
      expect(plaintext).toBe(vector.inputs.plaintext);
    });

    it('round-trips its own random output through the reference decrypt', async () => {
      const xKey = generateKeyPairSync('x25519');
      const xPriv = Buffer.from(xKey.privateKey.export({ format: 'der', type: 'pkcs8' })).subarray(16);
      const spki = Buffer.from(xKey.publicKey.export({ format: 'der', type: 'spki' }));
      const kem = ml_kem768.keygen();

      const out = await encryptText('{"hello":"world"}', spki, {
        encoding: 'base64',
        kemPublicKey: kem.publicKey,
      });

      expect(Buffer.from(out.kemCiphertext!, 'base64')).toHaveLength(1088);
      const { plaintext } = decryptV2(
        {
          data: out.encryptedData,
          iv: out.iv,
          authTag: out.authTag,
          encryptedKey: out.dataEncPublicKey,
          kemCiphertext: out.kemCiphertext!,
        },
        xPriv,
        kem.secretKey,
      );
      expect(plaintext).toBe('{"hello":"world"}');
    });

    it('cannot be opened with the X25519 secret alone (v1 derivation fails)', async () => {
      const out = await encryptText('secret', holderSpki, {
        encoding: 'hex',
        kemPublicKey: holderKemPublic,
      });
      const xPriv = hex(vector.derived.holderX25519PrivateHex);
      const privateKey = Buffer.concat([PKCS8_X25519, xPriv]);
      // decryptText implements the v1 derivation only
      await expect(decryptText(out, privateKey)).rejects.toThrow();
    });

    it('rejects a wrong-length ML-KEM public key', async () => {
      await expect(encryptText('x', holderSpki, { kemPublicKey: new Uint8Array(1183) })).rejects.toThrow(/1184/);
    });
  });

  describe('v1 envelope (no ML-KEM key)', () => {
    it('is unchanged: no kemCiphertext, X25519-only HKDF, decryptable by decryptText', async () => {
      const xKey = generateKeyPairSync('x25519');
      const spki = Buffer.from(xKey.publicKey.export({ format: 'der', type: 'spki' }));
      const priv = Buffer.from(xKey.privateKey.export({ format: 'der', type: 'pkcs8' }));

      const out = await encryptText('{"v":1}', spki, { encoding: 'hex' });

      expect(Object.keys(out).sort()).toEqual(['authTag', 'dataEncPublicKey', 'encryptedData', 'iv']);
      expect(out).not.toHaveProperty('kemCiphertext');
      expect(await decryptText(out, priv)).toBe('{"v":1}');
    });

    it('with fixed randomness derives K = HKDF(ss_x, "", data-enc-aes-256-gcm)', async () => {
      const out = await encryptText(vector.inputs.plaintext, holderSpki, {
        encoding: 'base64',
        random: {
          ephemeralPrivateKey: hex(vector.inputs.issuerEphemeralX25519PrivateHex),
          iv: hex(vector.inputs.ivHex),
        },
      });
      const key = Buffer.from(
        hkdfSync('sha256', hex(vector.derived.ssX25519Hex), Buffer.alloc(0), Buffer.from('data-enc-aes-256-gcm'), 32),
      );
      const d = createDecipheriv('aes-256-gcm', key, hex(vector.inputs.ivHex));
      d.setAuthTag(Buffer.from(out.authTag, 'base64'));
      const pt = Buffer.concat([d.update(Buffer.from(out.encryptedData, 'base64')), d.final()]).toString();
      expect(pt).toBe(vector.inputs.plaintext);
      expect(out.dataEncPublicKey).toBe(vector.envelope.encryptedKey);
    });
  });
});

describe('parseKemPublicKey', () => {
  it('accepts 0x-prefixed and bare hex of 1184 bytes', () => {
    const h = 'ab'.repeat(1184);
    expect(parseKemPublicKey(`0x${h}`)).toHaveLength(1184);
    expect(parseKemPublicKey(h)).toHaveLength(1184);
  });
  it.each(['', '0x', 'zz', 'ab'.repeat(1183), 'ab'.repeat(1185), `${'ab'.repeat(1183)}a`])('rejects %p', (v) => {
    expect(() => parseKemPublicKey(v)).toThrow();
  });
});

describe('hybrid envelope switch', () => {
  it('is off unless exactly "true"', () => {
    expect(isHybridEnvelopeEnabled(undefined)).toBe(false);
    expect(isHybridEnvelopeEnabled('')).toBe(false);
    expect(isHybridEnvelopeEnabled('false')).toBe(false);
    expect(isHybridEnvelopeEnabled('1')).toBe(false);
    expect(isHybridEnvelopeEnabled('true')).toBe(true);
    expect(isHybridEnvelopeEnabled(' TRUE ')).toBe(true);
  });

  it('resolveKemPublicKey yields v1 when off or key absent, validated key when on', () => {
    const h = `0x${'ab'.repeat(1184)}`;
    expect(resolveKemPublicKey(false, h)).toBeUndefined();
    expect(resolveKemPublicKey(true, undefined)).toBeUndefined();
    expect(resolveKemPublicKey(true, null)).toBeUndefined();
    expect(resolveKemPublicKey(true, h)).toHaveLength(1184);
    expect(() => resolveKemPublicKey(true, '0x1234')).toThrow();
  });
});
