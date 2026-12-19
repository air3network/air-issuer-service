import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { diffieHellman, generateKeyPairSync, KeyObject, randomBytes } from 'node:crypto';

import {
  joinKey,
  parseKemPublicKey,
  unwrapKeyWithSharedSecret,
  open,
  parseRecipientKey,
  rewrapShare,
  seal,
  sealWithShares,
  splitKey,
  unwrapKey,
  wrapKey,
} from './key-wrap';

const spki = (key: KeyObject) => key.export({ format: 'der', type: 'spki' });
const x25519 = () => generateKeyPairSync('x25519');
const p256 = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });

describe('key-wrap', () => {
  it.each([
    ['X25519', x25519],
    ['P-256', p256],
  ])('wraps and unwraps a key for a %s recipient, bound to its context', async (_name, keyPair) => {
    const recipient = keyPair();
    const key = randomBytes(32);
    const wrap = await wrapKey(key, parseRecipientKey(spki(recipient.publicKey), 'KEY'), 'row-1');

    expect((await unwrapKey(wrap, recipient.privateKey, 'row-1')).equals(key)).toBe(true);
    await expect(unwrapKey(wrap, keyPair().privateKey, 'row-1')).rejects.toThrow();
    await expect(unwrapKey(wrap, recipient.privateKey, 'row-2')).rejects.toThrow();
  });

  it('binds the ephemeral key to the wrap', async () => {
    const recipient = x25519();
    const wrap = await wrapKey(randomBytes(32), recipient.publicKey, 'row-1');
    const other = await wrapKey(randomBytes(32), recipient.publicKey, 'row-1');

    await expect(unwrapKey({ ...wrap, epk: other.epk }, recipient.privateKey, 'row-1')).rejects.toThrow();
  });

  it('seals data to its context', () => {
    const key = randomBytes(32);
    const sealed = seal(Buffer.from('{"passportNumber":"X1234567"}'), key, 'row-1');

    expect(sealed.ct).not.toContain('X1234567');
    expect(open(sealed, key, 'row-1').toString()).toBe('{"passportNumber":"X1234567"}');
    expect(() => open(sealed, randomBytes(32), 'row-1')).toThrow();
    expect(() => open(sealed, key, 'row-2')).toThrow();
  });

  it('needs both XOR shares to rebuild a key', () => {
    const key = randomBytes(32);
    const [a, b] = splitKey(key);

    expect(joinKey(a, b).equals(key)).toBe(true);
    expect(a.equals(key) || b.equals(key)).toBe(false);
  });

  describe('sealWithShares', () => {
    it('refuses the same key for both shares (it could open the record alone)', async () => {
      const holder = generateKeyPairSync('x25519');
      await expect(sealWithShares(Buffer.from('x'), [holder.publicKey, holder.publicKey], 'row-1')).rejects.toThrow(
        'must have different keys',
      );
    });

    const holderA = x25519();
    const holderB = p256();
    const subject = x25519();
    const data = Buffer.from('eyJhbGciOiJFUzI1NiJ9.payload.sig~disclosure~');

    it('opens with both shares, or with the whole key, and not with one share', async () => {
      const sealed = await sealWithShares(data, [holderA.publicKey, holderB.publicKey], 'row-1', subject.publicKey);

      const a = await unwrapKey(sealed.shares[0], holderA.privateKey, 'row-1');
      const b = await unwrapKey(sealed.shares[1], holderB.privateKey, 'row-1');
      expect(open(sealed.record, joinKey(a, b), 'row-1').equals(data)).toBe(true);
      expect(() => open(sealed.record, a, 'row-1')).toThrow();
      expect(() => open(sealed.record, b, 'row-1')).toThrow();

      const whole = await unwrapKey(sealed.wholeKey!, subject.privateKey, 'row-1');
      expect(open(sealed.record, whole, 'row-1').equals(data)).toBe(true);
    });

    it('wraps no whole key unless asked', async () => {
      const sealed = await sealWithShares(data, [holderA.publicKey, holderB.publicKey], 'row-1');
      expect(sealed.wholeKey).toBeUndefined();
    });
  });

  it('re-wraps a share for an auditor with an external ECDH (as an HSM or KMS does)', async () => {
    const holder = p256();
    const auditor = x25519();
    const share = randomBytes(32);
    const wrap = await wrapKey(share, holder.publicKey, 'row-1');
    const hsm = (epk: Buffer) =>
      Promise.resolve(diffieHellman({ privateKey: holder.privateKey, publicKey: parseRecipientKey(epk, 'epk') }));

    const forAuditor = await rewrapShare(wrap, hsm, auditor.publicKey, 'row-1');

    expect((await unwrapKey(forAuditor, auditor.privateKey, 'row-1')).equals(share)).toBe(true);
    await expect(rewrapShare(wrap, hsm, auditor.publicKey, 'row-2')).rejects.toThrow();
  });

  describe('hybrid post-quantum wraps', () => {
    const recipient = x25519();
    const kem = ml_kem768.keygen();

    it('opens only with both the ECDH key and the ML-KEM secret key', async () => {
      const key = randomBytes(32);
      const wrap = await wrapKey(key, recipient.publicKey, 'row-1', kem.publicKey);

      expect(wrap.kem).toBeDefined();
      expect((await unwrapKey(wrap, recipient.privateKey, 'row-1', kem.secretKey)).equals(key)).toBe(true);
      await expect(unwrapKey(wrap, recipient.privateKey, 'row-1')).rejects.toThrow('ML-KEM key is required');
      await expect(unwrapKey(wrap, recipient.privateKey, 'row-1', ml_kem768.keygen().secretKey)).rejects.toThrow();
      await expect(unwrapKey(wrap, x25519().privateKey, 'row-1', kem.secretKey)).rejects.toThrow();
      await expect(unwrapKey(wrap, recipient.privateKey, 'row-2', kem.secretKey)).rejects.toThrow();
    });

    it('is not opened by a shared secret alone (the KMS path is classical only)', async () => {
      const wrap = await wrapKey(randomBytes(32), recipient.publicKey, 'row-1', kem.publicKey);
      await expect(unwrapKeyWithSharedSecret(wrap, randomBytes(32), 'row-1')).rejects.toThrow('hybrid');
    });

    it('wraps the whole key hybrid in sealWithShares when the holder has an ML-KEM key', async () => {
      const data = Buffer.from('record');
      const sealed = await sealWithShares(
        data,
        [p256().publicKey, x25519().publicKey],
        'row-1',
        recipient.publicKey,
        kem.publicKey,
      );

      const whole = await unwrapKey(sealed.wholeKey!, recipient.privateKey, 'row-1', kem.secretKey);
      expect(open(sealed.record, whole, 'row-1').equals(data)).toBe(true);
      expect(sealed.shares.every((share) => share.kem === undefined)).toBe(true);
    });

    it('parses the key as realm publishes it', () => {
      const hex = `0x${Buffer.from(kem.publicKey).toString('hex')}`;
      expect(Buffer.from(parseKemPublicKey(hex, 'K')).equals(Buffer.from(kem.publicKey))).toBe(true);
      expect(() => parseKemPublicKey('0xabcd', 'K')).toThrow('K must be hex of exactly 1184 bytes');
    });
  });

  it('rejects keys on other curves', () => {
    expect(() => parseRecipientKey(spki(generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey), 'KEY')).toThrow(
      'KEY must be an X25519 or P-256 public key',
    );
    expect(() => parseRecipientKey(Buffer.from('nope'), 'KEY')).toThrow('KEY is not a valid SPKI DER public key');
  });
});
