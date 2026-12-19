import { EntityManager } from '@mikro-orm/postgresql';
import { BadRequestException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { generateKeyPairSync, KeyObject } from 'node:crypto';

import { joinKey, open, unwrapKey } from '../common/crypto/key-wrap';
import { KycRecord } from './kyc-record.entity';
import { kycRecordContext, KycVaultService } from './kyc-vault.service';

const der = (key: KeyObject) => key.export({ format: 'der', type: 'spki' });

describe('KycVaultService', () => {
  const holder = generateKeyPairSync('x25519');
  const merchant = generateKeyPairSync('x25519');
  const air = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const record = { passportNumber: 'X1234567', selfie: 'aGVsbG8=', result: 'verified' };

  function build(airKey: string | null = der(air.publicKey).toString('base64')) {
    const stored: KycRecord[] = [];
    const fork = {
      persist: (row: KycRecord) => ({
        flush: () => {
          stored.push(row);
          return Promise.resolve();
        },
      }),
      findOne: jest.fn((_e: unknown, where: { id: string }) =>
        Promise.resolve(stored.find((row) => row.id === where.id) ?? null),
      ),
    };
    const em = { fork: () => fork } as unknown as EntityManager;
    const config = { get: () => airKey ?? undefined } as unknown as ConfigService;
    return { service: new KycVaultService(config, em), stored };
  }

  const create = (service: KycVaultService) =>
    service.create({
      merchantId: 'merchant-1',
      holderEncryptionKey: der(holder.publicKey).toString('hex'),
      merchantAuditPublicKey: der(merchant.publicKey).toString('base64'),
      record,
    });

  it('stores no plaintext', async () => {
    const { service, stored } = build();
    await create(service);

    expect(JSON.stringify(stored)).not.toContain('X1234567');
    expect(stored[0].merchantId).toBe('merchant-1');
  });

  it('lets the holder open the record alone', async () => {
    const { service } = build();
    const row = await service.get((await create(service)).id);

    const dek = await unwrapKey(row.holderWrap, holder.privateKey, kycRecordContext(row));
    expect(JSON.parse(open(row.record, dek, kycRecordContext(row)).toString())).toEqual(record);
  });

  it('accepts a 0x-prefixed holder key, like issue-vc', async () => {
    const { service } = build();
    const { id } = await service.create({
      merchantId: 'merchant-1',
      holderEncryptionKey: `0x${der(holder.publicKey).toString('hex')}`,
      merchantAuditPublicKey: der(merchant.publicKey).toString('base64'),
      record,
    });
    const row = await service.get(id);

    const dek = await unwrapKey(row.holderWrap, holder.privateKey, kycRecordContext(row));
    expect(JSON.parse(open(row.record, dek, kycRecordContext(row)).toString())).toEqual(record);
  });

  it('wraps the whole key hybrid post-quantum when the holder has an ML-KEM key', async () => {
    const kem = ml_kem768.keygen();
    const { service } = build();
    const { id } = await service.create({
      merchantId: 'merchant-1',
      holderEncryptionKey: der(holder.publicKey).toString('hex'),
      holderKemEncryptionKey: `0x${Buffer.from(kem.publicKey).toString('hex')}`,
      merchantAuditPublicKey: der(merchant.publicKey).toString('base64'),
      record,
    });
    const row = await service.get(id);

    expect(row.holderWrap.kem).toBeDefined();
    await expect(unwrapKey(row.holderWrap, holder.privateKey, kycRecordContext(row))).rejects.toThrow();
    const dek = await unwrapKey(row.holderWrap, holder.privateKey, kycRecordContext(row), kem.secretKey);
    expect(JSON.parse(open(row.record, dek, kycRecordContext(row)).toString())).toEqual(record);
  });

  it('lets AIR and the merchant open it only together', async () => {
    const { service } = build();
    const row = await service.get((await create(service)).id);

    const airShare = await unwrapKey(row.airShareWrap, air.privateKey, kycRecordContext(row));
    const merchantShare = await unwrapKey(row.merchantShareWrap, merchant.privateKey, kycRecordContext(row));

    expect(JSON.parse(open(row.record, joinKey(airShare, merchantShare), kycRecordContext(row)).toString())).toEqual(
      record,
    );
    expect(() => open(row.record, airShare, kycRecordContext(row))).toThrow();
    expect(() => open(row.record, merchantShare, kycRecordContext(row))).toThrow();
  });

  it.each([
    ['a holder key that is not a key', { holderEncryptionKey: 'abcd' }],
    ['a holder ML-KEM key of the wrong size', { holderKemEncryptionKey: '0xabcd' }],
    ["AIR's audit key as the merchant key", { merchantAuditPublicKey: der(air.publicKey).toString('base64') }],
    [
      'a merchant key on another curve',
      { merchantAuditPublicKey: der(generateKeyPairSync('ec', { namedCurve: 'P-384' }).publicKey).toString('base64') },
    ],
  ])('answers 400 for %s', async (_name, patch) => {
    const { service, stored } = build();
    await expect(
      service.create({
        merchantId: 'merchant-1',
        holderEncryptionKey: der(holder.publicKey).toString('hex'),
        merchantAuditPublicKey: der(merchant.publicKey).toString('base64'),
        record,
        ...patch,
      }),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(stored).toHaveLength(0);
  });

  it('refuses to store records when the AIR audit key is not configured', async () => {
    const { service, stored } = build(null);

    await expect(create(service)).rejects.toThrow('AIR_AUDIT_PUBLIC_KEY is not configured');
    expect(stored).toHaveLength(0);
  });

  it('refuses to start with an X25519 AIR audit key (it must be P-256)', () => {
    expect(() => build(der(generateKeyPairSync('x25519').publicKey).toString('base64'))).toThrow(
      'AIR_AUDIT_PUBLIC_KEY must be a P-256 key',
    );
  });

  it('binds every wrap to its record', async () => {
    const { service } = build();
    const first = await service.get((await create(service)).id);
    const second = await service.get((await create(service)).id);

    await expect(unwrapKey(first.holderWrap, holder.privateKey, kycRecordContext(second))).rejects.toThrow();
  });

  it('404s an unknown record', async () => {
    const { service } = build();
    await expect(service.get('00000000-0000-0000-0000-000000000000')).rejects.toThrow('KYC record not found');
  });
});
