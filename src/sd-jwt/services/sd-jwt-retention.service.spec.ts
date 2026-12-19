import { ConfigService } from '@nestjs/config';
import { generateKeyPairSync, KeyObject } from 'node:crypto';

import { joinKey, open, unwrapKey } from '../../common/crypto/key-wrap';
import { SdJwtVc } from '../entities/sd-jwt-vc.entity';
import { issuerJwtHash, SdJwtRetentionService } from './sd-jwt-retention.service';

const SD_JWT = 'eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ0ZXN0In0.c2ln~WyJzYWx0IiwibmFtZSIsIkFsaWNlIl0~';
const der = (key: KeyObject) => key.export({ format: 'der', type: 'spki' }).toString('base64');

const build = (env: Record<string, string | undefined>) =>
  new SdJwtRetentionService({ get: (key: string) => env[key] } as unknown as ConfigService);

const newRow = () => Object.assign(new SdJwtVc(), { id: '42', jwt: 'pending' });

describe('SdJwtRetentionService', () => {
  const issuer = generateKeyPairSync('x25519');
  const air = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const keep = {
    SD_JWT_DISCARD_ISSUED_COPY: 'false',
    ISSUER_RETENTION_PUBLIC_KEY: der(issuer.publicKey),
    AIR_RETENTION_PUBLIC_KEY: der(air.publicKey),
  };

  it.each([undefined, 'true', ' TRUE ', 'false'])('accepts SD_JWT_DISCARD_ISSUED_COPY=%p', (flag) => {
    expect(build({ SD_JWT_DISCARD_ISSUED_COPY: flag }).keepCopy).toBe(flag === 'false');
  });

  it.each(['0', 'no', 'yes'])('refuses to start on SD_JWT_DISCARD_ISSUED_COPY=%p', (flag) => {
    expect(() => build({ SD_JWT_DISCARD_ISSUED_COPY: flag })).toThrow('must be "true" or "false"');
  });

  it('refuses to start with only one retention key', () => {
    expect(() => build({ SD_JWT_DISCARD_ISSUED_COPY: 'false', AIR_RETENTION_PUBLIC_KEY: der(air.publicKey) })).toThrow(
      'Set both ISSUER_RETENTION_PUBLIC_KEY and AIR_RETENTION_PUBLIC_KEY, or neither',
    );
  });

  it('refuses to start when both retention keys are the same key', () => {
    expect(() => build({ ...keep, ISSUER_RETENTION_PUBLIC_KEY: der(air.publicKey) })).toThrow('must be different keys');
  });

  it('by default keeps only the hash', async () => {
    const row = newRow();
    await build({}).apply(row, SD_JWT);

    expect(row).toMatchObject({ jwt: null, jwtEnvelope: null, jwtHash: issuerJwtHash(SD_JWT) });
  });

  it('with retention keys keeps a copy the issuer and AIR can open only together', async () => {
    const row = newRow();
    await build(keep).apply(row, SD_JWT);

    expect(row.jwt).toBeNull();
    expect(JSON.stringify(row.jwtEnvelope)).not.toContain('Alice');
    const { record, shares } = row.jwtEnvelope!;
    const a = await unwrapKey(shares[0], issuer.privateKey, 'sd_jwt_vc.42');
    const b = await unwrapKey(shares[1], air.privateKey, 'sd_jwt_vc.42');
    expect(open(record, joinKey(a, b), 'sd_jwt_vc.42').toString()).toBe(SD_JWT);
    expect(() => open(record, a, 'sd_jwt_vc.42')).toThrow();
    await expect(unwrapKey(shares[0], issuer.privateKey, 'sd_jwt_vc.43')).rejects.toThrow();
  });

  it('without retention keys keeps plaintext, as before', async () => {
    const row = newRow();
    await build({ SD_JWT_DISCARD_ISSUED_COPY: 'false' }).apply(row, SD_JWT);

    expect(row).toMatchObject({ jwt: SD_JWT, jwtEnvelope: null, jwtHash: issuerJwtHash(SD_JWT) });
  });

  it('hashes only the issuer-signed JWT', () => {
    expect(issuerJwtHash(SD_JWT)).toBe(issuerJwtHash(`${SD_JWT.split('~')[0]}~`));
    expect(issuerJwtHash(SD_JWT)).toMatch(/^[0-9a-f]{64}$/);
  });
});
