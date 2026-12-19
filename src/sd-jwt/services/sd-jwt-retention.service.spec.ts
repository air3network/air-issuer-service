import { ConfigService } from '@nestjs/config';

import { SdJwtVc } from '../entities/sd-jwt-vc.entity';
import { issuerJwtHash, SdJwtRetentionService } from './sd-jwt-retention.service';

const SD_JWT = 'eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ0ZXN0In0.c2ln~WyJzYWx0IiwibmFtZSIsIkFsaWNlIl0~';

const build = (env: Record<string, string | undefined>) =>
  new SdJwtRetentionService({ get: (key: string) => env[key] } as unknown as ConfigService);

const newRow = () => Object.assign(new SdJwtVc(), { id: '42', jwt: 'pending' });

describe('SdJwtRetentionService', () => {
  it.each([undefined, 'true', ' TRUE ', 'false'])('accepts SD_JWT_DISCARD_ISSUED_COPY=%p', (flag) => {
    expect(build({ SD_JWT_DISCARD_ISSUED_COPY: flag }).keepCopy).toBe(flag === 'false');
  });

  it.each(['0', 'no', 'yes'])('refuses to start on SD_JWT_DISCARD_ISSUED_COPY=%p', (flag) => {
    expect(() => build({ SD_JWT_DISCARD_ISSUED_COPY: flag })).toThrow('must be "true" or "false"');
  });

  it('by default keeps only the hash', () => {
    const row = newRow();
    build({}).apply(row, SD_JWT);

    expect(row).toMatchObject({ jwt: null, jwtHash: issuerJwtHash(SD_JWT) });
  });

  it('with SD_JWT_DISCARD_ISSUED_COPY=false keeps plaintext, as before', () => {
    const row = newRow();
    build({ SD_JWT_DISCARD_ISSUED_COPY: 'false' }).apply(row, SD_JWT);

    expect(row).toMatchObject({ jwt: SD_JWT, jwtHash: issuerJwtHash(SD_JWT) });
  });

  it('hashes only the issuer-signed JWT', () => {
    expect(issuerJwtHash(SD_JWT)).toBe(issuerJwtHash(`${SD_JWT.split('~')[0]}~`));
    expect(issuerJwtHash(SD_JWT)).toMatch(/^[0-9a-f]{64}$/);
  });
});
