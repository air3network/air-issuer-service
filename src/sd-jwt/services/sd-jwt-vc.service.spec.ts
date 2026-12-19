import { EntityManager } from '@mikro-orm/postgresql';
import { ConfigService } from '@nestjs/config';
import { generateKeyPairSync } from 'node:crypto';

import { DidService } from '../../services/did.service';
import { SdJwtVc } from '../entities/sd-jwt-vc.entity';
import { issuerJwtHash, SdJwtRetentionService } from './sd-jwt-retention.service';
import { SdJwtVcService } from './sd-jwt-vc.service';
import { TokenStatusListService } from './token-status-list.service';

const issuerKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });

function setup(opts: { env?: Record<string, string | undefined>; partitionSize?: number } = {}) {
  const env: Record<string, string | undefined> = {
    ISSUER_ORIGIN: 'https://issuer.example',
    PARTNER_PRIVATE_KEY_KID: 'kid-1',
    PARTNER_PRIVATE_KEY_DER: issuerKey.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
    ...opts.env,
  };
  const config = {
    get: (k: string) => env[k],
    getOrThrow: (k: string) => {
      if (env[k] === undefined) throw new Error(`missing ${k}`);
      return env[k];
    },
  } as unknown as ConfigService;

  const persisted: SdJwtVc[] = [];
  const snapshots: Array<Pick<SdJwtVc, 'jwt' | 'jwtHash' | 'jwtEnvelope'>> = [];
  let nextId = 41n;
  const em = {
    persist: (row: SdJwtVc) => ({
      flush: () => {
        if (row.id === undefined) row.id = String(++nextId) as unknown as SdJwtVc['id'];
        if (!persisted.includes(row)) persisted.push(row);
        snapshots.push({ jwt: row.jwt, jwtHash: row.jwtHash, jwtEnvelope: row.jwtEnvelope });
        return Promise.resolve();
      },
    }),
  } as unknown as EntityManager;

  const did = { getIssuerDid: () => 'did:web:issuer.example' } as unknown as DidService;
  const tsl = { partitionSize: opts.partitionSize } as unknown as TokenStatusListService;
  const retention = new SdJwtRetentionService(config);

  return { service: new SdJwtVcService(config, em, did, tsl, retention), persisted, snapshots };
}

async function issue(service: SdJwtVcService) {
  await service.onModuleInit();
  return service.issue(
    { vct: 'https://issuer.example/vct/membership', sub: 'did:key:holder', tier: 'gold' },
    { _sd: ['tier'] },
  );
}

describe('SdJwtVcService.issue', () => {
  it('returns the SD-JWT to the caller but stores only its hash by default', async () => {
    const { service, persisted, snapshots } = setup();

    const sdJwt = await issue(service);

    expect(sdJwt.split('~').length).toBeGreaterThan(1);
    expect(persisted).toHaveLength(1);
    const row = persisted[0];
    expect(row.jwt).toBeNull();
    expect(row.jwtEnvelope).toBeNull();
    expect(row.jwtHash).toBe(issuerJwtHash(sdJwt));
    expect(row.holder).toBe('did:key:holder');
    // The final write carries no plaintext; only the 'pending' placeholder was ever stored.
    expect(snapshots.map((s) => s.jwt)).toEqual(['pending', null]);
  });

  it('keeps a plaintext copy when SD_JWT_DISCARD_ISSUED_COPY=false without retention keys', async () => {
    const { service, persisted } = setup({ env: { SD_JWT_DISCARD_ISSUED_COPY: 'false' } });

    const sdJwt = await issue(service);

    expect(persisted[0].jwt).toBe(sdJwt);
  });

  it('still derives the status list index from the row id', async () => {
    const { service } = setup({ partitionSize: 10 });

    const sdJwt = await issue(service);

    const payload = JSON.parse(Buffer.from(sdJwt.split('.')[1], 'base64url').toString('utf-8')) as {
      status?: unknown;
    };
    // first row id is 42 -> index 41 -> partition 4, idx 1
    expect(payload.status).toEqual({ status_list: { idx: 1, uri: 'https://issuer.example/statuslist/4' } });
  });
});
