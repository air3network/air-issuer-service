import { readFileSync } from 'fs';
import { join } from 'path';

import type { EntityManager } from '@mikro-orm/postgresql';
import type { ConfigService } from '@nestjs/config';

import type { V2AuthService } from '../air-api/service/v2-auth.service';
import type { DStorageAPIService } from '../dstorage/services/dstorage-api.service';
import type { SdJwtVcService } from '../sd-jwt/services/sd-jwt-vc.service';
import type { PartnerJwtService } from '../services/partner-jwt.service';

import { IssuerService } from './issuer.service';

// MikroORM 7 and the issuer's runtime dependencies are ESM, which this repo's
// Jest config does not transform; the issuance paths only need them as stubs.
jest.mock('@mikro-orm/postgresql', () => ({ raw: jest.fn() }));
jest.mock('./entities/credential-issuance.entity', () => ({ CredentialIssuance: class {} }));
jest.mock('../air-api/service/v2-auth.service', () => ({ V2AuthService: class {} }));
jest.mock('../dstorage/services/dstorage-api.service', () => ({ DStorageAPIService: class {} }));
jest.mock('../sd-jwt/services/sd-jwt-vc.service', () => ({ SdJwtVcService: class {} }));
jest.mock('../services/partner-jwt.service', () => ({ PartnerJwtService: class {} }));
jest.mock('./sd-jwt-vc-schemas', () => ({
  __esModule: true,
  default: [
    {
      schemaId: 'schema-1',
      issue: () =>
        Promise.resolve({
          id: 'cred-1',
          credentialIssuance: { expiresAt: new Date(Date.now() + 86_400_000) },
          credential: 'sd-jwt',
        }),
    },
  ],
}));
jest.mock('./sd-jwt-vc-schemas/dynamic-schema', () => ({
  DynamicSchema: class {
    issue() {
      return Promise.resolve({
        id: 'cred-1',
        credentialIssuance: { expiresAt: new Date(Date.now() + 86_400_000) },
        credential: 'sd-jwt',
      });
    }
  },
}));

type CreateObjectBody = { kemCiphertext?: string; holderDid: string };

const vector = JSON.parse(
  readFileSync(join(__dirname, '..', 'common', 'utils', '__fixtures__', 'envelope-v2-vector.json'), 'utf8'),
) as { derived: { holderX25519PublicSpkiHex: string; holderMlKemPublicHex: string } };

const HOLDER_DID = 'did:key:holder';
const MALFORMED_KEYS = ['', `0x${'ab'.repeat(1183)}`];

let createObject: jest.Mock;
let initializeUser: jest.Mock;
let flag: string | undefined;

function makeService() {
  const em = {
    transactional: jest.fn((fn: (em: unknown) => Promise<unknown>) => fn(em)),
    persist: jest.fn(() => ({ flush: jest.fn().mockResolvedValue(undefined) })),
  };
  createObject = jest.fn().mockResolvedValue({ data: { id: 'obj-1' } });
  return new IssuerService(
    // tsc needs the cast; ESLint can't resolve MikroORM's types (as in issuer.service.ts).
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-assertion
    em as unknown as EntityManager,
    { createObject } as unknown as DStorageAPIService,
    {
      generateJwt: jest.fn().mockResolvedValue('partner-jwt'),
      generateDstorageJwt: jest.fn().mockResolvedValue('dstorage-jwt'),
    } as unknown as PartnerJwtService,
    { initializeUser } as unknown as V2AuthService,
    {} as SdJwtVcService,
    { get: jest.fn(() => flag) } as unknown as ConfigService,
  );
}

const body = () => (createObject.mock.calls[0] as [CreateObjectBody])[0];

beforeEach(() => {
  flag = 'true';
});

describe('IssuerService.issueVc (envelope v2)', () => {
  const issue = (kemEncryptionKey?: string) =>
    makeService().issueVc('schema-1', {
      userId: 'user-1',
      holderDID: HOLDER_DID,
      encryptionKey: vector.derived.holderX25519PublicSpkiHex,
      kemEncryptionKey,
    });

  it('emits v2 and passes kemCiphertext to dstorage when the caller sends kemEncryptionKey', async () => {
    await issue(vector.derived.holderMlKemPublicHex);
    expect(Buffer.from(body().kemCiphertext ?? '', 'base64')).toHaveLength(1088);
    expect(body().holderDid).toBe(HOLDER_DID);
  });

  it('emits v1 without kemEncryptionKey', async () => {
    await issue(undefined);
    expect(body()).not.toHaveProperty('kemCiphertext');
  });

  it.each(MALFORMED_KEYS)('fails on malformed key %p instead of downgrading', async (key) => {
    await expect(issue(key)).rejects.toThrow(/1184/);
    expect(createObject).not.toHaveBeenCalled();
  });

  it.each([undefined, 'false', 'TRUE', ' true'])('ignores the key while the flag is %p', async (value) => {
    flag = value;
    await issue(vector.derived.holderMlKemPublicHex);
    expect(body()).not.toHaveProperty('kemCiphertext');
  });
});

describe('IssuerService.adminIssueVc (envelope v2)', () => {
  const params = {
    userId: 'holder@example.com',
    schemaId: 'schema-1',
    expiration: new Date(Date.now() + 86_400_000).toISOString(),
    vct: 'https://example.com/vct',
    credentialSubject: { name: 'Alice' },
  };

  function realmReturns(kemPublicKey: string | null | undefined) {
    initializeUser = jest.fn().mockResolvedValue({
      data: {
        userId: 'user-1',
        did: HOLDER_DID,
        publicKey: vector.derived.holderX25519PublicSpkiHex,
        status: null,
        signingKey: null,
        ...(kemPublicKey !== undefined ? { kemPublicKey } : {}),
      },
    });
  }

  it('emits v2 when realm returns the holder kemPublicKey and the flag is on', async () => {
    realmReturns(vector.derived.holderMlKemPublicHex);
    await makeService().adminIssueVc(params);

    expect(Buffer.from(body().kemCiphertext ?? '', 'base64')).toHaveLength(1088);
    expect(body().holderDid).toBe(HOLDER_DID);
  });

  it.each([null, undefined])('emits v1 when realm returns %p', async (kemPublicKey) => {
    realmReturns(kemPublicKey);
    await makeService().adminIssueVc(params);
    expect(body()).not.toHaveProperty('kemCiphertext');
  });

  it.each(MALFORMED_KEYS)('fails when realm returns malformed key %p instead of downgrading', async (key) => {
    realmReturns(key);
    await expect(makeService().adminIssueVc(params)).rejects.toThrow(/1184/);
    expect(createObject).not.toHaveBeenCalled();
  });

  it('emits v1 with the flag off even when realm returns a key', async () => {
    flag = undefined;
    realmReturns(vector.derived.holderMlKemPublicHex);
    await makeService().adminIssueVc(params);
    expect(body()).not.toHaveProperty('kemCiphertext');
  });
});
