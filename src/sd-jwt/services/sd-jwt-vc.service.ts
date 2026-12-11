import { EntityManager } from '@mikro-orm/postgresql';
import { Injectable, NotFoundException, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { digest, generateSalt } from '@owf/crypto';
import { DisclosureFrame, HashAlgorithm } from '@sd-jwt/core';
import { SDJwtVcInstance, SdJwtVcPayload } from '@sd-jwt/sd-jwt-vc';
import { base64url, CompactJWSHeaderParameters, FlattenedSign, importPKCS8 } from 'jose';
import { randomBytes, randomUUID } from 'node:crypto';

import { DidService } from '../../services/did.service';
import { TokenStatusListService } from './token-status-list.service';

import { SdJwtVc } from '../entities/sd-jwt-vc.entity';

@Injectable()
export class SdJwtVcService implements OnModuleInit {
  private readonly issuerOrigin = this.configService.getOrThrow<string>('ISSUER_ORIGIN');
  private readonly partnerPrivateKeyAlg = this.configService.get<string>('PARTNER_PRIVATE_KEY_ALG') ?? 'ES256';
  private readonly partnerPrivateKeyDer = this.configService.getOrThrow<string>('PARTNER_PRIVATE_KEY_DER');
  private readonly partnerPrivateKeyKid = this.configService.getOrThrow<string>('PARTNER_PRIVATE_KEY_KID');
  private readonly sdJwtHashAlg = this.configService.get<HashAlgorithm>('SD_JWT_HASH_ALG') ?? 'sha-256';

  private readonly iss: string;
  private readonly header: { kid: string };

  private sdJwtVcInstance!: SDJwtVcInstance;

  constructor(
    private readonly configService: ConfigService,
    private readonly entityManager: EntityManager,
    private readonly didService: DidService,
    private readonly tokenStatusListService: TokenStatusListService,
  ) {
    const scheme = this.configService.get<string>('SD_JWT_ISS_SCHEME')?.toLowerCase() || 'https';

    if (scheme === 'did:web') {
      this.iss = this.didService.getIssuerDid();
      this.header = { kid: `${this.iss}#${this.partnerPrivateKeyKid}` };
    } else {
      this.iss = this.issuerOrigin;
      this.header = { kid: this.partnerPrivateKeyKid };
    }
  }

  async onModuleInit() {
    let pkcs8 = '-----BEGIN PRIVATE KEY-----\n';
    pkcs8 += this.partnerPrivateKeyDer;
    pkcs8 += '\n-----END PRIVATE KEY-----';
    const privateKey = await importPKCS8(pkcs8, this.partnerPrivateKeyAlg);

    this.sdJwtVcInstance = new SDJwtVcInstance({
      hashAlg: this.sdJwtHashAlg,
      signAlg: this.partnerPrivateKeyAlg,
      hasher: digest,
      signer: (data) => this.sign(data, privateKey),
      saltGenerator: generateSalt,
    });
  }

  async issue<Payload extends SdJwtVcPayload>(
    basePayload: Payload,
    disclosureFrame?: DisclosureFrame<Payload>,
    opts?: { em?: EntityManager },
  ) {
    const em = opts?.em ?? this.entityManager;

    const id = `urn:${randomUUID()}`;
    const nonce = BigInt(`0x${randomBytes(8).toString('hex')}`).toString();
    const iat = Math.floor(Date.now() / 1000);

    const payload: Payload = {
      ...basePayload,
      id: basePayload.id ?? id,
      nonce: basePayload.nonce ?? nonce,
      iat: basePayload.iat ?? iat,

      iss: this.iss,
      // cnf: // Must be passed by the caller
    };

    const sdJwtVc = new SdJwtVc();
    sdJwtVc.holder = payload.sub!;
    sdJwtVc.jwt = 'pending';
    sdJwtVc.nonce = payload.nonce as string;
    sdJwtVc.revoked = false;
    sdJwtVc.createdAt = new Date(payload.iat! * 1_000);

    await em.persist(sdJwtVc).flush();

    if (this.tokenStatusListService.partitionSize) {
      const index = Number(sdJwtVc.id) - 1;
      const partition = Math.floor(index / this.tokenStatusListService.partitionSize);

      payload.status = {
        status_list: {
          idx: index % this.tokenStatusListService.partitionSize,
          uri: `${this.issuerOrigin}/statuslist/${partition}`,
        },
      };
    }
    sdJwtVc.jwt = await this.sdJwtVcInstance.issue(payload, disclosureFrame, { header: this.header });

    await em.persist(sdJwtVc).flush();

    return sdJwtVc.jwt;
  }

  private async sign(data: string, privateKey: CryptoKey): Promise<string> {
    const [headerb64, payloadb64] = data.split('.');
    const header = Buffer.from(headerb64, 'base64url').toString('utf-8');
    const protectedHeader = <CompactJWSHeaderParameters>JSON.parse(header);
    const payload = base64url.decode(payloadb64);

    const flattedSign = new FlattenedSign(payload);
    flattedSign.setProtectedHeader(protectedHeader);
    const { signature } = await flattedSign.sign(privateKey);

    return signature;
  }

  async revoke(nonce: string) {
    const sdJwtVc = await this.entityManager.findOne(SdJwtVc, { nonce });
    if (sdJwtVc === null) throw new NotFoundException('Revocation nonce not found');
    if (sdJwtVc.revoked) return sdJwtVc;

    sdJwtVc.revoked = true;
    sdJwtVc.updatedAt = new Date();
    await this.entityManager.persist(sdJwtVc).flush();

    return sdJwtVc;
  }

  async isRevoked(nonce: string): Promise<boolean> {
    return await this.entityManager.count(SdJwtVc, { nonce, revoked: true }).then((e) => e > 0);
  }
}
