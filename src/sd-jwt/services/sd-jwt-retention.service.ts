import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, KeyObject } from 'node:crypto';

import { parseRecipientKey, sealWithShares } from '../../common/crypto/key-wrap';
import { SdJwtVc } from '../entities/sd-jwt-vc.entity';

/** sha-256 (hex) of the issuer-signed JWT, excluding disclosures and key binding. */
export function issuerJwtHash(sdJwt: string): string {
  return createHash('sha256').update(sdJwt.split('~')[0], 'utf-8').digest('hex');
}

/**
 * What the issuer keeps of each SD-JWT it issues. Nothing in the service reads
 * the stored SD-JWT after issuance; revocation and status lists use id, nonce
 * and revoked.
 *
 * SD_JWT_DISCARD_ISSUED_COPY unset or "true": keep only a hash. "false": keep
 * a copy, sealed so that the issuer and AIR can open it only together when both
 * retention keys are set, otherwise in plaintext (the previous behaviour). Rows
 * stored before are left as they are.
 */
@Injectable()
export class SdJwtRetentionService {
  readonly keepCopy: boolean;
  private readonly recipients?: [issuer: KeyObject, air: KeyObject];

  constructor(configService: ConfigService) {
    const flag = configService.get<string>('SD_JWT_DISCARD_ISSUED_COPY')?.trim().toLowerCase() ?? 'true';
    if (flag !== 'true' && flag !== 'false') {
      throw new Error('SD_JWT_DISCARD_ISSUED_COPY must be "true" or "false"');
    }
    this.keepCopy = flag === 'false';

    const issuerKey = configService.get<string>('ISSUER_RETENTION_PUBLIC_KEY');
    const airKey = configService.get<string>('AIR_RETENTION_PUBLIC_KEY');
    if (!this.keepCopy) return;
    if (!!issuerKey !== !!airKey) {
      throw new Error('Set both ISSUER_RETENTION_PUBLIC_KEY and AIR_RETENTION_PUBLIC_KEY, or neither');
    }
    if (issuerKey && airKey) {
      this.recipients = [
        parseRecipientKey(Buffer.from(issuerKey, 'base64'), 'ISSUER_RETENTION_PUBLIC_KEY'),
        parseRecipientKey(Buffer.from(airKey, 'base64'), 'AIR_RETENTION_PUBLIC_KEY'),
      ];
      if (this.recipients[0].equals(this.recipients[1])) {
        throw new Error('ISSUER_RETENTION_PUBLIC_KEY and AIR_RETENTION_PUBLIC_KEY must be different keys');
      }
    }
  }

  /** Sets the retained fields on a newly issued SD-JWT's row (its id is already assigned). */
  async apply(row: SdJwtVc, sdJwt: string): Promise<void> {
    row.jwtHash = issuerJwtHash(sdJwt);
    row.jwt = this.keepCopy && !this.recipients ? sdJwt : null;
    row.jwtEnvelope = this.recipients
      ? await sealWithShares(Buffer.from(sdJwt, 'utf-8'), this.recipients, `sd_jwt_vc.${row.id}`)
      : null;
  }
}
