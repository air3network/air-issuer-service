import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash } from 'node:crypto';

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
 * a plaintext copy (the previous behaviour). Rows stored before are left as
 * they are.
 */
@Injectable()
export class SdJwtRetentionService {
  readonly keepCopy: boolean;

  constructor(configService: ConfigService) {
    const flag = configService.get<string>('SD_JWT_DISCARD_ISSUED_COPY')?.trim().toLowerCase() ?? 'true';
    if (flag !== 'true' && flag !== 'false') {
      throw new Error('SD_JWT_DISCARD_ISSUED_COPY must be "true" or "false"');
    }
    this.keepCopy = flag === 'false';
  }

  /** Sets the retained fields on a newly issued SD-JWT's row. */
  apply(row: SdJwtVc, sdJwt: string): void {
    row.jwtHash = issuerJwtHash(sdJwt);
    row.jwt = this.keepCopy ? sdJwt : null;
  }
}
