import { defineEntity, p } from '@mikro-orm/postgresql';

export const SdJwtVcSchema = defineEntity({
  name: 'SdJwtVc',
  properties: {
    id: p.bigint().primary(),
    holder: p.text().index(),
    /** Plaintext SD-JWT; null unless SD_JWT_DISCARD_ISSUED_COPY=false */
    jwt: p.text().nullable(),
    /** sha-256 (hex) of the issuer-signed JWT, without disclosures */
    jwtHash: p.text().nullable(),
    nonce: p.bigint<'string'>().unique(),
    revoked: p.boolean().default(false),
    createdAt: p.datetime().defaultRaw('NOW()'),
    updatedAt: p.datetime().defaultRaw('NOW()'),
  },
});

export class SdJwtVc extends SdJwtVcSchema.class {}

SdJwtVcSchema.setClass(SdJwtVc);
