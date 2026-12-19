import { defineEntity, p } from '@mikro-orm/postgresql';

import type { KeyWrap, Sealed } from '../common/crypto/key-wrap';

/** An encrypted KYC record. Nothing here is readable without one of the wrapped keys. */
export const KycRecordSchema = defineEntity({
  name: 'KycRecord',
  properties: {
    id: p.uuid().primary(),
    merchantId: p.text().index(),
    record: p.json<Sealed>(),
    holderWrap: p.json<KeyWrap>(),
    airShareWrap: p.json<KeyWrap>(),
    merchantShareWrap: p.json<KeyWrap>(),
    createdAt: p.datetime().defaultRaw('NOW()'),
  },
});

export class KycRecord extends KycRecordSchema.class {}

KycRecordSchema.setClass(KycRecord);
