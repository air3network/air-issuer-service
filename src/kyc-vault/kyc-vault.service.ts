import { EntityManager } from '@mikro-orm/postgresql';
import {
  BadRequestException,
  Injectable,
  Logger,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { KeyObject, randomUUID } from 'node:crypto';

import { parseKemPublicKey, parseRecipientKey, sealWithShares } from '../common/crypto/key-wrap';
import { hexStrToBuffer } from '../common/utils/string';
import { CreateKycRecordDto } from './dto/create-kyc-record.dto';
import { KycRecord } from './kyc-record.entity';

/** Binds a record's ciphertext and every wrap to its row. */
export const kycRecordContext = (row: { id: string; merchantId: string }) => `kyc_record.${row.id}.${row.merchantId}`;

/** A key the caller sent: a bad one is the caller's error (400), not ours. */
function clientKey<T>(parse: () => T, name: string): T {
  try {
    return parse();
  } catch (err) {
    throw new BadRequestException(err instanceof Error ? err.message : `${name} is invalid`);
  }
}

@Injectable()
export class KycVaultService {
  private readonly logger = new Logger(KycVaultService.name);
  private readonly airKey?: KeyObject;

  constructor(
    configService: ConfigService,
    private readonly entityManager: EntityManager,
  ) {
    const airKey = configService.get<string>('AIR_AUDIT_PUBLIC_KEY');
    if (!airKey) return;
    this.airKey = parseRecipientKey(Buffer.from(airKey, 'base64'), 'AIR_AUDIT_PUBLIC_KEY');
    // AIR keeps its audit key in an HSM or KMS, which typically does P-256 key agreement but not X25519.
    if (this.airKey.asymmetricKeyType !== 'ec') throw new Error('AIR_AUDIT_PUBLIC_KEY must be a P-256 key');
  }

  /** Encrypts the record in memory and stores only ciphertext and wrapped keys. */
  async create(dto: CreateKycRecordDto): Promise<{ id: string }> {
    if (!this.airKey) throw new ServiceUnavailableException('AIR_AUDIT_PUBLIC_KEY is not configured');
    const holder = clientKey(
      () => parseRecipientKey(hexStrToBuffer(dto.holderEncryptionKey), 'holderEncryptionKey'),
      'holderEncryptionKey',
    );
    const holderKem =
      dto.holderKemEncryptionKey === undefined
        ? undefined
        : clientKey(
            () => parseKemPublicKey(dto.holderKemEncryptionKey!, 'holderKemEncryptionKey'),
            'holderKemEncryptionKey',
          );
    const merchant = clientKey(
      () => parseRecipientKey(Buffer.from(dto.merchantAuditPublicKey, 'base64'), 'merchantAuditPublicKey'),
      'merchantAuditPublicKey',
    );
    if (merchant.equals(this.airKey))
      throw new BadRequestException("merchantAuditPublicKey must not be AIR's audit key");

    const row = new KycRecord();
    row.id = randomUUID();
    row.merchantId = dto.merchantId;
    const plaintext = Buffer.from(JSON.stringify(dto.record), 'utf-8');
    try {
      const sealed = await sealWithShares(plaintext, [this.airKey, merchant], kycRecordContext(row), holder, holderKem);
      row.record = sealed.record;
      [row.airShareWrap, row.merchantShareWrap] = sealed.shares;
      row.holderWrap = sealed.wholeKey!;
    } finally {
      plaintext.fill(0);
    }
    await this.entityManager.fork().persist(row).flush();
    this.logger.log(`KYC record ${row.id} stored for merchant ${row.merchantId}`);
    return { id: row.id };
  }

  async get(id: string): Promise<KycRecord> {
    const row = await this.entityManager.fork().findOne(KycRecord, { id });
    if (!row) throw new NotFoundException('KYC record not found');
    this.logger.log(`KYC record ${row.id} read (merchant ${row.merchantId})`);
    return row;
  }
}
