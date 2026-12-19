import { IsBase64, IsHexadecimal, IsNotEmpty, IsObject, IsOptional, IsString, MaxLength } from 'class-validator';

export class CreateKycRecordDto {
  /** The merchant the check was done for. */
  @IsString()
  @IsNotEmpty()
  @MaxLength(255)
  merchantId!: string;

  /** Holder's X25519 or P-256 public key, SPKI DER as hex (same format as issue-vc `encryptionKey`). */
  @IsHexadecimal()
  @MaxLength(512)
  holderEncryptionKey!: string;

  /**
   * Holder's ML-KEM-768 public key, as realm publishes it (`kemEncryptionKey`: hex of the raw
   * 1184 bytes, 0x optional). With it, the holder's wrap is hybrid post-quantum.
   */
  @IsOptional()
  @IsHexadecimal()
  @MaxLength(2370)
  holderKemEncryptionKey?: string;

  /** Merchant's audit public key, X25519 or P-256 SPKI DER as base64. */
  @IsBase64()
  @MaxLength(512)
  merchantAuditPublicKey!: string;

  /** The KYC record as checked: extracted fields, result, and any images (base64). Encrypted before storage. */
  @IsObject()
  record!: Record<string, unknown>;
}
