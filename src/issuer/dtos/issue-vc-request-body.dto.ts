import {
  IsDefined,
  IsEnum,
  IsHexadecimal,
  IsIn,
  IsNotEmpty,
  IsObject,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  ValidateIf,
  ValidateNested,
} from 'class-validator';

import { KEM_PUBLIC_KEY_HEX_MESSAGE, KEM_PUBLIC_KEY_HEX_PATTERN } from '../../common/utils/encryption';
import { ProofType } from '../enums/proof-type.enum';
import { JsonWebKeyDto } from './json-web-key.dto';

class SigningKeyDto {
  @ValidateNested()
  @IsDefined()
  jwk: JsonWebKeyDto;
}

export class IssueVcRequestBodyDto {
  @IsString()
  @IsNotEmpty()
  // TODO: To be defined
  // @Matches(DID_REGEXP, { message: 'Invalid holderDID Format' })
  holderDID: string;

  @IsString()
  @IsHexadecimal()
  @MaxLength(92)
  @ValidateIf((o) => o.encryptionKey === undefined)
  pubKey: string;

  @IsString()
  @IsHexadecimal()
  @ValidateIf((o) => o.pubKey === undefined)
  encryptionKey?: string;

  /**
   * Holder's raw ML-KEM-768 public key (1184 bytes) as hex (0x prefix optional). When present (and
   * HYBRID_ENVELOPE_V2_ENABLED=true) the credential is encrypted with the hybrid v2 envelope.
   */
  @IsOptional()
  @IsString()
  @Matches(KEM_PUBLIC_KEY_HEX_PATTERN, { message: KEM_PUBLIC_KEY_HEX_MESSAGE })
  kemEncryptionKey?: string | null;

  @ValidateNested()
  @IsDefined()
  @IsObject()
  @IsOptional()
  signingKey: SigningKeyDto;

  @IsString()
  @IsNotEmpty()
  userId: string;

  @IsString()
  @IsNotEmpty()
  schemaId: string;

  @IsOptional()
  @IsNotEmpty()
  @IsIn([ProofType.SD_JWT_VC])
  proofType?: ProofType;
}
