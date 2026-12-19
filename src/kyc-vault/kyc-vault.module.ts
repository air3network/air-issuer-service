import { Module } from '@nestjs/common';

import { KycVaultController } from './kyc-vault.controller';
import { KycVaultService } from './kyc-vault.service';

@Module({
  controllers: [KycVaultController],
  providers: [KycVaultService],
})
export class KycVaultModule {}
