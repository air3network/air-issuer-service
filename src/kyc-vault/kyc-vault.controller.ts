import { Body, Controller, Get, Param, ParseUUIDPipe, Post, UseGuards } from '@nestjs/common';

import { ApiKeyGuard } from '../common/guards/api-key.guard';
import { CreateKycRecordDto } from './dto/create-kyc-record.dto';
import { KycVaultService } from './kyc-vault.service';

@UseGuards(ApiKeyGuard)
@Controller('kyc-records')
export class KycVaultController {
  constructor(private readonly kycVaultService: KycVaultService) {}

  @Post()
  async create(@Body() body: CreateKycRecordDto) {
    return await this.kycVaultService.create(body);
  }

  /** Returns ciphertext and wrapped keys only; opening needs the holder key, or AIR's and the merchant's together. */
  @Get(':id')
  async get(@Param('id', ParseUUIDPipe) id: string) {
    return await this.kycVaultService.get(id);
  }
}
