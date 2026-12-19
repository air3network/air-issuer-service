import { Body, Controller, Get, Header, HttpCode, Param, Post, Query, UseGuards } from '@nestjs/common';
import { AdminApiKeyGuard } from './common/guards/admin-api-key.guard';
import { ApiKeyGuard } from './common/guards/api-key.guard';

import { IssuerService } from './issuer/issuer.service';
import { TokenStatusListService } from './sd-jwt/services/token-status-list.service';

import { AdminIssueVcRequestBodyDto } from './issuer/dtos/admin-issue-vc-request-body.dto';
import { AvailableVcRequestBodyDto } from './issuer/dtos/available-vc-request-body.dto';
import { IssuanceHistoryRequestQueryDto } from './issuer/dtos/issuance-history-request-query.dto';
import { IssueVcRequestBodyDto } from './issuer/dtos/issue-vc-request-body.dto';
import { NonceParamDto } from './issuer/dtos/nonce-param.dto';
import { NonceRequestBodyDto } from './issuer/dtos/nonce-request-body.dto';
import { RevocationStatusRequestQueryDto } from './issuer/dtos/revocation-status-request-query-dto';
import { StatusListRequestParamDto } from './issuer/dtos/status-list-request-param.dto';

@Controller()
export class AppController {
  constructor(
    private readonly issuerService: IssuerService,
    private readonly tokenStatusListService: TokenStatusListService,
  ) {}

  @UseGuards(ApiKeyGuard)
  @Post('available-vc')
  async availableVc(@Body() body: AvailableVcRequestBodyDto) {
    return await this.issuerService.availableVc(
      {
        holderDID: body.holderDID,
        pubKey: body.pubKey,
        userId: body.userId,
      },
      {
        schemaId: body.schemaId,
        proofType: body.proofType,
      },
    );
  }

  @UseGuards(ApiKeyGuard)
  @Post('issue-vc')
  async issueVc(@Body() body: IssueVcRequestBodyDto) {
    return await this.issuerService.issueVc(
      body.schemaId,
      {
        holderDID: body.holderDID,
        encryptionKey: body.encryptionKey ?? body.pubKey,
        kemEncryptionKey: body.kemEncryptionKey ?? undefined,
        userId: body.userId,
        signingKey: body.signingKey ?? undefined,
      },
      body.proofType,
    );
  }

  @Get('statuslist/:partition')
  @Header('content-type', 'application/statuslist+jwt')
  async statusList(@Param() { partition }: StatusListRequestParamDto) {
    return this.tokenStatusListService.fetchTSLPartition(partition);
  }

  @Get('revocation-status/:nonce')
  async revocationStatus(@Param() { nonce }: NonceParamDto) {
    return await this.issuerService.revocationStatus(nonce);
  }

  @UseGuards(AdminApiKeyGuard)
  @Get('admin/issuance-history')
  async adminIssuanceHistory(@Query() query: IssuanceHistoryRequestQueryDto) {
    return await this.issuerService.issuanceHistory(query ?? {});
  }

  @UseGuards(AdminApiKeyGuard)
  @Post('admin/issue-vc')
  async adminIssueVc(@Body() body: AdminIssueVcRequestBodyDto) {
    await this.issuerService.adminIssueVc({
      userId: body.userId,
      schemaId: body.schemaId,
      expiration: body.expiration,
      vct: body.vct,
      credentialSubject: body.credentialSubject,
      disclosureFrame: body.disclosureFrame,
    });
  }

  @UseGuards(AdminApiKeyGuard)
  @Post('admin/revoke')
  async adminRevoke(@Body() body: NonceRequestBodyDto) {
    await this.issuerService.revoke(body.nonce);
  }

  @UseGuards(AdminApiKeyGuard)
  @Post('admin/publish-token-status-list')
  @HttpCode(200)
  async adminPublishTokenStatusList() {
    await this.tokenStatusListService.publish();
  }
}
