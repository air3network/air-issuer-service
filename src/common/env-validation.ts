import { plainToInstance } from 'class-transformer';
import { IsIn, IsOptional, IsUrl, Matches, validateSync } from 'class-validator';

class EnvironmentVariables {
  @IsUrl({ protocols: ['http', 'https'], require_protocol: true, require_tld: false })
  @Matches(/.*(?<!\/)$/, { message: 'Must not contain trailing slash' })
  ISSUER_ORIGIN: string;

  @IsIn(['did:web', 'https'])
  @IsOptional()
  SD_JWT_ISS_TYPE: string;
}

export const validateEnv = (config: Record<string, any>): Record<string, any> => {
  const validatedConfig = plainToInstance(EnvironmentVariables, config, {
    enableImplicitConversion: false,
  });

  const errors = validateSync(validatedConfig, {
    skipMissingProperties: false,
    skipNullProperties: false,
    skipUndefinedProperties: false,
  });

  if (errors.length > 0) {
    const message = errors.flatMap((e) => Object.values(e.constraints ?? {})).join('\n- ');
    throw new Error(`ENV Validation\n- ${message}`);
  }

  return config;
};
