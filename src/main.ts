import { ValidationPipe } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { NestExpressApplication } from '@nestjs/platform-express';
import { json, NextFunction, Request, Response } from 'express';
import { AppModule } from './app.module';
import { ApiKeyGuard } from './common/guards/api-key.guard';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule, { bodyParser: false });
  // First, so the CORS middleware answers browser preflights (which carry no API key).
  app.enableCors();
  // KYC records carry document images (base64); every other route keeps the 100kb default.
  // The API key is checked first, so an unauthenticated client can't make us parse 15mb.
  const apiKey = new ApiKeyGuard(app.get(ConfigService));
  app.use(
    '/kyc-records',
    (req: Request, res: Response, next: NextFunction) => {
      try {
        apiKey.validateRequest(req);
        next();
      } catch {
        res.status(403).json({ statusCode: 403, message: 'Forbidden' });
      }
    },
    json({ limit: '15mb' }),
  );
  app.useBodyParser('json');
  app.useBodyParser('urlencoded', { extended: true });
  app.useGlobalPipes(
    new ValidationPipe({
      transform: true,
      whitelist: true,
      skipMissingProperties: false,
      skipNullProperties: false,
      enableDebugMessages: true,
      transformOptions: {
        enableImplicitConversion: true,
      },
    }),
  );
  await app.listen(process.env.PORT ?? 3000);
}
bootstrap();
