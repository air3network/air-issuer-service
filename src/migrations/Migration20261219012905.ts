import { Migration } from '@mikro-orm/migrations';

export class Migration20261219012905 extends Migration {

  override up(): void | Promise<void> {
    this.addSql(`create table "kyc_record" ("id" uuid not null, "merchant_id" text not null, "record" jsonb not null, "holder_wrap" jsonb not null, "air_share_wrap" jsonb not null, "merchant_share_wrap" jsonb not null, "created_at" timestamptz not null default now(), primary key ("id"));`);
    this.addSql(`create index "kyc_record_merchant_id_index" on "kyc_record" ("merchant_id");`);
    this.addSql(`alter table "sd_jwt_vc" add "jwt_envelope" jsonb null;`);
  }

  override down(): void | Promise<void> {
    this.addSql(`alter table "sd_jwt_vc" drop column "jwt_envelope";`);
    this.addSql(`drop table if exists "kyc_record" cascade;`);
  }

}
