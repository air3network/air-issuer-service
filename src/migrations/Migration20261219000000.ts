import { Migration } from '@mikro-orm/migrations';

export class Migration20261219000000 extends Migration {
  override up(): void | Promise<void> {
    this.addSql(`alter table "sd_jwt_vc" alter column "jwt" drop not null;`);
    this.addSql(`alter table "sd_jwt_vc" add "jwt_hash" text null;`);
  }

  override down(): void | Promise<void> {
    this.addSql(`alter table "sd_jwt_vc" drop column "jwt_hash";`);
    // Rows whose plaintext was discarded have no jwt to restore; keep the column nullable.
  }
}
