/**
 * Opens a KYC vault record for a regulatory audit, offline. Needs both halves
 * of the record key: AIR's share, released by AIR for an approved audit and
 * wrapped to the auditor's key (see rewrapShare), and the merchant's
 * share, opened here with the merchant's audit private key.
 *
 * Inputs: the GET /kyc-records/:id response; AIR's released share; the auditor
 * and merchant private keys as PKCS8 DER in base64 text files.
 *
 *   npx tsx scripts/kyc-audit-open.ts --record record.json --air-share air-share.json --auditor-key auditor.b64 --merchant-key merchant.b64
 */
import { createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';

import { joinKey, KeyWrap, open, Sealed, unwrapKey } from '../src/common/crypto/key-wrap';
import { kycRecordContext } from '../src/kyc-vault/kyc-vault.service';

const { values } = parseArgs({
  options: {
    record: { type: 'string' },
    'air-share': { type: 'string' },
    'auditor-key': { type: 'string' },
    'merchant-key': { type: 'string' },
  },
});

const file = (name: keyof typeof values) => {
  const path = values[name];
  if (!path) throw new Error(`--${name} is required`);
  return readFileSync(path, 'utf-8');
};
const privateKey = (name: keyof typeof values) =>
  createPrivateKey({ key: Buffer.from(file(name).trim(), 'base64'), format: 'der', type: 'pkcs8' });

async function main() {
  const row = JSON.parse(file('record')) as {
    id: string;
    merchantId: string;
    record: Sealed;
    merchantShareWrap: KeyWrap;
  };
  const context = kycRecordContext(row);
  const airShare = await unwrapKey(JSON.parse(file('air-share')) as KeyWrap, privateKey('auditor-key'), context);
  const merchantShare = await unwrapKey(row.merchantShareWrap, privateKey('merchant-key'), context);
  const dek = joinKey(airShare, merchantShare);
  process.stdout.write(`${open(row.record, dek, context).toString('utf-8')}\n`);
  dek.fill(0);
}

main().catch((err: unknown) => {
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
