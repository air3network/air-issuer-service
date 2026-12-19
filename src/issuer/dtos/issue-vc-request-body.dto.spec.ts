import 'reflect-metadata';
import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';

import { IssueVcRequestBodyDto } from './issue-vc-request-body.dto';

const KEM_HEX = 'ab'.repeat(1184);

const base = {
  holderDID: 'did:air:id:test:1AbCdEfGhIjKlMnOpQrStUvWxYz123456789',
  encryptionKey: '302a300506032b656e032100' + '11'.repeat(32),
  userId: 'user-1',
  schemaId: 'schema-1',
};

async function errorsFor(extra: Record<string, unknown>) {
  const errors = await validate(plainToInstance(IssueVcRequestBodyDto, { ...base, ...extra }));
  return errors.filter((e) => e.property === 'kemEncryptionKey');
}

describe('IssueVcRequestBodyDto kemEncryptionKey', () => {
  it('is optional', async () => {
    expect(await errorsFor({})).toHaveLength(0);
  });

  it('accepts null (not provisioned)', async () => {
    expect(await errorsFor({ kemEncryptionKey: null })).toHaveLength(0);
  });

  it('accepts 0x-prefixed and bare 1184-byte hex', async () => {
    expect(await errorsFor({ kemEncryptionKey: `0x${KEM_HEX}` })).toHaveLength(0);
    expect(await errorsFor({ kemEncryptionKey: KEM_HEX })).toHaveLength(0);
  });

  it.each([
    ['too short', `0x${'ab'.repeat(1183)}`],
    ['too long', `0x${'ab'.repeat(1185)}`],
    ['odd length', `0x${KEM_HEX}a`],
    ['non-hex', `0x${'zz'.repeat(1184)}`],
    ['empty', ''],
    ['not a string', 1184],
  ])('rejects %s', async (_name, value) => {
    expect((await errorsFor({ kemEncryptionKey: value })).length).toBeGreaterThan(0);
  });
});
