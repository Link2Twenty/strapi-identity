import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Secret, TOTP } from 'otpauth';

import plugin from '../../dist/server/index.mjs';
import { createMockStrapi } from '../helpers/mock-strapi.mjs';

describe('TOTP secret encryption', () => {
  it('encrypts secrets, migrates old formats and fails closed on corrupt ciphertext', async () => {
    const { strapi, tempSecrets, enrolledUsers } = createMockStrapi();
    globalThis.strapi = strapi;

    // 1. Primary encryption (v1:) via admin::encryption
    const secret = await plugin.services.secret.setupTemporarySecret('77');
    const storedTemp = tempSecrets.get('77')?.secret;
    assert.ok(storedTemp.startsWith('v1:'), `Expected v1: ciphertext, got ${storedTemp}`);
    assert.notEqual(storedTemp, secret.base32);

    const code = new TOTP({ secret }).generate();
    const matchedStep = await plugin.services.secret.validateTempToken('77', code);
    assert.equal(typeof matchedStep, 'number');

    await plugin.services.secret.setupFullSecret('77', matchedStep);
    const storedFull = enrolledUsers.get('77')?.secret;
    assert.ok(storedFull.startsWith('v1:'));
    assert.notEqual(storedFull, secret.base32);
    // Immediate replay of enrollment code is rejected, while next time-step succeeds
    assert.equal(await plugin.services.secret.validateTokenOrRecoveryCode('77', code), false);
    const nextStepCode = new TOTP({ secret }).generate({ timestamp: Date.now() + 30_000 });
    assert.equal(
      await plugin.services.secret.validateTokenOrRecoveryCode('77', nextStepCode),
      true
    );

    // 2. Fallback HKDF encryption (enc-v2:) when admin.secrets.encryptionKey is unset
    const noEncKey = createMockStrapi({ encryptionKey: '' });
    globalThis.strapi = noEncKey.strapi;
    const fallbackSecret = await plugin.services.secret.setupTemporarySecret('88');
    const storedFallback = noEncKey.tempSecrets.get('88')?.secret;
    assert.ok(storedFallback.startsWith('enc-v2:'), `Expected enc-v2:, got ${storedFallback}`);
    assert.notEqual(storedFallback, fallbackSecret.base32);
    assert.equal(
      typeof (await plugin.services.secret.validateTempToken(
        '88',
        new TOTP({ secret: fallbackSecret }).generate()
      )),
      'number'
    );

    // 3. Legacy v0.8.x plaintext base32 secret still verifies and lazily upgrades to v1:
    globalThis.strapi = strapi;
    const legacySecret = new Secret({ size: 20 });
    enrolledUsers.set('90', {
      id: 90,
      documentId: 'doc-90',
      type: 'totp',
      enabled: true,
      secret: legacySecret.base32,
      recovery_codes: [],
    });
    const legacyCode = new TOTP({ secret: legacySecret }).generate();
    assert.equal(await plugin.services.secret.validateTokenOrRecoveryCode('90', legacyCode), true);
    assert.ok(
      enrolledUsers.get('90')?.secret.startsWith('v1:'),
      'Legacy plaintext secret should be lazily re-encrypted to v1:'
    );

    // 4. Corrupted v1: ciphertext fails closed (returns false)
    enrolledUsers.set('91', {
      id: 91,
      documentId: 'doc-91',
      type: 'totp',
      enabled: true,
      secret: 'v1:deadbeefdeadbeefdeadbeefdeadbeef:0000:1111',
      recovery_codes: [],
    });
    assert.equal(await plugin.services.secret.validateTokenOrRecoveryCode('91', '123456'), false);
  });
});
