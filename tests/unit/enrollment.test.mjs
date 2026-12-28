import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Secret, TOTP } from 'otpauth';

import plugin from '../../dist/server/index.mjs';
import { createMockStrapi } from '../helpers/mock-strapi.mjs';

describe('Enrollment', () => {
  it('does not let abandoned setup data replace active MFA', async () => {
    const { strapi, tempSecrets } = createMockStrapi();
    globalThis.strapi = strapi;

    // Setup user 70 with TOTP
    const s70 = await plugin.services.secret.setupTemporarySecret('70');
    const step70 = await plugin.services.secret.validateTempToken(
      '70',
      new TOTP({ secret: s70 }).generate()
    );
    await plugin.services.secret.setupFullSecret('70', step70);

    // Abandoned mfa-temp row cannot overwrite active MFA
    tempSecrets.set('70', {
      id: 777,
      documentId: 'temp-70',
      secret: strapi.service('admin::encryption').encrypt(new Secret({ size: 20 }).base32),
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      attempts: 0,
    });
    await assert.rejects(
      () => plugin.services.secret.setupFullSecret('70', step70),
      /MFA is already enabled/
    );
    await assert.rejects(
      () => plugin.services.secret.enableEmailMFA('70'),
      /MFA is already enabled/
    );
  });

  it('rejects and deletes an expired setup secret', async () => {
    const { strapi, tempSecrets } = createMockStrapi();
    globalThis.strapi = strapi;

    // Expired mfa-temp rejected & deleted
    const s71 = await plugin.services.secret.setupTemporarySecret('71');
    tempSecrets.get('71').expires_at = new Date(Date.now() - 1000).toISOString();
    assert.equal(
      await plugin.services.secret.validateTempToken('71', new TOTP({ secret: s71 }).generate()),
      null
    );
    assert.equal(tempSecrets.has('71'), false);
  });

  it('rejects and deletes a setup secret after too many attempts', async () => {
    const { strapi, tempSecrets } = createMockStrapi();
    globalThis.strapi = strapi;

    // Attempt-exhausted mfa-temp rejected & deleted
    const s72 = await plugin.services.secret.setupTemporarySecret('72');
    for (let i = 0; i < 5; i++) {
      assert.equal(await plugin.services.secret.validateTempToken('72', '000000'), null);
    }
    assert.equal(
      await plugin.services.secret.validateTempToken('72', new TOTP({ secret: s72 }).generate()),
      null
    );
    assert.equal(tempSecrets.has('72'), false);
  });
});
