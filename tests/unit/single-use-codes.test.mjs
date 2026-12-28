import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import { Secret, TOTP } from 'otpauth';

import plugin from '../../dist/server/index.mjs';
import { SECRET, createMockStrapi, createMockCtx } from '../helpers/mock-strapi.mjs';

describe('Single-use codes', () => {
  it('accepts each recovery code once under concurrent use', async () => {
    const { strapi } = createMockStrapi();
    globalThis.strapi = strapi;

    const tempSecret = await plugin.services.secret.setupTemporarySecret('31');
    const step = await plugin.services.secret.validateTempToken(
      '31',
      new TOTP({ secret: tempSecret }).generate()
    );
    const codes = await plugin.services.secret.setupFullSecret('31', step);

    // 5 concurrent identical recovery code submissions -> exactly 1 succeeds
    const sameResults = await Promise.all(
      Array.from({ length: 5 }, () =>
        plugin.services.secret.validateTokenOrRecoveryCode('31', codes[0])
      )
    );
    assert.equal(sameResults.filter(Boolean).length, 1);

    // 2 concurrent distinct recovery codes -> both succeed without overwriting each other
    const distinctResults = await Promise.all([
      plugin.services.secret.validateTokenOrRecoveryCode('31', codes[1]),
      plugin.services.secret.validateTokenOrRecoveryCode('31', codes[2]),
    ]);
    assert.deepEqual(distinctResults, [true, true]);
    assert.equal(await plugin.services.secret.validateTokenOrRecoveryCode('31', codes[1]), false);
    assert.equal(await plugin.services.secret.validateTokenOrRecoveryCode('31', codes[2]), false);
  });

  it('accepts an email passcode once under concurrent use', async () => {
    const { strapi } = createMockStrapi();
    globalThis.strapi = strapi;

    // 5 concurrent identical Email OTP submissions -> exactly 1 succeeds
    const otp = await plugin.services.secret.generateEmailOTP('32', 'login');
    const otpResults = await Promise.all(
      Array.from({ length: 5 }, () => plugin.services.secret.validateEmailOTP('32', otp, 'login'))
    );
    assert.equal(otpResults.filter(Boolean).length, 1);
  });

  it('accepts each MFA challenge once, and rejects blocked users', async () => {
    const totpSecret = new Secret({ size: 20 });
    const adminUsers = new Map([
      ['11', { id: 11, email: 'active@example.com', isActive: true, blocked: false }],
      ['12', { id: 12, email: 'blocked@example.com', isActive: true, blocked: true }],
    ]);
    const { strapi, enrolledUsers, challenges } = createMockStrapi({ adminUsers });
    globalThis.strapi = strapi;
    const ctrl = plugin.controllers.controller({ strapi });

    enrolledUsers.set('11', {
      id: 11,
      documentId: 'doc-11',
      userId: '11',
      type: 'totp',
      enabled: true,
      secret: strapi.service('admin::encryption').encrypt(totpSecret.base32),
      counter: '0',
      recovery_codes: [],
      recovery_version: 0,
    });

    // Missing challenge row rejected by has-mfa
    const missingChallengeCookie = jwt.sign(
      {
        jti: 'missing-jti',
        userId: '11',
        deviceId: 'd1',
        rememberMe: false,
        type: 'mfa',
        mfaType: 'totp',
      },
      SECRET
    );
    assert.equal(
      await plugin.policies['has-mfa'](
        { request: { header: { cookie: `strapi_admin_mfa=${missingChallengeCookie}` } } },
        {},
        { strapi }
      ),
      false
    );

    // Active challenge consumed on first verify(); replay gets 401
    challenges.set('jti-once', {
      id: 601,
      documentId: 'chal-601',
      jti: 'jti-once',
      userId: '11',
      mfa_type: 'totp',
      expires_at: String(Date.now() + 60_000),
      consumed: false,
    });
    const onceCookie = jwt.sign(
      {
        jti: 'jti-once',
        userId: '11',
        deviceId: 'd1',
        rememberMe: false,
        type: 'mfa',
        mfaType: 'totp',
      },
      SECRET
    );
    const code = new TOTP({ secret: totpSecret }).generate();
    const v1 = createMockCtx({
      method: 'POST',
      path: '/strapi-identity/verify',
      body: { code },
      requestCookies: { strapi_admin_mfa: onceCookie },
    });
    await ctrl.verify(v1.ctx);
    assert.equal(v1.ctx.status, 200);

    const v2 = createMockCtx({
      method: 'POST',
      path: '/strapi-identity/verify',
      body: { code },
      requestCookies: { strapi_admin_mfa: onceCookie },
    });
    await ctrl.verify(v2.ctx);
    assert.equal(v2.ctx.status, 401);

    // Blocked user rejected with 403 and challenge revoked
    challenges.set('jti-blocked', {
      id: 602,
      documentId: 'chal-602',
      jti: 'jti-blocked',
      userId: '12',
      mfa_type: 'email',
      expires_at: String(Date.now() + 60_000),
      consumed: false,
    });
    const blockedCookie = jwt.sign(
      {
        jti: 'jti-blocked',
        userId: '12',
        deviceId: 'd2',
        rememberMe: false,
        type: 'mfa',
        mfaType: 'email',
      },
      SECRET
    );
    const blockedResend = createMockCtx({
      method: 'POST',
      path: '/strapi-identity/verify/resend',
      requestCookies: { strapi_admin_mfa: blockedCookie },
    });
    await ctrl.resendVerifyOTP(blockedResend.ctx);
    assert.equal(blockedResend.ctx.status, 403);
    assert.equal(challenges.has('jti-blocked'), false);
  });
});
