import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import { Secret, TOTP } from 'otpauth';

import plugin from '../../dist/server/index.mjs';
import { SECRET, createMockStrapi, createMockCtx } from '../helpers/mock-strapi.mjs';

describe('Session-bound MFA verification', () => {
  it('blocks unverified sessions of enrolled users, but allows verified sessions and logout', async () => {
    const enrolledUsers = new Map([['5', { enabled: true, type: 'totp' }]]);
    const sessions = new Map([
      [
        'sess-unverified',
        {
          userId: '5',
          sessionId: 'sess-unverified',
          origin: 'admin',
          status: 'active',
          metadata: { deviceName: 'Chrome' },
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      ],
      [
        'sess-verified',
        {
          userId: '5',
          sessionId: 'sess-verified',
          origin: 'admin',
          status: 'active',
          metadata: { mfaVerified: true, mfaVerifiedAt: new Date().toISOString() },
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      ],
    ]);

    const { strapi, middlewares, revokedSessions } = createMockStrapi({
      mfaConfig: { enabled: true, enforce: false, email_enabled: true, issuer: 'Strapi' },
      enrolledUsers,
      sessions,
    });

    globalThis.strapi = strapi;
    plugin.register({ strapi });
    const enforceMiddleware = middlewares[1];

    const unverifiedToken = jwt.sign(
      { userId: '5', sessionId: 'sess-unverified', type: 'access' },
      SECRET
    );
    const verifiedToken = jwt.sign(
      { userId: '5', sessionId: 'sess-verified', type: 'access' },
      SECRET
    );

    // 1. Unverified Bearer token blocked with 403 even when enforce=false
    const blockedReq = createMockCtx({
      method: 'GET',
      path: '/admin/users/me',
      headers: { authorization: `Bearer ${unverifiedToken}` },
    });
    let nextCalled = false;
    await enforceMiddleware(blockedReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(blockedReq.ctx.status, 403);
    assert.deepEqual(blockedReq.ctx.body, {
      error: { status: 403, message: 'MFA verification required.' },
    });

    // 2. Logout remains permitted so caller can sign out of unverified session
    const logoutReq = createMockCtx({
      method: 'POST',
      path: '/admin/logout',
      headers: { authorization: `Bearer ${unverifiedToken}` },
    });
    await enforceMiddleware(logoutReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // 3. Unverified refresh cookie on POST /admin/access-token is blocked and revoked
    const unverifiedRefresh = jwt.sign(
      { userId: '5', sessionId: 'sess-unverified', type: 'refresh' },
      SECRET
    );
    const refreshReq = createMockCtx({
      method: 'POST',
      path: '/admin/access-token',
      requestCookies: { strapi_admin_refresh: unverifiedRefresh },
    });
    nextCalled = false;
    await enforceMiddleware(refreshReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(refreshReq.ctx.status, 403);
    assert.deepEqual(revokedSessions, [{ userId: '5', sessionId: 'sess-unverified' }]);

    // 4. Verified session passes through
    const allowedReq = createMockCtx({
      method: 'GET',
      path: '/admin/users/me',
      headers: { authorization: `Bearer ${verifiedToken}` },
    });
    await enforceMiddleware(allowedReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // 5. Cookie-only HTML navigation with an unverified active session redirects to /admin/auth/login
    sessions.set('sess-cookie-unverified', {
      userId: '5',
      sessionId: 'sess-cookie-unverified',
      origin: 'admin',
      status: 'active',
      metadata: {},
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    const cookieToken = jwt.sign(
      { userId: '5', sessionId: 'sess-cookie-unverified', type: 'access' },
      SECRET
    );
    const htmlReq = createMockCtx({
      method: 'GET',
      path: '/admin',
      requestCookies: { my_admin_jwt: cookieToken },
    });
    htmlReq.ctx.accepts = (type) => type === 'html';
    nextCalled = false;
    await enforceMiddleware(htmlReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(htmlReq.getRedirectedTo(), '/admin/auth/login');
  });

  it('marks sessions as verified on verify and setup, and revokes older sessions', async () => {
    const totpSecret = new Secret({ size: 20 });
    const sessions = new Map([
      [
        'sess-current',
        {
          userId: '11',
          sessionId: 'sess-current',
          origin: 'admin',
          status: 'active',
          metadata: { deviceName: 'Laptop' },
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      ],
      [
        'sess-attacker',
        {
          userId: '11',
          sessionId: 'sess-attacker',
          origin: 'admin',
          status: 'active',
          metadata: { deviceName: 'Other' },
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      ],
    ]);

    const adminUsers = new Map([
      ['11', { id: 11, email: 'a@example.com', isActive: true, blocked: false }],
    ]);

    const { strapi, generatedSessions, revokedSessions, enrolledUsers, challenges } =
      createMockStrapi({
        sessions,
        adminUsers,
      });

    globalThis.strapi = strapi;
    const ctrl = plugin.controllers.controller({ strapi });

    // Complete TOTP setup in sess-current
    const tempSecret = await plugin.services.secret.setupTemporarySecret('11');
    const setupCode = new TOTP({ secret: tempSecret }).generate();

    const setupCtx = createMockCtx({
      method: 'POST',
      path: '/strapi-identity/setup',
      body: { code: setupCode },
    });
    setupCtx.ctx.state = {
      user: { id: 11, email: 'a@example.com' },
      session: { id: 'sess-current' },
    };
    await ctrl.setup(setupCtx.ctx);

    assert.equal(setupCtx.ctx.status, 200);
    assert.equal(sessions.get('sess-current')?.metadata?.mfaVerified, true);
    assert.equal(sessions.get('sess-current')?.metadata?.deviceName, 'Laptop');
    assert.equal(sessions.has('sess-attacker'), false);
    assert.deepEqual(revokedSessions, [{ userId: '11', sessionId: 'sess-attacker' }]);

    // Verify controller stamps mfaVerified on newly minted session and rejects non-mfa JWTs
    const accessJwt = jwt.sign({ userId: '11', sessionId: 'sess-current', type: 'access' }, SECRET);
    const wrongTypeCtx = createMockCtx({
      method: 'POST',
      path: '/strapi-identity/verify',
      body: { code: '123456' },
      requestCookies: { strapi_admin_mfa: accessJwt },
    });
    await ctrl.verify(wrongTypeCtx.ctx);
    assert.equal(wrongTypeCtx.ctx.status, 401);

    // has-mfa policy must also reject non-mfa JWTs
    assert.equal(
      await plugin.policies['has-mfa'](
        { request: { header: { cookie: `strapi_admin_mfa=${accessJwt}` } } },
        {},
        { strapi }
      ),
      false
    );

    // Valid MFA cookie backed by active server-side challenge + valid TOTP code produces verified session
    const encryptedNew = strapi.service('admin::encryption').encrypt(totpSecret.base32);
    enrolledUsers.set('11', {
      id: 11,
      documentId: 'doc-11',
      userId: '11',
      type: 'totp',
      enabled: true,
      secret: encryptedNew,
      counter: '0',
      recovery_codes: [],
      recovery_version: 0,
    });
    challenges.set('jti-11', {
      id: 901,
      documentId: 'chal-901',
      jti: 'jti-11',
      userId: '11',
      mfa_type: 'totp',
      expires_at: String(Date.now() + 60_000),
      consumed: false,
    });
    const mfaCookie = jwt.sign(
      {
        jti: 'jti-11',
        userId: '11',
        deviceId: 'dev-1',
        rememberMe: true,
        type: 'mfa',
        mfaType: 'totp',
      },
      SECRET
    );
    assert.equal(
      await plugin.policies['has-mfa'](
        { request: { header: { cookie: `strapi_admin_mfa=${mfaCookie}` } } },
        {},
        { strapi }
      ),
      true
    );

    const verifyCode = new TOTP({ secret: totpSecret }).generate();
    const verifyCtx = createMockCtx({
      method: 'POST',
      path: '/strapi-identity/verify',
      body: { code: verifyCode },
      requestCookies: { strapi_admin_mfa: mfaCookie },
    });
    await ctrl.verify(verifyCtx.ctx);
    assert.equal(verifyCtx.ctx.status, 200);
    assert.equal(generatedSessions.length, 1);
    assert.equal(generatedSessions[0].metadata?.mfaVerified, true);
  });
});
