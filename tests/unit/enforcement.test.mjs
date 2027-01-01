import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import jwt from 'jsonwebtoken';

import plugin from '../../dist/server/index.mjs';
import { SECRET, hashToken, createMockStrapi, createMockCtx } from '../helpers/mock-strapi.mjs';

describe('Mandatory MFA enforcement', () => {
  it('blocks admin API tokens whose owner has not enrolled', async () => {
    const unenrolledRawToken = 'admin-api-token-unenrolled';
    const enrolledRawToken = 'admin-api-token-enrolled';
    const expiredRawToken = 'admin-api-token-expired';
    const blockedOwnerRawToken = 'admin-api-token-blocked-owner';
    const contentApiRawToken = 'content-api-token';

    const enrolledUsers = new Map([['20', { enabled: true, type: 'totp' }]]);
    const adminUsers = new Map([
      ['10', { id: 10, isActive: true, blocked: false }],
      ['20', { id: 20, isActive: true, blocked: false }],
      ['30', { id: 30, isActive: true, blocked: true }],
    ]);
    const apiTokens = new Map([
      [
        hashToken(unenrolledRawToken),
        { kind: 'admin', expiresAt: null, adminUserOwner: { id: 10 } },
      ],
      [hashToken(enrolledRawToken), { kind: 'admin', expiresAt: null, adminUserOwner: { id: 20 } }],
      [
        hashToken(expiredRawToken),
        { kind: 'admin', expiresAt: '2020-01-01T00:00:00.000Z', adminUserOwner: { id: 10 } },
      ],
      [
        hashToken(blockedOwnerRawToken),
        { kind: 'admin', expiresAt: null, adminUserOwner: { id: 30 } },
      ],
      [
        hashToken(contentApiRawToken),
        { kind: 'content-api', expiresAt: null, adminUserOwner: null },
      ],
    ]);

    const { strapi, middlewares } = createMockStrapi({
      enrolledUsers,
      adminUsers,
      apiTokens,
    });

    globalThis.strapi = strapi;
    plugin.register({ strapi });
    const enforceMiddleware = middlewares[1];

    // 1. Unenrolled admin-token blocked on general Admin API route
    const adminApiReq = createMockCtx({
      method: 'GET',
      path: '/content-manager/collection-types/api::post.post',
      headers: { authorization: `Bearer ${unenrolledRawToken}` },
    });
    let nextCalled = false;
    await enforceMiddleware(adminApiReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(adminApiReq.ctx.status, 403);
    assert.deepEqual(adminApiReq.ctx.body, {
      error: { status: 403, message: 'MFA setup required.' },
    });

    // 2. Unenrolled admin-token ALSO blocked on interactive enrollment allowlist paths (/admin/users/me, /strapi-identity/config)
    const allowlistReq = createMockCtx({
      method: 'GET',
      path: '/admin/users/me',
      headers: { authorization: `Bearer ${unenrolledRawToken}` },
    });
    await enforceMiddleware(allowlistReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(allowlistReq.ctx.status, 403);

    // 3. Enrolled admin-token allowed through enforcement middleware
    const enrolledReq = createMockCtx({
      method: 'GET',
      path: '/content-manager/collection-types/api::post.post',
      headers: { authorization: `Bearer ${enrolledRawToken}` },
    });
    await enforceMiddleware(enrolledReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // 4. Content-API token is ignored by admin enforcement (passed on to Strapi's own router)
    nextCalled = false;
    const contentApiReq = createMockCtx({
      method: 'GET',
      path: '/api/posts',
      headers: { authorization: `Bearer ${contentApiRawToken}` },
    });
    await enforceMiddleware(contentApiReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // 5. Expired admin-token and blocked-owner admin-token resolve to undefined so Strapi returns 401
    const configService = strapi.service('plugin::strapi-identity.config');
    assert.equal(await configService.resolveAdminBearerToken(expiredRawToken), undefined);
    assert.equal(await configService.resolveAdminBearerToken(blockedOwnerRawToken), undefined);
  });

  it('limits MFA management routes to interactive admin sessions', () => {
    const isInteractivePolicy = plugin.policies['is-interactive-admin'];
    assert.equal(typeof isInteractivePolicy, 'function');

    // Rejects admin-token strategy even when authenticated
    assert.equal(
      isInteractivePolicy(
        {
          state: {
            isAuthenticated: true,
            auth: { strategy: { name: 'admin-token' } },
            user: { id: 1 },
          },
        },
        {},
        { strapi: {} }
      ),
      false
    );

    // Accepts interactive 'admin' strategy
    assert.equal(
      isInteractivePolicy(
        {
          state: {
            isAuthenticated: true,
            auth: { strategy: { name: 'admin' } },
            user: { id: 1 },
          },
        },
        {},
        { strapi: {} }
      ),
      true
    );

    // Verify all personal MFA management routes require both strategy 'admin' and 'is-interactive-admin' policy
    const adminRouter = plugin.routes.admin();
    const interactivePaths = [
      '/enable',
      '/setup',
      '/disable',
      '/status',
      '/enable-email',
      '/setup-email',
      '/disable-email/request',
      '/recovery-codes',
      '/config/enabled',
      '/options',
    ];

    for (const routePath of interactivePaths) {
      const route = adminRouter.routes.find((r) => r.path === routePath);
      assert.ok(route, `Expected route ${routePath} to exist`);
      assert.deepEqual(route.config?.auth?.strategies, ['admin'], `${routePath} auth strategies`);
      assert.ok(
        route.config?.policies?.includes('is-interactive-admin'),
        `${routePath} missing is-interactive-admin policy`
      );
    }

    // /options must NOT require settings.read so restricted admin roles can enroll in MFA
    const optionsRoute = adminRouter.routes.find((r) => r.path === '/options');
    assert.equal(
      optionsRoute.config.policies.some(
        (p) => typeof p === 'object' && p.name === 'admin::hasPermissions'
      ),
      false
    );
  });

  it('lets unenrolled admins read /options but not /config', async () => {
    const { strapi, middlewares } = createMockStrapi({
      mfaConfig: {
        enabled: true,
        enforce: true,
        email_enabled: true,
        from_email: 'secret-sender@example.com',
        message: '<p>template</p>',
      },
    });
    globalThis.strapi = strapi;
    plugin.register({ strapi });
    const enforceMiddleware = middlewares[1];

    const unenrolledToken = jwt.sign(
      { userId: '55', sessionId: 'sess-55', type: 'access' },
      SECRET
    );

    // /strapi-identity/options allowed through enforcement middleware
    const optionsReq = createMockCtx({
      method: 'GET',
      path: '/strapi-identity/options',
      headers: { authorization: `Bearer ${unenrolledToken}` },
    });
    let nextCalled = false;
    await enforceMiddleware(optionsReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // /strapi-identity/config is NO LONGER on the unenrolled enrollment allowlist
    const configReq = createMockCtx({
      method: 'GET',
      path: '/strapi-identity/config',
      headers: { authorization: `Bearer ${unenrolledToken}` },
    });
    nextCalled = false;
    await enforceMiddleware(configReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(configReq.ctx.status, 403);

    // config.getOptions returns only what the user needs to set up MFA (never sender/template fields)
    const configCtrl = plugin.controllers.config({ strapi });
    const ctrlCtx = createMockCtx({ method: 'GET', path: '/strapi-identity/options' });
    ctrlCtx.ctx.state = { user: { id: 55, password: 'hashed:secret' } };
    await configCtrl.getOptions(ctrlCtx.ctx);
    assert.equal(ctrlCtx.ctx.status, 200);
    assert.deepEqual(ctrlCtx.ctx.body, {
      data: {
        enabled: true,
        enforce: true,
        email_enabled: true,
        setup_required: true,
        grace_until: null,
        has_password: true,
      },
      error: null,
    });
  });

  it('blocks profile updates, unnormalized paths and API paths that look like static assets', async () => {
    const enrolledUsers = new Map([
      ['5', { id: 5, documentId: 'doc-5', enabled: true, type: 'totp' }],
    ]);
    const sessions = new Map([
      [
        'sess-unverified',
        {
          userId: '5',
          sessionId: 'sess-unverified',
          origin: 'admin',
          status: 'active',
          metadata: {},
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        },
      ],
    ]);

    const { strapi, middlewares, revokedSessions } = createMockStrapi({
      enrolledUsers,
      sessions,
      configOverrides: { 'admin.path': '/dashboard' },
    });
    globalThis.strapi = strapi;
    plugin.register({ strapi });
    const enforceMiddleware = middlewares[1];

    const unenrolledToken = jwt.sign(
      { userId: '55', sessionId: 'sess-55', type: 'access' },
      SECRET
    );

    // PUT /admin/users/me blocked with 403 while GET /admin/users/me passes
    let nextCalled = false;
    const putMe = createMockCtx({
      method: 'PUT',
      path: '/admin/users/me',
      headers: { authorization: `Bearer ${unenrolledToken}` },
      body: { email: 'attacker@evil.test' },
    });
    await enforceMiddleware(putMe.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(putMe.ctx.status, 403);

    const getMe = createMockCtx({
      method: 'GET',
      path: '/admin/users/me',
      headers: { authorization: `Bearer ${unenrolledToken}` },
    });
    await enforceMiddleware(getMe.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // Admin API path ending in .map (api::map.map) blocked; POST /dashboard/app.js blocked; GET /dashboard/app.js (cookie) allowed
    nextCalled = false;
    const mapApi = createMockCtx({
      method: 'GET',
      path: '/content-manager/collection-types/api::map.map',
      headers: { authorization: `Bearer ${unenrolledToken}` },
    });
    await enforceMiddleware(mapApi.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(mapApi.ctx.status, 403);

    const postAsset = createMockCtx({
      method: 'POST',
      path: '/dashboard/app.js',
      requestCookies: { my_admin_jwt: unenrolledToken },
    });
    await enforceMiddleware(postAsset.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(postAsset.ctx.status, 403);

    const getAsset = createMockCtx({
      method: 'GET',
      path: '/dashboard/app.js',
      requestCookies: { my_admin_jwt: unenrolledToken },
    });
    await enforceMiddleware(getAsset.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // Unnormalized POST /ADMIN/access-token/ still blocked & revoked even with custom admin.path
    const unverifiedRefresh = jwt.sign(
      { userId: '5', sessionId: 'sess-unverified', type: 'refresh' },
      SECRET
    );
    nextCalled = false;
    const refreshBypass = createMockCtx({
      method: 'POST',
      path: '/ADMIN/access-token/',
      requestCookies: { strapi_admin_refresh: unverifiedRefresh },
    });
    await enforceMiddleware(refreshBypass.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(refreshBypass.ctx.status, 403);
    assert.deepEqual(revokedSessions, [{ userId: '5', sessionId: 'sess-unverified' }]);
  });

  it('sends signed-in users to the setup page, and tells nobody else who has MFA', async () => {
    const signingKey = 'not-the-one-in-the-config';
    const session = (userId, sessionId) => [sessionId, { userId, sessionId, origin: 'admin' }];
    const { strapi, middlewares } = createMockStrapi({
      signingKey,
      sessions: new Map([session('55', 'sess-55'), session('66', 'sess-66')]),
    });
    globalThis.strapi = strapi;
    plugin.register({ strapi });

    const openPage = async (payload, key, options) => {
      const token = jwt.sign({ type: 'access', ...payload }, key, options);
      const page = createMockCtx({ requestCookies: { my_admin_jwt: token } });
      page.ctx.accepts = () => true;
      await middlewares[1](page.ctx, async () => {});
      return page.getRedirectedTo();
    };
    const own = { userId: '55', sessionId: 'sess-55' };
    const setupPage = '/admin/strapi-identity/enforced';

    assert.equal(await openPage(own, signingKey), setupPage);
    assert.equal(await openPage(own, signingKey, { expiresIn: -60 }), setupPage, 'expired');

    // Made up by someone who knows a user ID, or who has a session of their own
    assert.equal(await openPage({ userId: '55' }, 'guess'), null);
    assert.equal(await openPage({ userId: '55', sessionId: 'guess' }, 'guess'), null);
    assert.equal(await openPage({ userId: '55', sessionId: 'sess-66' }, 'guess'), null);
    assert.equal(await openPage({ ...own, type: 'refresh' }, signingKey), null);
  });

  it('fails closed when the enrollment lookup errors', async () => {
    // 1. Fail-closed 503 when isUserEnrolled throws (even under enforce=false)
    const failing = createMockStrapi({
      mfaConfig: { enabled: true, enforce: false, email_enabled: false, issuer: 'Strapi' },
    });
    const origDocs = failing.strapi.documents;
    failing.strapi.documents = (uid) => {
      if (uid === 'plugin::strapi-identity.mfa-token') {
        return {
          ...origDocs(uid),
          count: async () => {
            throw new Error('DB connection lost');
          },
        };
      }
      return origDocs(uid);
    };
    globalThis.strapi = failing.strapi;
    plugin.register({ strapi: failing.strapi });
    const failMiddleware = failing.middlewares[1];
    const tok = jwt.sign({ userId: '5', sessionId: 's5', type: 'access' }, SECRET);
    const failReq = createMockCtx({
      method: 'GET',
      path: '/admin/users/me',
      headers: { authorization: `Bearer ${tok}` },
    });
    let nextCalled = false;
    await failMiddleware(failReq.ctx, async () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(failReq.ctx.status, 503);
  });
});
