import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import jwt from 'jsonwebtoken';

import plugin from '../../dist/server/index.mjs';
import { SECRET, createMockStrapi, createMockCtx } from '../helpers/mock-strapi.mjs';

describe('Login, password reset and SSO interception', () => {
  it('intercepts password resets for enrolled users, revokes the pre-MFA session and strips its tokens', async () => {
    const enrolledUsers = new Map([['42', { enabled: true, type: 'email' }]]);
    const adminUsers = new Map([['42', { id: 42, email: 'admin@example.com', isActive: true }]]);
    const { strapi, adminRoutes, revokedSessions, sentEmails } = createMockStrapi({
      enrolledUsers,
      adminUsers,
    });

    globalThis.strapi = strapi;
    plugin.register({ strapi });

    const resetRoute = adminRoutes.find((r) => r.method === 'POST' && r.path === '/reset-password');
    assert.equal(resetRoute.config.middlewares?.length, 1);

    const accessToken = jwt.sign(
      { userId: '42', sessionId: 'sess-reset-1', type: 'access' },
      SECRET
    );
    const refreshToken = jwt.sign(
      { userId: '42', sessionId: 'sess-reset-1', type: 'refresh' },
      SECRET
    );

    const { ctx, getSetCookieHeader, setCookiesCalls } = createMockCtx({
      method: 'POST',
      path: '/admin/reset-password',
      body: { password: 'NewPassword1', resetPasswordToken: 'tok' },
    });

    await resetRoute.config.middlewares[0](ctx, async () => {
      ctx.cookies.set('strapi_admin_refresh', refreshToken, { httpOnly: true });
      ctx.body = { data: { token: accessToken, user: { id: 42 } } };
    });

    // Pre-MFA session must be revoked and refresh/access tokens stripped
    assert.deepEqual(revokedSessions, [{ userId: '42', sessionId: 'sess-reset-1' }]);
    assert.deepEqual(ctx.body, { data: { data: {}, error: null } });
    assert.equal(
      getSetCookieHeader().some((c) => c.startsWith('strapi_admin_refresh=')),
      false
    );

    // MFA challenge cookie must be issued with rememberMe=false and email OTP sent
    const mfaCookieCall = setCookiesCalls.find((c) => c.name === 'strapi_admin_mfa');
    assert.ok(mfaCookieCall);
    assert.equal(mfaCookieCall.options.httpOnly, true);
    assert.equal(mfaCookieCall.options.sameSite, 'lax');

    const decodedMfa = jwt.verify(mfaCookieCall.value, SECRET);
    assert.equal(decodedMfa.userId, '42');
    assert.equal(decodedMfa.type, 'mfa');
    assert.equal(decodedMfa.mfaType, 'email');
    assert.equal(decodedMfa.rememberMe, false);
    assert.equal(typeof decodedMfa.deviceId, 'string');
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, 'admin@example.com');

    // Unenrolled users resetting their password must pass through untouched
    const unenrolledAccess = jwt.sign(
      { userId: '99', sessionId: 'sess-reset-2', type: 'access' },
      SECRET
    );
    const unenrolledCtx = createMockCtx({
      method: 'POST',
      path: '/admin/reset-password',
      body: { password: 'NewPassword1', resetPasswordToken: 'tok-2' },
    });
    await resetRoute.config.middlewares[0](unenrolledCtx.ctx, async () => {
      unenrolledCtx.ctx.cookies.set('strapi_admin_refresh', 'refresh-99', { httpOnly: true });
      unenrolledCtx.ctx.body = { data: { token: unenrolledAccess, user: { id: 99 } } };
    });
    assert.equal(unenrolledCtx.ctx.body.data.token, unenrolledAccess);
    assert.equal(
      unenrolledCtx.setCookiesCalls.some((c) => c.name === 'strapi_admin_mfa'),
      false
    );
  });

  it('intercepts SSO callbacks for enrolled users and ignores redirects to the identity provider', async () => {
    const enrolledUsers = new Map([['7', { enabled: true, type: 'totp' }]]);
    const sessions = new Map([['sess-sso-1', { sessionId: 'sess-sso-1', deviceId: 'dev-sso-9' }]]);
    const { strapi, revokedSessions } = createMockStrapi({
      enrolledUsers,
      sessions,
      ssoRouterAsFactory: true,
    });

    globalThis.strapi = strapi;
    plugin.register({ strapi });

    // Instantiate factory router just like Strapi's registerAdminRoutes does
    const resolvedSsoRouter = strapi.admin.routes.sso();
    const getSsoRoute = resolvedSsoRouter.routes.find(
      (r) => r.method === 'GET' && r.path === '/connect/:provider'
    );
    const postSsoRoute = resolvedSsoRouter.routes.find(
      (r) => r.method === 'POST' && r.path === '/connect/:provider'
    );
    assert.equal(getSsoRoute.config.middlewares?.length, 1);
    assert.equal(postSsoRoute.config.middlewares?.length, 1);

    // 1. Initial OAuth redirect to external IdP must pass through untouched
    const idpRedirect = createMockCtx({ method: 'GET', path: '/admin/connect/google' });
    await getSsoRoute.config.middlewares[0](idpRedirect.ctx, async () => {
      idpRedirect.ctx.redirect('https://accounts.google.com/o/oauth2/auth');
    });
    assert.equal(idpRedirect.getRedirectedTo(), 'https://accounts.google.com/o/oauth2/auth');
    assert.equal(idpRedirect.setCookiesCalls.length, 0);

    // 2. Completed SSO callback for enrolled user must revoke session, strip cookies, and redirect to verify
    const refreshToken = jwt.sign(
      { userId: '7', sessionId: 'sess-sso-1', type: 'refresh' },
      SECRET
    );
    const accessToken = jwt.sign({ userId: '7', sessionId: 'sess-sso-1', type: 'access' }, SECRET);
    const callback = createMockCtx({ method: 'POST', path: '/admin/connect/saml' });

    await postSsoRoute.config.middlewares[0](callback.ctx, async () => {
      callback.ctx.state.user = { id: 7 };
      callback.ctx.cookies.set('strapi_admin_refresh', refreshToken, { httpOnly: true });
      callback.ctx.cookies.set('my_admin_jwt', accessToken, { httpOnly: false, path: '/admin' });
      callback.ctx.redirect('/admin/auth/login/success');
    });

    assert.deepEqual(revokedSessions, [{ userId: '7', sessionId: 'sess-sso-1' }]);
    assert.equal(callback.getRedirectedTo(), '/admin/strapi-identity/verify');
    assert.equal(
      callback.getSetCookieHeader().some((c) => c.startsWith('strapi_admin_refresh=')),
      false
    );

    // Stale access cookie cleared + strapi_admin_mfa set
    const clearAccessCall = callback.setCookiesCalls.find(
      (c) => c.name === 'my_admin_jwt' && c.value === null
    );
    assert.ok(clearAccessCall);
    assert.equal(clearAccessCall.options.path, '/admin');

    const mfaCookieCall = callback.setCookiesCalls.find((c) => c.name === 'strapi_admin_mfa');
    assert.ok(mfaCookieCall);
    const decodedMfa = jwt.verify(mfaCookieCall.value, SECRET);
    assert.equal(decodedMfa.userId, '7');
    assert.equal(decodedMfa.deviceId, 'dev-sso-9');
    assert.equal(decodedMfa.rememberMe, true);
    assert.equal(decodedMfa.type, 'mfa');
    assert.equal(decodedMfa.mfaType, 'totp');
  });

  it('refuses to start if an auth route was not intercepted or the session manager is missing', async () => {
    const missingReset = createMockStrapi({ omitRoutes: ['POST /reset-password'] });
    globalThis.strapi = missingReset.strapi;
    plugin.register({ strapi: missingReset.strapi });
    await assert.rejects(
      () => plugin.bootstrap({ strapi: missingReset.strapi }),
      /Failed to intercept required Strapi admin authentication routes: POST \/reset-password/
    );

    const missingSessionManager = createMockStrapi({ includeSessionManager: false });
    globalThis.strapi = missingSessionManager.strapi;
    plugin.register({ strapi: missingSessionManager.strapi });
    await assert.rejects(
      () => plugin.bootstrap({ strapi: missingSessionManager.strapi }),
      /sessionManager is unavailable/
    );

    const healthy = createMockStrapi();
    globalThis.strapi = healthy.strapi;
    plugin.register({ strapi: healthy.strapi });
    await assert.doesNotReject(() => plugin.bootstrap({ strapi: healthy.strapi }));
  });

  it('fails closed when the issued token cannot be validated', async () => {
    const { strapi, adminRoutes } = createMockStrapi();
    globalThis.strapi = strapi;
    plugin.register({ strapi });

    const loginRoute = adminRoutes.find((r) => r.method === 'POST' && r.path === '/login');
    const { ctx, getSetCookieHeader } = createMockCtx({
      method: 'POST',
      path: '/admin/login',
      body: {},
    });

    await loginRoute.config.middlewares[0](ctx, async () => {
      ctx.cookies.set('strapi_admin_refresh', 'refresh-tok', { httpOnly: true });
      ctx.body = { data: { token: 'unverifiable-asymmetric-or-corrupt-jwt' } };
    });

    assert.equal(ctx.status, 500);
    assert.equal(getSetCookieHeader().length, 0);
    assert.equal(ctx.body.data, null);
  });

  it('strips cookies and tokens before revoking the pre-MFA session', async () => {
    // 2. replaceLogin strips Set-Cookie and response token BEFORE awaiting revokePreMfaSession
    const enrolledUsers = new Map([
      ['42', { id: 42, documentId: 'doc-42', enabled: true, type: 'totp' }],
    ]);
    const throwingRevoke = createMockStrapi({ enrolledUsers });
    const origSm = throwingRevoke.strapi.sessionManager;
    throwingRevoke.strapi.sessionManager = (origin) => ({
      ...origSm(origin),
      revokeSessionById: async () => {
        throw new Error('Transient DB error during revoke');
      },
    });
    globalThis.strapi = throwingRevoke.strapi;
    plugin.register({ strapi: throwingRevoke.strapi });
    const loginRoute = throwingRevoke.adminRoutes.find(
      (r) => r.method === 'POST' && r.path === '/login'
    );
    const loginAttempt = createMockCtx({ method: 'POST', path: '/admin/login', body: {} });
    const accessTok = jwt.sign({ userId: '42', sessionId: 's-leak', type: 'access' }, SECRET);

    await assert.rejects(
      () =>
        loginRoute.config.middlewares[0](loginAttempt.ctx, async () => {
          loginAttempt.ctx.cookies.set('strapi_admin_refresh', 'raw-refresh', { httpOnly: true });
          loginAttempt.ctx.body = { data: { token: accessTok } };
        }),
      /Transient DB error during revoke/
    );
    assert.equal(loginAttempt.getSetCookieHeader().length, 0);
    assert.deepEqual(loginAttempt.ctx.body.data, { data: {}, error: null });
  });

  it('leaves signing in alone when the plugin is turned off for a request', async () => {
    const enabledPlugins = { 'strapi-identity': {}, upload: {} };
    const { strapi, adminRoutes, ssoRoutes, revokedSessions, sessions } = createMockStrapi({
      enrolledUsers: new Map([['7', { enabled: true, type: 'totp' }]]),
      configOverrides: { enabledPlugins },
    });
    globalThis.strapi = strapi;
    plugin.register({ strapi });

    const accessToken = jwt.sign({ userId: '7', sessionId: 's-off', type: 'access' }, SECRET);
    const refreshToken = jwt.sign({ userId: '7', sessionId: 's-off', type: 'refresh' }, SECRET);
    const signIn = async (route) => {
      const request = createMockCtx({ method: route.method, path: `/admin${route.path}` });
      sessions.set('s-off', { sessionId: 's-off', userId: '7', origin: 'admin' });
      await route.config.middlewares[0](request.ctx, async () => {
        request.ctx.cookies.set('strapi_admin_refresh', refreshToken, { httpOnly: true });
        request.ctx.body = { data: { token: accessToken } };
      });
      return request;
    };
    const routes = [...adminRoutes, ...ssoRoutes];
    assert.equal(routes.length, 4);

    delete enabledPlugins['strapi-identity'];
    for (const route of routes) {
      const { ctx, getSetCookieHeader } = await signIn(route);
      assert.equal(ctx.body.data.token, accessToken, route.path);
      assert.deepEqual(getSetCookieHeader(), [`strapi_admin_refresh=${refreshToken}`], route.path);
    }
    assert.deepEqual(revokedSessions, []);

    enabledPlugins['strapi-identity'] = {};
    for (const route of routes) {
      const { setCookiesCalls } = await signIn(route);
      assert.ok(
        setCookiesCalls.some(({ name, value }) => name === 'strapi_admin_mfa' && value),
        route.path
      );
    }
  });

  it('supports RS256 access cookies and a server.url with a subpath', async () => {
    // 3. Asymmetric RS256 access cookie resolution + server.url subpath cookie-path derivation
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const asym = createMockStrapi({
      enrolledUsers: new Map([['7', { id: 7, documentId: 'doc-7', enabled: true, type: 'totp' }]]),
      sessions: new Map([
        [
          's-rs',
          { sessionId: 's-rs', deviceId: 'dev-rs', userId: '7', origin: 'admin', status: 'active' },
        ],
      ]),
      signingKey: privateKey,
      verifyingKey: publicKey,
      configOverrides: {
        'admin.auth.cookie.path': undefined,
        'server.url': 'https://example.com/cms',
        'admin.url': '/dashboard',
        'admin.path': '/dashboard',
      },
    });
    globalThis.strapi = asym.strapi;
    const rsToken = jwt.sign({ userId: '7', sessionId: 's-rs', type: 'access' }, privateKey, {
      algorithm: 'RS256',
    });
    assert.deepEqual(await plugin.services.config.resolveAdminCookie(rsToken), {
      userId: '7',
      sessionId: 's-rs',
    });

    // Verify refresh cookie uses /cms/admin and access cookie clear uses /cms/dashboard under server.url=/cms
    plugin.register({ strapi: asym.strapi });
    const ssoRoute = asym.ssoRoutes.find(
      (r) => r.method === 'POST' && r.path === '/connect/:provider'
    );
    const ssoRefresh = jwt.sign({ userId: '7', sessionId: 's-rs', type: 'refresh' }, privateKey, {
      algorithm: 'RS256',
    });
    const ssoCb = createMockCtx({ method: 'POST', path: '/admin/connect/saml' });
    await ssoRoute.config.middlewares[0](ssoCb.ctx, async () => {
      ssoCb.ctx.cookies.set('strapi_admin_refresh', ssoRefresh, { httpOnly: true });
      ssoCb.ctx.redirect('/cms/dashboard/auth/login/success');
    });
    const clearedAccess = ssoCb.setCookiesCalls.find(
      (c) => c.name === 'my_admin_jwt' && c.value === null
    );
    assert.equal(clearedAccess?.options?.path, '/cms/dashboard');
  });
});
