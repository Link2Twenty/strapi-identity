import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import { Secret, TOTP } from 'otpauth';

import plugin from '../dist/server/index.mjs';

const SECRET = 'test-admin-jwt-secret';
const API_TOKEN_SALT = 'test-api-token-salt';
const ENCRYPTION_KEY = 'test-admin-encryption-key-32-bytes';

const hashToken = (raw) => crypto.createHmac('sha512', API_TOKEN_SALT).update(raw).digest('hex');

const createMockAdminEncryption = (rawKey) => {
  const getKey = () =>
    rawKey ? crypto.createHash('sha256').update(rawKey).digest() : null;

  return {
    encrypt: (value) => {
      const key = getKey();
      if (!key) return null;
      const iv = crypto.randomBytes(16);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      let encrypted = cipher.update(value, 'utf8', 'hex');
      encrypted += cipher.final('hex');
      const authTag = cipher.getAuthTag();
      return `v1:${iv.toString('hex')}:${encrypted}:${authTag.toString('hex')}`;
    },
    decrypt: (encryptedValue) => {
      const [version, ivHex, encryptedHex, tagHex] = encryptedValue.split(':');
      if (version !== 'v1' || !ivHex || !encryptedHex || !tagHex) {
        throw new Error('Invalid encrypted format');
      }
      const key = getKey();
      if (!key) return null;
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
        decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
        let decrypted = decipher.update(Buffer.from(encryptedHex, 'hex'), undefined, 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
      } catch {
        return null;
      }
    },
  };
};

const createMockStrapi = ({
  mfaConfig = { enabled: true, enforce: true, email_enabled: true, issuer: 'Strapi' },
  enrolledUsers = new Map(),
  tempSecrets = new Map(),
  adminUsers = new Map(),
  apiTokens = new Map(),
  sessions = new Map(),
  configOverrides = {},
  ssoRouterAsFactory = false,
  omitRoutes = [],
  includeSessionManager = true,
  encryptionKey = ENCRYPTION_KEY,
} = {}) => {
  const middlewares = [];
  const revokedSessions = [];
  const invalidatedUsers = [];
  const sentEmails = [];
  const generatedSessions = [];
  const claimedSteps = new Map();

  const configValues = {
    'admin.auth.secret': SECRET,
    'admin.auth.domain': undefined,
    'admin.auth.cookie.domain': undefined,
    'admin.auth.cookie.name': 'my_admin_jwt',
    'admin.auth.cookie.path': '/admin',
    'admin.auth.cookie.secure': false,
    'admin.auth.cookie.sameSite': 'lax',
    'admin.secrets.encryptionKey': encryptionKey,
    'admin.path': '/admin',
    'admin.url': '/admin',
    ...configOverrides,
  };

  const adminRoutes = [
    { method: 'POST', path: '/login', handler: 'authentication.login', config: { auth: false } },
    {
      method: 'POST',
      path: '/reset-password',
      handler: 'authentication.resetPassword',
      config: { auth: false },
    },
  ].filter((route) => !omitRoutes.includes(`${route.method} ${route.path}`));

  const ssoRoutes = [
    {
      method: 'GET',
      path: '/connect/:provider',
      handler: 'authentication.providerLogin',
      config: { auth: false },
    },
    {
      method: 'POST',
      path: '/connect/:provider',
      handler: 'authentication.providerLogin',
      config: { auth: false },
    },
  ];

  const encryptionService = createMockAdminEncryption(
    configValues['admin.secrets.encryptionKey']
  );

  const strapi = {
    config: {
      get: (key, defaultValue) => (key in configValues ? configValues[key] : defaultValue),
    },
    log: {
      error: () => {},
      warn: () => {},
    },
    server: {
      use: (fn) => middlewares.push(fn),
    },
    admin: {
      routes: {
        admin: { type: 'admin', routes: adminRoutes },
        sso: ssoRouterAsFactory
          ? () => ({ type: 'admin', routes: ssoRoutes })
          : { type: 'admin', routes: ssoRoutes },
      },
      services: {
        permission: {
          actionProvider: {
            registerMany: () => {},
          },
        },
      },
    },
    sessionManager: includeSessionManager
      ? () => ({
          generateRefreshToken: async (userId, deviceId, options) => {
            const sessionId = `generated-sess-${generatedSessions.length + 1}`;
            const record = {
              userId: String(userId),
              sessionId,
              deviceId,
              origin: 'admin',
              status: 'active',
              type: options?.type ?? 'refresh',
              metadata: options?.metadata ?? null,
              expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
              absoluteExpiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
            };
            sessions.set(sessionId, record);
            generatedSessions.push(record);
            const token = jwt.sign(
              { userId: String(userId), sessionId, type: 'refresh' },
              SECRET
            );
            return { token, sessionId, absoluteExpiresAt: record.absoluteExpiresAt };
          },
          generateAccessToken: async (refreshToken) => {
            const payload = jwt.verify(refreshToken, SECRET);
            const token = jwt.sign(
              { userId: String(payload.userId), sessionId: payload.sessionId, type: 'access' },
              SECRET
            );
            return { token };
          },
          validateAccessToken: (token) => {
            try {
              const payload = jwt.verify(token, SECRET);
              if (payload && typeof payload === 'object' && payload.type === 'access') {
                return { isValid: true, payload };
              }
              return { isValid: false, payload: null };
            } catch {
              return { isValid: false, payload: null };
            }
          },
          validateRefreshToken: async (token) => {
            try {
              const payload = jwt.verify(token, SECRET);
              if (!payload || typeof payload !== 'object' || payload.type !== 'refresh') {
                return { isValid: false };
              }
              const session = sessions.get(payload.sessionId);
              if (!session || session.status === 'rotated') {
                return { isValid: false };
              }
              return {
                isValid: true,
                userId: String(payload.userId),
                sessionId: payload.sessionId,
              };
            } catch {
              return { isValid: false };
            }
          },
          listSessions: async (userId) => {
            return [...sessions.values()].filter(
              (s) => String(s.userId) === String(userId) && s.status !== 'rotated'
            );
          },
          revokeSessionById: async (userId, sessionId) => {
            revokedSessions.push({ userId: String(userId), sessionId });
            return sessions.delete(sessionId);
          },
          invalidateRefreshToken: async (userId) => {
            invalidatedUsers.push(String(userId));
            for (const [sid, session] of sessions.entries()) {
              if (String(session.userId) === String(userId)) sessions.delete(sid);
            }
          },
        })
      : undefined,
    documents: (uid) => {
      if (uid === 'plugin::strapi-identity.strapi-identity-config') {
        return {
          count: async () => 1,
          create: async ({ data }) => data,
          findFirst: async () => mfaConfig,
        };
      }
      if (uid === 'plugin::strapi-identity.mfa-token') {
        return {
          findFirst: async ({ filters }) => {
            const id = String(filters?.admin_user?.id);
            const record = enrolledUsers.get(id);
            if (!record || (filters?.enabled !== undefined && record.enabled !== filters.enabled)) {
              return null;
            }
            return record;
          },
          count: async ({ filters }) => {
            const id = String(filters?.admin_user?.id);
            const record = enrolledUsers.get(id);
            return record && record.enabled === filters?.enabled ? 1 : 0;
          },
          create: async ({ data }) => {
            const id = String(data.admin_user.id);
            const record = { id: Number(id) || 1, documentId: `doc-${id}`, ...data };
            enrolledUsers.set(id, record);
            return record;
          },
          update: async ({ documentId, data }) => {
            for (const [key, rec] of enrolledUsers.entries()) {
              if (rec.documentId === documentId) {
                const updated = { ...rec, ...data };
                enrolledUsers.set(key, updated);
                return updated;
              }
            }
            return null;
          },
        };
      }
      if (uid === 'plugin::strapi-identity.mfa-temp') {
        return {
          findFirst: async ({ filters }) => {
            const id = String(filters?.admin_user?.id);
            return tempSecrets.get(id) ?? null;
          },
          create: async ({ data }) => {
            const id = String(data.admin_user.id);
            const record = { id: Number(id) || 1, documentId: `temp-${id}`, ...data };
            tempSecrets.set(id, record);
            return record;
          },
          update: async ({ documentId, data }) => {
            for (const [key, rec] of tempSecrets.entries()) {
              if (rec.documentId === documentId) {
                const updated = { ...rec, ...data };
                tempSecrets.set(key, updated);
                return updated;
              }
            }
            return null;
          },
          delete: async ({ documentId }) => {
            for (const [key, rec] of tempSecrets.entries()) {
              if (rec.documentId === documentId) tempSecrets.delete(key);
            }
          },
        };
      }
      throw new Error(`Unexpected documents UID: ${uid}`);
    },
    db: {
      metadata: {
        get: (uid) => ({
          tableName: uid,
          attributes: {
            counter: { columnName: 'counter' },
            failed_attempts: { columnName: 'failed_attempts' },
            locked_until: { columnName: 'locked_until' },
          },
        }),
      },
      connection: Object.assign(
        () => {
          let targetId;
          let isCounterUpdate = false;
          const builder = {
            where: (_col, val) => {
              targetId = val;
              return builder;
            },
            andWhere: (arg) => {
              if (typeof arg === 'string' && arg.includes('counter')) {
                isCounterUpdate = true;
              }
              return builder;
            },
            update: async (values) => {
              if (isCounterUpdate && typeof values.counter === 'number') {
                const prev = claimedSteps.get(targetId) ?? 0;
                if (prev >= values.counter) return 0;
                claimedSteps.set(targetId, values.counter);
                return 1;
              }
              return 1;
            },
          };
          return builder;
        },
        {
          raw: (sql) => sql,
        }
      ),
      query: (uid) => {
        if (uid === 'admin::user') {
          return {
            findOne: async ({ where }) => adminUsers.get(String(where.id)) ?? null,
          };
        }
        if (uid === 'admin::session') {
          return {
            findOne: async ({ where }) => {
              const record = sessions.get(where.sessionId) ?? null;
              if (!record) return null;
              if (where.origin && record.origin && record.origin !== where.origin) return null;
              return record;
            },
            update: async ({ where, data }) => {
              const existing = sessions.get(where.sessionId);
              if (!existing) return null;
              const updated = { ...existing, ...data };
              sessions.set(where.sessionId, updated);
              return updated;
            },
            deleteMany: async ({ where }) => {
              for (const [sid, session] of sessions.entries()) {
                if (
                  String(session.userId) === String(where.userId) &&
                  (!where.origin || session.origin === where.origin) &&
                  (!where.sessionId?.$ne || sid !== where.sessionId.$ne)
                ) {
                  sessions.delete(sid);
                }
              }
            },
          };
        }
        throw new Error(`Unexpected db.query UID: ${uid}`);
      },
    },
    service: (uid) => {
      if (uid === 'plugin::strapi-identity.config') {
        return {
          ...plugin.services.config,
          getConfig: async () => mfaConfig,
          getPublicOptions: async () => ({
            enabled: Boolean(mfaConfig.enabled),
            enforce: Boolean(mfaConfig.enforce),
            email_enabled: Boolean(mfaConfig.email_enabled),
          }),
        };
      }
      if (uid === 'plugin::strapi-identity.secret') {
        return {
          ...plugin.services.secret,
          generateEmailOTP: async () => '123456',
        };
      }
      if (uid === 'plugin::strapi-identity.email') {
        return {
          send: async (to, otp) => sentEmails.push({ to, otp }),
        };
      }
      if (uid === 'admin::api-token-admin') {
        return {
          hash: hashToken,
          getByAccessKey: async (accessKeyHash) => apiTokens.get(accessKeyHash) ?? null,
        };
      }
      if (uid === 'admin::encryption') {
        return encryptionService;
      }
      throw new Error(`Unexpected service UID: ${uid}`);
    },
  };

  return {
    strapi,
    middlewares,
    adminRoutes,
    ssoRoutes,
    revokedSessions,
    invalidatedUsers,
    sentEmails,
    generatedSessions,
    sessions,
    enrolledUsers,
    tempSecrets,
  };
};

const createMockCtx = ({
  method = 'GET',
  path = '/admin',
  body = {},
  headers = {},
  requestCookies = {},
  initialSetCookies = [],
} = {}) => {
  let setCookieHeader = [...initialSetCookies];
  const setCookiesCalls = [];
  let redirectedTo = null;

  const ctx = {
    method,
    path,
    status: 200,
    body: undefined,
    state: {},
    request: {
      body,
      headers,
      header: headers,
      secure: false,
    },
    res: {
      getHeader: (name) => (name.toLowerCase() === 'set-cookie' ? setCookieHeader : undefined),
      removeHeader: (name) => {
        if (name.toLowerCase() === 'set-cookie') {
          setCookieHeader = [];
        }
      },
    },
    cookies: {
      get: (name) => requestCookies[name],
      set: (name, value, options) => {
        setCookiesCalls.push({ name, value, options });
        setCookieHeader.push(`${name}=${value ?? ''}`);
      },
    },
    accepts: () => false,
    redirect: (url) => {
      ctx.status = 302;
      redirectedTo = url;
    },
  };

  return {
    ctx,
    getSetCookieHeader: () => setCookieHeader,
    setCookiesCalls,
    getRedirectedTo: () => redirectedTo,
  };
};

describe('Critical Security Fixes', () => {
  describe('Issue 1: Password-reset and Enterprise SSO MFA interception', () => {
    it('intercepts POST /reset-password for MFA-enrolled users, revoking the pre-MFA session and stripping tokens', async () => {
      const enrolledUsers = new Map([['42', { enabled: true, type: 'email' }]]);
      const adminUsers = new Map([['42', { id: 42, email: 'admin@example.com', isActive: true }]]);
      const { strapi, adminRoutes, revokedSessions, sentEmails } = createMockStrapi({
        enrolledUsers,
        adminUsers,
      });

      globalThis.strapi = strapi;
      plugin.register({ strapi });

      const resetRoute = adminRoutes.find(
        (r) => r.method === 'POST' && r.path === '/reset-password'
      );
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

    it('intercepts GET and POST /connect/:provider SSO callbacks for MFA-enrolled users while ignoring IdP redirects', async () => {
      const enrolledUsers = new Map([['7', { enabled: true, type: 'totp' }]]);
      const sessions = new Map([
        ['sess-sso-1', { sessionId: 'sess-sso-1', deviceId: 'dev-sso-9' }],
      ]);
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
      const accessToken = jwt.sign(
        { userId: '7', sessionId: 'sess-sso-1', type: 'access' },
        SECRET
      );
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
  });

  describe('Issue 2: Mandatory MFA enforcement and route protection against Admin API Tokens', () => {
    it('blocks Admin API Tokens owned by unenrolled admins across both standard and allowlisted endpoints when enforce=true', async () => {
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
        [
          hashToken(enrolledRawToken),
          { kind: 'admin', expiresAt: null, adminUserOwner: { id: 20 } },
        ],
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

    it('restricts user MFA management routes to interactive admin sessions only', () => {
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
  });

  describe('Issue 3: Session-bound MFA verification', () => {
    it('blocks unverified admin sessions of MFA-enrolled users (even when enforce=false) while allowing verified sessions and logout', async () => {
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

    it('stamps mfaVerified on verify(), marks current session verified on setup(), and revokes pre-existing sessions', async () => {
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

      const { strapi, generatedSessions, revokedSessions, enrolledUsers } = createMockStrapi({
        sessions,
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
      setupCtx.ctx.state = { user: { id: 11, email: 'a@example.com' }, session: { id: 'sess-current' } };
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
        plugin.policies['has-mfa'](
          { request: { header: { cookie: `strapi_admin_mfa=${accessJwt}` } } },
          {},
          { strapi }
        ),
        false
      );

      // Valid MFA cookie + valid TOTP code produces a session with metadata.mfaVerified === true
      const encryptedNew = strapi.service('admin::encryption').encrypt(totpSecret.base32);
      enrolledUsers.set('11', {
        id: 11,
        documentId: 'doc-11',
        type: 'totp',
        enabled: true,
        secret: encryptedNew,
        recovery_codes: [],
      });
      const mfaCookie = jwt.sign(
        { userId: '11', deviceId: 'dev-1', rememberMe: true, type: 'mfa', mfaType: 'totp' },
        SECRET
      );
      assert.equal(
        plugin.policies['has-mfa'](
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

  describe('Issue 4: Fail-closed startup and interceptor checks', () => {
    it('throws during bootstrap if required Strapi auth routes were not intercepted or sessionManager is missing', async () => {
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

    it('fails closed (500 and stripped cookies) when replaceLogin cannot validate the issued token', async () => {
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
  });

  describe('Issue 5: TOTP secrets encrypted at rest with legacy migration', () => {
    it('encrypts secrets with admin::encryption (v1:), supports fallback HKDF (enc-v2:), migrates legacy plaintext, and fails closed on corrupt ciphertext', async () => {
      const { strapi, tempSecrets, enrolledUsers } = createMockStrapi();
      globalThis.strapi = strapi;

      // 1. Primary encryption (v1:) via admin::encryption
      const secret = await plugin.services.secret.setupTemporarySecret('77');
      const storedTemp = tempSecrets.get('77')?.secret;
      assert.ok(storedTemp.startsWith('v1:'), `Expected v1: ciphertext, got ${storedTemp}`);
      assert.notEqual(storedTemp, secret.base32);

      const code = new TOTP({ secret }).generate();
      assert.equal(await plugin.services.secret.validateTempToken('77', code), true);

      await plugin.services.secret.setupFullSecret('77');
      const storedFull = enrolledUsers.get('77')?.secret;
      assert.ok(storedFull.startsWith('v1:'));
      assert.notEqual(storedFull, secret.base32);
      assert.equal(await plugin.services.secret.validateTokenOrRecoveryCode('77', code), true);

      // 2. Fallback HKDF encryption (enc-v2:) when admin.secrets.encryptionKey is unset
      const noEncKey = createMockStrapi({ encryptionKey: '' });
      globalThis.strapi = noEncKey.strapi;
      const fallbackSecret = await plugin.services.secret.setupTemporarySecret('88');
      const storedFallback = noEncKey.tempSecrets.get('88')?.secret;
      assert.ok(storedFallback.startsWith('enc-v2:'), `Expected enc-v2:, got ${storedFallback}`);
      assert.notEqual(storedFallback, fallbackSecret.base32);
      assert.equal(
        await plugin.services.secret.validateTempToken(
          '88',
          new TOTP({ secret: fallbackSecret }).generate()
        ),
        true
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
      assert.equal(
        await plugin.services.secret.validateTokenOrRecoveryCode('90', legacyCode),
        true
      );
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
      assert.equal(
        await plugin.services.secret.validateTokenOrRecoveryCode('91', '123456'),
        false
      );
    });
  });

  describe('Issue 6: Restricted-role enrollment allowlist and /options endpoint', () => {
    it('allows /strapi-identity/options (and blocks /strapi-identity/config) for unenrolled admins when enforce=true', async () => {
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

      // config.getOptions returns only the 3 safe booleans (never sender/template fields)
      const configCtrl = plugin.controllers.config({ strapi });
      const ctrlCtx = createMockCtx({ method: 'GET', path: '/strapi-identity/options' });
      await configCtrl.getOptions(ctrlCtx.ctx);
      assert.equal(ctrlCtx.ctx.status, 200);
      assert.deepEqual(ctrlCtx.ctx.body, {
        data: { enabled: true, enforce: true, email_enabled: true },
        error: null,
      });
    });
  });
});
