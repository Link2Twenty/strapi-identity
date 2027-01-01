import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

import plugin from '../../dist/server/index.mjs';

export const SECRET = 'test-admin-jwt-secret';
const API_TOKEN_SALT = 'test-api-token-salt';
const ENCRYPTION_KEY = 'test-admin-encryption-key-32-bytes';

export const hashToken = (raw) =>
  crypto.createHmac('sha512', API_TOKEN_SALT).update(raw).digest('hex');

const createMockAdminEncryption = (rawKey) => {
  const getKey = () => (rawKey ? crypto.createHash('sha256').update(rawKey).digest() : null);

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

export const createMockStrapi = ({
  mfaConfig = { enabled: true, enforce: true, email_enabled: true, issuer: 'Strapi' },
  enrolledUsers = new Map(),
  tempSecrets = new Map(),
  emailOtps = new Map(),
  challenges = new Map(),
  adminUsers = new Map(),
  apiTokens = new Map(),
  sessions = new Map(),
  configOverrides = {},
  ssoRouterAsFactory = false,
  omitRoutes = [],
  includeSessionManager = true,
  encryptionKey = ENCRYPTION_KEY,
  // What Strapi signs its tokens with, and checks them with
  signingKey = SECRET,
  verifyingKey = signingKey,
  // Returns the current tenant. Without it, the strapi-tenanted plugin is not installed
  getTenant,
} = {}) => {
  const middlewares = [];
  const revokedSessions = [];
  const invalidatedUsers = [];
  const sentEmails = [];
  const generatedSessions = [];
  let nextRowId = 1000;

  const findRecordById = (table, id) => {
    if (table === 'plugin::strapi-identity.mfa-token') {
      return [...enrolledUsers.values()].find((r) => String(r.id) === String(id)) ?? null;
    }
    if (table === 'plugin::strapi-identity.mfa-temp') {
      return [...tempSecrets.values()].find((r) => String(r.id) === String(id)) ?? null;
    }
    if (table === 'plugin::strapi-identity.email-otp') {
      return [...emailOtps.values()].find((r) => String(r.id) === String(id)) ?? null;
    }
    return null;
  };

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

  const encryptionService = createMockAdminEncryption(configValues['admin.secrets.encryptionKey']);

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
              signingKey
            );
            return { token, sessionId, absoluteExpiresAt: record.absoluteExpiresAt };
          },
          generateAccessToken: async (refreshToken) => {
            const payload = jwt.verify(refreshToken, verifyingKey);
            const token = jwt.sign(
              { userId: String(payload.userId), sessionId: payload.sessionId, type: 'access' },
              signingKey
            );
            return { token };
          },
          validateAccessToken: (token) => {
            try {
              const payload = jwt.verify(token, verifyingKey);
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
              const payload = jwt.verify(token, verifyingKey);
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
          findFirst: async ({ filters } = {}) => {
            const id = String(filters?.admin_user?.id);
            const record = enrolledUsers.get(id);
            if (!record || (filters?.enabled !== undefined && record.enabled !== filters.enabled)) {
              return null;
            }
            return record;
          },
          findMany: async ({ filters } = {}) => {
            const id =
              filters?.admin_user?.id !== undefined ? String(filters.admin_user.id) : undefined;
            if (id !== undefined) {
              const rec = enrolledUsers.get(id);
              return rec ? [rec] : [];
            }
            return [...enrolledUsers.values()];
          },
          count: async ({ filters } = {}) => {
            const id = String(filters?.admin_user?.id);
            const record = enrolledUsers.get(id);
            return record && record.enabled === filters?.enabled ? 1 : 0;
          },
          create: async ({ data }) => {
            const id = String(data.admin_user.id);
            const record = {
              id: Number(id) || ++nextRowId,
              documentId: `doc-${id}`,
              userId: id,
              counter: '0',
              recovery_version: 0,
              ...data,
            };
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
          delete: async ({ documentId }) => {
            for (const [key, rec] of enrolledUsers.entries()) {
              if (rec.documentId === documentId) enrolledUsers.delete(key);
            }
          },
        };
      }
      if (uid === 'plugin::strapi-identity.mfa-temp') {
        return {
          findFirst: async ({ filters } = {}) => {
            const id = String(filters?.admin_user?.id);
            return tempSecrets.get(id) ?? null;
          },
          findMany: async ({ filters } = {}) => {
            if (filters?.admin_user?.id !== undefined) {
              const rec = tempSecrets.get(String(filters.admin_user.id));
              return rec ? [rec] : [];
            }
            return [...tempSecrets.values()];
          },
          create: async ({ data }) => {
            const id = String(data.admin_user.id);
            const record = { id: ++nextRowId, documentId: `temp-${id}`, attempts: 0, ...data };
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
      if (uid === 'plugin::strapi-identity.email-otp') {
        const matchOtps = (filters = {}) =>
          [...emailOtps.values()].filter((row) => {
            if (
              filters.admin_user?.id !== undefined &&
              String(row.userId) !== String(filters.admin_user.id)
            ) {
              return false;
            }
            if (filters.purpose !== undefined && row.purpose !== filters.purpose) return false;
            return true;
          });
        return {
          findFirst: async ({ filters } = {}) => matchOtps(filters)[0] ?? null,
          findMany: async ({ filters } = {}) => matchOtps(filters),
          create: async ({ data }) => {
            const rowId = ++nextRowId;
            const documentId = `otp-${rowId}`;
            const record = {
              id: rowId,
              documentId,
              userId: String(data.admin_user.id),
              consumed: false,
              attempts: 0,
              ...data,
            };
            emailOtps.set(documentId, record);
            return record;
          },
          delete: async ({ documentId }) => {
            emailOtps.delete(documentId);
          },
        };
      }
      if (uid === 'plugin::strapi-identity.mfa-challenge') {
        const matchChallenges = (filters = {}) =>
          [...challenges.values()].filter((row) => {
            if (filters.jti !== undefined && row.jti !== filters.jti) return false;
            if (
              filters.admin_user?.id !== undefined &&
              String(row.userId) !== String(filters.admin_user.id)
            ) {
              return false;
            }
            return true;
          });
        return {
          findFirst: async ({ filters } = {}) => matchChallenges(filters)[0] ?? null,
          findMany: async ({ filters } = {}) => matchChallenges(filters),
          create: async ({ data }) => {
            const rowId = ++nextRowId;
            const documentId = `chal-${rowId}`;
            const record = {
              id: rowId,
              documentId,
              userId: String(data.admin_user.id),
              consumed: false,
              ...data,
            };
            challenges.set(data.jti, record);
            return record;
          },
          delete: async ({ documentId }) => {
            for (const [key, row] of challenges.entries()) {
              if (row.documentId === documentId) challenges.delete(key);
            }
          },
        };
      }
      throw new Error(`Unexpected documents UID: ${uid}`);
    },
    db: {
      transaction: async (fn) => fn({}),
      metadata: {
        get: (uid) => ({
          tableName: uid,
          attributes: {
            counter: { columnName: 'counter' },
            failed_attempts: { columnName: 'failed_attempts' },
            locked_until: { columnName: 'locked_until' },
            attempts: { columnName: 'attempts' },
            consumed: { columnName: 'consumed' },
            recovery_codes: { columnName: 'recovery_codes' },
            recovery_version: { columnName: 'recovery_version' },
            jti: { columnName: 'jti' },
            expires_at: { columnName: 'expires_at' },
          },
        }),
      },
      connection: Object.assign(
        (table) => {
          const conditions = [];
          const builder = {
            where: (col, val) => {
              conditions.push({ type: 'eq', col, val });
              return builder;
            },
            andWhere: (arg1, arg2, arg3) => {
              if (typeof arg1 === 'function') {
                conditions.push({ type: 'notConsumed' });
              } else if (arg1 && typeof arg1 === 'object' && arg1.__raw) {
                conditions.push({ type: 'raw', sql: arg1.sql, bindings: arg1.bindings });
              } else {
                conditions.push({ type: 'cmp', col: arg1, op: arg2, val: arg3 });
              }
              return builder;
            },
            update: async (values) => {
              if (table === 'plugin::strapi-identity.mfa-challenge') {
                const jtiCond = conditions.find((c) => c.col === 'jti');
                const expCond = conditions.find((c) => c.col === 'expires_at');
                const rec = jtiCond ? challenges.get(jtiCond.val) : null;
                if (!rec || rec.consumed === true) return 0;
                if (expCond && !(Number(rec.expires_at) > Number(expCond.val))) return 0;
                rec.consumed = true;
                return 1;
              }

              const idCond = conditions.find((c) => c.col === 'id');
              const rec = idCond ? findRecordById(table, idCond.val) : null;
              if (!rec) return 0;

              if (table === 'plugin::strapi-identity.email-otp' && values.consumed === true) {
                if (rec.consumed === true) return 0;
                rec.consumed = true;
                return 1;
              }

              if (values.recovery_codes !== undefined && values.recovery_version !== undefined) {
                const rawCond = conditions.find(
                  (c) => c.type === 'raw' && c.bindings?.includes('recovery_version')
                );
                const expectedVersion = Number(rawCond?.bindings?.[1] ?? 0);
                if (Number(rec.recovery_version ?? 0) !== expectedVersion) return 0;
                rec.recovery_codes = JSON.parse(values.recovery_codes);
                rec.recovery_version = values.recovery_version;
                return 1;
              }

              if (typeof values.counter === 'number') {
                const prev = Number(rec.counter ?? 0);
                if (prev >= values.counter) return 0;
                rec.counter = String(values.counter);
                return 1;
              }

              if (values.attempts && values.attempts.__raw) {
                const rawCond = conditions.find((c) => c.type === 'raw' && c.sql.includes('<'));
                const max = Number(rawCond?.bindings?.[1] ?? 5);
                const current = Number(rec.attempts ?? 0);
                if (current >= max) return 0;
                rec.attempts = current + 1;
                return 1;
              }

              if (values.failed_attempts === 0 && values.locked_until === null) {
                const lockCond = conditions.find((c) => c.col === 'locked_until');
                if (lockCond) {
                  if (
                    Number(rec.failed_attempts ?? 0) >= 5 &&
                    rec.locked_until &&
                    Number(rec.locked_until) <= Number(lockCond.val)
                  ) {
                    rec.failed_attempts = 0;
                    rec.locked_until = null;
                    return 1;
                  }
                  return 0;
                }
                rec.failed_attempts = 0;
                rec.locked_until = null;
                return 1;
              }

              if (values.failed_attempts && values.failed_attempts.__raw) {
                const rawCond = conditions.find((c) => c.type === 'raw' && c.sql.includes('<'));
                const max = Number(rawCond?.bindings?.[1] ?? 5);
                const current = Number(rec.failed_attempts ?? 0);
                if (current >= max) return 0;
                rec.failed_attempts = current + 1;
                if (rec.failed_attempts >= max && values.locked_until?.bindings?.[2]) {
                  rec.locked_until = values.locked_until.bindings[2];
                }
                return 1;
              }

              return 1;
            },
          };
          return builder;
        },
        {
          raw: (sql, bindings = []) => ({ __raw: true, sql, bindings }),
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
        return plugin.services.config;
      }
      if (uid === 'plugin::strapi-identity.secret') {
        return plugin.services.secret;
      }
      if (uid === 'plugin::strapi-identity.admin') {
        return plugin.services.admin;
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
      if (uid === 'admin::auth') {
        return { validatePassword: async (password, hash) => `hashed:${password}` === hash };
      }
      if (uid === 'plugin::strapi-tenanted.tenancy') {
        return getTenant && { current: getTenant };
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
    emailOtps,
    challenges,
  };
};

export const createMockCtx = ({
  method = 'GET',
  path = '/admin',
  body = {},
  headers = {},
  params = {},
  ip = '127.0.0.1',
  requestCookies = {},
  initialSetCookies = [],
} = {}) => {
  let setCookieHeader = [...initialSetCookies];
  const setCookiesCalls = [];
  const responseHeaders = {};
  let redirectedTo = null;

  const ctx = {
    method,
    path,
    params,
    status: 200,
    body: undefined,
    state: {},
    request: {
      body,
      headers,
      header: headers,
      ip,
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
    set: (name, value) => {
      responseHeaders[name.toLowerCase()] = value;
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
    responseHeaders,
    getRedirectedTo: () => redirectedTo,
  };
};
