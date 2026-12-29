import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { Secret, TOTP } from 'otpauth';

import { playground } from '../../scripts/lib/playground.mjs';

const appDir = process.env.STRAPI_APP_DIR || playground;

export const PASSWORD = 'Password123!';

export const extractCookie = (response, cookieName) => {
  const setCookies = response.headers.getSetCookie?.() ?? [];
  const prefix = `${cookieName}=`;
  for (const header of setCookies) {
    if (header.startsWith(prefix)) {
      const value = header.slice(prefix.length).split(';')[0];
      return value || undefined;
    }
  }
  return undefined;
};

export const totpCode = (base32Secret) =>
  new TOTP({ secret: Secret.fromBase32(base32Secret) }).generate();

// Starts the playground on a random port with its own database, and returns helpers for testing it
// over HTTP. Users are always new, so tests can share one instance without affecting each other.
export const startPlayground = async () => {
  assert.ok(
    process.env.STRAPI_APP_DIR ||
      fs.existsSync(path.join(appDir, 'node_modules/strapi-identity/package.json')),
    'The plugin is not linked into the playground. Run "npm run playground:link" first.'
  );

  const suffix = `${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const database = `.tmp/test-strapi-identity-${suffix}.db`;
  const databasePath = path.join(appDir, database);
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });

  // Provide isolated synthetic test secrets and temporary SQLite database path
  Object.assign(process.env, {
    NODE_ENV: 'test',
    STRAPI_TELEMETRY_DISABLED: 'true',
    DATABASE_CLIENT: 'sqlite',
    DATABASE_FILENAME: database,
    ADMIN_JWT_SECRET: 'integration-test-admin-jwt-secret-value',
    JWT_SECRET: 'integration-test-users-permissions-jwt-secret',
    API_TOKEN_SALT: 'integration-test-api-token-salt-value',
    TRANSFER_TOKEN_SALT: 'integration-test-transfer-token-salt-value',
    ENCRYPTION_KEY: 'integration-test-encryption-key-value',
    APP_KEYS: 'testKeyA,testKeyB',
    HOST: '127.0.0.1',
    PORT: '0',
  });

  const requireFromApp = createRequire(path.join(appDir, 'package.json'));
  const { compileStrapi, createStrapi } = requireFromApp('@strapi/strapi');

  const strapi = createStrapi(await compileStrapi({ appDir }));
  await strapi.load();
  strapi.server.mount();
  const server = http.createServer(strapi.server.app.callback());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const stop = async () => {
    await new Promise((resolve) => server.close(resolve));
    await strapi.destroy();
    for (const extension of ['', '-shm', '-wal']) {
      fs.rmSync(`${databasePath}${extension}`, { force: true });
    }
  };

  const request = async (urlPath, { method = 'GET', token, cookie, body } = {}) => {
    const headers = {};
    if (token) headers.authorization = `Bearer ${token}`;
    if (cookie) headers.cookie = cookie;
    if (body !== undefined) headers['content-type'] = 'application/json';

    const res = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      redirect: 'manual',
    });

    const text = await res.text();
    try {
      return { res, json: text ? JSON.parse(text) : null };
    } catch {
      return { res, json: text };
    }
  };

  const configure = (config) =>
    strapi.service('plugin::strapi-identity.config').updateConfig(config);

  const createUser = async (role) => {
    const { id: roleId } = await strapi.db.query('admin::role').findOne({ where: { code: role } });
    const email = `user-${crypto.randomUUID()}@example.com`;
    const user = await strapi.service('admin::user').create({
      firstname: 'Test',
      lastname: 'User',
      email,
      password: PASSWORD,
      isActive: true,
      roles: [roleId],
    });
    return { id: String(user.id), email };
  };

  const updateUser = (id, data) =>
    strapi.db.query('admin::user').update({ where: { id: Number(id) }, data });

  const login = async (user, { password = PASSWORD, ...body } = {}) => {
    const { res, json } = await request('/admin/login', {
      method: 'POST',
      body: { email: user.email, password, ...body },
    });
    assert.equal(res.status, 200);
    return { res, json, token: json.data.token, mfaCookie: extractCookie(res, 'strapi_admin_mfa') };
  };

  // Sets up TOTP over the API, the way the profile page does
  const enroll = async (token) => {
    const enable = await request('/strapi-identity/enable', {
      method: 'POST',
      token,
      body: { enable: true, password: PASSWORD },
    });
    assert.equal(enable.res.status, 200);
    const { secret } = enable.json.data;
    assert.ok(secret);

    const code = totpCode(secret);
    const setup = await request('/strapi-identity/setup', {
      method: 'POST',
      token,
      body: { code },
    });
    assert.equal(setup.res.status, 200);
    return { secret, code, recoveryCodes: setup.json.data.recoveryCodes };
  };

  const createEnrolledUser = async (role) => {
    const user = await createUser(role);
    const { token } = await login(user);
    assert.ok(token);
    return { ...user, token, ...(await enroll(token)) };
  };

  // Tests verify with recovery codes: the TOTP code from enrolling can't be used again, and the next
  // one is up to 30 seconds away.
  const verify = (mfaCookie, code) =>
    request('/strapi-identity/verify', {
      method: 'POST',
      cookie: `strapi_admin_mfa=${mfaCookie}`,
      body: { code },
    });

  // Creates a session directly, as if something had signed the user in without MFA
  const createUnverifiedSession = async (userId) => {
    const sessions = strapi.sessionManager('admin');
    const refresh = await sessions.generateRefreshToken(userId, crypto.randomUUID(), {
      type: 'session',
    });
    const access = await sessions.generateAccessToken(refresh.token);
    return { refreshToken: refresh.token, accessToken: access.token };
  };

  const getMe = (token) => request('/admin/users/me', { token });

  return {
    strapi,
    stop,
    request,
    configure,
    createUser,
    updateUser,
    login,
    enroll,
    createEnrolledUser,
    verify,
    createUnverifiedSession,
    getMe,
  };
};
