import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Secret, TOTP } from 'otpauth';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const appDir = process.env.STRAPI_APP_DIR || path.resolve(__dirname, '../../../..');
const distDir = path.join(appDir, 'dist');

const tempDbRel = `.tmp/test-strapi-identity-${process.pid}-${crypto.randomBytes(4).toString('hex')}.db`;
const tempDbAbs = path.join(appDir, tempDbRel);

const extractCookie = (response, cookieName) => {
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

describe('Strapi Identity Integration Security Tests (Real Strapi Instance)', () => {
  let strapiInstance;
  let server;
  let baseUrl;

  const requestJson = async (urlPath, { method = 'GET', token, cookie, body } = {}) => {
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
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = text;
    }

    return { res, json };
  };

  before(async () => {
    fs.mkdirSync(path.dirname(tempDbAbs), { recursive: true });

    // Provide isolated synthetic test secrets and temporary SQLite database path
    process.env.NODE_ENV = 'test';
    process.env.STRAPI_TELEMETRY_DISABLED = 'true';
    process.env.DATABASE_CLIENT = 'sqlite';
    process.env.DATABASE_FILENAME = tempDbRel;
    process.env.ADMIN_JWT_SECRET = 'integration-test-admin-jwt-secret-value';
    process.env.JWT_SECRET = 'integration-test-users-permissions-jwt-secret';
    process.env.API_TOKEN_SALT = 'integration-test-api-token-salt-value';
    process.env.TRANSFER_TOKEN_SALT = 'integration-test-transfer-token-salt-value';
    process.env.ENCRYPTION_KEY = 'integration-test-encryption-key-value';
    process.env.APP_KEYS = 'testKeyA,testKeyB';
    process.env.HOST = '127.0.0.1';
    process.env.PORT = '0';

    const requireFromApp = createRequire(path.join(appDir, 'package.json'));
    const { createStrapi } = requireFromApp('@strapi/strapi');

    strapiInstance = createStrapi({ appDir, distDir });
    await strapiInstance.load();
    strapiInstance.server.mount();
    server = http.createServer(strapiInstance.server.app.callback());

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    if (strapiInstance) {
      await strapiInstance.destroy();
    }
    for (const suffix of ['', '-shm', '-wal']) {
      const target = `${tempDbAbs}${suffix}`;
      if (fs.existsSync(target)) fs.rmSync(target, { force: true });
    }
  });

  it('enforces session-bound MFA across login, verification, refresh rotation, password reset, direct unverified sessions, pre-existing sessions, encrypted TOTP secrets, and restricted roles', async () => {
    // 1. Register first Super Admin
    const reg = await requestJson('/admin/register-admin', {
      method: 'POST',
      body: {
        firstname: 'Super',
        lastname: 'Admin',
        email: 'super@example.com',
        password: 'Password123!',
      },
    });
    assert.equal(reg.res.status, 200);
    const superToken = reg.json.data.token;
    const superUserId = String(reg.json.data.user.id);
    assert.ok(superToken);

    // Enable MFA + enforce + email_enabled via plugin config service
    await strapiInstance.service('plugin::strapi-identity.config').updateConfig({
      enabled: true,
      enforce: true,
      email_enabled: true,
      issuer: 'TestStrapi',
    });

    // 2. Enroll Super Admin in TOTP and verify secret is encrypted at rest in SQLite
    const enableRes = await requestJson('/strapi-identity/enable', {
      method: 'POST',
      token: superToken,
      body: { enable: true },
    });
    assert.equal(enableRes.res.status, 200);
    const base32Secret = enableRes.json.data.secret;
    assert.ok(base32Secret);

    const tempRow = await strapiInstance
      .documents('plugin::strapi-identity.mfa-temp')
      .findFirst({ filters: { admin_user: { id: superUserId } } });
    assert.ok(tempRow.secret.startsWith('v1:'), `Expected encrypted temp secret, got ${tempRow.secret}`);
    assert.equal(tempRow.secret.includes(base32Secret), false);

    const setupTotp = new TOTP({ secret: Secret.fromBase32(base32Secret) });
    const setupRes = await requestJson('/strapi-identity/setup', {
      method: 'POST',
      token: superToken,
      body: { code: setupTotp.generate() },
    });
    assert.equal(setupRes.res.status, 200);
    const recoveryCodes = setupRes.json.data.recoveryCodes;
    assert.equal(recoveryCodes.length, 8);

    const tokenRow = await strapiInstance
      .documents('plugin::strapi-identity.mfa-token')
      .findFirst({ filters: { admin_user: { id: superUserId }, enabled: true } });
    assert.ok(tokenRow.secret.startsWith('v1:'), `Expected encrypted live secret, got ${tokenRow.secret}`);
    assert.equal(tokenRow.secret.includes(base32Secret), false);

    // Current session was stamped mfaVerified on setup, so admin API works immediately
    const meAfterSetup = await requestJson('/admin/users/me', { token: superToken });
    assert.equal(meAfterSetup.res.status, 200);

    // 3. Standard POST /admin/login for enrolled user must require MFA, then work across refresh rotation
    const loginRes = await requestJson('/admin/login', {
      method: 'POST',
      body: { email: 'super@example.com', password: 'Password123!' },
    });
    assert.equal(loginRes.res.status, 200);
    assert.equal(loginRes.json.data.token, undefined);
    assert.equal(extractCookie(loginRes.res, 'strapi_admin_refresh'), undefined);
    const loginMfaCookie = extractCookie(loginRes.res, 'strapi_admin_mfa');
    assert.ok(loginMfaCookie);

    // Complete MFA verification (using a recovery code so we never collide with setup's 30s TOTP step)
    const verifyRes = await requestJson('/strapi-identity/verify', {
      method: 'POST',
      cookie: `strapi_admin_mfa=${loginMfaCookie}`,
      body: { code: recoveryCodes[0] },
    });
    assert.equal(verifyRes.res.status, 200);
    const verifiedToken = verifyRes.json.data.token;
    const verifiedRefresh = extractCookie(verifyRes.res, 'strapi_admin_refresh');
    assert.ok(verifiedToken);
    assert.ok(verifiedRefresh);

    const meVerified = await requestJson('/admin/users/me', { token: verifiedToken });
    assert.equal(meVerified.res.status, 200);

    // Rotate refresh token via POST /admin/access-token and verify child session preserves mfaVerified
    const rotateRes = await requestJson('/admin/access-token', {
      method: 'POST',
      cookie: `strapi_admin_refresh=${verifiedRefresh}`,
    });
    assert.equal(rotateRes.res.status, 200);
    const rotatedToken = rotateRes.json.data.token;
    assert.ok(rotatedToken);

    const meRotated = await requestJson('/admin/users/me', { token: rotatedToken });
    assert.equal(meRotated.res.status, 200);

    // 4. Password reset (POST /admin/reset-password) for enrolled user must require MFA & revoke pre-MFA session
    const resetToken = crypto.randomBytes(20).toString('hex');
    await strapiInstance.db.query('admin::user').update({
      where: { id: Number(superUserId) },
      data: {
        resetPasswordToken: resetToken,
        resetPasswordTokenExpiresAt: new Date(Date.now() + 60 * 60 * 1000),
      },
    });

    const resetRes = await requestJson('/admin/reset-password', {
      method: 'POST',
      body: { resetPasswordToken: resetToken, password: 'NewPassword123!' },
    });
    assert.equal(resetRes.res.status, 200);
    assert.equal(resetRes.json.data.token, undefined);
    assert.equal(extractCookie(resetRes.res, 'strapi_admin_refresh'), undefined);
    const resetMfaCookie = extractCookie(resetRes.res, 'strapi_admin_mfa');
    assert.ok(resetMfaCookie);

    const activeAfterReset = await strapiInstance.sessionManager('admin').listSessions(superUserId);
    assert.equal(activeAfterReset.length, 0, 'Pre-MFA session created by reset-password must be revoked');

    // Completing MFA after password reset grants a verified session
    const resetVerifyRes = await requestJson('/strapi-identity/verify', {
      method: 'POST',
      cookie: `strapi_admin_mfa=${resetMfaCookie}`,
      body: { code: recoveryCodes[1] },
    });
    assert.equal(resetVerifyRes.res.status, 200);
    const meAfterResetVerify = await requestJson('/admin/users/me', {
      token: resetVerifyRes.json.data.token,
    });
    assert.equal(meAfterResetVerify.res.status, 200);

    // 5. Core Security Invariant: directly minted unverified session for enrolled user is rejected (enforce=true AND enforce=false)
    const directMint = await strapiInstance
      .sessionManager('admin')
      .generateRefreshToken(superUserId, 'bypass-device-1', { type: 'session' });
    const directAccess = await strapiInstance
      .sessionManager('admin')
      .generateAccessToken(directMint.token);

    const unverifiedMe = await requestJson('/admin/users/me', { token: directAccess.token });
    assert.equal(unverifiedMe.res.status, 403);
    assert.equal(unverifiedMe.json.error.message, 'MFA verification required.');

    const unverifiedRefresh = await requestJson('/admin/access-token', {
      method: 'POST',
      cookie: `strapi_admin_refresh=${directMint.token}`,
    });
    assert.equal(unverifiedRefresh.res.status, 403);

    // Still rejected when enforce=false (voluntary MFA)
    await strapiInstance.service('plugin::strapi-identity.config').updateConfig({ enforce: false });
    const directMintVoluntary = await strapiInstance
      .sessionManager('admin')
      .generateRefreshToken(superUserId, 'bypass-device-2', { type: 'session' });
    const directAccessVoluntary = await strapiInstance
      .sessionManager('admin')
      .generateAccessToken(directMintVoluntary.token);

    const voluntaryUnverifiedMe = await requestJson('/admin/users/me', {
      token: directAccessVoluntary.token,
    });
    assert.equal(voluntaryUnverifiedMe.res.status, 403);

    // 6. Pre-existing sessions on other devices are revoked when a user enrolls in MFA
    const authorRole = await strapiInstance.db
      .query('admin::role')
      .findOne({ where: { code: 'strapi-author' } });
    assert.ok(authorRole, 'Expected built-in strapi-author role');

    const userService = strapiInstance.service('admin::user');
    const preSessionUser = await userService.create({
      firstname: 'Multi',
      lastname: 'Device',
      email: 'multidevice@example.com',
      password: 'Password123!',
      isActive: true,
      roles: [authorRole.id],
    });

    const devALogin = await requestJson('/admin/login', {
      method: 'POST',
      body: {
        email: 'multidevice@example.com',
        password: 'Password123!',
        deviceId: crypto.randomUUID(),
      },
    });
    const devBLogin = await requestJson('/admin/login', {
      method: 'POST',
      body: {
        email: 'multidevice@example.com',
        password: 'Password123!',
        deviceId: crypto.randomUUID(),
      },
    });
    assert.equal(devALogin.res.status, 200);
    assert.equal(devBLogin.res.status, 200);
    const devAToken = devALogin.json.data.token;
    const devBToken = devBLogin.json.data.token;
    assert.equal((await requestJson('/admin/users/me', { token: devAToken })).res.status, 200);
    assert.equal((await requestJson('/admin/users/me', { token: devBToken })).res.status, 200);

    // Device A enrolls in TOTP
    const devAEnable = await requestJson('/strapi-identity/enable', {
      method: 'POST',
      token: devAToken,
      body: { enable: true },
    });
    assert.equal(devAEnable.res.status, 200);
    const devASetup = await requestJson('/strapi-identity/setup', {
      method: 'POST',
      token: devAToken,
      body: { code: new TOTP({ secret: Secret.fromBase32(devAEnable.json.data.secret) }).generate() },
    });
    assert.equal(devASetup.res.status, 200);

    // Device A stays authorized; Device B's pre-existing unverified session is rejected (403/401)
    assert.equal((await requestJson('/admin/users/me', { token: devAToken })).res.status, 200);
    const devBAfter = await requestJson('/admin/users/me', { token: devBToken });
    assert.ok(
      devBAfter.res.status === 401 || devBAfter.res.status === 403,
      `Expected Device B to be rejected after Device A enrolled, got ${devBAfter.res.status}`
    );

    // 7. Restricted non-Super-Admin role (Author) mandatory enrollment without settings.read permission
    await strapiInstance.service('plugin::strapi-identity.config').updateConfig({ enforce: true });

    await userService.create({
      firstname: 'Restricted',
      lastname: 'Author',
      email: 'author@example.com',
      password: 'Password123!',
      isActive: true,
      roles: [authorRole.id],
    });

    const authorLogin = await requestJson('/admin/login', {
      method: 'POST',
      body: { email: 'author@example.com', password: 'Password123!' },
    });
    assert.equal(authorLogin.res.status, 200);
    const authorToken = authorLogin.json.data.token;
    assert.ok(authorToken);

    // Blocked on general admin routes and /strapi-identity/config until enrolled
    const authorBlocked = await requestJson('/admin/users/me/permissions', { token: authorToken });
    assert.equal(authorBlocked.res.status, 403);
    const authorConfig = await requestJson('/strapi-identity/config', { token: authorToken });
    assert.equal(authorConfig.res.status, 403);

    // Allowed on /strapi-identity/options (no settings.read required) and /strapi-identity/status
    const authorOptions = await requestJson('/strapi-identity/options', { token: authorToken });
    assert.equal(authorOptions.res.status, 200);
    assert.deepEqual(authorOptions.json.data, {
      enabled: true,
      enforce: true,
      email_enabled: true,
    });

    const authorStatus = await requestJson('/strapi-identity/status', { token: authorToken });
    assert.equal(authorStatus.res.status, 200);

    // Complete TOTP enrollment as Author -> immediately gains normal Author access
    const authorEnable = await requestJson('/strapi-identity/enable', {
      method: 'POST',
      token: authorToken,
      body: { enable: true },
    });
    assert.equal(authorEnable.res.status, 200);
    const authorSetup = await requestJson('/strapi-identity/setup', {
      method: 'POST',
      token: authorToken,
      body: {
        code: new TOTP({ secret: Secret.fromBase32(authorEnable.json.data.secret) }).generate(),
      },
    });
    assert.equal(authorSetup.res.status, 200);

    const authorPermsAfter = await requestJson('/admin/users/me/permissions', {
      token: authorToken,
    });
    assert.equal(authorPermsAfter.res.status, 200);

    // Still forbidden from reading full plugin config (lacks settings.read)
    const authorConfigAfter = await requestJson('/strapi-identity/config', { token: authorToken });
    assert.equal(authorConfigAfter.res.status, 403);
  });
});
