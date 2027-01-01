import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import { Secret, TOTP } from 'otpauth';

import { extractCookie, PASSWORD, startPlayground } from '../helpers/playground.mjs';

const SUPER_ADMIN = 'strapi-super-admin';
const EDITOR = 'strapi-editor';
const AUTHOR = 'strapi-author';

const rule = (role, overrides) => ({
  role,
  enforce: false,
  grace_days: 0,
  allow_email: true,
  ...overrides,
});

const sessionId = (token) => JSON.parse(Buffer.from(token.split('.')[1], 'base64url')).sessionId;

describe('Strapi Identity in the playground', () => {
  let app;
  let secretService;

  const getPermissions = (token) => app.request('/admin/users/me/permissions', { token });
  const getSettings = () => app.strapi.service('plugin::strapi-identity.config').getConfig();

  before(async () => {
    app = await startPlayground();
    secretService = app.strapi.service('plugin::strapi-identity.secret');

    // Strapi creates its first user through this endpoint
    const { res, json } = await app.request('/admin/register-admin', {
      method: 'POST',
      body: {
        firstname: 'Super',
        lastname: 'Admin',
        email: 'super@example.com',
        password: PASSWORD,
      },
    });
    assert.equal(res.status, 200);
    assert.ok(json.data.token);
  });

  after(() => app?.stop());

  beforeEach(() =>
    app.configure({
      enabled: true,
      enforce: true,
      enforce_grace_days: 0,
      enforce_allow_email: true,
      role_rules: [],
      email_enabled: true,
      issuer: 'TestStrapi',
    })
  );

  it('encrypts TOTP secrets in the database', async () => {
    const user = await app.createUser(SUPER_ADMIN);
    const { token } = await app.login(user);
    const filters = { admin_user: { id: user.id } };

    const enable = await app.request('/strapi-identity/enable', {
      method: 'POST',
      token,
      body: { enable: true, password: PASSWORD },
    });
    assert.equal(enable.res.status, 200);
    const { secret } = enable.json.data;
    assert.ok(secret);

    const pending = await app.strapi
      .documents('plugin::strapi-identity.mfa-temp')
      .findFirst({ filters });
    assert.ok(
      pending.secret.startsWith('v1:'),
      `Expected encrypted temp secret, got ${pending.secret}`
    );
    assert.equal(pending.secret.includes(secret), false);

    const setup = await app.request('/strapi-identity/setup', {
      method: 'POST',
      token,
      body: { code: new TOTP({ secret: Secret.fromBase32(secret) }).generate() },
    });
    assert.equal(setup.res.status, 200);
    assert.equal(setup.json.data.recoveryCodes.length, 8);

    const active = await app.strapi
      .documents('plugin::strapi-identity.mfa-token')
      .findFirst({ filters: { ...filters, enabled: true } });
    assert.ok(
      active.secret.startsWith('v1:'),
      `Expected encrypted live secret, got ${active.secret}`
    );
    assert.equal(active.secret.includes(secret), false);

    // The session that enrolled counts as verified, so it keeps working
    assert.equal((await app.getMe(token)).res.status, 200);
  });

  it('requires MFA at login, and stays verified when the session is refreshed', async () => {
    const user = await app.createEnrolledUser(SUPER_ADMIN);

    const login = await app.login(user);
    assert.equal(login.token, undefined);
    assert.equal(extractCookie(login.res, 'strapi_admin_refresh'), undefined);
    assert.ok(login.mfaCookie);

    const verified = await app.verify(login.mfaCookie, user.recoveryCodes[0]);
    assert.equal(verified.res.status, 200);
    const refreshToken = extractCookie(verified.res, 'strapi_admin_refresh');
    assert.ok(verified.json.data.token);
    assert.ok(refreshToken);
    assert.equal((await app.getMe(verified.json.data.token)).res.status, 200);

    const refreshed = await app.request('/admin/access-token', {
      method: 'POST',
      cookie: `strapi_admin_refresh=${refreshToken}`,
    });
    assert.equal(refreshed.res.status, 200);
    assert.ok(refreshed.json.data.token);
    assert.equal((await app.getMe(refreshed.json.data.token)).res.status, 200);
  });

  it('accepts each MFA cookie once', async () => {
    const user = await app.createEnrolledUser(SUPER_ADMIN);
    const { mfaCookie } = await app.login(user);
    assert.equal((await app.verify(mfaCookie, user.recoveryCodes[0])).res.status, 200);

    const replay = await app.verify(mfaCookie, user.recoveryCodes[1]);
    assert.ok(
      replay.res.status === 401 || replay.res.status === 403,
      `Expected consumed MFA cookie to be rejected, got ${replay.res.status}`
    );
  });

  it('requires MFA after a password reset', async () => {
    const user = await app.createEnrolledUser(SUPER_ADMIN);
    const resetPasswordToken = crypto.randomBytes(20).toString('hex');
    await app.updateUser(user.id, {
      resetPasswordToken,
      resetPasswordTokenExpiresAt: new Date(Date.now() + 60 * 60 * 1000),
    });

    const reset = await app.request('/admin/reset-password', {
      method: 'POST',
      body: { resetPasswordToken, password: 'NewPassword123!' },
    });
    assert.equal(reset.res.status, 200);
    assert.equal(reset.json.data.token, undefined);
    assert.equal(extractCookie(reset.res, 'strapi_admin_refresh'), undefined);
    const mfaCookie = extractCookie(reset.res, 'strapi_admin_mfa');
    assert.ok(mfaCookie);

    const sessions = await app.strapi.sessionManager('admin').listSessions(user.id);
    assert.equal(sessions.length, 0, 'Pre-MFA session created by reset-password must be revoked');

    const verified = await app.verify(mfaCookie, user.recoveryCodes[0]);
    assert.equal(verified.res.status, 200);
    assert.equal((await app.getMe(verified.json.data.token)).res.status, 200);
  });

  it('rejects unverified sessions of enrolled users, even when MFA is optional', async () => {
    const user = await app.createEnrolledUser(SUPER_ADMIN);
    const enforced = await app.createUnverifiedSession(user.id);

    const me = await app.getMe(enforced.accessToken);
    assert.equal(me.res.status, 403);
    assert.equal(me.json.error.message, 'MFA verification required.');

    const refresh = await app.request('/admin/access-token', {
      method: 'POST',
      cookie: `strapi_admin_refresh=${enforced.refreshToken}`,
    });
    assert.equal(refresh.res.status, 403);

    await app.configure({ enforce: false });
    const optional = await app.createUnverifiedSession(user.id);
    assert.equal((await app.getMe(optional.accessToken)).res.status, 403);
  });

  it('rejects unverified refreshes when the path has different casing or a trailing slash', async () => {
    const user = await app.createEnrolledUser(SUPER_ADMIN);
    const { refreshToken } = await app.createUnverifiedSession(user.id);

    const refresh = await app.request('/ADMIN/access-token/', {
      method: 'POST',
      cookie: `strapi_admin_refresh=${refreshToken}`,
    });
    assert.equal(refresh.res.status, 403);
  });

  it("signs out a user's other devices when they enroll", async () => {
    await app.configure({ enforce: false });
    const user = await app.createUser(AUTHOR);
    const deviceA = await app.login(user, { deviceId: crypto.randomUUID() });
    const deviceB = await app.login(user, { deviceId: crypto.randomUUID() });
    assert.equal((await app.getMe(deviceA.token)).res.status, 200);
    assert.equal((await app.getMe(deviceB.token)).res.status, 200);

    await app.enroll(deviceA.token);

    assert.equal((await app.getMe(deviceA.token)).res.status, 200);
    const { status } = (await app.getMe(deviceB.token)).res;
    assert.ok(
      status === 401 || status === 403,
      `Expected Device B to be rejected after Device A enrolled, got ${status}`
    );
  });

  it('limits users to setting up MFA until they enroll', async () => {
    const user = await app.createUser(AUTHOR);
    const { token } = await app.login(user);
    assert.ok(token);

    const permissions = await app.request('/admin/users/me/permissions', { token });
    assert.equal(permissions.res.status, 403);
    const updateMe = await app.request('/admin/users/me', {
      method: 'PUT',
      token,
      body: { email: 'attacker@evil.test', firstname: 'Restricted', lastname: 'Author' },
    });
    assert.equal(updateMe.res.status, 403);
    // Ends in .map, like a static asset
    const mapApi = await app.request('/content-manager/collection-types/api::map.map', { token });
    assert.equal(mapApi.res.status, 403);
    const config = await app.request('/strapi-identity/config', { token });
    assert.equal(config.res.status, 403);

    const options = await app.request('/strapi-identity/options', { token });
    assert.equal(options.res.status, 200);
    assert.deepEqual(options.json.data, {
      enabled: true,
      enforce: true,
      email_enabled: true,
      setup_required: true,
      grace_until: null,
      has_password: true,
    });
    const status = await app.request('/strapi-identity/status', { token });
    assert.equal(status.res.status, 200);

    await app.enroll(token);
    const permissionsAfter = await app.request('/admin/users/me/permissions', { token });
    assert.equal(permissionsAfter.res.status, 200);
    // Authors still can't read the full config, because that needs the settings.read permission
    const configAfter = await app.request('/strapi-identity/config', { token });
    assert.equal(configAfter.res.status, 403);
  });

  it('sends users who are already signed in to the setup page', async () => {
    await app.configure({ enforce: false });
    const { token } = await app.login(await app.createUser(AUTHOR));
    const openPanel = async (value) => {
      const { res } = await app.request('/admin/', { cookie: `jwtToken=${value}` });
      return res.headers.get('location');
    };
    assert.equal(await openPanel(token), null);

    await app.configure({ enforce: true });
    const setupPage = '/admin/strapi-identity/enforced';
    assert.equal(await openPanel(token), setupPage);

    // The admin panel only replaces an expired token after the page has loaded
    const { userId, sessionId, type } = jwt.decode(token);
    const payload = { userId, sessionId, type };
    const secret = app.strapi.config.get('admin.auth.secret');
    assert.equal(await openPanel(jwt.sign(payload, secret, { expiresIn: -60 })), setupPage);
    const madeUp = { ...payload, sessionId: 'made-up' };
    assert.equal(await openPanel(jwt.sign(madeUp, 'guess')), null);
  });

  it('lets users with MFA sign in with a password while the plugin is turned off', async () => {
    const user = await app.createEnrolledUser(AUTHOR);
    const { config } = app.strapi;
    const plugins = config.get('enabledPlugins');
    const others = Object.entries(plugins).filter(([name]) => name !== 'strapi-identity');

    config.set('enabledPlugins', Object.fromEntries(others));
    try {
      const login = await app.login(user);
      assert.ok(login.token);
      assert.equal(login.mfaCookie, undefined);
    } finally {
      config.set('enabledPlugins', plugins);
    }

    const login = await app.login(user);
    assert.equal(login.token, undefined);
    assert.ok(login.mfaCookie);
  });

  it('rejects the enrollment code when it is used again', async () => {
    const user = await app.createEnrolledUser(AUTHOR);

    const disable = await app.request('/strapi-identity/disable', {
      method: 'POST',
      token: user.token,
      body: { code: user.code },
    });
    assert.equal(disable.res.status, 400);
  });

  it('does not let abandoned setup data replace active MFA', async () => {
    const user = await app.createEnrolledUser(AUTHOR);
    const abandonedSecret = new Secret({ size: 20 });
    await app.strapi.documents('plugin::strapi-identity.mfa-temp').create({
      data: {
        admin_user: { id: user.id },
        secret: app.strapi.service('admin::encryption').encrypt(abandonedSecret.base32),
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        attempts: 0,
      },
    });

    const setup = await app.request('/strapi-identity/setup', {
      method: 'POST',
      token: user.token,
      body: { code: new TOTP({ secret: abandonedSecret }).generate() },
    });
    assert.equal(setup.res.status, 400);
  });

  it('accepts each recovery code and email passcode once under concurrent use', async () => {
    const user = await app.createEnrolledUser(AUTHOR);
    const attempt = (validate) => Promise.all(Array.from({ length: 4 }, validate));

    const recovery = await attempt(() =>
      secretService.validateTokenOrRecoveryCode(user.id, user.recoveryCodes[0])
    );
    assert.equal(recovery.filter(Boolean).length, 1);

    const passcode = await secretService.generateEmailOTP(user.id, 'login');
    const email = await attempt(() => secretService.validateEmailOTP(user.id, passcode, 'login'));
    assert.equal(email.filter(Boolean).length, 1);
  });

  it('rejects a user who is deactivated before they verify', async () => {
    const user = await app.createEnrolledUser(AUTHOR);
    const { mfaCookie } = await app.login(user);
    assert.ok(mfaCookie);
    await app.updateUser(user.id, { isActive: false });

    const verified = await app.verify(mfaCookie, user.recoveryCodes[0]);
    assert.equal(verified.res.status, 403);
  });

  it('lets a super admin reset other users, but not themselves', async () => {
    const superAdmin = await app.createEnrolledUser(SUPER_ADMIN);
    const author = await app.createEnrolledUser(AUTHOR);
    assert.equal((await app.getMe(author.token)).res.status, 200);
    const reset = (id) =>
      app.request(`/strapi-identity/admin/user/${id}`, {
        method: 'DELETE',
        token: superAdmin.token,
      });

    assert.equal((await reset(superAdmin.id)).res.status, 403);
    assert.equal((await reset(author.id)).res.status, 200);
    assert.equal((await app.getMe(author.token)).res.status, 401);
  });

  it('limits requests per user, whatever email the request body contains', async () => {
    const user = await app.createUser(AUTHOR);
    const { token } = await app.login(user);
    const post = (path, body) => app.request(path, { method: 'POST', token, body });

    const firstEmail = await post('/strapi-identity/enable-email', {
      email: 'bypass-1@evil.test',
      password: PASSWORD,
    });
    assert.equal(firstEmail.res.status, 200);
    const secondEmail = await post('/strapi-identity/enable-email', {
      email: 'bypass-2@evil.test',
      password: PASSWORD,
    });
    assert.equal(secondEmail.res.status, 429);

    // /enable allows 10 requests every 5 minutes
    const statuses = [];
    for (let i = 1; i <= 11; i++) {
      const { res } = await post('/strapi-identity/enable', {
        enable: true,
        password: PASSWORD,
        email: `distinct-${i}@evil.test`,
      });
      statuses.push(res.status);
    }
    assert.ok(
      statuses.includes(429),
      'Expected plugin rate limiter to return 429 despite rotating body.email'
    );
  });

  it('asks for the current password before MFA can be set up', async () => {
    const user = await app.createUser(AUTHOR);
    const { token } = await app.login(user);
    const post = (path, body) => app.request(path, { method: 'POST', token, body });

    for (const password of [undefined, 'wrong']) {
      const totp = await post('/strapi-identity/enable', { enable: true, password });
      assert.equal(totp.res.status, 400);
      assert.equal(totp.json.error, 'Invalid password');
      const email = await post('/strapi-identity/enable-email', { password });
      assert.equal(email.res.status, 400);
    }
    const pending = await app.strapi
      .documents('plugin::strapi-identity.mfa-temp')
      .count({ filters: { admin_user: { id: user.id } } });
    assert.equal(pending, 0);

    await app.enroll(token);
  });

  it('replaces all recovery codes', async () => {
    const user = await app.createEnrolledUser(AUTHOR);
    const regenerate = (code) =>
      app.request('/strapi-identity/recovery-codes', {
        method: 'POST',
        token: user.token,
        body: { code },
      });

    assert.equal((await regenerate('00000000')).res.status, 400);
    assert.equal((await regenerate()).res.status, 400);

    const { res, json } = await regenerate(user.recoveryCodes[0]);
    assert.equal(res.status, 200);
    const newCodes = json.data.recoveryCodes;
    assert.equal(newCodes.length, 8);
    const status = await app.request('/strapi-identity/status', { token: user.token });
    assert.equal(status.json.data.recovery_codes_left, 8);

    const { mfaCookie } = await app.login(user);
    assert.equal((await app.verify(mfaCookie, user.recoveryCodes[1])).res.status, 400);
    assert.equal((await app.verify(mfaCookie, newCodes[0])).res.status, 200);
  });

  it('enforces MFA only for the roles that need it', async () => {
    const author = await app.login(await app.createUser(AUTHOR));
    const editor = await app.login(await app.createUser(EDITOR));
    await app.configure({ enforce: false, role_rules: [rule(AUTHOR, { enforce: true })] });

    assert.equal((await getPermissions(author.token)).res.status, 403);
    assert.equal((await getPermissions(editor.token)).res.status, 200);

    // The other way around: everyone except editors
    await app.configure({ enforce: true, role_rules: [rule(EDITOR)] });
    assert.equal((await getPermissions(author.token)).res.status, 403);
    assert.equal((await getPermissions(editor.token)).res.status, 200);
  });

  it('lets users carry on until their grace period ends', async () => {
    await app.configure({
      enforce: false,
      role_rules: [rule(AUTHOR, { enforce: true, grace_days: 3 })],
    });
    const user = await app.createUser(AUTHOR);
    const { token } = await app.login(user);

    assert.equal((await getPermissions(token)).res.status, 200);
    const { json } = await app.request('/strapi-identity/options', { token });
    assert.equal(json.data.setup_required, true);
    const daysLeft = (new Date(json.data.grace_until) - Date.now()) / (24 * 60 * 60 * 1000);
    assert.ok(daysLeft > 2.9 && daysLeft <= 3, `Expected about 3 days, got ${daysLeft}`);

    // Saving the same rule again must not start the grace period again
    const { enforce_since: before } = await getSettings();
    await app.configure({ role_rules: [rule(AUTHOR, { enforce: true, grace_days: 0 })] });
    assert.deepEqual((await getSettings()).enforce_since, before);
    assert.equal((await getPermissions(token)).res.status, 403);
  });

  it('makes users replace email passcodes if their role does not allow them', async () => {
    const user = await app.createUser(AUTHOR);
    const { token } = await app.login(user);
    await secretService.enableEmailMFA(user.id);
    await app.strapi
      .service('plugin::strapi-identity.config')
      .markSessionMfaVerified(user.id, sessionId(token));
    assert.equal((await getPermissions(token)).res.status, 200);

    await app.configure({ role_rules: [rule(AUTHOR, { enforce: true, allow_email: false })] });
    assert.equal((await getPermissions(token)).res.status, 403);

    // Someone new can't choose email either
    const other = await app.login(await app.createUser(AUTHOR));
    const email = await app.request('/strapi-identity/enable-email', {
      method: 'POST',
      token: other.token,
      body: { password: PASSWORD },
    });
    assert.equal(email.res.status, 403);

    // The authenticator app takes over, without MFA being off at any point
    await app.enroll(token);
    assert.equal((await secretService.getMFAInfo(user.id)).type, 'totp');
    assert.equal((await getPermissions(token)).res.status, 200);
  });

  it('does not let an authenticator app replace email passcodes that are allowed', async () => {
    const user = await app.createUser(AUTHOR);
    const { token } = await app.login(user);
    await secretService.enableEmailMFA(user.id);
    await app.strapi
      .service('plugin::strapi-identity.config')
      .markSessionMfaVerified(user.id, sessionId(token));

    const enable = await app.request('/strapi-identity/enable', {
      method: 'POST',
      token,
      body: { enable: true, password: PASSWORD },
    });
    assert.equal(enable.res.status, 400);
  });

  it('rejects invalid enforcement rules', async () => {
    const invalid = [
      { role_rules: 'strapi-author' },
      { role_rules: [rule('no-such-role', { enforce: true })] },
      { role_rules: [rule(AUTHOR), rule(AUTHOR)] },
      { role_rules: [rule(AUTHOR, { enforce: 'yes' })] },
      { role_rules: [rule(AUTHOR, { grace_days: 1.5 })] },
      { role_rules: [null] },
      { enforce_grace_days: -1 },
      { enforce_grace_days: 366 },
    ];
    for (const config of invalid) {
      await assert.rejects(app.configure(config), { name: 'InvalidConfigError' });
    }

    // Set by the server only, because it decides when grace periods end
    const { enforce_since: before } = await getSettings();
    await app.configure({ enforce_since: { '*': Date.now() + 1e12 } });
    assert.deepEqual((await getSettings()).enforce_since, before);
  });

  it('lists roles only for users who can read the settings', async () => {
    const superAdmin = await app.createEnrolledUser(SUPER_ADMIN);
    const author = await app.createEnrolledUser(AUTHOR);
    const getRoles = (token) => app.request('/strapi-identity/config/roles', { token });

    const { json } = await getRoles(superAdmin.token);
    assert.ok(json.data.some(({ code, name }) => code === AUTHOR && name === 'Author'));
    assert.deepEqual(Object.keys(json.data[0]).sort(), ['code', 'name', 'usersCount']);
    assert.equal((await getRoles(author.token)).res.status, 403);
  });
});
