import crypto from 'crypto';
import { TOTP } from 'otpauth';

import { isCodeShaped } from '../utils/attempts';
import { confirmPassword } from '../utils/confirm-password';
import {
  consumeMfaChallenge,
  isMfaChallengeActive,
  revokeUserMfaChallenges,
} from '../utils/mfa-challenge';
import {
  clearMfaCookie,
  MFA_COOKIE_NAME,
  resolveAdminCookieSecure,
  resolveAdminRefreshCookiePath,
  verifyMfaCookie,
} from '../utils/mfa-cookie';

// Types
import type { Plugin } from '@strapi/types';
import type { Secret } from 'otpauth';

/**
 * Builds the cookie options for the refresh token, taking into account the plugin configuration and whether the request is secure
 * @param secureRequest whether the incoming request is secure (HTTPS)
 * @returns the cookie options to use when setting the refresh token cookie
 */
const getRefreshCookieOptions = (secureRequest?: boolean) => {
  const domain: string | undefined =
    strapi.config.get('admin.auth.cookie.domain') || strapi.config.get('admin.auth.domain');
  const path = resolveAdminRefreshCookiePath();

  const sameSite: boolean | 'lax' | 'strict' | 'none' =
    strapi.config.get('admin.auth.cookie.sameSite') ?? 'lax';

  const isSecure = resolveAdminCookieSecure(secureRequest);

  return {
    httpOnly: true,
    secure: isSecure,
    overwrite: true,
    domain,
    path,
    sameSite,
    maxAge: undefined,
  };
};

/**
 * Gets the idle and absolute lifespans for a given token type based on the plugin configuration
 * @param type the type of token to get lifespans for ('refresh' or 'session')
 * @returns an object containing the idle and absolute lifespans in seconds for the specified token type
 */
const getLifespansForType = (
  type: 'refresh' | 'session'
): { idleSeconds: number; maxSeconds: number } => {
  if (type === 'refresh') {
    const idleSeconds = Number(
      strapi.config.get('admin.auth.sessions.idleRefreshTokenLifespan', 14 * 24 * 60 * 60)
    );
    const maxSeconds = Number(
      strapi.config.get('admin.auth.sessions.maxRefreshTokenLifespan', 30 * 24 * 60 * 60)
    );

    return { idleSeconds, maxSeconds };
  }

  const idleSeconds = Number(
    strapi.config.get('admin.auth.sessions.idleSessionLifespan', 2 * 60 * 60)
  );
  const maxSeconds = Number(
    strapi.config.get('admin.auth.sessions.maxSessionLifespan', 24 * 60 * 60)
  );

  return { idleSeconds, maxSeconds };
};

/**
 * Builds the cookie options for the refresh token, including the appropriate expiry time based on the plugin configuration and whether the user selected "remember me"
 * @param type the type of token being set ('refresh' or 'session')
 * @param absoluteExpiresAtISO an optional ISO string representing the absolute expiry time of the token, used to ensure the cookie does not outlive the token
 * @param secureRequest whether the incoming request is secure (HTTPS), used to determine the "secure" flag on the cookie if not explicitly configured
 * @returns the cookie options to use when setting the refresh token cookie, including the appropriate expiry time
 */
const buildCookieOptionsWithExpiry = (
  type: 'refresh' | 'session',
  absoluteExpiresAtISO?: string,
  secureRequest?: boolean
) => {
  const base = getRefreshCookieOptions(secureRequest);
  if (type === 'session') return base;

  const { idleSeconds } = getLifespansForType('refresh');
  const now = Date.now();
  const idleExpiry = now + idleSeconds * 1000;
  const absoluteExpiry = absoluteExpiresAtISO
    ? new Date(absoluteExpiresAtISO).getTime()
    : idleExpiry;
  const chosen = new Date(Math.min(idleExpiry, absoluteExpiry));

  return { ...base, expires: chosen, maxAge: Math.max(0, chosen.getTime() - now) };
};

// Resolves the current sessionId from Strapi's admin auth strategy (or bearer JWT fallback),
// marks that session as MFA-verified, and revokes all other sessions for the user so
// pre-existing unverified sessions cannot linger after MFA enrollment.
const finalizeEnrollmentSession = async (
  ctx: {
    state?: { session?: { id?: unknown } };
    request?: { headers?: { authorization?: string } };
  },
  userId: string
): Promise<void> => {
  const configService = strapi.service('plugin::strapi-identity.config');

  let currentSessionId =
    typeof ctx.state?.session?.id === 'string' && ctx.state.session.id
      ? ctx.state.session.id
      : undefined;

  if (!currentSessionId) {
    const authHeader = ctx.request?.headers?.authorization;
    if (typeof authHeader === 'string') {
      const parts = authHeader.trim().split(/\s+/);
      if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') {
        const resolved = await configService.resolveAdminBearerToken(parts[1]);
        currentSessionId = resolved?.sessionId;
      }
    }
  }

  if (currentSessionId) {
    const marked = await configService.markSessionMfaVerified(userId, currentSessionId);
    if (marked) {
      await configService.revokeOtherAdminSessions(userId, currentSessionId);
      return;
    }
  }

  // Fail closed: if we could not identify/mark the current session, revoke all sessions so
  // the user must establish a fresh MFA-verified session.
  await configService.revokeOtherAdminSessions(userId);
};

// Asks for the signed-in user's password before MFA setup, so a stolen session isn't enough to lock
// them out of their own account. Sets the response and returns false if setup can't go ahead.
const passwordConfirmed = async (
  ctx: { state: { user: Parameters<typeof confirmPassword>[0] }; status: number; body: unknown },
  password: unknown
): Promise<boolean> => {
  const result = await confirmPassword(ctx.state.user, password);
  if (result === 'valid') return true;

  ctx.status = result === 'locked' ? 429 : 400;
  ctx.body = {
    data: null,
    error: result === 'locked' ? 'Too many failed attempts. Try again later.' : 'Invalid password',
  };
  return false;
};

// Whether the user has to swap email passcodes for an authenticator app, because of their role.
// Setup can then replace their current method instead of asking them to turn it off first.
const mustReplaceEmail = async (userId: string): Promise<boolean> => {
  const configService = strapi.service('plugin::strapi-identity.config');
  const { required } = await configService.getSetupRequirement(
    userId,
    await configService.getConfig(),
    true
  );
  return required;
};

const controller: Plugin.LoadedPlugin['controllers'][string] = ({ strapi }) => ({
  async verifyInfo(ctx) {
    const secret = strapi.config.get<string>('admin.auth.secret');
    const token = ctx.cookies.get(MFA_COOKIE_NAME);
    const payload = verifyMfaCookie(token, secret);

    if (!payload || !(await isMfaChallengeActive(payload.jti, payload.userId))) {
      ctx.status = 401;
      ctx.body = { data: null, error: 'Invalid or expired MFA session' };
      return;
    }

    ctx.status = 200;
    ctx.body = { data: { mfaType: payload.mfaType || null }, error: null };
  },
  async verify(ctx) {
    const sessionManager = strapi.sessionManager;
    const secret = strapi.config.get<string>('admin.auth.secret');

    // Verify signature, expiry, type === 'mfa', and active server-side challenge state
    const token = ctx.cookies.get(MFA_COOKIE_NAME);
    const payload = verifyMfaCookie(token, secret);

    if (!payload || !(await isMfaChallengeActive(payload.jti, payload.userId))) {
      ctx.status = 401;
      ctx.body = { data: null, error: 'Invalid or expired MFA session' };
      return;
    }

    // Get the code from the request body and validate it against the user's active secret and recovery codes
    const body: { code?: unknown } = ctx.request.body || {};

    try {
      // Confirm the admin user is still active and not blocked before minting a session
      const adminUser = (await strapi.db.query('admin::user').findOne({
        where: { id: Number(payload.userId) },
        select: ['id', 'isActive', 'blocked'],
      })) as { id?: number | string; isActive?: boolean; blocked?: boolean } | null;

      if (!adminUser || adminUser.isActive !== true || adminUser.blocked === true) {
        await revokeUserMfaChallenges(payload.userId);
        clearMfaCookie(ctx);
        ctx.status = 403;
        ctx.body = { data: null, error: 'Account is disabled or blocked' };
        return;
      }

      // Checked under the per-user failure limit, so guesses from many IPs still count against the account
      const result: 'valid' | 'invalid' | 'locked' = await strapi
        .service('plugin::strapi-identity.secret')
        .verifyUserCode(payload.userId, body.code, 'login');

      if (result === 'locked') {
        ctx.status = 429;
        ctx.body = { data: null, error: 'Too many failed attempts. Try again later.' };
        return;
      }

      if (result !== 'valid') {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Invalid MFA code' };
        return;
      }

      // Atomically consume the server-side challenge so this cookie cannot mint more than one session
      const consumed = await consumeMfaChallenge(payload.jti, payload.userId);
      if (!consumed) {
        clearMfaCookie(ctx);
        ctx.status = 401;
        ctx.body = { data: null, error: 'Invalid or expired MFA session' };
        return;
      }

      const deviceId = payload.deviceId || crypto.randomUUID();
      const { token: refreshToken, absoluteExpiresAt } = await sessionManager(
        'admin'
      ).generateRefreshToken(payload.userId, deviceId, {
        type: payload.rememberMe ? 'refresh' : 'session',
        metadata: {
          mfaVerified: true,
          mfaVerifiedAt: new Date().toISOString(),
        },
      });

      ctx.cookies.set(
        'strapi_admin_refresh',
        refreshToken,
        buildCookieOptionsWithExpiry(
          payload.rememberMe ? 'refresh' : 'session',
          absoluteExpiresAt,
          ctx.request?.secure
        )
      );

      const accessResult = await sessionManager('admin').generateAccessToken(refreshToken);
      const { token: accessToken } = accessResult as { token: string };

      clearMfaCookie(ctx);

      ctx.status = 200;
      ctx.body = {
        data: { token: accessToken, accessToken, rememberMe: payload.rememberMe || false },
        error: null,
      };
    } catch {
      strapi.log.error('Error verifying MFA code');

      ctx.status = 500;
      ctx.body = { data: null, error: 'Server Error' };
    }
  },
  async enable(ctx) {
    const user = ctx.state.user;

    const body: { enable: boolean; password?: unknown } = ctx.request.body;
    const secretService = strapi.service('plugin::strapi-identity.secret');
    const configService = strapi.service('plugin::strapi-identity.config');

    try {
      if (body.enable) {
        if (!(await passwordConfirmed(ctx, body.password))) return;

        const mfaConfig: { issuer: string } = await configService.getConfig();

        const secret: Secret = await secretService.setupTemporarySecret(user.id, {
          replaceEmail: await mustReplaceEmail(user.id),
        });
        const totp = new TOTP({ issuer: mfaConfig.issuer || 'Strapi', label: user.email, secret });

        ctx.status = 200;
        ctx.body = { data: { uri: totp.toString(), secret: secret.base32 }, error: null };
      } else {
        await secretService.disableTempSecret(user.id);

        ctx.status = 200;
        ctx.body = { data: { message: 'MFA disabled' }, error: null };
      }
    } catch (error) {
      if (error instanceof Error && error.name === 'MFAAlreadyEnabledError') {
        ctx.status = 400;
        ctx.body = { data: null, error: error.message };
        return;
      }

      strapi.log.error('Error enabling/disabling MFA');

      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to update MFA' };
    }
  },
  async setup(ctx) {
    const user = ctx.state.user;

    const body: { code: string } = ctx.request.body;
    const secretService = strapi.service('plugin::strapi-identity.secret');

    if (!isCodeShaped(body?.code)) {
      ctx.status = 400;
      ctx.body = { data: null, error: 'Invalid MFA code' };
      return;
    }

    try {
      const matchedStep: number | null = await secretService.validateTempToken(user.id, body.code);

      if (matchedStep === null) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Invalid MFA code' };
        return;
      }

      const codes = await secretService.setupFullSecret(user.id, matchedStep, {
        replaceEmail: await mustReplaceEmail(user.id),
      });
      await finalizeEnrollmentSession(ctx, String(user.id));

      ctx.status = 200;
      ctx.body = { data: { recoveryCodes: codes }, error: null };
    } catch (error) {
      if (error instanceof Error && error.name === 'MFAAlreadyEnabledError') {
        ctx.status = 400;
        ctx.body = { data: null, error: error.message };
        return;
      }

      ctx.status = 500;
      ctx.body = { error: 'Failed to setup MFA' };
    }
  },
  async checkStatus(ctx) {
    const user = ctx.state.user;
    const secretService = strapi.service('plugin::strapi-identity.secret');

    try {
      const info = await secretService.getMFAInfo(user.id);

      ctx.status = 200;
      ctx.body = {
        data: {
          status: info?.status || null,
          type: info?.type || null,
          recovery_codes_left: info?.recoveryCodesLeft ?? null,
        },
        error: null,
      };
    } catch {
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to check MFA status' };
    }
  },
  async disable(ctx) {
    const user = ctx.state.user;
    const body: { code: string } = ctx.request.body;
    const secretService = strapi.service('plugin::strapi-identity.secret');

    try {
      await secretService.disableSecret(user.id, body?.code);

      ctx.status = 200;
      ctx.body = { data: { message: 'MFA disabled' }, error: null };
    } catch (error) {
      const name = error instanceof Error ? error.name : '';

      if (name === 'MFALockedError') {
        ctx.status = 429;
        ctx.body = { data: null, error: 'Too many failed attempts. Try again later.' };
        return;
      }

      if (name === 'InvalidMFACodeError') {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Invalid MFA code' };
        return;
      }

      strapi.log.error('Error disabling MFA', error);

      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to disable MFA' };
    }
  },
  async regenerateRecoveryCodes(ctx) {
    const user = ctx.state.user;
    const body: { code?: unknown } = ctx.request.body || {};
    const secretService = strapi.service('plugin::strapi-identity.secret');

    try {
      const codes = await secretService.regenerateRecoveryCodes(user.id, body.code);

      ctx.status = 200;
      ctx.body = { data: { recoveryCodes: codes }, error: null };
    } catch (error) {
      const name = error instanceof Error ? error.name : '';

      if (name === 'MFALockedError') {
        ctx.status = 429;
        ctx.body = { data: null, error: 'Too many failed attempts. Try again later.' };
        return;
      }

      if (name === 'InvalidMFACodeError') {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Invalid MFA code' };
        return;
      }

      if (name === 'NoRecoveryCodesError') {
        ctx.status = 400;
        ctx.body = { data: null, error: (error as Error).message };
        return;
      }

      strapi.log.error('Error generating new recovery codes', error);

      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to generate new recovery codes' };
    }
  },
  async enableEmail(ctx) {
    const user = ctx.state.user;
    const body: { password?: unknown } = ctx.request.body || {};
    const secretService = strapi.service('plugin::strapi-identity.secret');
    const emailService = strapi.service('plugin::strapi-identity.email');
    const configService = strapi.service('plugin::strapi-identity.config');

    try {
      const config = await configService.getConfig();
      if (!config.email_enabled) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Email OTP is not configured' };
        return;
      }

      if (!(await configService.getUserPolicy(user.id, config)).allowEmail) {
        ctx.status = 403;
        ctx.body = { data: null, error: 'Email OTP is not allowed for your role' };
        return;
      }

      const existing = await strapi
        .documents('plugin::strapi-identity.mfa-token')
        .findFirst({ filters: { admin_user: { id: user.id }, enabled: true } });

      if (existing) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'MFA is already enabled. Disable it first.' };
        return;
      }

      if (!(await passwordConfirmed(ctx, body.password))) return;

      const otp = await secretService.generateEmailOTP(user.id, 'setup', { enforceCooldown: true });
      await emailService.send(user.email, otp);

      ctx.status = 200;
      ctx.body = { data: { message: 'Verification email sent' }, error: null };
    } catch (error) {
      if (error instanceof Error && error.name === 'EmailOTPCooldownError') {
        ctx.status = 429;
        ctx.body = { data: null, error: error.message };
        return;
      }

      strapi.log.error('Error initiating email MFA setup');
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to initiate email MFA setup' };
    }
  },
  async setupEmail(ctx) {
    const user = ctx.state.user;
    const body: { code: string } = ctx.request.body;
    const secretService = strapi.service('plugin::strapi-identity.secret');
    const configService = strapi.service('plugin::strapi-identity.config');

    if (!isCodeShaped(body?.code)) {
      ctx.status = 400;
      ctx.body = { data: null, error: 'Invalid or expired verification code' };
      return;
    }

    try {
      const config = await configService.getConfig();
      if (!config.email_enabled) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Email OTP is not configured' };
        return;
      }

      if (!(await configService.getUserPolicy(user.id, config)).allowEmail) {
        ctx.status = 403;
        ctx.body = { data: null, error: 'Email OTP is not allowed for your role' };
        return;
      }

      const existing = await strapi
        .documents('plugin::strapi-identity.mfa-token')
        .findFirst({ filters: { admin_user: { id: user.id }, enabled: true } });

      if (existing) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'MFA is already enabled. Disable it first.' };
        return;
      }

      const valid = await secretService.validateEmailOTP(user.id, body.code, 'setup');
      if (!valid) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Invalid or expired verification code' };
        return;
      }

      await secretService.enableEmailMFA(user.id);
      await finalizeEnrollmentSession(ctx, String(user.id));

      ctx.status = 200;
      ctx.body = { data: { message: 'Email OTP enabled' }, error: null };
    } catch (error) {
      if (error instanceof Error && error.name === 'MFAAlreadyEnabledError') {
        ctx.status = 400;
        ctx.body = { data: null, error: error.message };
        return;
      }

      strapi.log.error('Error completing email MFA setup');
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to enable email MFA' };
    }
  },
  async requestDisableEmailOTP(ctx) {
    const user = ctx.state.user;
    const secretService = strapi.service('plugin::strapi-identity.secret');
    const emailService = strapi.service('plugin::strapi-identity.email');

    try {
      const info = await secretService.getMFAInfo(user.id);
      if (info?.type !== 'email') {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Email OTP is not enabled' };
        return;
      }

      const otp = await secretService.generateEmailOTP(user.id, 'disable', {
        enforceCooldown: true,
      });
      await emailService.send(user.email, otp);

      ctx.status = 200;
      ctx.body = { data: { message: 'Verification email sent' }, error: null };
    } catch (error) {
      if (error instanceof Error && error.name === 'EmailOTPCooldownError') {
        ctx.status = 429;
        ctx.body = { data: null, error: error.message };
        return;
      }

      strapi.log.error('Error sending disable email OTP');
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to send verification email' };
    }
  },
  async resendVerifyOTP(ctx) {
    const secret = strapi.config.get<string>('admin.auth.secret');
    const token = ctx.cookies.get(MFA_COOKIE_NAME);
    const payload = verifyMfaCookie(token, secret);

    if (!payload || !(await isMfaChallengeActive(payload.jti, payload.userId))) {
      ctx.status = 401;
      ctx.body = { data: null, error: 'Invalid or expired MFA session' };
      return;
    }

    try {
      if (payload.mfaType !== 'email') {
        ctx.status = 400;
        ctx.body = { data: null, error: 'Resend is only available for email OTP' };
        return;
      }

      const adminUser = (await strapi.db.query('admin::user').findOne({
        where: { id: Number(payload.userId) },
        select: ['email', 'isActive', 'blocked'],
      })) as { email?: string; isActive?: boolean; blocked?: boolean } | null;

      if (!adminUser || adminUser.isActive !== true || adminUser.blocked === true) {
        await revokeUserMfaChallenges(payload.userId);
        clearMfaCookie(ctx);
        ctx.status = 403;
        ctx.body = { data: null, error: 'Account is disabled or blocked' };
        return;
      }

      if (!adminUser.email) {
        ctx.status = 400;
        ctx.body = { data: null, error: 'No email address found for this user' };
        return;
      }

      const secretService = strapi.service('plugin::strapi-identity.secret');
      const emailService = strapi.service('plugin::strapi-identity.email');

      const otp = await secretService.generateEmailOTP(payload.userId, 'login', {
        enforceCooldown: true,
      });
      await emailService.send(adminUser.email, otp);

      ctx.status = 200;
      ctx.body = { data: { message: 'Verification email resent' }, error: null };
    } catch (error) {
      if (error instanceof Error && error.name === 'EmailOTPCooldownError') {
        ctx.status = 429;
        ctx.body = { data: null, error: error.message };
        return;
      }

      strapi.log.error('Error resending login email OTP');
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to resend verification email' };
    }
  },
});

export default controller;
