import jwt from 'jsonwebtoken';

import type { Core } from '@strapi/strapi';

export const MFA_COOKIE_NAME = 'strapi_admin_mfa';
const MFA_COOKIE_TTL_MS = 5 * 60 * 1000;

export type MfaCookiePayload = {
  userId: string;
  deviceId: string;
  rememberMe: boolean;
  type: 'mfa';
  mfaType: string;
};

// Signs a short-lived pre-auth MFA challenge token bound to a single user and device.
export const signMfaCookie = (
  payload: Omit<MfaCookiePayload, 'type'>,
  secret: string
): string => {
  return jwt.sign({ ...payload, type: 'mfa' }, secret, { expiresIn: '5m' });
};

// Verifies the pre-auth MFA cookie and enforces type === 'mfa' so other tokens signed
// with admin.auth.secret (such as access or refresh tokens) cannot be substituted.
export const verifyMfaCookie = (
  token: string | undefined | null,
  secret: string
): MfaCookiePayload | null => {
  if (!token || typeof token !== 'string') return null;

  try {
    const decoded = jwt.verify(token, secret);
    if (!decoded || typeof decoded !== 'object') return null;

    const candidate = decoded as Record<string, unknown>;
    if (candidate.type !== 'mfa') return null;
    if (typeof candidate.userId !== 'string' || !candidate.userId) return null;

    return {
      userId: candidate.userId,
      deviceId: typeof candidate.deviceId === 'string' ? candidate.deviceId : '',
      rememberMe: Boolean(candidate.rememberMe),
      type: 'mfa',
      mfaType: typeof candidate.mfaType === 'string' ? candidate.mfaType : '',
    };
  } catch {
    return null;
  }
};

// Resolves the secure cookie flag consistently with Strapi's admin cookie configuration.
export const resolveAdminCookieSecure = (secureRequest?: boolean): boolean => {
  const configuredSecure = strapi.config.get('admin.auth.cookie.secure');
  if (typeof configuredSecure === 'boolean') return configuredSecure;

  const isProduction = process.env.NODE_ENV === 'production';
  return secureRequest !== undefined ? isProduction && secureRequest : isProduction;
};

// Builds cookie options for setting or clearing the pre-auth MFA challenge cookie.
export const getMfaCookieOptions = (
  ctx: { request?: { secure?: boolean } },
  domain?: string
) => {
  const resolvedDomain =
    domain ??
    strapi.config.get<string | undefined>('admin.auth.cookie.domain') ??
    strapi.config.get<string | undefined>('admin.auth.domain');
  const secure = resolveAdminCookieSecure(Boolean(ctx.request?.secure));
  const sameSite: boolean | 'lax' | 'strict' | 'none' =
    strapi.config.get('admin.auth.cookie.sameSite') ?? 'lax';

  return {
    domain: resolvedDomain,
    httpOnly: true,
    overwrite: true,
    secure,
    sameSite,
    expires: new Date(Date.now() + MFA_COOKIE_TTL_MS),
  };
};

// Clears the pre-auth MFA challenge cookie using matching cookie attributes.
export const clearMfaCookie = (
  ctx: Parameters<Core.MiddlewareHandler>[0],
  domain?: string
) => {
  const opts = getMfaCookieOptions(ctx, domain);
  ctx.cookies.set(MFA_COOKIE_NAME, null, { ...opts, expires: new Date(0) });
};
