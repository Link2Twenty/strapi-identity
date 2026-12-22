import jwt from 'jsonwebtoken';

import type { Core } from '@strapi/strapi';

export const MFA_COOKIE_NAME = 'strapi_admin_mfa';
export const MFA_COOKIE_TTL_MS = 5 * 60 * 1000;

export type MfaCookiePayload = {
  jti: string;
  userId: string;
  deviceId: string;
  rememberMe: boolean;
  type: 'mfa';
  mfaType: string;
};

// Signs a short-lived pre-auth MFA challenge token bound to a server-side challenge jti.
export const signMfaCookie = (
  payload: Omit<MfaCookiePayload, 'type'>,
  secret: string
): string => {
  return jwt.sign({ ...payload, type: 'mfa' }, secret, { expiresIn: '5m' });
};

// Verifies the pre-auth MFA cookie and enforces type === 'mfa' and presence of jti so
// other tokens signed with admin.auth.secret cannot be substituted.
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
    if (typeof candidate.jti !== 'string' || !candidate.jti) return null;

    return {
      jti: candidate.jti,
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

const DEFAULT_AUTH_COOKIE_PATH = '/admin';

const isValidCookiePath = (cookiePath: string): boolean => {
  if (!cookiePath.startsWith('/')) return false;
  // RFC 6265 path-av forbids CTLs and ';'
  // eslint-disable-next-line no-control-regex
  return !/[\x00-\x1F\x7F;]/.test(cookiePath);
};

const extractPathFromUrlOrPath = (raw: string | undefined): string => {
  if (!raw || typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    return parsed.pathname.replace(/\/+$/, '');
  } catch {
    return trimmed.startsWith('/') ? trimmed.replace(/\/+$/, '') : '';
  }
};

const getServerSubpath = (): string => {
  const serverUrl = strapi.config.get<string | undefined>('server.url');
  const subpath = extractPathFromUrlOrPath(serverUrl);
  return subpath === '/' ? '' : subpath;
};

const prefixWithServerSubpath = (targetPath: string, serverSubpath: string): string => {
  if (!serverSubpath) return targetPath;
  if (targetPath === serverSubpath || targetPath.startsWith(`${serverSubpath}/`)) {
    return targetPath;
  }
  return `${serverSubpath}${targetPath.startsWith('/') ? targetPath : `/${targetPath}`}`;
};

// Mirrors Strapi 5's access cookie path resolution: explicit admin.auth.cookie.path if valid,
// otherwise the admin panel path (admin.url / admin.path) behind any server.url subpath.
export const resolveAdminAccessCookiePath = (): string => {
  const configured = strapi.config.get<string | undefined>('admin.auth.cookie.path');
  if (typeof configured === 'string' && configured.trim()) {
    const trimmed = configured.trim();
    if (isValidCookiePath(trimmed)) return trimmed;
  }

  const adminUrlOrPath =
    strapi.config.get<string | undefined>('admin.url') ||
    strapi.config.get<string | undefined>('admin.path');
  const adminPath = extractPathFromUrlOrPath(adminUrlOrPath) || DEFAULT_AUTH_COOKIE_PATH;
  const candidate = prefixWithServerSubpath(adminPath, getServerSubpath());
  return isValidCookiePath(candidate) ? candidate : DEFAULT_AUTH_COOKIE_PATH;
};

// Mirrors Strapi 5's refresh cookie path resolution: explicit admin.auth.cookie.path if valid,
// otherwise the fixed Admin API prefix (/admin) behind any server.url subpath.
export const resolveAdminRefreshCookiePath = (): string => {
  const configured = strapi.config.get<string | undefined>('admin.auth.cookie.path');
  if (typeof configured === 'string' && configured.trim()) {
    const trimmed = configured.trim();
    if (isValidCookiePath(trimmed)) return trimmed;
  }

  const candidate = prefixWithServerSubpath(DEFAULT_AUTH_COOKIE_PATH, getServerSubpath());
  return isValidCookiePath(candidate) ? candidate : DEFAULT_AUTH_COOKIE_PATH;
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
