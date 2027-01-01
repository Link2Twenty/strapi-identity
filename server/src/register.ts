import crypto from 'crypto';

import { createMfaChallenge, isMfaChallengeActive } from './utils/mfa-challenge';
import {
  clearMfaCookie,
  getMfaCookieOptions,
  MFA_COOKIE_NAME,
  resolveAdminAccessCookiePath,
  resolveAdminCookieSecure,
  resolveAdminRefreshCookiePath,
  signMfaCookie,
  verifyMfaCookie,
} from './utils/mfa-cookie';
import { isPluginOff } from './utils/plugin-state';
import { recordInterceptedAuthRoute, resetInterceptedAuthRoutes } from './utils/route-guard';

import type { Plugin } from '@strapi/types';
import type { Core } from '@strapi/strapi';
import type { SetupRequirement } from './services/config';

type RouteGroup = { routes?: Core.Route[] };
type RouteGroupOrFactory = RouteGroup | ((...args: unknown[]) => RouteGroup);

// Strapi 5 always mounts Admin API endpoints under /admin regardless of admin.path/admin.url.
const ADMIN_API_PREFIX = '/admin';

const STATIC_ASSET_RE = /\.(mjs|js|css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|map)(\?.*)?$/;

// Normalizes request paths to match @koa/router's default case-insensitive, optional-trailing-slash matching.
const normalizePath = (rawPath: string): string => {
  const normalized = rawPath.toLowerCase().replace(/\/+$/, '');
  return normalized || '/';
};

const register: Plugin.LoadedPlugin['register'] = ({ strapi }) => {
  const { admin, config, server } = strapi;

  resetInterceptedAuthRoutes(strapi);
  registerMiddlewares(server);

  const secret = config.get<string>('admin.auth.secret');
  const domain =
    config.get<string | undefined>('admin.auth.cookie.domain') ||
    config.get<string | undefined>('admin.auth.domain');

  const routeGroups = admin.routes as unknown as Record<string, RouteGroupOrFactory>;

  for (const [key, groupOrFactory] of Object.entries(routeGroups)) {
    if (typeof groupOrFactory === 'function') {
      routeGroups[key] = (...args: unknown[]) => {
        const resolved = groupOrFactory(...args);
        interceptAuthRoutes(strapi, resolved?.routes, secret, domain);
        return resolved;
      };
    } else if (groupOrFactory && Array.isArray(groupOrFactory.routes)) {
      interceptAuthRoutes(strapi, groupOrFactory.routes, secret, domain);
    }
  }
};

// Attaches MFA interception to all admin authentication endpoints (password login,
// password reset, and Enterprise SSO callbacks) so none can mint an unverified session.
const interceptAuthRoutes = (
  strapiInstance: Core.Strapi,
  routes: Core.Route[] | undefined,
  secret: string,
  domain: string | undefined
) => {
  if (!routes) return;

  for (const route of routes) {
    if (route.method === 'POST' && (route.path === '/login' || route.path === '/reset-password')) {
      replaceLogin(route, secret, domain);
      recordInterceptedAuthRoute(strapiInstance, route.method, route.path);
    } else if (
      (route.method === 'GET' || route.method === 'POST') &&
      route.path === '/connect/:provider'
    ) {
      replaceSSOLogin(route, secret, domain);
      recordInterceptedAuthRoute(strapiInstance, route.method, route.path);
    }
  }
};

// Revokes the pre-MFA admin session created by Strapi's built-in auth handler before
// second-factor verification has completed.
const revokePreMfaSession = async (userId: string, sessionId?: string) => {
  if (!strapi.sessionManager) return;

  const adminSessions = strapi.sessionManager('admin') as {
    revokeSessionById?: (uid: string, sid: string) => Promise<boolean>;
    invalidateRefreshToken?: (uid: string) => Promise<void>;
  };

  if (sessionId && typeof adminSessions.revokeSessionById === 'function') {
    await adminSessions.revokeSessionById(userId, sessionId);
  } else if (typeof adminSessions.invalidateRefreshToken === 'function') {
    await adminSessions.invalidateRefreshToken(userId);
  }
};

// Sends a one-time email passcode when the user's enrolled MFA method is email.
const sendLoginEmailOtpIfNeeded = async (userId: string, mfaType: string) => {
  if (mfaType !== 'email') return;

  try {
    const adminUser = await strapi.db
      .query('admin::user')
      .findOne({ where: { id: Number(userId) }, select: ['email'] });

    if (adminUser?.email) {
      const otp = await strapi
        .service('plugin::strapi-identity.secret')
        .generateEmailOTP(userId, 'login');

      await strapi.service('plugin::strapi-identity.email').send(adminUser.email, otp);
    }
  } catch {
    strapi.log.error('Error sending login email OTP');
  }
};

// Persists a single-use server-side MFA challenge and issues the matching short-lived cookie.
const issueMfaCookie = async (
  ctx: Parameters<Core.MiddlewareHandler>[0],
  params: {
    userId: string;
    deviceId: string;
    rememberMe: boolean;
    mfaType: string;
    secret: string;
    domain: string | undefined;
  }
) => {
  const { userId, deviceId, rememberMe, mfaType, secret, domain } = params;
  const jti = await createMfaChallenge(userId, mfaType);
  const newToken = signMfaCookie({ jti, userId, deviceId, rememberMe, mfaType }, secret);
  const opt = getMfaCookieOptions(ctx, domain);
  ctx.cookies.set(MFA_COOKIE_NAME, newToken, opt);
};

// Clears the client-visible admin access token cookie using Strapi's configured cookie attributes.
const clearAccessCookie = (
  ctx: Parameters<Core.MiddlewareHandler>[0],
  domain: string | undefined
) => {
  const tokenName = strapi.config.get<string>('admin.auth.cookie.name') || 'jwtToken';
  const cookiePath = resolveAdminAccessCookiePath();
  const secure = resolveAdminCookieSecure(Boolean(ctx.request?.secure));
  ctx.cookies.set(tokenName, null, {
    domain,
    path: cookiePath,
    httpOnly: false,
    secure,
    overwrite: true,
    expires: new Date(0),
  });
};

// Clears the httpOnly admin refresh token cookie using Strapi's configured cookie attributes.
const clearRefreshCookie = (
  ctx: Parameters<Core.MiddlewareHandler>[0],
  domain: string | undefined
) => {
  const cookiePath = resolveAdminRefreshCookiePath();
  const secure = resolveAdminCookieSecure(Boolean(ctx.request?.secure));
  const sameSite: boolean | 'lax' | 'strict' | 'none' =
    strapi.config.get('admin.auth.cookie.sameSite') ?? 'lax';
  ctx.cookies.set('strapi_admin_refresh', null, {
    domain,
    path: cookiePath,
    httpOnly: true,
    secure,
    sameSite,
    overwrite: true,
    expires: new Date(0),
  });
};

// Extracts a named cookie value from outgoing Set-Cookie headers before stripping them.
const extractSetCookieValue = (
  setCookieHeader: number | string | string[] | undefined,
  cookieName: string
) => {
  const headers = Array.isArray(setCookieHeader)
    ? setCookieHeader.map(String)
    : typeof setCookieHeader === 'string'
      ? [setCookieHeader]
      : [];

  const prefix = `${cookieName}=`;
  for (const header of headers) {
    if (header.startsWith(prefix)) {
      const rawValue = header.slice(prefix.length).split(';')[0];
      if (!rawValue) return undefined;
      try {
        return decodeURIComponent(rawValue);
      } catch {
        return rawValue;
      }
    }
  }

  return undefined;
};

// Intercepts JSON token auth routes (`/login` and `/reset-password`) to require MFA
// instead of returning an active session when the user is enrolled.
const replaceLogin = (route: Core.Route, secret: string, domain: string | undefined) => {
  route.config.middlewares = route.config.middlewares || [];

  route.config.middlewares.push(async (ctx, next) => {
    if (isPluginOff()) return next();

    const body = (ctx.request.body ?? {}) as { deviceId?: unknown; rememberMe?: unknown };
    const deviceId =
      typeof body.deviceId === 'string' && body.deviceId ? body.deviceId : crypto.randomUUID();
    const rememberMe = Boolean(body.rememberMe);

    await next();

    const token: unknown = ctx.body?.data?.token;
    if (typeof token !== 'string' || !token) return;

    const mfaConfig: { enabled: boolean; enforce: boolean; issuer: string } = await strapi
      .service('plugin::strapi-identity.config')
      .getConfig();

    if (!mfaConfig.enabled) return;

    // Validate through Strapi's SessionManager so symmetric and asymmetric JWT configs work,
    // and fail closed if the issued token cannot be validated while MFA is enabled.
    const validation = strapi.sessionManager?.('admin')?.validateAccessToken(token);
    if (!validation?.isValid || !validation.payload?.userId) {
      strapi.log.error(
        '[strapi-identity] Failed to validate admin access token during MFA interception'
      );
      ctx.res.removeHeader('set-cookie');
      ctx.status = 500;
      ctx.body = {
        data: null,
        error: { status: 500, message: 'Authentication verification failed' },
      };
      return;
    }

    const userId = String(validation.payload.userId);
    const sessionId =
      typeof validation.payload.sessionId === 'string' ? validation.payload.sessionId : undefined;

    const exists = await strapi.documents('plugin::strapi-identity.mfa-token').findFirst({
      filters: { admin_user: { id: userId }, enabled: true },
    });

    if (!exists) return;

    // Strip pre-MFA cookies and response token immediately before awaiting DB/email calls
    // so an exception in revocation cannot leak an unverified session on the error response.
    ctx.res.removeHeader('set-cookie');
    ctx.body.data = { data: {}, error: null };

    await revokePreMfaSession(userId, sessionId);
    await sendLoginEmailOtpIfNeeded(userId, exists.type);

    await issueMfaCookie(ctx, {
      userId,
      deviceId,
      rememberMe,
      mfaType: exists.type,
      secret,
      domain,
    });
  });
};

// Intercepts Enterprise SSO callback routes (`/connect/:provider`) to revoke the pre-MFA
// session, strip auth cookies, and redirect enrolled users to MFA verification.
const replaceSSOLogin = (route: Core.Route, secret: string, domain: string | undefined) => {
  route.config.middlewares = route.config.middlewares || [];

  route.config.middlewares.push(async (ctx, next) => {
    if (isPluginOff()) return next();

    await next();

    const refreshToken = extractSetCookieValue(
      ctx.res.getHeader('set-cookie'),
      'strapi_admin_refresh'
    );
    if (!refreshToken) return;

    const mfaConfig: { enabled: boolean; enforce: boolean; issuer: string } = await strapi
      .service('plugin::strapi-identity.config')
      .getConfig();

    if (!mfaConfig.enabled) return;

    const adminUrl =
      strapi.config.get<string>('admin.url') || strapi.config.get<string>('admin.path') || '/admin';

    // Validate through SessionManager (supporting symmetric & asymmetric keys) and fail closed.
    const adminSessions = strapi.sessionManager?.('admin') as
      | {
          validateRefreshToken?: (
            token: string
          ) => Promise<{ isValid: boolean; userId?: string; sessionId?: string }>;
        }
      | undefined;

    const validation =
      typeof adminSessions?.validateRefreshToken === 'function'
        ? await adminSessions.validateRefreshToken(refreshToken)
        : undefined;

    const userId =
      validation?.isValid && validation.userId
        ? String(validation.userId)
        : validation?.isValid && ctx.state.user?.id
          ? String(ctx.state.user.id)
          : undefined;
    const sessionId = validation?.isValid ? validation.sessionId : undefined;

    if (!userId) {
      strapi.log.error(
        '[strapi-identity] Failed to validate SSO refresh token during MFA interception'
      );
      ctx.res.removeHeader('set-cookie');
      clearAccessCookie(ctx, domain);
      clearRefreshCookie(ctx, domain);
      ctx.redirect(`${adminUrl.replace(/\/$/, '')}/auth/login`);
      return;
    }

    const exists = await strapi.documents('plugin::strapi-identity.mfa-token').findFirst({
      filters: { admin_user: { id: userId }, enabled: true },
    });

    if (!exists) return;

    // Strip pre-MFA auth cookies immediately before awaiting DB/email calls so a downstream
    // error cannot leave Set-Cookie: strapi_admin_refresh on the outgoing response.
    ctx.res.removeHeader('set-cookie');
    clearAccessCookie(ctx, domain);

    let deviceId: string = crypto.randomUUID();
    if (sessionId) {
      const existingSession = await strapi.db
        .query('admin::session')
        .findOne({ where: { sessionId }, select: ['deviceId'] })
        .catch(() => null);
      if (typeof existingSession?.deviceId === 'string' && existingSession.deviceId) {
        deviceId = existingSession.deviceId;
      }
    }

    await revokePreMfaSession(userId, sessionId);
    await sendLoginEmailOtpIfNeeded(userId, exists.type);

    await issueMfaCookie(ctx, {
      userId,
      deviceId,
      rememberMe: true,
      mfaType: exists.type,
      secret,
      domain,
    });

    ctx.redirect(`${adminUrl.replace(/\/$/, '')}/strapi-identity/verify`);
  });
};

// Permits only non-API GET/HEAD static assets under the configured admin panel path.
const isStaticAdminAsset = (
  method: string,
  normalizedPath: string,
  adminPanelPath: string,
  fromBearer: boolean
): boolean => {
  if (fromBearer) return false;
  const upperMethod = method.toUpperCase();
  if (upperMethod !== 'GET' && upperMethod !== 'HEAD') return false;
  if (!normalizedPath.startsWith(`${adminPanelPath}/`)) return false;

  if (STATIC_ASSET_RE.test(normalizedPath)) return true;

  if (process.env.NODE_ENV === 'development') {
    return (
      normalizedPath.startsWith(`${adminPanelPath}/@`) ||
      normalizedPath.startsWith(`${adminPanelPath}/src/`)
    );
  }

  return false;
};

/**
 * Register middlewares for handling MFA cookie, session-level MFA verification, and redirects
 * @param server The Strapi server instance
 */
const registerMiddlewares = (server: Core.Strapi['server']) => {
  const configService = strapi.service('plugin::strapi-identity.config');
  const rawAdminPath = strapi.config.get<string>('admin.path') || '/admin';
  const adminPanelPath = normalizePath(rawAdminPath);
  const tokenName = strapi.config.get<string>('admin.auth.cookie.name') || 'jwtToken';
  const secret = strapi.config.get<string>('admin.auth.secret');
  const domain =
    strapi.config.get<string | undefined>('admin.auth.cookie.domain') ||
    strapi.config.get<string | undefined>('admin.auth.domain');

  const aiRoutes = [
    `${ADMIN_API_PREFIX}/ai-token`,
    `${ADMIN_API_PREFIX}/ai-usage`,
    `${ADMIN_API_PREFIX}/ai-feature-config`,
  ];

  server.use(async (ctx, next) => {
    const normalizedPath = normalizePath(ctx.path);
    const rawMfaCookie = ctx.cookies.get(MFA_COOKIE_NAME);
    const parsedMfaCookie = verifyMfaCookie(rawMfaCookie, secret);
    const hasActiveMfaChallenge =
      parsedMfaCookie !== null &&
      (await isMfaChallengeActive(parsedMfaCookie.jti, parsedMfaCookie.userId));

    // If they have a valid, active pending MFA challenge cookie
    if (hasActiveMfaChallenge) {
      // Redirect auth pages to MFA verification
      if (
        normalizedPath === `${adminPanelPath}/auth` ||
        normalizedPath.startsWith(`${adminPanelPath}/auth/`)
      ) {
        clearAccessCookie(ctx, domain);
        ctx.redirect(`${rawAdminPath.replace(/\/+$/, '')}/strapi-identity/verify`);
        return;
      }

      // If they try to hit the ai route, pretend to 404
      if (aiRoutes.includes(normalizedPath)) {
        ctx.status = 404;
        ctx.body = { data: null, error: { status: 404, message: 'Not Found' } };
        return;
      }
    }

    // If they don't have an active MFA challenge and try to hit the verify page, redirect to admin root
    if (!hasActiveMfaChallenge && normalizedPath === `${adminPanelPath}/strapi-identity/verify`) {
      if (rawMfaCookie) clearMfaCookie(ctx, domain);
      ctx.redirect(rawAdminPath);
      return;
    }

    await next();
  });

  server.use(async (ctx, next) => {
    const method = ctx.method.toUpperCase();
    const normalizedPath = normalizePath(ctx.path);

    // Block refresh-token exchange for enrolled users whose session never passed MFA
    // (e.g. a pre-existing session or one minted by an unintercepted auth provider).
    if (method === 'POST' && normalizedPath === `${ADMIN_API_PREFIX}/access-token`) {
      const refreshCookie = ctx.cookies.get('strapi_admin_refresh');
      if (refreshCookie) {
        const config = await configService.getConfig();
        if (config.enabled) {
          const adminSessions = strapi.sessionManager?.('admin') as
            | {
                validateRefreshToken?: (
                  token: string
                ) => Promise<{ isValid: boolean; userId?: string; sessionId?: string }>;
              }
            | undefined;

          const validation =
            typeof adminSessions?.validateRefreshToken === 'function'
              ? await adminSessions.validateRefreshToken(refreshCookie)
              : undefined;

          if (validation?.isValid && validation.userId) {
            const refreshUserId = String(validation.userId);
            let enrolled: boolean;
            try {
              enrolled = await configService.isUserEnrolled(refreshUserId);
            } catch (error) {
              strapi.log.error(
                '[strapi-identity] Failed to check MFA enrollment during refresh token exchange',
                error
              );
              ctx.status = 503;
              ctx.body = {
                error: { status: 503, message: 'MFA verification temporarily unavailable.' },
              };
              return;
            }
            if (enrolled) {
              const verified = await configService.isSessionMfaVerified(
                refreshUserId,
                validation.sessionId
              );
              if (!verified) {
                await revokePreMfaSession(refreshUserId, validation.sessionId);
                clearRefreshCookie(ctx, domain);
                ctx.status = 403;
                ctx.body = { error: { status: 403, message: 'MFA verification required.' } };
                return;
              }
            }
          }
        }
      }
    }

    // Strapi's admin API authenticates with the `Authorization` header only, so when one is sent,
    // judge that token and ignore the cookie. Otherwise a cookie holding another user's token
    // could decide the outcome for a request Strapi runs as the header's user.
    // A header Strapi would reject (expired, wrong type, Content API token...) gives no user, and
    // the request is passed on so Strapi answers 401, which lets the admin panel refresh its token.
    // With no header, Strapi treats the request as signed out; the cookie is then only used to
    // steer page navigation to the enforced or login page.
    const authorization = ctx.request.headers.authorization;
    const fromBearer = !!authorization;

    let userId: string | undefined;
    let sessionId: string | undefined;
    let authStrategy: 'admin' | 'admin-token' | undefined;

    if (authorization) {
      const bearer = getBearerToken(authorization);
      const resolved = bearer ? await configService.resolveAdminBearerToken(bearer) : undefined;
      userId = resolved?.userId;
      sessionId = resolved?.sessionId;
      authStrategy = resolved?.strategy;
    } else {
      const cookie = ctx.cookies.get(tokenName);
      const resolved = cookie ? await configService.resolveAdminCookie(cookie) : undefined;
      userId = resolved?.userId;
      sessionId = resolved?.sessionId;
    }

    // If we're not signed in (or Strapi won't accept the token), do nothing
    if (!userId) {
      await next();
      return;
    }

    const config = await configService.getConfig();

    // If MFA is globally disabled, do nothing
    if (!config.enabled) {
      await next();
      return;
    }

    let userEnabled: boolean;
    let setup: SetupRequirement;
    try {
      userEnabled = await configService.isUserEnrolled(userId);
      setup = await configService.getSetupRequirement(userId, config, userEnabled);
    } catch (error) {
      strapi.log.error('[strapi-identity] Failed to check MFA enrollment status', error);
      ctx.status = 503;
      ctx.body = { error: { status: 503, message: 'MFA verification temporarily unavailable.' } };
      return;
    }

    // User is enrolled in MFA: verify that THIS session completed MFA (both when enforce is on and off).
    if (userEnabled) {
      if (authStrategy === 'admin') {
        const sessionVerified = await configService.isSessionMfaVerified(userId, sessionId);
        if (!sessionVerified) {
          // Always let the caller sign out to clear an unverified session
          if (method === 'POST' && normalizedPath === `${ADMIN_API_PREFIX}/logout`) {
            await next();
            return;
          }

          ctx.status = 403;
          ctx.body = { error: { status: 403, message: 'MFA verification required.' } };
          return;
        }
      } else if (!fromBearer) {
        const sessionState = await configService.getAdminSessionMfaState(userId, sessionId);
        if (sessionState === 'unverified') {
          const isAuthOrAsset =
            normalizedPath === `${adminPanelPath}/auth` ||
            normalizedPath.startsWith(`${adminPanelPath}/auth/`) ||
            normalizedPath === `${adminPanelPath}/strapi-identity/verify` ||
            (method === 'GET' && normalizedPath === `${ADMIN_API_PREFIX}/init`) ||
            isStaticAdminAsset(method, normalizedPath, adminPanelPath, fromBearer);

          if (!isAuthOrAsset) {
            clearAccessCookie(ctx, domain);
            if (
              ctx.accepts('html') &&
              (normalizedPath === adminPanelPath || normalizedPath.startsWith(`${adminPanelPath}/`))
            ) {
              ctx.redirect(`${rawAdminPath.replace(/\/+$/, '')}/auth/login`);
              return;
            }
            ctx.status = 403;
            ctx.body = { error: { status: 403, message: 'MFA verification required.' } };
            return;
          }
        }
      }

      // Verified enrolled user trying to visit the enrollment page → send them to the admin root
      if (!setup.required && normalizedPath === `${adminPanelPath}/strapi-identity/enforced`) {
        ctx.redirect(rawAdminPath);
        return;
      }
    }

    // Only block users who have to set up MFA and have no grace period left. That includes enrolled
    // users whose role doesn't allow the method they use.
    if (!setup.required || setup.graceUntil) {
      await next();
      return;
    }

    // Non-interactive Admin API Tokens cannot enroll in MFA on the enforced page,
    // so block them completely until their owner completes MFA setup.
    if (authStrategy === 'admin-token') {
      ctx.status = 403;
      ctx.body = { error: { status: 403, message: 'MFA setup required.' } };
      return;
    }

    // User is logged in, and has to set up MFA before doing anything else.
    // Allow only the exact [method, path] pairs required to load the enforced page and set up MFA
    // (notably blocking PUT /admin/users/me so email/password cannot be mutated before enrollment).
    const allowedEndpoints: ReadonlyArray<readonly [string, string]> = [
      ['GET', `${adminPanelPath}/strapi-identity/enforced`],
      ['GET', `${ADMIN_API_PREFIX}/init`],
      ['GET', `${ADMIN_API_PREFIX}/users/me`],
      ['POST', `${ADMIN_API_PREFIX}/access-token`],
      ['POST', `${ADMIN_API_PREFIX}/logout`],
      ['GET', '/strapi-identity/status'],
      ['GET', '/strapi-identity/options'],
      ['GET', '/strapi-identity/config/enabled'],
      ['POST', '/strapi-identity/enable'],
      ['POST', '/strapi-identity/setup'],
      ['POST', '/strapi-identity/enable-email'],
      ['POST', '/strapi-identity/setup-email'],
    ];

    const isAllowed =
      allowedEndpoints.some(
        ([allowedMethod, allowedPath]) => method === allowedMethod && normalizedPath === allowedPath
      ) || isStaticAdminAsset(method, normalizedPath, adminPanelPath, fromBearer);

    if (!isAllowed) {
      // HTML navigation → redirect to the enforced page (API clients using a bearer token get the 403)
      if (
        !fromBearer &&
        ctx.accepts('html') &&
        (normalizedPath === adminPanelPath || normalizedPath.startsWith(`${adminPanelPath}/`))
      ) {
        ctx.redirect(`${rawAdminPath.replace(/\/+$/, '')}/strapi-identity/enforced`);
        return;
      }

      // API / JSON requests → block with 403
      ctx.status = 403;
      ctx.body = { error: { status: 403, message: 'MFA setup required.' } };
      return;
    }

    await next();
  });
};

/**
 * Extracts the token from an `Authorization: Bearer <token>` header
 * @param header the raw Authorization header
 * @returns the token, or undefined if the header is missing or not a bearer header
 */
const getBearerToken = (header: string | undefined) => {
  if (!header) return undefined;

  const [scheme, token, ...rest] = header.trim().split(/\s+/);

  return scheme?.toLowerCase() === 'bearer' && token && rest.length === 0 ? token : undefined;
};

export default register;
