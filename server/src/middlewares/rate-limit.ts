import { MFA_COOKIE_NAME, verifyMfaCookie } from '../utils/mfa-cookie';
import { forCurrentTenant } from '../utils/tenant';

import type { Core } from '@strapi/strapi';

type RateLimitBucket = {
  count: number;
  resetAt: number;
};

type RateLimitConfig = {
  max?: number;
  intervalMs?: number;
  enabled?: boolean;
};

const DEFAULT_INTERVAL_MS = 5 * 60 * 1000;
const DEFAULT_MAX = 10;
const MAX_BUCKETS = 10_000;

const parseAdminRateLimitIntervalMs = (interval: unknown): number | undefined => {
  if (typeof interval === 'number' && interval > 0) return interval;
  if (interval && typeof interval === 'object') {
    const obj = interval as { min?: unknown; sec?: unknown; ms?: unknown };
    const total =
      (typeof obj.min === 'number' ? obj.min * 60_000 : 0) +
      (typeof obj.sec === 'number' ? obj.sec * 1_000 : 0) +
      (typeof obj.ms === 'number' ? obj.ms : 0);
    if (total > 0) return total;
  }
  return undefined;
};

// Plugin-owned rate limiter keyed by verified actor identity (ctx.state.user.id or verified
// strapi_admin_mfa cookie userId) and client IP. Unlike Strapi's admin::rateLimit, this never
// reads untrusted request body fields like body.email, preventing trivial key-rotation bypasses.
const rateLimitMiddleware = (
  routeConfig: RateLimitConfig = {},
  { strapi }: { strapi: Core.Strapi }
): Core.MiddlewareHandler => {
  const buckets = new Map<string, RateLimitBucket>();

  const pruneExpired = (now: number) => {
    if (buckets.size < MAX_BUCKETS) return;
    for (const [key, bucket] of buckets.entries()) {
      if (bucket.resetAt <= now) buckets.delete(key);
    }
  };

  const hitBucket = (key: string, max: number, intervalMs: number, now: number): number => {
    const existing = buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + intervalMs });
      return 0;
    }

    existing.count += 1;
    if (existing.count > max) {
      return Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
    }

    return 0;
  };

  return async (ctx, next) => {
    const adminRateLimit = strapi.config.get<{
      enabled?: boolean;
      interval?: unknown;
      max?: number;
    }>('admin.rateLimit');

    const enabled = routeConfig.enabled ?? adminRateLimit?.enabled ?? true;
    if (!enabled) {
      await next();
      return;
    }

    const intervalMs =
      routeConfig.intervalMs ??
      parseAdminRateLimitIntervalMs(adminRateLimit?.interval) ??
      DEFAULT_INTERVAL_MS;
    const max = routeConfig.max ?? DEFAULT_MAX;

    let actorKey = 'anon';
    const stateUserId = (ctx.state as { user?: { id?: unknown } })?.user?.id;
    if (stateUserId !== undefined && stateUserId !== null) {
      actorKey = `user:${String(stateUserId)}`;
    } else {
      const secret = strapi.config.get<string>('admin.auth.secret');
      const mfaCookie = ctx.cookies?.get?.(MFA_COOKIE_NAME);
      const payload = verifyMfaCookie(mfaCookie, secret);
      if (payload?.userId) {
        actorKey = `mfa:${payload.userId}`;
      }
    }

    const normalizedPath = ctx.path.toLowerCase().replace(/\/+$/, '') || '/';
    const key = forCurrentTenant(`${actorKey}:${normalizedPath}`);
    const clientIp = ctx.request?.ip || 'unknown';
    const now = Date.now();
    pruneExpired(now);

    const ipRetryAfter = hitBucket(`${key}:${clientIp}`, max, intervalMs, now);
    // Secondary per-actor cap stops distributed IP rotation from bypassing limits on one account
    const actorRetryAfter = actorKey !== 'anon' ? hitBucket(key, max * 2, intervalMs, now) : 0;

    const retryAfter = Math.max(ipRetryAfter, actorRetryAfter);
    if (retryAfter > 0) {
      ctx.set?.('Retry-After', String(retryAfter));
      ctx.status = 429;
      ctx.body = { data: null, error: 'Too many requests. Please try again later.' };
      return;
    }

    await next();
  };
};

export default rateLimitMiddleware;
