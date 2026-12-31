import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import plugin from '../../dist/server/index.mjs';
import { createMockStrapi, createMockCtx } from '../helpers/mock-strapi.mjs';

describe('Rate limits', () => {
  it('uses the plugin rate limiter on every route that checks or sends a code', async () => {
    const adminRouter = plugin.routes.admin();
    const rateLimitedPaths = [
      '/verify',
      '/verify/resend',
      '/enable',
      '/setup',
      '/disable',
      '/enable-email',
      '/setup-email',
      '/disable-email/request',
      '/recovery-codes',
    ];
    for (const routePath of rateLimitedPaths) {
      const route = adminRouter.routes.find((r) => r.path === routePath);
      const mws = route?.config?.middlewares ?? [];
      assert.equal(
        mws.includes('admin::rateLimit'),
        false,
        `${routePath} must not use admin::rateLimit`
      );
      assert.ok(
        mws.some(
          (m) =>
            m === 'plugin::strapi-identity.rate-limit' ||
            (typeof m === 'object' && m.name === 'plugin::strapi-identity.rate-limit')
        ),
        `${routePath} must use plugin::strapi-identity.rate-limit`
      );
    }
  });

  it('limits each user, whatever email the request body contains', async () => {
    const { strapi } = createMockStrapi();
    globalThis.strapi = strapi;
    const rl = plugin.middlewares['rate-limit']({ max: 3, intervalMs: 60_000 }, { strapi });

    for (let i = 1; i <= 4; i++) {
      const { ctx, responseHeaders } = createMockCtx({
        method: 'POST',
        path: '/strapi-identity/verify',
        body: { email: `attacker-${i}@evil.test` },
      });
      ctx.state = { user: { id: 99 } };
      let passed = false;
      await rl(ctx, async () => {
        passed = true;
      });
      if (i <= 3) {
        assert.equal(passed, true);
      } else {
        assert.equal(passed, false);
        assert.equal(ctx.status, 429);
        assert.ok(Number(responseHeaders['retry-after']) >= 1);
      }
    }
  });

  it('limits each tenant separately, because they have the same user IDs', async () => {
    let tenant;
    const { strapi } = createMockStrapi({ getTenant: () => tenant });
    globalThis.strapi = strapi;
    const rl = plugin.middlewares['rate-limit']({ max: 3, intervalMs: 60_000 }, { strapi });
    const isAllowed = async (uid, user, ip) => {
      tenant = uid && { uid };
      const { ctx } = createMockCtx({ method: 'POST', path: '/strapi-identity/verify' });
      ctx.state = { user };
      ctx.request.ip = ip;
      let passed = false;
      await rl(ctx, async () => {
        passed = true;
      });
      return passed;
    };

    // By address, and then by user from any address
    for (const [user, getIp, max] of [
      [{ id: 99 }, () => '10.0.0.1', 3],
      [undefined, () => '10.0.0.1', 3],
      [{ id: 98 }, (i) => `10.0.1.${i}`, 6],
    ]) {
      for (let i = 0; i < max; i++) assert.equal(await isAllowed('acme', user, getIp(i)), true);
      assert.equal(await isAllowed('acme', user, getIp(max)), false);
      assert.equal(await isAllowed('globex', user, getIp(max)), true);
      assert.equal(await isAllowed(undefined, user, getIp(max)), true);
    }
  });

  it('makes users wait before requesting another email passcode', async () => {
    const { strapi, sentEmails } = createMockStrapi();
    globalThis.strapi = strapi;

    // Immediate second enable-email hits 60s per-user DB cooldown (429)
    const ctrl = plugin.controllers.controller({ strapi });
    const req1 = createMockCtx({ method: 'POST', path: '/strapi-identity/enable-email' });
    req1.ctx.state = { user: { id: 12, email: 'user12@example.com' } };
    await ctrl.enableEmail(req1.ctx);
    assert.equal(req1.ctx.status, 200);
    assert.equal(sentEmails.length, 1);

    const req2 = createMockCtx({ method: 'POST', path: '/strapi-identity/enable-email' });
    req2.ctx.state = { user: { id: 12, email: 'user12@example.com' } };
    await ctrl.enableEmail(req2.ctx);
    assert.equal(req2.ctx.status, 429);
    assert.equal(sentEmails.length, 1);
  });
});
