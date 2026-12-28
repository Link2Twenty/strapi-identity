import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import plugin from '../../dist/server/index.mjs';
import { createMockStrapi, createMockCtx } from '../helpers/mock-strapi.mjs';

describe('Admin reset', () => {
  it('checks who can reset whom, and removes all MFA data and sessions', async () => {
    const adminRouter = plugin.routes.admin();
    for (const [method, path] of [
      ['GET', '/config'],
      ['PUT', '/config'],
      ['GET', '/admin/user/:id'],
      ['DELETE', '/admin/user/:id'],
    ]) {
      const route = adminRouter.routes.find((r) => r.method === method && r.path === path);
      assert.deepEqual(route?.config?.auth?.strategies, ['admin']);
      assert.ok(route?.config?.policies?.includes('is-interactive-admin'));
    }

    const enrolledUsers = new Map([
      ['1', { id: 1, documentId: 'doc-1', userId: '1', enabled: true, type: 'totp' }],
      ['2', { id: 2, documentId: 'doc-2', userId: '2', enabled: true, type: 'email' }],
    ]);
    const tempSecrets = new Map([['2', { id: 20, documentId: 'temp-2', secret: 'v1:a:b:c' }]]);
    const emailOtps = new Map([
      ['otp-1', { id: 21, documentId: 'otp-1', userId: '2', purpose: 'login' }],
    ]);
    const challenges = new Map([
      ['jti-2', { id: 22, documentId: 'chal-2', jti: 'jti-2', userId: '2' }],
    ]);
    const sessions = new Map([
      ['sess-2', { userId: '2', sessionId: 'sess-2', origin: 'admin', status: 'active' }],
    ]);
    const adminUsers = new Map([
      ['1', { id: 1, roles: [{ code: 'strapi-super-admin' }] }],
      ['2', { id: 2, roles: [{ code: 'strapi-editor' }] }],
    ]);

    const { strapi, invalidatedUsers } = createMockStrapi({
      enrolledUsers,
      tempSecrets,
      emailOtps,
      challenges,
      sessions,
      adminUsers,
    });
    globalThis.strapi = strapi;
    const adminCtrl = plugin.controllers.admin({ strapi });

    // Self-reset forbidden
    const selfCtx = createMockCtx({
      method: 'DELETE',
      path: '/strapi-identity/admin/user/1',
      params: { id: '1' },
    });
    selfCtx.ctx.state = { user: { id: 1, roles: [{ code: 'strapi-super-admin' }] } };
    await adminCtrl.reset(selfCtx.ctx);
    assert.equal(selfCtx.ctx.status, 403);

    // Non-Super-Admin resetting Super Admin forbidden
    const escCtx = createMockCtx({
      method: 'DELETE',
      path: '/strapi-identity/admin/user/1',
      params: { id: '1' },
    });
    escCtx.ctx.state = { user: { id: 2, roles: [{ code: 'strapi-editor' }] } };
    await adminCtrl.reset(escCtx.ctx);
    assert.equal(escCtx.ctx.status, 403);

    // Super Admin resetting Editor when session invalidation throws -> fails closed and preserves all MFA records
    const origSm = strapi.sessionManager;
    strapi.sessionManager = (origin) => ({
      ...origSm(origin),
      invalidateRefreshToken: async () => {
        throw new Error('Session store unavailable');
      },
    });
    const failRevokeCtx = createMockCtx({
      method: 'DELETE',
      path: '/strapi-identity/admin/user/2',
      params: { id: '2' },
    });
    failRevokeCtx.ctx.state = { user: { id: 1, roles: [{ code: 'strapi-super-admin' }] } };
    await adminCtrl.reset(failRevokeCtx.ctx);
    assert.equal(failRevokeCtx.ctx.status, 500);
    assert.equal(enrolledUsers.has('2'), true);
    assert.equal(tempSecrets.has('2'), true);
    assert.equal(emailOtps.size, 1);
    assert.equal(challenges.size, 1);

    // Missing invalidateRefreshToken method -> also fails closed and preserves all MFA records
    strapi.sessionManager = () => ({});
    const missingRevokeCtx = createMockCtx({
      method: 'DELETE',
      path: '/strapi-identity/admin/user/2',
      params: { id: '2' },
    });
    missingRevokeCtx.ctx.state = { user: { id: 1, roles: [{ code: 'strapi-super-admin' }] } };
    await adminCtrl.reset(missingRevokeCtx.ctx);
    assert.equal(missingRevokeCtx.ctx.status, 500);
    assert.equal(enrolledUsers.has('2'), true);
    assert.equal(sessions.has('sess-2'), true);

    // Restore working sessionManager and verify sessions are revoked BEFORE MFA records are deleted
    strapi.sessionManager = origSm;
    const okCtx = createMockCtx({
      method: 'DELETE',
      path: '/strapi-identity/admin/user/2',
      params: { id: '2' },
    });
    okCtx.ctx.state = { user: { id: 1, roles: [{ code: 'strapi-super-admin' }] } };
    await adminCtrl.reset(okCtx.ctx);
    assert.equal(okCtx.ctx.status, 200);
    assert.equal(enrolledUsers.has('2'), false);
    assert.equal(tempSecrets.has('2'), false);
    assert.equal(emailOtps.size, 0);
    assert.equal(challenges.size, 0);
    assert.equal(sessions.has('sess-2'), false);
    assert.deepEqual(invalidatedUsers, ['2']);
  });
});
