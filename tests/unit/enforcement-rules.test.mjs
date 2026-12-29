import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import plugin from '../../dist/server/index.mjs';
import { createMockStrapi } from '../helpers/mock-strapi.mjs';

const DAY_MS = 24 * 60 * 60 * 1000;
const { getConfig, getSetupRequirement, getUserPolicy } = plugin.services.config;

const rule = (role, overrides) => ({
  role,
  enforce: false,
  grace_days: 0,
  allow_email: true,
  ...overrides,
});

// Resolves the policy of a user with the given roles
const policyFor = async (mfaConfig, roles, createdAt = '2020-01-01T00:00:00.000Z') => {
  const user = { id: 1, createdAt, roles: roles.map((code) => ({ code })) };
  const { strapi } = createMockStrapi({
    mfaConfig: { enabled: true, enforce: false, ...mfaConfig },
    adminUsers: new Map([['1', user]]),
  });
  globalThis.strapi = strapi;
  return getUserPolicy('1', await getConfig());
};

describe('Enforcement rules', () => {
  it('uses the default for roles without a rule and users without a role', async () => {
    const config = { enforce: true, role_rules: [rule('editor')] };

    assert.equal((await policyFor(config, ['editor'])).enforce, false);
    assert.equal((await policyFor(config, ['author'])).enforce, true);
    assert.equal((await policyFor(config, [])).enforce, true);
  });

  it('applies the strictest of the rules when a user has several roles', async () => {
    const now = Date.now();
    const policy = await policyFor(
      {
        role_rules: [
          rule('editor', { enforce: true, grace_days: 30 }),
          rule('author', { enforce: true, grace_days: 5 }),
          rule('viewer', { allow_email: false }),
        ],
        enforce_since: { editor: now, author: now },
      },
      ['editor', 'author', 'viewer']
    );

    assert.deepEqual(policy, { enforce: true, allowEmail: false, deadline: now + 5 * DAY_MS });
  });

  it('counts the grace period from when the rule or the account is newer', async () => {
    const since = Date.parse('2026-01-01T00:00:00.000Z');
    const config = { enforce: true, enforce_grace_days: 7, enforce_since: { '*': since } };

    const existing = await policyFor(config, ['editor'], '2025-06-01T00:00:00.000Z');
    assert.equal(existing.deadline, since + 7 * DAY_MS);

    const createdAt = '2026-03-01T00:00:00.000Z';
    const recent = await policyFor(config, ['editor'], createdAt);
    assert.equal(recent.deadline, Date.parse(createdAt) + 7 * DAY_MS);
  });

  it('keeps enforcing straight away after an update that adds the new settings', async () => {
    const { strapi } = createMockStrapi({
      mfaConfig: {
        enabled: true,
        enforce: true,
        enforce_grace_days: null,
        enforce_allow_email: null,
        role_rules: null,
        enforce_since: null,
      },
      enrolledUsers: new Map([['2', { id: 2, enabled: true, type: 'email' }]]),
    });
    globalThis.strapi = strapi;
    const config = await getConfig();

    assert.deepEqual(await getSetupRequirement('1', config, false), {
      required: true,
      graceUntil: null,
    });
    assert.equal((await getSetupRequirement('2', config, true)).required, false);
  });
});
