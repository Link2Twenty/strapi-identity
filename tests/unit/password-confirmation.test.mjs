import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import plugin from '../../dist/server/index.mjs';
import { createMockCtx, createMockStrapi } from '../helpers/mock-strapi.mjs';

describe('Password confirmation', () => {
  const enable = async (user, password) => {
    const { ctx } = createMockCtx({ method: 'POST', body: { enable: true, password } });
    ctx.state = { user: { email: 'user@example.com', ...user } };
    await plugin.controllers.controller({ strapi: globalThis.strapi }).enable(ctx);
    return ctx.status;
  };

  it('locks a user out of guessing their password, without affecting others', async () => {
    const { strapi, tempSecrets } = createMockStrapi();
    globalThis.strapi = strapi;
    const user = { id: 901, password: 'hashed:right' };

    // Sent together, so the limit has to hold for parallel requests too
    const guesses = await Promise.all(Array.from({ length: 8 }, (_, i) => enable(user, `no-${i}`)));
    assert.equal(guesses.filter((status) => status === 400).length, 5);
    assert.equal(guesses.filter((status) => status === 429).length, 3);
    assert.equal(await enable(user, 'right'), 429);
    assert.equal(tempSecrets.size, 0);

    assert.equal(await enable({ id: 902, password: 'hashed:right' }, 'right'), 200);
  });

  it('rejects values that are not a password, and skips users without one', async () => {
    const { strapi } = createMockStrapi();
    globalThis.strapi = strapi;
    const user = { id: 903, password: 'hashed:right' };

    for (const value of [undefined, '', 5, ['right'], { $ne: null }]) {
      assert.equal(await enable(user, value), 400);
    }
    // These never reach the password check, so they don't count as guesses
    assert.equal(await enable(user, 'right'), 200);

    assert.equal(await enable({ id: 904, password: null }), 200);
  });
});
