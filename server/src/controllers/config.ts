// Types
import type { Core } from '@strapi/strapi';
import type { Plugin } from '@strapi/types';

type controller = Plugin.LoadedPlugin['controllers'][string];

const config = ({ strapi }: { strapi: Core.Strapi }): controller => ({
  async isEnabled(ctx) {
    try {
      const enabled = await strapi.service('plugin::strapi-identity.config').isEnabled();

      ctx.status = 200;
      ctx.body = { data: enabled, error: null };
    } catch {
      strapi.log.error('Error checking if Strapi Identity is enabled');

      ctx.status = 500;
      ctx.body = { data: null, error: 'Server Error' };
    }
  },
  async getOptions(ctx) {
    try {
      const options = await strapi
        .service('plugin::strapi-identity.config')
        .getPublicOptions(ctx.state.user);

      ctx.status = 200;
      ctx.body = { data: options, error: null };
    } catch {
      strapi.log.error('Error getting Strapi Identity options');

      ctx.status = 500;
      ctx.body = { data: null, error: 'Server Error' };
    }
  },
  async getConfig(ctx) {
    try {
      const config = await strapi.service('plugin::strapi-identity.config').getConfig();

      ctx.status = 200;
      ctx.body = { data: config, error: null };
    } catch {
      strapi.log.error('Error getting config');

      ctx.status = 500;
      ctx.body = { data: null, error: 'Server Error' };
    }
  },
  async getRoles(ctx) {
    try {
      const roles = await strapi.service('plugin::strapi-identity.config').getRoles();

      ctx.status = 200;
      ctx.body = { data: roles, error: null };
    } catch {
      strapi.log.error('Error getting roles');

      ctx.status = 500;
      ctx.body = { data: null, error: 'Server Error' };
    }
  },
  async updateConfig(ctx) {
    // The service picks out and type-checks the known fields, so pass the raw body through
    const body: unknown = ctx.request.body;

    try {
      const updatedConfig = await strapi
        .service('plugin::strapi-identity.config')
        .updateConfig(body);

      ctx.status = 200;
      ctx.body = { data: updatedConfig, error: null };
    } catch (error) {
      if (error instanceof Error && error.name === 'InvalidConfigError') {
        ctx.status = 400;
        ctx.body = { data: null, error: error.message };
        return;
      }

      strapi.log.error('Error updating config', error);

      ctx.status = 500;
      ctx.body = { data: null, error: 'Server Error' };
    }
  },
});

export default config as unknown as controller;
