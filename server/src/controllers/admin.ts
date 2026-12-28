// Types
import type { Core } from '@strapi/strapi';
import type { Plugin } from '@strapi/types';

type controller = Plugin.LoadedPlugin['controllers'][string];

const SUPER_ADMIN_CODE = 'strapi-super-admin';

const hasSuperAdminRole = (roles: unknown): boolean => {
  if (!Array.isArray(roles)) return false;
  return roles.some(
    (role) =>
      role && typeof role === 'object' && (role as { code?: unknown }).code === SUPER_ADMIN_CODE
  );
};

const admin = ({ strapi }: { strapi: Core.Strapi }): controller => ({
  async isEnabled(ctx) {
    const userId = ctx.params.id;
    const adminService = strapi.service('plugin::strapi-identity.admin');

    if (!userId) {
      ctx.status = 400;
      ctx.body = { data: null, error: 'User ID is required' };
      return;
    }

    try {
      const enabled = await adminService.isEnabled(userId);

      ctx.status = 200;
      ctx.body = { data: enabled, error: null };
    } catch (error) {
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to check if 2FA is enabled for user' };
    }
  },
  async reset(ctx) {
    const userId = ctx.params.id;
    const actor = ctx.state.user as { id?: number | string; roles?: unknown } | undefined;
    const adminService = strapi.service('plugin::strapi-identity.admin');

    if (!userId) {
      ctx.status = 400;
      ctx.body = { data: null, error: 'User ID is required' };
      return;
    }

    // Never allow self-reset through the admin endpoint; users must disable their own MFA
    // with a valid second-factor code via POST /strapi-identity/disable.
    if (actor?.id !== undefined && String(actor.id) === String(userId)) {
      ctx.status = 403;
      ctx.body = {
        data: null,
        error:
          'Cannot reset your own 2FA via admin reset. Disable it from your profile using a verification code.',
      };
      return;
    }

    try {
      const targetUser = (await strapi.db.query('admin::user').findOne({
        where: { id: Number(userId) },
        populate: ['roles'],
      })) as { id?: number | string; roles?: unknown } | null;

      if (!targetUser) {
        ctx.status = 404;
        ctx.body = { data: null, error: 'User not found' };
        return;
      }

      // Enforce privilege hierarchy: non-Super-Admins cannot strip MFA from a Super Admin.
      if (hasSuperAdminRole(targetUser.roles) && !hasSuperAdminRole(actor?.roles)) {
        ctx.status = 403;
        ctx.body = {
          data: null,
          error: 'Only a Super Admin can reset 2FA for a Super Admin.',
        };
        return;
      }

      await adminService.reset(String(targetUser.id ?? userId));

      ctx.status = 200;
      ctx.body = { data: true, error: null };
    } catch (error) {
      ctx.status = 500;
      ctx.body = { data: null, error: 'Failed to reset 2FA for user' };
    }
  },
});

export default admin as unknown as controller;
