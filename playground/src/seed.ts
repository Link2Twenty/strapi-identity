import { password, users } from './seed.json';

type SeedUser = {
  firstname: string;
  lastname: string;
  email: string;
  role: string;
  totpSecret?: string;
  recoveryCodes?: string[];
};

// Fills an empty database with users for trying out the plugin. The credentials are public, so
// index.ts only calls this in development.
export const seed = async (strapi) => {
  if ((await strapi.db.query('admin::user').count()) > 0) return;

  await strapi.service('plugin::strapi-identity.config').updateConfig({
    enabled: true,
    email_enabled: true,
    issuer: 'Playground',
  });

  for (const { role, totpSecret, recoveryCodes = [], ...profile } of users as SeedUser[]) {
    const { id: roleId } = await strapi.db.query('admin::role').findOne({ where: { code: role } });
    const user = await strapi.service('admin::user').create({
      ...profile,
      password,
      isActive: true,
      roles: [roleId],
    });

    if (!totpSecret) continue;

    // Stored the way the plugin stores them: secrets encrypted, recovery codes hashed with bcrypt
    const { hashPassword } = strapi.service('admin::auth');
    await strapi.documents('plugin::strapi-identity.mfa-token').create({
      data: {
        admin_user: { id: user.id },
        type: 'totp',
        enabled: true,
        secret: strapi.service('admin::encryption').encrypt(totpSecret),
        recovery_codes: await Promise.all(recoveryCodes.map((code) => hashPassword(code))),
      },
    });
  }

  const emails = users.map(({ email }) => `  ${email}`).join('\n');
  strapi.log.info(`[playground] Created these users, all with the password ${password}\n${emails}`);
};
