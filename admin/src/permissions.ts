/** The plugin's permissions, in the shape that Strapi's permission checks expect */
export const PERMISSIONS = {
  read: [{ action: 'plugin::strapi-identity.settings.read', subject: null }],
  update: [{ action: 'plugin::strapi-identity.settings.update', subject: null }],
};
