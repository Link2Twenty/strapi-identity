type Tenancy = { current(): { uid: string } | undefined };

/**
 * Makes a key for something that is counted in memory. With the strapi-tenanted plugin, one Strapi
 * serves several tenants, and each has a database of its own. The same user ID is then someone else
 * at every tenant, so they must not share a count. Without that plugin, the key stays as it is.
 * @param key what is counted, such as a user ID
 */
export const forCurrentTenant = (key: string): string => {
  const tenancy = strapi.service('plugin::strapi-tenanted.tenancy') as unknown as
    Tenancy | undefined;
  // Not its id, because a new tenant can get the id of one that was removed
  const uid = tenancy?.current()?.uid;
  return uid ? `${uid}:${key}` : key;
};
