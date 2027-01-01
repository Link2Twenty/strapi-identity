const PLUGIN_NAME = 'strapi-identity';

/**
 * Whether this plugin is turned off for the current request, although it is running. An app or another
 * plugin can take it out of Strapi's list of plugins, for example for one site out of several.
 *
 * Our own routes don't answer then, but what we add to Strapi's sign-in routes still runs. Without this
 * check, it would ask for a code that there is nowhere to enter.
 * @returns true only if Strapi has a list that this plugin isn't in, so MFA stays on in case of doubt
 */
export const isPluginOff = (): boolean => {
  const plugins = strapi.config.get<Record<string, unknown> | undefined>('enabledPlugins');
  return plugins !== undefined && !(PLUGIN_NAME in plugins);
};
