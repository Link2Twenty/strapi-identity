import { getTranslation } from './utils/getTranslation';
import { PERMISSIONS } from './permissions';
import { PLUGIN_ID } from './pluginId';
import { Initializer } from './components/Initializer';
import { InjectVerify } from './public/VerifyPage';
import { InjectEnforced } from './pages/EnforcedPage';
import { initialiseInjections } from 'strapi-admin-portal';

// Types
import type { StrapiApp } from '@strapi/strapi/admin';
import type { Middleware } from '@reduxjs/toolkit';
import type { Store } from '@strapi/admin/strapi-admin';

const adminPath = process.env.ADMIN_PATH || '/admin';
const plugin: StrapiApp['appPlugins'][string] = {
  register(app) {
    // Register the plugin in the Strapi admin
    app.registerPlugin({
      id: PLUGIN_ID,
      initializer: Initializer,
      isReady: false,
      name: PLUGIN_ID,
    });

    // Register settings link
    app.addSettingsLink('global', {
      intlLabel: {
        id: getTranslation('plugin.name'),
        defaultMessage: 'Strapi Identity Settings',
      },
      id: 'strapi-identity-settings',
      to: `/${PLUGIN_ID}`,
      Component: () => import('./settings/SettingsPage'),
      permissions: PERMISSIONS.read,
    });

    // Register middlewares
    app.addMiddlewares([mfaRedirect]);

    // Register injections
    const injections = initialiseInjections(app);

    injections.registerRoute({
      id: 'profile-toggle',
      route: adminPath + '/me',
      selector: '#main-content form[method="put"] > :nth-child(2) > div > div > div:nth-child(2)',
      Component: () => import('./injection/ProfileToggle'),
    });

    injections.registerRoute({
      id: 'admin-reset',
      route: adminPath + '/settings/users/:id',
      selector: '#main-content form[method="put"] > :nth-child(2) > div > div:nth-child(2)',
      // All of these are needed to see whether the user has MFA and to reset it
      permissions: [
        ...PERMISSIONS.read,
        ...PERMISSIONS.update,
        { action: 'admin::users.update', subject: null },
      ],
      Component: () =>
        import('./injection/AdminReset') as Promise<{
          default: React.ComponentType<unknown>;
        }>,
    });

    InjectVerify(app);
    InjectEnforced(app);
  },

  registerTrads({ locales }) {
    return Promise.all(
      locales.map(async (locale) => {
        try {
          const { default: data } = (await import(`./translations/${locale}.json`)) as {
            default: Record<string, string>;
          };

          const newData: Record<string, string> = {};
          const keys = Object.keys(data);

          for (const key of keys) {
            newData[getTranslation(key)] = data[key];
          }

          return { data: newData, locale };
        } catch {
          return { data: {}, locale };
        }
      })
    );
  },
};

/**
 * Middleware to redirect to MFA verify page after login if no token is present
 */
const mfaRedirect: () => Middleware<object, ReturnType<Store['getState']>> = () => {
  return () => (next) => async (action) => {
    if (action && action.type === 'admin/login' && Object.hasOwn(action.payload || {}, 'token')) {
      // If the action is admin/login and token is undefined, clear any stale client token and redirect to verify page
      if (action.payload.token === undefined) {
        next({ type: 'admin/logout' });
        window.location.replace(`${adminPath}/strapi-identity/verify`);
        return;
      }

      // If there is a token, check whether the user's role still needs them to set up MFA. During a
      // grace period, the page they are sent to lets them carry on without doing so.
      const optionsRes = await fetch('/strapi-identity/options', {
        headers: { authorization: `Bearer ${action.payload.token}` },
      });

      if (optionsRes.ok) {
        const options = await optionsRes.json();
        if (options.data?.setup_required) {
          await next(action);
          window.location.replace(`${adminPath}/strapi-identity/enforced`);
          return;
        }
      }
    }

    // action is not the one we want to override
    return next(action);
  };
};

export default plugin;
