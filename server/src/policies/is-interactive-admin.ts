import type { Plugin } from '@strapi/types';

type InteractivePolicyState = {
  isAuthenticated?: boolean;
  auth?: { strategy?: { name?: string } };
  user?: { id?: unknown };
};

// Ensures the caller authenticated with an interactive admin session rather than an API token,
// preventing non-interactive admin tokens from querying or mutating a user's MFA configuration.
const isInteractiveAdmin: Plugin.LoadedPlugin['policies'][string] = (policyContext) => {
  const { state } = policyContext as { state?: InteractivePolicyState };

  return (
    Boolean(state?.isAuthenticated) &&
    state?.auth?.strategy?.name === 'admin' &&
    Boolean(state?.user?.id)
  );
};

export default isInteractiveAdmin;
