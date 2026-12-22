import type { Core } from '@strapi/strapi';

// Core Strapi admin authentication routes that MUST be wrapped for MFA interception.
// Enterprise SSO routes (`/connect/:provider`) are wrapped when present, but are optional
// because Community Edition does not register them.
export const REQUIRED_AUTH_ROUTES = ['POST /login', 'POST /reset-password'] as const;

const interceptedByStrapi = new WeakMap<Core.Strapi, Set<string>>();

const getRouteSet = (strapiInstance: Core.Strapi): Set<string> => {
  let set = interceptedByStrapi.get(strapiInstance);
  if (!set) {
    set = new Set<string>();
    interceptedByStrapi.set(strapiInstance, set);
  }
  return set;
};

// Resets route tracking for a Strapi instance at the beginning of plugin registration.
export const resetInterceptedAuthRoutes = (strapiInstance: Core.Strapi): void => {
  interceptedByStrapi.set(strapiInstance, new Set<string>());
};

// Records an admin authentication route once MFA interception middleware is attached.
export const recordInterceptedAuthRoute = (
  strapiInstance: Core.Strapi,
  method: string,
  path: string
): void => {
  getRouteSet(strapiInstance).add(`${method.toUpperCase()} ${path}`);
};

// Returns all admin auth routes intercepted for the given Strapi instance.
export const getInterceptedAuthRoutes = (strapiInstance: Core.Strapi): ReadonlySet<string> => {
  return getRouteSet(strapiInstance);
};

// Fails closed at startup if Strapi changed its internal auth routing and required routes
// were not intercepted, preventing MFA from silently disabling itself.
export const assertRequiredAuthRoutesIntercepted = (strapiInstance: Core.Strapi): void => {
  const intercepted = getRouteSet(strapiInstance);
  const missing = REQUIRED_AUTH_ROUTES.filter((routeKey) => !intercepted.has(routeKey));

  if (missing.length > 0) {
    const message =
      `[strapi-identity] Failed to intercept required Strapi admin authentication routes: ${missing.join(', ')}. ` +
      'Refusing to start with incomplete MFA protection.';
    strapiInstance.log.error(message);
    throw new Error(message);
  }
};
