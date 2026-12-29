import jwt from 'jsonwebtoken';

import {
  canRejectEmail,
  dependsOnUser,
  getEnforceSince,
  resolvePolicy,
} from '../utils/enforcement';

import type { EnforcementConfig, Policy, RoleRule } from '../utils/enforcement';

const defaultConfig = {
  email_enabled: false,
  enabled: false,
  enforce: false,
  enforce_allow_email: true,
  enforce_grace_days: 0,
  from_email: '',
  from_name: '',
  issuer: '',
  message: '',
  response_email: '',
  role_rules: [] as RoleRule[],
  subject: '',
  text: '',
};

// `enforce_since` is worked out by the server, so it can be read but never updated by a request
type Config = typeof defaultConfig & Pick<EnforcementConfig, 'enforce_since'>;

/**
 * Internal function to create a complete configuration object by merging provided options with default values
 * @param options partial configuration options to override defaults
 * @returns a complete configuration object with all required fields
 */
const _config = (options: Partial<Config> & Record<string, unknown>): Config => {
  // Fields added by an update are null until the settings are saved again, so null means "not set"
  const saved = Object.entries(options ?? {}).filter(([, value]) => value !== null);

  return Object.assign({ enforce_since: {} }, defaultConfig, Object.fromEntries(saved));
};

// Extract the keys of the default configuration to use when querying the database, ensuring we only retrieve relevant fields
const fields = Object.keys(defaultConfig) as (keyof typeof defaultConfig)[];
const readFields = [...fields, 'enforce_since'] as (keyof Config)[];

/**
 * Service for managing the Strapi Identity plugin configuration
 * @returns an object containing functions to get and update the plugin configuration
 */
export const isEnabled = async () => {
  const config = await getConfig();

  return config?.enabled || false;
};

/**
 * Retrieves the current configuration for the Strapi Identity plugin
 * @returns the current configuration
 */
export const getConfig = async () => {
  const configDocument = strapi.documents('plugin::strapi-identity.strapi-identity-config');

  return configDocument.findFirst({ fields: readFields }).then((config) => _config(config));
};

/**
 * Works out which enforcement rules apply to a user, based on their roles
 * @param userId id of the user
 * @param config the current configuration
 */
export const getUserPolicy = async (userId: string, config: EnforcementConfig): Promise<Policy> => {
  if (!dependsOnUser(config)) return resolvePolicy(config);

  const user = (await strapi.db.query('admin::user').findOne({
    where: { id: Number(userId) },
    select: ['id', 'createdAt'],
    populate: { roles: { select: ['code'] } },
  })) as { createdAt?: string | Date; roles?: { code: string }[] } | null;

  return resolvePolicy(
    config,
    user?.roles?.map(({ code }) => code),
    user?.createdAt ? new Date(user.createdAt).getTime() : 0
  );
};

export type SetupRequirement = {
  /** The user has to set up MFA, or replace a method their role doesn't allow */
  required: boolean;
  /** Until when they can carry on without doing so, in ms, or null if they can't */
  graceUntil: number | null;
};

/**
 * Checks whether a user still has to do something to meet the enforcement rules.
 * Lets database errors through, so callers fail closed.
 * @param userId id of the user
 * @param config the current configuration
 * @param isEnrolled whether the user has MFA set up
 */
export const getSetupRequirement = async (
  userId: string,
  config: Config,
  isEnrolled: boolean
): Promise<SetupRequirement> => {
  const isMet = { required: false, graceUntil: null };
  if (!config.enabled) return isMet;

  if (isEnrolled) {
    if (!canRejectEmail(config)) return isMet;
    const info = await strapi.service('plugin::strapi-identity.secret').getMFAInfo(userId);
    if (info?.type !== 'email') return isMet;
  }

  const policy = await getUserPolicy(userId, config);
  if (!policy.enforce || (isEnrolled && policy.allowEmail)) return isMet;

  return {
    required: true,
    graceUntil: policy.deadline > Date.now() ? policy.deadline : null,
  };
};

// Returns only what the signed-in user needs to know to set up MFA, without requiring settings.read.
export const getPublicOptions = async (user: { id: number | string; password?: string | null }) => {
  const userId = String(user.id);
  const config = await getConfig();
  const [policy, isEnrolled] = await Promise.all([
    getUserPolicy(userId, config),
    isUserEnrolled(userId),
  ]);
  const { required, graceUntil } = await getSetupRequirement(userId, config, isEnrolled);

  return {
    enabled: Boolean(config.enabled),
    enforce: policy.enforce,
    email_enabled: Boolean(config.email_enabled) && policy.allowEmail,
    setup_required: required,
    grace_until: graceUntil && new Date(graceUntil).toISOString(),
    has_password: Boolean(user.password),
  };
};

// Lists the roles that rules can be set for, without requiring permission to manage roles.
export const getRoles = async () => {
  const roles: { code: string; name: string; usersCount: number }[] = await strapi
    .service('admin::role')
    .findAllWithUsersCount({});

  return roles.map(({ code, name, usersCount }) => ({ code, name, usersCount }));
};

/**
 * Error thrown when a config update contains a field with the wrong type
 */
export class InvalidConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidConfigError';
  }
}

// eslint-disable-next-line no-control-regex
const HEADER_CONTROL_CHARS_RE = /[\r\n\x00-\x1F\x7F]/;
const SINGLE_EMAIL_RE = /^[^\s@<>,"]+@[^\s@<>,"]+\.[^\s@<>,"]+$/;
const HEADER_SAFE_FIELDS = new Set<keyof typeof defaultConfig>([
  'from_email',
  'from_name',
  'response_email',
  'subject',
]);
const EMAIL_FIELDS = new Set<keyof typeof defaultConfig>(['from_email', 'response_email']);
const MAX_GRACE_DAYS = 365;

const assertGraceDays = (name: string, value: unknown) => {
  if (!Number.isInteger(value) || Number(value) < 0 || Number(value) > MAX_GRACE_DAYS) {
    throw new InvalidConfigError(`"${name}" must be a whole number from 0 to ${MAX_GRACE_DAYS}`);
  }
};

// Checks the shape of each rule and drops unknown properties. Whether the roles exist is checked
// when saving.
const sanitizeRoleRules = (input: unknown): RoleRule[] => {
  if (!Array.isArray(input)) throw new InvalidConfigError('"role_rules" must be a list');

  const rules = input.map((rule: Partial<RoleRule> | null): RoleRule => {
    const { role, enforce, grace_days, allow_email } = rule ?? {};
    if (typeof role !== 'string' || !role) {
      throw new InvalidConfigError('Each role rule must have a "role"');
    }
    if (typeof enforce !== 'boolean' || typeof allow_email !== 'boolean') {
      throw new InvalidConfigError('"enforce" and "allow_email" must be booleans in role rules');
    }
    assertGraceDays('grace_days', grace_days);
    return { role, enforce, grace_days: Number(grace_days), allow_email };
  });

  if (new Set(rules.map(({ role }) => role)).size !== rules.length) {
    throw new InvalidConfigError('Each role can only have one rule');
  }
  return rules;
};

/**
 * Keeps only known config fields from untrusted input and checks each one has the same type as its default
 * @param input the raw request body
 * @returns the known fields that were present in the input
 * @throws {InvalidConfigError} if the input is not an object or a known field has the wrong type
 */
export const sanitizeConfig = (input: unknown): Partial<typeof defaultConfig> => {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new InvalidConfigError('Config must be an object');
  }

  const data: Partial<Record<keyof typeof defaultConfig, unknown>> = {};
  const present = new Set(Object.keys(input));

  for (const key of fields) {
    if (!present.has(key)) continue;

    const value = (input as Record<string, unknown>)[key];

    if (key === 'role_rules') {
      data[key] = sanitizeRoleRules(value);
      continue;
    }

    if (typeof value !== typeof defaultConfig[key]) {
      throw new InvalidConfigError(`"${key}" must be a ${typeof defaultConfig[key]}`);
    }

    if (key === 'enforce_grace_days') assertGraceDays(key, value);

    if (typeof value === 'string') {
      if (HEADER_SAFE_FIELDS.has(key) && HEADER_CONTROL_CHARS_RE.test(value)) {
        throw new InvalidConfigError(`"${key}" must not contain control or newline characters`);
      }
      if (EMAIL_FIELDS.has(key) && value.trim() !== '' && !SINGLE_EMAIL_RE.test(value.trim())) {
        throw new InvalidConfigError(`"${key}" must be a valid email address`);
      }
    }

    data[key] = value;
  }

  return data as Partial<typeof defaultConfig>;
};

/**
 * Updates the Strapi Identity plugin configuration with the provided data.
 * Only fields that are present are changed; a missing field never turns a feature off.
 * @param input partial configuration data to update (untrusted, sanitized here)
 * @returns  the updated configuration
 */
export const updateConfig = async (input: unknown) => {
  const data = sanitizeConfig(input);
  const configDocument = strapi.documents('plugin::strapi-identity.strapi-identity-config');

  // A rule for a role that doesn't exist would look like it works while protecting nobody
  if (data.role_rules?.length) {
    const known = new Set((await getRoles()).map(({ code }) => code));
    const unknown = data.role_rules.find(({ role }) => !known.has(role));
    if (unknown) throw new InvalidConfigError(`There is no role with the code "${unknown.role}"`);
  }

  // Run the bulk MFA changes and the config update together, so a failure part way
  // through rolls everything back instead of leaving MFA half removed.
  return strapi.db.transaction(async () => {
    const existingConfig = await configDocument.findFirst();
    const previous = _config((existingConfig ?? {}) as Partial<Config>);
    const enforce_since = getEnforceSince(previous, { ...previous, ...data });
    const changes = { ...data, enforce_since } as Record<string, unknown>;

    if (!existingConfig) {
      return configDocument
        .create({ data: changes, fields: readFields })
        .then((created) => _config(created));
    }

    // Compare against `false` explicitly: an update that leaves `enabled` out must not wipe everyone's MFA
    if (existingConfig.enabled && data.enabled === false) await disableMFAForAllUsers();

    if (existingConfig.email_enabled && data.email_enabled === false)
      await disableEmailMFAForAllUsers();

    return configDocument
      .update({
        documentId: existingConfig.documentId,
        data: changes,
        fields: readFields,
      })
      .then((updated) => _config(updated));
  });
};

/**
 * Disables Email MFA for all users who have email as their MFA type
 * This is called when the admin turns off Email MFA in the settings.
 * Runs sequentially because it is called inside a transaction, which uses a single connection.
 * Errors are not caught here so the surrounding transaction rolls back.
 */
const disableEmailMFAForAllUsers = async () => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');

  const emailTokens = await tokenDocument.findMany({
    filters: { type: 'email', enabled: true },
  });

  for (const token of emailTokens) {
    await tokenDocument.update({
      documentId: token.documentId,
      data: { enabled: false } as Record<string, unknown>,
    });
  }

  // Clean up any pending email OTPs
  const otps = await otpDocument.findMany({});

  for (const otp of otps) {
    await otpDocument.delete({ documentId: otp.documentId });
  }
};

/**
 * Disables MFA for all users by deleting all existing MFA tokens and temporary secrets
 * This is used when the admin turns off MFA in the settings, ensuring that all users are affected by this change.
 * Runs sequentially because it is called inside a transaction, which uses a single connection.
 * Errors are not caught here so the surrounding transaction rolls back.
 */
const disableMFAForAllUsers = async () => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');
  const challengeDocument = strapi.documents('plugin::strapi-identity.mfa-challenge');

  const tokens = await tokenDocument.findMany({});
  for (const token of tokens) {
    await tokenDocument.delete({ documentId: token.documentId });
  }

  const temps = await tempDocument.findMany({});
  for (const temp of temps) {
    await tempDocument.delete({ documentId: temp.documentId });
  }

  const otps = await otpDocument.findMany({});
  for (const otp of otps) {
    await otpDocument.delete({ documentId: otp.documentId });
  }

  const challenges = await challengeDocument.findMany({});
  for (const challenge of challenges) {
    await challengeDocument.delete({ documentId: challenge.documentId });
  }
};

export type AdminBearerAuth = {
  userId: string;
  strategy: 'admin' | 'admin-token';
  sessionId?: string;
};

// Resolves a bearer credential against both interactive admin session JWTs and Strapi 5
// Admin API Tokens so mandatory MFA enforcement applies regardless of auth strategy.
export const resolveAdminBearerToken = async (
  token: string
): Promise<AdminBearerAuth | undefined> => {
  const sessionManager = strapi.sessionManager;
  if (sessionManager) {
    const { isValid, payload } = sessionManager('admin').validateAccessToken(token);
    if (isValid && payload?.userId) {
      return {
        userId: String(payload.userId),
        strategy: 'admin',
        sessionId: typeof payload.sessionId === 'string' ? payload.sessionId : undefined,
      };
    }
  }

  const apiTokenService = strapi.service('admin::api-token-admin') as
    | {
        hash?: (accessKey: string) => string;
        getByAccessKey?: (accessKeyHash: string) => Promise<{
          kind?: string | null;
          expiresAt?: string | number | Date | null;
          adminUserOwner?: number | string | { id?: number | string } | null;
        } | null>;
      }
    | undefined;

  if (
    !apiTokenService ||
    typeof apiTokenService.hash !== 'function' ||
    typeof apiTokenService.getByAccessKey !== 'function'
  ) {
    return undefined;
  }

  try {
    const apiToken = await apiTokenService.getByAccessKey(apiTokenService.hash(token));
    if (!apiToken || apiToken.kind !== 'admin') return undefined;

    if (apiToken.expiresAt !== null && apiToken.expiresAt !== undefined) {
      if (new Date(apiToken.expiresAt) < new Date()) return undefined;
    }

    const owner = apiToken.adminUserOwner;
    const ownerId =
      owner !== null && owner !== undefined
        ? typeof owner === 'object'
          ? owner.id
          : owner
        : undefined;

    if (ownerId === undefined || ownerId === null) return undefined;

    const user = await strapi.db.query('admin::user').findOne({
      where: { id: ownerId },
      select: ['id', 'isActive', 'blocked'],
    });

    if (!user || user.isActive !== true || user.blocked === true) return undefined;

    return { userId: String(user.id), strategy: 'admin-token' };
  } catch {
    return undefined;
  }
};

/**
 * Returns the admin user ID from a bearer access token or Admin API token, using the same checks
 * Strapi's admin auth strategies use. Any token Strapi would reject returns undefined, so
 * enforcement only ever judges the user Strapi will authenticate.
 * @param token the bearer token from the Authorization header
 * @returns the user ID, or undefined if Strapi would not accept the token
 */
export const getAdminUserIdFromAccessToken = async (token: string) => {
  const resolved = await resolveAdminBearerToken(token);

  return resolved?.userId;
};

// Resolves the verification key and algorithm for admin JWTs, supporting both symmetric
// (HS*) secrets and asymmetric (RS*/ES*/PS*) public keys configured in Strapi 5.
const resolveAdminJwtVerifyConfig = (): { key: string; algorithm: jwt.Algorithm } | undefined => {
  const legacyOptions =
    strapi.config.get<{ algorithm?: string; publicKey?: string }>('admin.auth.options') ?? {};
  const sessionOptions =
    strapi.config.get<{ algorithm?: string; publicKey?: string }>('admin.auth.sessions.options') ??
    {};
  const merged = { ...legacyOptions, ...sessionOptions };
  const algorithm = (merged.algorithm || 'HS256') as jwt.Algorithm;
  const isAsymmetric =
    algorithm.startsWith('RS') || algorithm.startsWith('ES') || algorithm.startsWith('PS');

  if (isAsymmetric) {
    if (!merged.publicKey) return undefined;
    return { key: merged.publicKey, algorithm };
  }

  const secret = strapi.config.get<string | undefined>('admin.auth.secret');
  if (!secret) return undefined;
  return { key: secret, algorithm };
};

// Resolves the admin userId and sessionId from the admin panel's access cookie.
// Used only for HTML navigation routing; expiry is ignored so expired cookies let the
// admin panel perform its normal refresh flow instead of misrouting enrolled users.
export const resolveAdminCookie = (
  token: string
): { userId: string; sessionId?: string } | undefined => {
  const verifyConfig = resolveAdminJwtVerifyConfig();
  if (!verifyConfig) return undefined;

  try {
    const decoded = jwt.verify(token, verifyConfig.key, {
      algorithms: [verifyConfig.algorithm],
      ignoreExpiration: true,
    }) as {
      userId?: string;
      sessionId?: string;
      type?: string;
    };

    // Only access tokens: the MFA pending token and other tokens signed with this secret don't count
    if (decoded.type !== 'access' || !decoded.userId) return undefined;

    return {
      userId: String(decoded.userId),
      sessionId: typeof decoded.sessionId === 'string' ? decoded.sessionId : undefined,
    };
  } catch {
    return undefined;
  }
};

/**
 * Returns the admin user ID from the admin panel's token cookie. Only used to choose where to
 * send page navigations, never to allow an API request. Expiry is ignored so an expired cookie
 * does not send a user who already has MFA to the enforced page (the panel refreshes the token itself).
 * @param token the value of the admin token cookie
 * @returns the user ID, or undefined if the cookie is not an admin access token
 */
export const getAdminUserIdFromCookie = (token: string) => {
  return resolveAdminCookie(token)?.userId;
};

const parseSessionMetadata = (raw: unknown): Record<string, unknown> => {
  if (!raw) return {};

  if (typeof raw === 'string') {
    try {
      const parsed: unknown = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }

  return typeof raw === 'object' && !Array.isArray(raw)
    ? { ...(raw as Record<string, unknown>) }
    : {};
};

export type SessionMfaState = 'verified' | 'unverified' | 'missing';

// Checks whether a specific admin::session row exists, belongs to userId, is unexpired,
// and carries the server-side mfaVerified marker (preserved by Strapi across rotations).
export const getAdminSessionMfaState = async (
  userId: string,
  sessionId: string | undefined
): Promise<SessionMfaState> => {
  if (!sessionId) return 'unverified';

  try {
    const session = (await strapi.db.query('admin::session').findOne({
      where: { sessionId, origin: 'admin' },
      select: ['userId', 'origin', 'status', 'expiresAt', 'absoluteExpiresAt', 'metadata'],
    })) as {
      userId?: string | number;
      expiresAt?: string | Date | null;
      absoluteExpiresAt?: string | Date | null;
      metadata?: unknown;
    } | null;

    if (!session) return 'missing';
    if (session.userId !== undefined && String(session.userId) !== String(userId)) {
      return 'unverified';
    }

    const now = Date.now();
    if (session.expiresAt && new Date(session.expiresAt).getTime() <= now) return 'missing';
    if (session.absoluteExpiresAt && new Date(session.absoluteExpiresAt).getTime() <= now) {
      return 'missing';
    }

    const metadata = parseSessionMetadata(session.metadata);
    return metadata.mfaVerified === true ? 'verified' : 'unverified';
  } catch {
    return 'unverified';
  }
};

// Returns true only when the given admin session has completed MFA verification.
export const isSessionMfaVerified = async (
  userId: string,
  sessionId: string | undefined
): Promise<boolean> => {
  return (await getAdminSessionMfaState(userId, sessionId)) === 'verified';
};

// Stamps mfaVerified onto an active admin session after in-session MFA enrollment so the
// newly enrolled user can continue using their current verified session without logging out.
export const markSessionMfaVerified = async (
  userId: string,
  sessionId: string | undefined
): Promise<boolean> => {
  if (!sessionId) return false;

  const sessionQuery = strapi.db.query('admin::session');
  const session = (await sessionQuery.findOne({
    where: { sessionId, origin: 'admin' },
    select: ['userId', 'metadata'],
  })) as { userId?: string | number; metadata?: unknown } | null;

  if (!session || String(session.userId) !== String(userId)) return false;

  const existingMetadata = parseSessionMetadata(session.metadata);
  await sessionQuery.update({
    where: { sessionId },
    data: {
      metadata: {
        ...existingMetadata,
        mfaVerified: true,
        mfaVerifiedAt: new Date().toISOString(),
      },
    },
  });

  return true;
};

// Revokes all other admin sessions for a user (or all sessions if keepSessionId is omitted)
// so pre-existing unverified sessions cannot linger after MFA enrollment.
export const revokeOtherAdminSessions = async (
  userId: string,
  keepSessionId?: string
): Promise<void> => {
  const uid = String(userId);
  const adminSessions = strapi.sessionManager?.('admin') as
    | {
        listSessions?: (id: string) => Promise<Array<{ sessionId: string }>>;
        revokeSessionById?: (id: string, sid: string) => Promise<boolean>;
        invalidateRefreshToken?: (id: string) => Promise<void>;
      }
    | undefined;

  if (!keepSessionId) {
    if (typeof adminSessions?.invalidateRefreshToken === 'function') {
      await adminSessions.invalidateRefreshToken(uid);
    }
    return;
  }

  if (
    typeof adminSessions?.listSessions === 'function' &&
    typeof adminSessions?.revokeSessionById === 'function'
  ) {
    const activeSessions = await adminSessions.listSessions(uid);
    await Promise.all(
      activeSessions
        .filter((session) => session.sessionId !== keepSessionId)
        .map((session) => adminSessions.revokeSessionById!(uid, session.sessionId))
    );
  }

  // Also purge any rotated sibling session rows so previously issued access tokens cannot pass isSessionActive
  const sessionQuery = strapi.db.query('admin::session') as {
    deleteMany?: (params: unknown) => Promise<unknown>;
  };
  if (typeof sessionQuery.deleteMany === 'function') {
    await sessionQuery.deleteMany({
      where: {
        userId: uid,
        origin: 'admin',
        sessionId: { $ne: keepSessionId },
      },
    });
  }
};

/**
 * Checks if a user has completed MFA setup.
 * Propagates database errors so enforcement middleware fails closed instead of treating an
 * enrolled user as unenrolled during a transient DB failure.
 * @param userId the admin user ID to check
 * @returns true if the user has MFA enabled, false otherwise
 */
export const isUserEnrolled = async (userId: string) => {
  const mfaExists = await strapi.documents('plugin::strapi-identity.mfa-token').count({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  return mfaExists > 0;
};
