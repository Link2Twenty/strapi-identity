const DAY_MS = 24 * 60 * 60 * 1000;

// Key of the default rule in `enforce_since`. Role codes are slugs, so none can be the same.
const DEFAULT_RULE = '*';

type Rule = {
  enforce: boolean;
  grace_days: number;
  allow_email: boolean;
};

export type RoleRule = Rule & { role: string };

export type EnforcementConfig = {
  enforce: boolean;
  enforce_grace_days: number;
  enforce_allow_email: boolean;
  role_rules: RoleRule[];
  /** When each rule last became stricter, in ms, by role code. Only the server sets this. */
  enforce_since: Record<string, number>;
};

export type Policy = {
  enforce: boolean;
  allowEmail: boolean;
  /** When MFA has to be set up by, in ms. It is in the past if there is no grace period left. */
  deadline: number;
};

const getDefaultRule = (config: EnforcementConfig): Rule => ({
  enforce: config.enforce,
  grace_days: config.enforce_grace_days,
  allow_email: config.enforce_allow_email,
});

const getRulesByKey = (config: EnforcementConfig): Map<string, Rule> =>
  new Map<string, Rule>([
    [DEFAULT_RULE, getDefaultRule(config)],
    ...config.role_rules.map((rule): [string, Rule] => [rule.role, rule]),
  ]);

// Whether the policy depends on who the user is, so callers can skip looking them up if not.
export const dependsOnUser = (config: EnforcementConfig): boolean =>
  config.role_rules.length > 0 || (config.enforce && config.enforce_grace_days > 0);

// Whether some users have to replace email passcodes with an authenticator app.
export const canRejectEmail = (config: EnforcementConfig): boolean =>
  [...getRulesByKey(config).values()].some((rule) => rule.enforce && !rule.allow_email);

/**
 * Combines the rules of all of a user's roles into one policy, taking the strictest of each part.
 * Roles without a rule of their own, and users without a role, get the default rule.
 * @param config the enforcement settings
 * @param roles the codes of the user's roles
 * @param createdAt when the user was created, in ms
 */
export const resolvePolicy = (
  config: EnforcementConfig,
  roles: string[] = [],
  createdAt = 0
): Policy => {
  const rules = getRulesByKey(config);
  const keys = roles.length > 0 ? roles.map((r) => (rules.has(r) ? r : DEFAULT_RULE)) : [];
  const applied = [...new Set(keys.length > 0 ? keys : [DEFAULT_RULE])].map((key) => ({
    ...rules.get(key)!,
    since: Number(config.enforce_since[key] ?? 0),
  }));
  const enforced = applied.filter((rule) => rule.enforce);

  return {
    enforce: enforced.length > 0,
    allowEmail: applied.every((rule) => rule.allow_email),
    deadline: enforced.length
      ? Math.min(
          ...enforced.map(
            ({ since, grace_days }) => Math.max(since, createdAt) + grace_days * DAY_MS
          )
        )
      : 0,
  };
};

/**
 * Works out when each rule started, so its grace period is counted from the right moment. A rule
 * starts again when it becomes stricter, or when MFA as a whole is turned on.
 */
export const getEnforceSince = (
  previous: EnforcementConfig & { enabled: boolean },
  next: EnforcementConfig & { enabled: boolean },
  now = Date.now()
): Record<string, number> => {
  const previousRules = getRulesByKey(previous);
  const wasTurnedOn = !previous.enabled && next.enabled;
  const since: Record<string, number> = {};

  for (const [key, rule] of getRulesByKey(next)) {
    if (!rule.enforce) continue;

    const before = previousRules.get(key);
    const isStricter = !before?.enforce || (before.allow_email && !rule.allow_email);
    since[key] = wasTurnedOn || isStricter ? now : Number(previous.enforce_since[key] ?? 0);
  }

  return since;
};
