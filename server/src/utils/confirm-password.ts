import { forCurrentTenant } from './tenant';

const MAX_FAILURES = 5;
const WINDOW_MS = 15 * 60 * 1000;
const MAX_PASSWORD_LENGTH = 1024;

type Attempts = { count: number; resetAt: number };

// Per user, not per IP: someone with a stolen session could otherwise keep guessing the password.
const attempts = new Map<string, Attempts>();

export type PasswordResult = 'valid' | 'invalid' | 'locked';

/**
 * Checks the signed-in user's own password before a sensitive change. Users who only sign in with
 * SSO have no password, so there is nothing to check for them.
 * @param user the signed-in admin user, including their password hash
 * @param password the submitted password
 */
export const confirmPassword = async (
  user: { id: number | string; password?: string | null },
  password: unknown
): Promise<PasswordResult> => {
  if (!user.password) return 'valid';
  if (typeof password !== 'string' || !password || password.length > MAX_PASSWORD_LENGTH) {
    return 'invalid';
  }

  const now = Date.now();
  for (const [key, { resetAt }] of attempts) if (resetAt <= now) attempts.delete(key);

  // Counted before the check, so parallel requests can't get past the limit
  const key = forCurrentTenant(String(user.id));
  const current = attempts.get(key) ?? { count: 0, resetAt: now + WINDOW_MS };
  if (current.count >= MAX_FAILURES) return 'locked';
  attempts.set(key, { ...current, count: current.count + 1 });

  const isValid = await strapi.service('admin::auth').validatePassword(password, user.password);
  if (!isValid) return 'invalid';

  attempts.delete(key);
  return 'valid';
};
