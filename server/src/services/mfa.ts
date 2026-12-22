import bcrypt from 'bcryptjs';
import { Secret, TOTP } from 'otpauth';

import { claimAttempt, claimTimeStep, isCodeShaped, withUserAttempt } from '../utils/attempts';
import { decryptSecret, encryptSecret } from '../utils/secret-crypto';

import type { AttemptResult } from '../utils/attempts';

/**
 * hashes a recovery code
 * @param code code to hash
 * @returns hashed recovery code
 */
const hashRecoveryCode = (code: string) => bcrypt.hash(code, 10);

/**
 * Validate a recovery code
 * @param code code to validate
 * @param hash hashed code to compare against
 * @returns {Promise<boolean>} is the recovery code valid
 */
const validateRecoveryCode = (code: string, hash: string): Promise<boolean> => {
  return bcrypt.compare(code, hash);
};

/**
 * Finds the time-step a TOTP token matches. The previous, current and next steps are accepted
 * (window 1) to allow for clock drift.
 * @param token TOTP token to validate
 * @param secret secret to validate against
 * @returns the matched time-step, or null if the token is not valid
 */
const matchTokenStep = (token: string, secret: string): number | null => {
  const totp = new TOTP({ secret: Secret.fromBase32(secret) });
  // Use one timestamp for both calls, so the step can't shift between them
  const timestamp = Date.now();
  const delta = totp.validate({ token, window: 1, timestamp });

  return delta === null ? null : totp.counter({ timestamp }) + delta;
};

/**
 * Validates a TOTP token against a secret
 * @param token TOTP token to validate
 * @param secret secret to validate against
 * @returns is the token valid
 */
const validateToken = (token: string, secret: string): boolean => {
  return matchTokenStep(token, secret) !== null;
};

/**
 * Checks if a provided recovery code is valid for a given user
 * @param userId id of the user to check against
 * @param code recovery code to validate
 * @returns {Promise<boolean>} is the recovery code valid
 */
const checkRecoveryCode = async (userId: string, code: string): Promise<boolean> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const record = await tokenDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (!record || !Array.isArray(record.recovery_codes) || record.recovery_codes.length === 0)
    return false;

  const comparisonResults = await Promise.all(
    record.recovery_codes.map((hash: string) => validateRecoveryCode(code, hash))
  );

  const matchedIndex = comparisonResults.findIndex((result) => result);

  if (matchedIndex === -1) return false;

  // Remove the used recovery code from the database. Only send the changed field: spreading the
  // whole record would write back stale values for the attempt counters.
  await tokenDocument.update({
    documentId: record.documentId,
    data: {
      recovery_codes: record.recovery_codes.filter(
        (_: string, index: number) => index !== matchedIndex
      ),
    } as Record<string, unknown>,
  });

  return true;
};

/**
 * Validates a TOTP token for a given user
 * @param userId id of the user to validate against
 * @param token TOTP token to validate
 * @returns {Promise<boolean>} is the token valid
 */
const validateLiveToken = async (userId: string, token: string): Promise<boolean> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  const record = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (!record) return false;

  // Email OTP type does not use TOTP validation
  if (record.type === 'email') return false;

  let plaintextSecret: string;
  let needsReencrypt: boolean;
  try {
    const decrypted = decryptSecret(record.secret);
    plaintextSecret = decrypted.plaintext;
    needsReencrypt = decrypted.needsReencrypt;
  } catch (error) {
    strapi.log.error('Failed to decrypt stored TOTP secret', error);
    return false;
  }

  if (!plaintextSecret) return false;

  const step = matchTokenStep(token, plaintextSecret);

  if (step === null) return false;

  // Accept each code once: a code that was already used (or an older one) is a replay
  const claimed = await claimTimeStep(record.id, step);

  // Lazily upgrade legacy plaintext (or fallback-encrypted) TOTP secrets once verified
  if (claimed && needsReencrypt) {
    try {
      await tokenDocument.update({
        documentId: record.documentId,
        data: { secret: encryptSecret(plaintextSecret) } as Record<string, unknown>,
      });
    } catch (error) {
      strapi.log.warn('Failed to re-encrypt legacy TOTP secret', error);
    }
  }

  return claimed;
};

/**
 * Validates a TOTP token against the temporary secret for a given user
 * @param userId id of the user to validate against
 * @param token TOTP token to validate
 * @returns {Promise<boolean>} is the token valid
 */
export const validateTempToken = async (userId: string, token: string): Promise<boolean> => {
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');

  const record = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (!record) return false;

  try {
    const { plaintext } = decryptSecret(record.secret);
    if (!plaintext) return false;
    return validateToken(token, plaintext);
  } catch (error) {
    strapi.log.error('Failed to decrypt temporary TOTP secret', error);
    return false;
  }
};

/**
 * Validates a code against both the user's active TOTP secret and their recovery codes
 * @param userId id of the user to validate against
 * @param code code to validate (either TOTP token or recovery code)
 * @returns {Promise<boolean>} is the code valid
 */
export const validateTokenOrRecoveryCode = async (
  userId: string,
  code: string
): Promise<boolean> => {
  const isValidToken = await validateLiveToken(userId, code);
  if (isValidToken) return true;

  return checkRecoveryCode(userId, code);
};

/**
 * Sets up a temporary secret for a user during MFA setup
 * @param userId id of the user to set up MFA for
 * @return {Promise<Secret>} the generated temporary secret
 */
export const setupTemporarySecret = async (userId: string): Promise<Secret> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');
  const secret = new Secret({ size: 20 });

  const existingToken = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (existingToken) throw new Error('MFA is already enabled for this user');

  const existing = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });
  const encryptedSecret = encryptSecret(secret.base32);

  if (existing) {
    await tempDocument.update({
      documentId: existing.documentId,
      data: { secret: encryptedSecret } as Record<string, unknown>,
    });
  } else {
    await tempDocument.create({
      data: { admin_user: { id: userId }, secret: encryptedSecret },
    });
  }

  return secret;
};

/**
 * Finalizes MFA setup by moving the temporary secret to the main token document and generating recovery codes
 * @param userId id of the user to finalize MFA setup for
 * @returns {Promise<string[]>} the generated recovery codes
 */
export const setupFullSecret = async (userId: string): Promise<string[]> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');

  const tempField = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (!tempField) throw new Error('No MFA setup in progress');

  const { plaintext } = decryptSecret(tempField.secret);
  if (!plaintext) throw new Error('Temporary MFA secret is missing');
  const encryptedSecret = encryptSecret(plaintext);

  const existing = await tokenDocument.findFirst({ filters: { admin_user: { id: userId } } });

  // generate 8 recovery codes
  const codes = Array.from({ length: 8 }).map(() => generateRecoveryCode(8));

  // hash the recovery codes before storing them
  const recovery_codes = await Promise.all(codes.map((code) => hashRecoveryCode(code)));

  if (existing) {
    await tokenDocument.update({
      documentId: existing.documentId,
      data: {
        type: 'totp',
        secret: encryptedSecret,
        enabled: true,
        recovery_codes,
        // A fresh setup starts with a clean failure count
        failed_attempts: 0,
        locked_until: null,
      } as Record<string, unknown>,
    });
  } else {
    await tokenDocument.create({
      data: {
        admin_user: { id: userId },
        type: 'totp',
        secret: encryptedSecret,
        enabled: true,
        recovery_codes,
      },
    });
  }

  await tempDocument.delete({ documentId: tempField.documentId });

  return codes;
};

const EMAIL_OTP_EXPIRY_MINUTES = 10;
const EMAIL_OTP_MAX_ATTEMPTS = 5;

/**
 * Generates a secure numeric OTP of the specified length, using rejection sampling to avoid bias
 */
const generateNumericOTP = (length: number): string => {
  const digits = '0123456789';
  const max = 256 - (256 % digits.length);
  const randomValues = new Uint8Array(length * 2);
  let result = '';

  while (result.length < length) {
    crypto.getRandomValues(randomValues);
    for (let i = 0; i < randomValues.length && result.length < length; i++) {
      if (randomValues[i] >= max) continue;
      result += digits[randomValues[i] % digits.length];
    }
  }

  return result;
};

/**
 * Generates a 6-digit email OTP for a user, stores it hashed with expiry, and returns the plaintext code
 * @param userId id of the user to generate an OTP for
 * @param purpose the purpose of the OTP: 'login', 'setup', or 'disable'
 * @returns {Promise<string>} the plaintext OTP
 */
export const generateEmailOTP = async (
  userId: string,
  purpose: 'login' | 'setup' | 'disable' = 'login'
): Promise<string> => {
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');

  const otp = generateNumericOTP(6);
  const code_hash = await bcrypt.hash(otp, 10);
  const expires_at = new Date(Date.now() + EMAIL_OTP_EXPIRY_MINUTES * 60 * 1000).toISOString();

  // Delete any existing OTP for this user+purpose before creating a new one
  const existing = await otpDocument.findFirst({
    filters: { admin_user: { id: userId }, purpose },
  });
  if (existing) await otpDocument.delete({ documentId: existing.documentId });

  await otpDocument.create({
    data: { admin_user: { id: userId }, code_hash, expires_at, purpose, attempts: 0 },
  });

  return otp;
};

/**
 * Validates an email OTP for a given user and purpose.
 * Claims an attempt atomically, rejects on expiry or too many attempts, removes the record on success.
 * @param userId id of the user to validate against
 * @param code plaintext OTP to validate
 * @param purpose the purpose of the OTP
 * @returns {Promise<boolean>} whether the code is valid
 */
export const validateEmailOTP = async (
  userId: string,
  code: string,
  purpose: 'login' | 'setup' | 'disable' = 'login'
): Promise<boolean> => {
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');

  const record = await otpDocument.findFirst({ filters: { admin_user: { id: userId }, purpose } });

  if (!record) return false;

  if (new Date(record.expires_at as string) < new Date()) {
    await otpDocument.delete({ documentId: record.documentId });
    return false;
  }

  // Claim an attempt in one UPDATE (`attempts < max`). A separate read, check and write would let
  // parallel requests all see the same count and get past the limit.
  const claimed = await claimAttempt(
    'plugin::strapi-identity.email-otp',
    record.id,
    'attempts',
    EMAIL_OTP_MAX_ATTEMPTS
  );

  if (!claimed) {
    await otpDocument.delete({ documentId: record.documentId });
    return false;
  }

  const isValid = await bcrypt.compare(code, record.code_hash as string);

  if (isValid) await otpDocument.delete({ documentId: record.documentId });

  return isValid;
};

/**
 * Enables email OTP MFA for a user, creating or updating their mfa-token record
 * @param userId id of the user to enable email MFA for
 */
export const enableEmailMFA = async (userId: string): Promise<void> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  const existing = await tokenDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (existing) {
    await tokenDocument.update({
      documentId: existing.documentId,
      data: {
        type: 'email',
        enabled: true,
        secret: '',
        // A fresh setup starts with a clean failure count
        failed_attempts: 0,
        locked_until: null,
      } as Record<string, unknown>,
    });
  } else {
    await tokenDocument.create({
      data: { admin_user: { id: userId }, type: 'email', enabled: true, secret: '' },
    });
  }
};

/**
 * Returns the MFA status and method type for a given user
 * @param userId id of the user to check
 * @returns the status and type of MFA, or null if not enabled
 */
export const getMFAInfo = async (
  userId: string
): Promise<{ status: 'full'; type: 'totp' | 'email' } | null> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  const record = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (!record) return null;

  return { status: 'full', type: record.type as 'totp' | 'email' };
};

/**
 * Error thrown when a user has too many failed MFA checks and is temporarily locked
 */
export class MFALockedError extends Error {
  constructor() {
    super('Too many failed attempts. Try again later.');
    this.name = 'MFALockedError';
  }
}

/**
 * Error thrown when a submitted MFA code is wrong
 */
export class InvalidMFACodeError extends Error {
  constructor() {
    super('Invalid token or recovery code');
    this.name = 'InvalidMFACodeError';
  }
}

/**
 * Checks a code against the user's enabled MFA method under the per-user failure limit.
 * TOTP users can use a TOTP code or a recovery code; email users use the OTP for `purpose`.
 * @param userId id of the user
 * @param code the submitted code
 * @param purpose which email OTP to check ('login' or 'disable'); ignored for TOTP
 * @returns 'valid', 'invalid', or 'locked'
 */
export const verifyUserCode = async (
  userId: string,
  code: unknown,
  purpose: 'login' | 'disable' = 'login'
): Promise<AttemptResult> => {
  const record = await strapi
    .documents('plugin::strapi-identity.mfa-token')
    .findFirst({ filters: { admin_user: { id: userId }, enabled: true } });

  if (!record) return 'invalid';

  return withUserAttempt(record.id, async () => {
    if (!isCodeShaped(code)) return false;

    if (record.type === 'email') return validateEmailOTP(userId, code, purpose);

    return validateTokenOrRecoveryCode(userId, code);
  });
};

/**
 * Disables MFA for a user after validating the provided code.
 * For TOTP, validates against TOTP token or recovery code.
 * For email OTP, validates against a previously generated disable OTP.
 * @param userId id of the user to disable MFA for
 * @param code a valid TOTP token, recovery code, or email OTP
 * @throws {MFALockedError} if the user is locked after too many failed attempts
 * @throws {InvalidMFACodeError} if the code is wrong
 */
export const disableSecret = async (userId: string, code: unknown): Promise<void> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  const record = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (!record) throw new Error('MFA is not enabled for this user');

  const result = await verifyUserCode(userId, code, 'disable');

  if (result === 'locked') throw new MFALockedError();
  if (result !== 'valid') throw new InvalidMFACodeError();

  // Clear the secret and recovery codes so nothing from this setup can be used again
  await tokenDocument.update({
    documentId: record.documentId,
    data: {
      enabled: false,
      secret: '',
      recovery_codes: [],
      failed_attempts: 0,
      locked_until: null,
    } as Record<string, unknown>,
  });
};

/**
 * Disables the temporary secret for a user, effectively canceling the MFA setup process
 * @param userId id of the user to disable the temporary secret for
 */
export const disableTempSecret = async (userId: string): Promise<void> => {
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');

  const record = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (!record) throw new Error('No MFA setup in progress');

  await tempDocument.delete({ documentId: record.documentId });
};

/**
 * Checks if MFA is currently enabled for a given user
 * @param userId id of the user to check
 * @returns {Promise<'full' | null>} is MFA enabled for the user
 */
export const isMFAEnabled = async (userId: string): Promise<'full' | null> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  const record = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (record) return 'full';

  return null;
};

/**
 * Generates a secure random recovery code of the specified length
 * @param length length of the recovery code to generate (default: 8)
 * @returns {string} the generated recovery code
 */
export const generateRecoveryCode = (length = 8): string => {
  // Define the character set: uppercase, lowercase, and numbers
  const charset = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const charsetLength = charset.length;
  let result = '';

  // We will fill this buffer repeatedly until we've generated enough characters.
  const randomValues = new Uint8Array(length);

  // Compute the largest multiple of charsetLength less than or equal to 256.
  // Any random byte >= max would introduce modulo bias and is therefore rejected.
  const max = 256 - (256 % charsetLength);

  while (result.length < length) {
    crypto.getRandomValues(randomValues);

    for (let i = 0; i < randomValues.length && result.length < length; i++) {
      const randomValue = randomValues[i];

      // Reject values that would cause modulo bias.
      if (randomValue >= max) {
        continue;
      }

      const index = randomValue % charsetLength;
      result += charset[index];
    }
  }

  return result;
};
