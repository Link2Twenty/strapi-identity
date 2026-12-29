import bcrypt from 'bcryptjs';
import { Secret, TOTP } from 'otpauth';

import {
  casRecoveryCodes,
  claimAttempt,
  claimEmailOtpConsumption,
  claimTimeStep,
  isCodeShaped,
  withUserAttempt,
} from '../utils/attempts';
import { revokeUserMfaChallenges } from '../utils/mfa-challenge';
import { decryptSecret, encryptSecret } from '../utils/secret-crypto';

import type { AttemptResult } from '../utils/attempts';

const TEMP_SECRET_TTL_MS = 10 * 60 * 1000;
const TEMP_SECRET_MAX_ATTEMPTS = 5;
const EMAIL_OTP_EXPIRY_MINUTES = 10;
const EMAIL_OTP_MAX_ATTEMPTS = 5;
const EMAIL_OTP_COOLDOWN_MS = 60 * 1000;
const EMAIL_OTP_SEND_WINDOW_MS = 15 * 60 * 1000;
const EMAIL_OTP_MAX_SENDS_PER_WINDOW = 5;
const RECOVERY_CAS_MAX_RETRIES = 3;
const RECOVERY_CODE_COUNT = 8;

// Thrown when attempting to finalize MFA enrollment while an active MFA method is already enabled.
export class MFAAlreadyEnabledError extends Error {
  constructor() {
    super('MFA is already enabled. Disable it first.');
    this.name = 'MFAAlreadyEnabledError';
  }
}

// Thrown when a user requests Email OTP codes faster than the allowed cooldown or window cap.
export class EmailOTPCooldownError extends Error {
  constructor() {
    super('Please wait before requesting another verification code.');
    this.name = 'EmailOTPCooldownError';
  }
}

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
 * Checks if a provided recovery code is valid for a given user and atomically consumes it
 * via compare-and-swap on recovery_version so concurrent requests cannot replay one code
 * or clobber another code's removal.
 * @param userId id of the user to check against
 * @param code recovery code to validate
 * @returns {Promise<boolean>} is the recovery code valid and atomically consumed
 */
const checkRecoveryCode = async (userId: string, code: string): Promise<boolean> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  for (let attempt = 0; attempt < RECOVERY_CAS_MAX_RETRIES; attempt++) {
    const record = await tokenDocument.findFirst({
      filters: { admin_user: { id: userId }, enabled: true },
    });

    if (!record || !Array.isArray(record.recovery_codes) || record.recovery_codes.length === 0) {
      return false;
    }

    const expectedVersion = Number(record.recovery_version ?? 0);
    const comparisonResults = await Promise.all(
      record.recovery_codes.map((hash: string) => validateRecoveryCode(code, hash))
    );

    const matchedIndex = comparisonResults.findIndex((result) => result);

    if (matchedIndex === -1) return false;

    const nextCodes = record.recovery_codes.filter(
      (_: string, index: number) => index !== matchedIndex
    );

    // Atomic CAS: succeeds only if no concurrent request modified recovery_codes first
    const swapped = await casRecoveryCodes(record.id, expectedVersion, nextCodes);
    if (swapped) return true;
  }

  return false;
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
 * Validates a TOTP token against the temporary secret for a given user, enforcing TTL and
 * atomic attempt limits, and returns the matched TOTP time-step so setupFullSecret can
 * persist it in mfa-token.counter and block immediate replay of the enrollment code.
 * @param userId id of the user to validate against
 * @param token TOTP token to validate
 * @returns {Promise<number | null>} the matched time-step, or null if invalid/expired/exhausted
 */
export const validateTempToken = async (userId: string, token: string): Promise<number | null> => {
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');

  const record = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (!record) return null;

  // Reject expired temporary secrets and delete them
  if (record.expires_at && new Date(record.expires_at as string).getTime() <= Date.now()) {
    await tempDocument.delete({ documentId: record.documentId });
    return null;
  }

  // Atomically bound guesses against an active temporary setup secret
  const claimed = await claimAttempt(
    'plugin::strapi-identity.mfa-temp',
    record.id,
    'attempts',
    TEMP_SECRET_MAX_ATTEMPTS
  );

  if (!claimed) {
    await tempDocument.delete({ documentId: record.documentId });
    return null;
  }

  try {
    const { plaintext } = decryptSecret(record.secret);
    if (!plaintext) return null;
    return matchTokenStep(token, plaintext);
  } catch (error) {
    strapi.log.error('Failed to decrypt temporary TOTP secret', error);
    return null;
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

// Removes all pending TOTP temporary secrets and setup Email OTP rows for a user.
const purgePendingEnrollmentState = async (userId: string): Promise<void> => {
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');

  const [temps, setupOtps] = await Promise.all([
    tempDocument.findMany({ filters: { admin_user: { id: userId } } }),
    otpDocument.findMany({ filters: { admin_user: { id: userId }, purpose: 'setup' } }),
  ]);

  for (const temp of temps) {
    await tempDocument.delete({ documentId: temp.documentId });
  }
  for (const otp of setupOtps) {
    await otpDocument.delete({ documentId: otp.documentId });
  }
};

type SetupOptions = {
  /** Lets an authenticator app take over from email passcodes, without turning MFA off in between */
  replaceEmail?: boolean;
};

const isBlockedByActiveMethod = (
  existing: Record<string, unknown> | null,
  { replaceEmail }: SetupOptions
): boolean => existing?.enabled === true && !(replaceEmail && existing.type === 'email');

/**
 * Sets up a temporary secret for a user during MFA setup
 * @param userId id of the user to set up MFA for
 * @return {Promise<Secret>} the generated temporary secret
 */
export const setupTemporarySecret = async (
  userId: string,
  options: SetupOptions = {}
): Promise<Secret> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');
  const secret = new Secret({ size: 20 });

  const existingToken = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (isBlockedByActiveMethod(existingToken, options)) throw new MFAAlreadyEnabledError();

  const existing = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });
  const encryptedSecret = encryptSecret(secret.base32);
  const expires_at = new Date(Date.now() + TEMP_SECRET_TTL_MS).toISOString();

  if (existing) {
    await tempDocument.update({
      documentId: existing.documentId,
      data: { secret: encryptedSecret, expires_at, attempts: 0 } as Record<string, unknown>,
    });
  } else {
    await tempDocument.create({
      data: {
        admin_user: { id: userId },
        secret: encryptedSecret,
        expires_at,
        attempts: 0,
      } as Record<string, unknown>,
    });
  }

  return secret;
};

const createRecoveryCodes = async () => {
  const codes = Array.from({ length: RECOVERY_CODE_COUNT }, () => generateRecoveryCode(8));
  return { codes, hashes: await Promise.all(codes.map((code) => hashRecoveryCode(code))) };
};

/**
 * Finalizes MFA setup by moving the temporary secret to the main token document and generating recovery codes.
 * Rejects if an active MFA method already exists, records matchedStep in counter to prevent immediate
 * replay of the enrollment code, and cleans up all pending enrollment state.
 * @param userId id of the user to finalize MFA setup for
 * @param matchedStep the TOTP time-step matched during setup validation
 * @returns {Promise<string[]>} the generated recovery codes
 */
export const setupFullSecret = async (
  userId: string,
  matchedStep?: number | null,
  options: SetupOptions = {}
): Promise<string[]> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');

  const tempField = await tempDocument.findFirst({ filters: { admin_user: { id: userId } } });

  if (!tempField) throw new Error('No MFA setup in progress');

  const { plaintext } = decryptSecret(tempField.secret);
  if (!plaintext) throw new Error('Temporary MFA secret is missing');
  const encryptedSecret = encryptSecret(plaintext);

  // Hashing is slow, so do it before entering the DB transaction
  const { codes, hashes: recovery_codes } = await createRecoveryCodes();
  const initialCounter =
    typeof matchedStep === 'number' && Number.isFinite(matchedStep) ? String(matchedStep) : '0';

  await strapi.db.transaction(async () => {
    const existing = await tokenDocument.findFirst({ filters: { admin_user: { id: userId } } });

    if (isBlockedByActiveMethod(existing, options)) throw new MFAAlreadyEnabledError();

    if (existing) {
      await tokenDocument.update({
        documentId: existing.documentId,
        data: {
          type: 'totp',
          secret: encryptedSecret,
          enabled: true,
          counter: initialCounter,
          recovery_codes,
          recovery_version: 0,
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
          counter: initialCounter,
          recovery_codes,
          recovery_version: 0,
        } as Record<string, unknown>,
      });
    }

    await purgePendingEnrollmentState(userId);
  });

  return codes;
};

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
 * Generates a 6-digit email OTP for a user, stores it hashed with expiry, enforces optional
 * per-user cooldown & resend window limits, and atomically replaces all prior OTP rows for (userId, purpose).
 * @param userId id of the user to generate an OTP for
 * @param purpose the purpose of the OTP: 'login', 'setup', or 'disable'
 * @param options optional controls (enforceCooldown: true for user-initiated resend/setup/disable requests)
 * @returns {Promise<string>} the plaintext OTP
 */
export const generateEmailOTP = async (
  userId: string,
  purpose: 'login' | 'setup' | 'disable' = 'login',
  options: { enforceCooldown?: boolean } = {}
): Promise<string> => {
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');

  const otp = generateNumericOTP(6);
  const code_hash = await bcrypt.hash(otp, 10);
  const now = Date.now();
  const expires_at = new Date(now + EMAIL_OTP_EXPIRY_MINUTES * 60 * 1000).toISOString();

  await strapi.db.transaction(async () => {
    const existingRows = await otpDocument.findMany({
      filters: { admin_user: { id: userId }, purpose },
    });

    let latestSentAt = 0;
    let latestWindowStart = 0;
    let latestResendCount = 0;

    for (const row of existingRows) {
      const sentAt = Number(row.sent_at ?? 0);
      if (sentAt >= latestSentAt) {
        latestSentAt = sentAt;
        latestWindowStart = Number(row.window_started_at ?? sentAt);
        latestResendCount = Number(row.resend_count ?? 1);
      }
    }

    const inActiveWindow =
      latestWindowStart > 0 && now - latestWindowStart < EMAIL_OTP_SEND_WINDOW_MS;

    if (options.enforceCooldown) {
      if (latestSentAt > 0 && now - latestSentAt < EMAIL_OTP_COOLDOWN_MS) {
        throw new EmailOTPCooldownError();
      }
      if (inActiveWindow && latestResendCount >= EMAIL_OTP_MAX_SENDS_PER_WINDOW) {
        throw new EmailOTPCooldownError();
      }
    }

    const nextWindowStart = inActiveWindow ? latestWindowStart : now;
    const nextResendCount = inActiveWindow ? latestResendCount + 1 : 1;

    // Delete all prior rows for this (userId, purpose) so concurrent calls cannot leave duplicate live OTPs
    for (const row of existingRows) {
      await otpDocument.delete({ documentId: row.documentId });
    }

    await otpDocument.create({
      data: {
        admin_user: { id: userId },
        code_hash,
        expires_at,
        purpose,
        attempts: 0,
        consumed: false,
        sent_at: String(now),
        resend_count: nextResendCount,
        window_started_at: String(nextWindowStart),
      } as Record<string, unknown>,
    });
  });

  return otp;
};

/**
 * Validates an email OTP for a given user and purpose.
 * Claims an attempt atomically, rejects on expiry/consumption/exhausted attempts, and
 * atomically marks the OTP consumed on success so concurrent requests cannot replay it.
 * @param userId id of the user to validate against
 * @param code plaintext OTP to validate
 * @param purpose the purpose of the OTP
 * @returns {Promise<boolean>} whether the code is valid and atomically consumed
 */
export const validateEmailOTP = async (
  userId: string,
  code: string,
  purpose: 'login' | 'setup' | 'disable' = 'login'
): Promise<boolean> => {
  const otpDocument = strapi.documents('plugin::strapi-identity.email-otp');

  const record = await otpDocument.findFirst({
    filters: { admin_user: { id: userId }, purpose },
  });

  if (!record || record.consumed === true) return false;

  if (new Date(record.expires_at as string) < new Date()) {
    await claimEmailOtpConsumption(record.id);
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
    // Mark consumed instead of deleting so cooldown/window tracking stays intact
    await claimEmailOtpConsumption(record.id);
    return false;
  }

  const isValid = await bcrypt.compare(code, record.code_hash as string);
  if (!isValid) return false;

  // Atomically claim single-use consumption; only one concurrent request can receive true
  return claimEmailOtpConsumption(record.id);
};

/**
 * Enables email OTP MFA for a user, creating or updating their mfa-token record.
 * Rejects if an active MFA method already exists, clears stale recovery codes, and purges pending setup state.
 * @param userId id of the user to enable email MFA for
 */
export const enableEmailMFA = async (userId: string): Promise<void> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  await strapi.db.transaction(async () => {
    const existing = await tokenDocument.findFirst({ filters: { admin_user: { id: userId } } });

    if (existing?.enabled === true) {
      throw new MFAAlreadyEnabledError();
    }

    if (existing) {
      await tokenDocument.update({
        documentId: existing.documentId,
        data: {
          type: 'email',
          enabled: true,
          secret: '',
          counter: '0',
          recovery_codes: [],
          recovery_version: 0,
          // A fresh setup starts with a clean failure count
          failed_attempts: 0,
          locked_until: null,
        } as Record<string, unknown>,
      });
    } else {
      await tokenDocument.create({
        data: {
          admin_user: { id: userId },
          type: 'email',
          enabled: true,
          secret: '',
          counter: '0',
          recovery_codes: [],
          recovery_version: 0,
        } as Record<string, unknown>,
      });
    }

    await purgePendingEnrollmentState(userId);
  });
};

/**
 * Returns the MFA status and method type for a given user
 * @param userId id of the user to check
 * @returns the status and type of MFA, or null if not enabled
 */
export const getMFAInfo = async (
  userId: string
): Promise<{
  status: 'full';
  type: 'totp' | 'email';
  recoveryCodesLeft: number | null;
} | null> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');

  const record = await tokenDocument.findFirst({
    filters: { admin_user: { id: userId }, enabled: true },
  });

  if (!record) return null;

  const type = record.type as 'totp' | 'email';
  const recoveryCodes = Array.isArray(record.recovery_codes) ? record.recovery_codes : [];

  // Email users don't get recovery codes
  return { status: 'full', type, recoveryCodesLeft: type === 'totp' ? recoveryCodes.length : null };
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
      counter: '0',
      recovery_codes: [],
      recovery_version: 0,
      failed_attempts: 0,
      locked_until: null,
    } as Record<string, unknown>,
  });

  await revokeUserMfaChallenges(userId);
};

/**
 * Error thrown when a user asks for new recovery codes without using an authenticator app
 */
export class NoRecoveryCodesError extends Error {
  constructor() {
    super('Recovery codes are only available with an authenticator app');
    this.name = 'NoRecoveryCodesError';
  }
}

/**
 * Replaces all of a user's recovery codes, so the old ones stop working
 * @param userId id of the user
 * @param code a valid TOTP token or one of the current recovery codes
 * @returns {Promise<string[]>} the new recovery codes
 * @throws {MFALockedError} if the user is locked after too many failed attempts
 * @throws {InvalidMFACodeError} if the code is wrong
 */
export const regenerateRecoveryCodes = async (userId: string, code: unknown): Promise<string[]> => {
  const tokenDocument = strapi.documents('plugin::strapi-identity.mfa-token');
  const filters = { admin_user: { id: userId }, enabled: true };

  if ((await tokenDocument.findFirst({ filters }))?.type !== 'totp') {
    throw new NoRecoveryCodesError();
  }

  const result = await verifyUserCode(userId, code);

  if (result === 'locked') throw new MFALockedError();
  if (result !== 'valid') throw new InvalidMFACodeError();

  const { codes, hashes } = await createRecoveryCodes();

  // Someone may use an old code at the same time, so only replace the set that was just read
  for (let attempt = 0; attempt < RECOVERY_CAS_MAX_RETRIES; attempt++) {
    const record = await tokenDocument.findFirst({ filters });
    if (record?.type !== 'totp') break;

    const version = Number(record.recovery_version ?? 0);
    if (await casRecoveryCodes(record.id, version, hashes)) return codes;
  }

  throw new Error('Recovery codes changed while they were being replaced');
};

/**
 * Disables the temporary secret for a user, effectively canceling the MFA setup process
 * @param userId id of the user to disable the temporary secret for
 */
export const disableTempSecret = async (userId: string): Promise<void> => {
  const tempDocument = strapi.documents('plugin::strapi-identity.mfa-temp');

  const records = await tempDocument.findMany({ filters: { admin_user: { id: userId } } });

  for (const record of records) {
    await tempDocument.delete({ documentId: record.documentId });
  }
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
