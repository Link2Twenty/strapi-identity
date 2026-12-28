import crypto from 'crypto';

const PRIMARY_PREFIX = 'v1:';
const FALLBACK_PREFIX = 'enc-v2:';
const FALLBACK_IV_LENGTH = 12;
const FALLBACK_HKDF_SALT = 'strapi-identity';
const FALLBACK_HKDF_INFO = 'strapi-identity:totp-secret:v2';

type AdminEncryptionService = {
  encrypt?: (value: string) => string | null;
  decrypt?: (encryptedValue: string) => string | null;
};

// Thrown when an encrypted TOTP secret cannot be decrypted (wrong key or tampered ciphertext).
export class SecretDecryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecretDecryptionError';
  }
}

const getAdminEncryptionService = (): AdminEncryptionService | undefined => {
  try {
    return strapi.service('admin::encryption') as AdminEncryptionService | undefined;
  } catch {
    return undefined;
  }
};

// Reports whether Strapi's dedicated admin.secrets.encryptionKey is configured.
export const hasPrimaryEncryptionKey = (): boolean => {
  const rawKey = strapi.config.get<string | undefined>('admin.secrets.encryptionKey');
  return typeof rawKey === 'string' && rawKey.length > 0;
};

// Derives a dedicated AES-256 key from admin.auth.secret via HKDF-SHA256 only when
// admin.secrets.encryptionKey is unavailable, so secrets are never written in plaintext.
const getFallbackKey = (): Buffer => {
  const authSecret = strapi.config.get<string | undefined>('admin.auth.secret');
  if (!authSecret) {
    throw new Error(
      'Cannot encrypt TOTP secret: neither admin.secrets.encryptionKey nor admin.auth.secret is configured'
    );
  }

  return Buffer.from(
    crypto.hkdfSync('sha256', authSecret, FALLBACK_HKDF_SALT, FALLBACK_HKDF_INFO, 32)
  );
};

const encryptWithFallback = (plaintext: string): string => {
  const key = getFallbackKey();
  const iv = crypto.randomBytes(FALLBACK_IV_LENGTH);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag();

  return `${FALLBACK_PREFIX}${iv.toString('hex')}:${encrypted}:${authTag.toString('hex')}`;
};

const decryptWithFallback = (stored: string): string => {
  const parts = stored.slice(FALLBACK_PREFIX.length).split(':');
  if (parts.length !== 3 || parts.some((part) => !part)) {
    throw new SecretDecryptionError('Invalid fallback encrypted secret format');
  }

  const [ivHex, encryptedHex, tagHex] = parts;
  const key = getFallbackKey();

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    let decrypted = decipher.update(Buffer.from(encryptedHex, 'hex'), undefined, 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch {
    throw new SecretDecryptionError('Failed to decrypt TOTP secret with fallback key');
  }
};

// Checks whether a stored value uses one of our encrypted formats.
export const isEncryptedSecret = (value: string): boolean => {
  return (
    /^v1:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+$/i.test(value) ||
    /^enc-v2:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+$/i.test(value)
  );
};

// Encrypts a base32 TOTP secret before persistence, preferring Strapi's admin::encryption
// service (AES-256-GCM with admin.secrets.encryptionKey) and falling back to HKDF AES-256-GCM.
export const encryptSecret = (plaintext: string): string => {
  if (!plaintext) return '';

  if (hasPrimaryEncryptionKey()) {
    const encryptionService = getAdminEncryptionService();
    if (encryptionService && typeof encryptionService.encrypt === 'function') {
      const encrypted = encryptionService.encrypt(plaintext);
      if (typeof encrypted === 'string' && encrypted.startsWith(PRIMARY_PREFIX)) {
        return encrypted;
      }
    }
  }

  return encryptWithFallback(plaintext);
};

// Decrypts a stored TOTP secret while maintaining backwards compatibility with legacy v0.8.x
// plaintext rows. Fails closed if an encrypted value cannot be decrypted.
export const decryptSecret = (stored: string): { plaintext: string; needsReencrypt: boolean } => {
  if (!stored) return { plaintext: '', needsReencrypt: false };

  if (stored.startsWith(PRIMARY_PREFIX)) {
    const encryptionService = getAdminEncryptionService();
    if (!encryptionService || typeof encryptionService.decrypt !== 'function') {
      throw new SecretDecryptionError('admin::encryption service unavailable to decrypt secret');
    }

    let decrypted: string | null;
    try {
      decrypted = encryptionService.decrypt(stored);
    } catch {
      throw new SecretDecryptionError('Failed to decrypt TOTP secret with admin::encryption');
    }

    if (typeof decrypted !== 'string' || !decrypted) {
      throw new SecretDecryptionError(
        'Failed to decrypt TOTP secret — encryption key may have changed or ciphertext is corrupted'
      );
    }

    return { plaintext: decrypted, needsReencrypt: false };
  }

  if (stored.startsWith(FALLBACK_PREFIX)) {
    const plaintext = decryptWithFallback(stored);
    // Upgrade fallback-encrypted secrets to primary admin::encryption once ENCRYPTION_KEY is set
    return { plaintext, needsReencrypt: hasPrimaryEncryptionKey() };
  }

  // Legacy unencrypted base32 secret from v0.8.x
  return { plaintext: stored, needsReencrypt: true };
};
