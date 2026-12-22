import crypto from 'crypto';

import { claimMfaChallengeConsumption } from './attempts';
import { MFA_COOKIE_TTL_MS } from './mfa-cookie';

const CHALLENGE_UID = 'plugin::strapi-identity.mfa-challenge';

// Creates a server-side single-use MFA challenge row and purges prior pending challenges
// for the user so only the latest login/reset challenge remains valid.
export const createMfaChallenge = async (
  userId: string,
  mfaType: string
): Promise<string> => {
  const challengeDoc = strapi.documents(CHALLENGE_UID);
  const jti = crypto.randomUUID();
  const expires_at = Date.now() + MFA_COOKIE_TTL_MS;

  await revokeUserMfaChallenges(userId);

  await challengeDoc.create({
    data: {
      jti,
      admin_user: { id: userId },
      mfa_type: mfaType,
      expires_at: String(expires_at),
      consumed: false,
    },
  });

  return jti;
};

// Checks whether a challenge jti exists for userId, has not been consumed, and is unexpired.
export const isMfaChallengeActive = async (
  jti: string,
  userId: string
): Promise<boolean> => {
  if (!jti || !userId) return false;

  try {
    const challengeDoc = strapi.documents(CHALLENGE_UID);
    const record = await challengeDoc.findFirst({
      filters: { jti, admin_user: { id: userId } },
    });

    if (!record) return false;
    if (record.consumed === true) return false;
    if (Number(record.expires_at) <= Date.now()) {
      await challengeDoc.delete({ documentId: record.documentId }).catch(() => {});
      return false;
    }

    return true;
  } catch {
    return false;
  }
};

// Atomically consumes a server-side MFA challenge so concurrent verify() calls cannot mint
// multiple sessions from a single pre-auth cookie.
export const consumeMfaChallenge = async (
  jti: string,
  userId: string
): Promise<boolean> => {
  if (!jti || !userId) return false;

  const challengeDoc = strapi.documents(CHALLENGE_UID);
  const record = await challengeDoc.findFirst({
    filters: { jti, admin_user: { id: userId } },
  });

  if (!record) return false;

  const claimed = await claimMfaChallengeConsumption(jti, Date.now());
  if (!claimed) return false;

  await challengeDoc.delete({ documentId: record.documentId }).catch(() => {});
  return true;
};

// Deletes all pending server-side MFA challenges for a user (used on new login, password
// reset, account deactivation, or admin MFA reset).
export const revokeUserMfaChallenges = async (userId: string): Promise<void> => {
  const challengeDoc = strapi.documents(CHALLENGE_UID);
  const existing = await challengeDoc.findMany({
    filters: { admin_user: { id: userId } },
  });

  for (const row of existing) {
    await challengeDoc.delete({ documentId: row.documentId });
  }
};
