import { revokeUserMfaChallenges } from '../utils/mfa-challenge';

/**
 * Check if 2FA is enabled for a user by looking for an associated MFA token.
 * @param id the user's ID to check for an associated MFA token, indicating that 2FA is enabled for that user
 * @returns a boolean indicating whether 2FA is enabled for the user (true if an MFA token exists, false otherwise)
 */
export const isEnabled = (id: string) => {
  const mfaToken = strapi.query('plugin::strapi-identity.mfa-token');

  try {
    return mfaToken
      .count({ where: { admin_user: { id }, enabled: true } })
      .then((count) => count > 0);
  } catch {
    strapi.log.error('Error checking if 2FA is enabled for user');
    return false;
  }
};

/**
 * Resets 2FA for a user by revoking all active admin sessions FIRST, then deleting all MFA
 * tokens, temporary secrets, pending email OTPs, and pending MFA challenges inside the same
 * database transaction. Fails closed if session revocation is unavailable or fails so MFA
 * enforcement stays active until all sessions are confirmed revoked.
 * @param id the user's ID for which to reset 2FA
 */
export const reset = async (id: string) => {
  const mfaToken = strapi.documents('plugin::strapi-identity.mfa-token');
  const mfaTemp = strapi.documents('plugin::strapi-identity.mfa-temp');
  const emailOtp = strapi.documents('plugin::strapi-identity.email-otp');
  const uid = String(id);

  try {
    const adminSessions = strapi.sessionManager?.('admin') as
      | { invalidateRefreshToken?: (userId: string) => Promise<void> }
      | undefined;

    if (typeof adminSessions?.invalidateRefreshToken !== 'function') {
      throw new Error('Admin session invalidation is unavailable');
    }

    await strapi.db.transaction(async () => {
      // Revoke all active admin sessions before deleting any MFA records so active sessions
      // can never outlive MFA enforcement if revocation fails.
      await adminSessions.invalidateRefreshToken!(uid);

      await revokeUserMfaChallenges(uid);

      const existingOtps = await emailOtp.findMany({ filters: { admin_user: { id: uid } } });
      for (const otp of existingOtps) {
        await emailOtp.delete({ documentId: otp.documentId });
      }

      const existingTemps = await mfaTemp.findMany({ filters: { admin_user: { id: uid } } });
      for (const temp of existingTemps) {
        await mfaTemp.delete({ documentId: temp.documentId });
      }

      const existingTokens = await mfaToken.findMany({ filters: { admin_user: { id: uid } } });
      for (const token of existingTokens) {
        await mfaToken.delete({ documentId: token.documentId });
      }
    });
  } catch {
    strapi.log.error('Error resetting 2FA for user');
    throw new Error('Failed to reset 2FA for user');
  }
};
