import { isMfaChallengeActive } from '../utils/mfa-challenge';
import { MFA_COOKIE_NAME, verifyMfaCookie } from '../utils/mfa-cookie';

import type { Plugin } from '@strapi/types';

// Extracts the MFA challenge cookie from a raw Cookie header string.
const parseCookie = (cookieHeader: string, name: string): string | null => {
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex === -1) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    if (key === name) return trimmed.slice(eqIndex + 1);
  }
  return null;
};

// Ensures the caller holds a valid, unexpired, type==='mfa' challenge cookie backed by
// an active unconsumed server-side mfa-challenge record.
const policy: Plugin.LoadedPlugin['policies'][string] = async (policyContext, _, { strapi }) => {
  const secret = strapi.config.get<string>('admin.auth.secret');
  const cookieHeader = String(policyContext.request?.header?.cookie || '');
  const mfaCookie =
    (policyContext as { cookies?: { get?: (name: string) => string | undefined } }).cookies?.get?.(
      MFA_COOKIE_NAME
    ) ?? parseCookie(cookieHeader, MFA_COOKIE_NAME);

  const payload = verifyMfaCookie(mfaCookie, secret);
  if (!payload) return false;

  return isMfaChallengeActive(payload.jti, payload.userId);
};

export default policy;
