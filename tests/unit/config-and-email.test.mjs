import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import plugin from '../../dist/server/index.mjs';
import { createMockStrapi } from '../helpers/mock-strapi.mjs';

describe('Plugin config and email', () => {
  it('removes all MFA data when MFA is turned off', async () => {
    const cleanup = createMockStrapi({
      mfaConfig: { enabled: true, enforce: true, email_enabled: true, documentId: 'cfg-1' },
      enrolledUsers: new Map([['1', { id: 1, documentId: 'doc-1', userId: '1', enabled: true }]]),
      tempSecrets: new Map([['1', { id: 2, documentId: 'temp-1' }]]),
      emailOtps: new Map([
        ['otp-1', { id: 3, documentId: 'otp-1', userId: '1', purpose: 'login' }],
      ]),
      challenges: new Map([['jti-1', { id: 4, documentId: 'chal-1', jti: 'jti-1', userId: '1' }]]),
    });
    const origCfgDocs = cleanup.strapi.documents;
    cleanup.strapi.documents = (uid) => {
      if (uid === 'plugin::strapi-identity.strapi-identity-config') {
        return {
          ...origCfgDocs(uid),
          update: async ({ data }) => ({ ...cleanup.strapi.documents, ...data }),
        };
      }
      return origCfgDocs(uid);
    };
    globalThis.strapi = cleanup.strapi;
    await plugin.services.config.updateConfig({ enabled: false });
    assert.equal(cleanup.enrolledUsers.size, 0);
    assert.equal(cleanup.tempSecrets.size, 0);
    assert.equal(cleanup.emailOtps.size, 0);
    assert.equal(cleanup.challenges.size, 0);
  });

  it('rejects control characters and malformed addresses', () => {
    assert.throws(
      () => plugin.services.config.sanitizeConfig({ from_name: 'Admin\r\nBcc: evil@example.com' }),
      /must not contain control or newline characters/
    );
    assert.throws(
      () => plugin.services.config.sanitizeConfig({ from_email: 'a@b.com, c@d.com' }),
      /must be a valid email address/
    );
  });

  it('quotes the sender name and ignores inherited template keys', () => {
    assert.equal(
      plugin.services.email.formatSenderAddress(
        'Admin <spoof@evil.test>, "Team"',
        'noreply@example.com'
      ),
      '"Admin <spoof@evil.test>, \\"Team\\"" <noreply@example.com>'
    );
    assert.equal(
      plugin.services.email.replaceTemplateVariables(
        'Code: <%= OTP %> <%= toString %> <%= constructor %>',
        {
          OTP: '654321',
        }
      ),
      'Code: 654321  '
    );
  });
});
