// Prints the current authenticator code for the playground's seeded MFA users.
import fs from 'node:fs';
import path from 'node:path';
import { Secret, TOTP } from 'otpauth';

import { playground } from './lib/playground.mjs';

const { users } = JSON.parse(fs.readFileSync(path.join(playground, 'src/seed.json'), 'utf8'));

for (const { email, totpSecret } of users) {
  if (!totpSecret) continue;
  const totp = new TOTP({ secret: Secret.fromBase32(totpSecret) });
  const seconds = Math.ceil(totp.remaining() / 1000);
  console.log(`${totp.generate()}  ${email} (new code in ${seconds}s)`);
}
