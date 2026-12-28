// Starts the built playground with a new, seeded database for the browser tests.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from 'node:util';

import { playground, strapiBin } from '../../scripts/lib/playground.mjs';

const database = '.tmp/e2e.db';
for (const extension of ['', '-journal', '-shm', '-wal']) {
  fs.rmSync(path.join(playground, `${database}${extension}`), { force: true });
}
fs.mkdirSync(path.join(playground, '.tmp'), { recursive: true });

const strapi = spawn(process.execPath, [strapiBin, 'start'], {
  cwd: playground,
  stdio: 'inherit',
  env: {
    ...process.env,
    ...parseEnv(fs.readFileSync(path.join(playground, '.env.example'), 'utf8')),
    // The playground only seeds its users in development
    NODE_ENV: 'development',
    PORT: '14338',
    DATABASE_FILENAME: database,
    STRAPI_TELEMETRY_DISABLED: 'true',
  },
});

for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => strapi.kill(signal));
strapi.once('exit', (code) => process.exit(code ?? 0));
