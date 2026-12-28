// Deletes the playground's database, so the next start creates and seeds a new one.
import fs from 'node:fs';
import path from 'node:path';

import { playground } from './lib/playground.mjs';

const database = path.join(playground, '.tmp/data.db');

if (!fs.existsSync(database)) {
  console.log('The playground has no database yet, so there is nothing to reset.');
} else {
  for (const suffix of ['', '-journal', '-shm', '-wal']) {
    fs.rmSync(`${database}${suffix}`, { force: true });
  }
  console.log('Deleted the playground database. Run "npm run dev" to create a new one.');
}
