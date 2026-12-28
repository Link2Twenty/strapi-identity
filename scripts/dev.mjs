// Runs the plugin's watch build and the playground together. `strapi develop` ignores `.yalc`,
// so this script pushes each rebuild to the playground and restarts Strapi when server code changes.
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const playground = path.join(root, 'playground');
const linked = path.join(playground, 'node_modules/strapi-identity');
const dist = path.join(root, 'dist');

const pluginBin = path.join(root, 'node_modules/@strapi/sdk-plugin/bin/strapi-plugin.js');
const yalcBin = path.join(root, 'node_modules/yalc/src/yalc.js');
const strapiBin = path.join(playground, 'node_modules/@strapi/strapi/bin/strapi.js');

// Both bundles are written in several steps, so wait for the output to settle before pushing it.
const SETTLE_MS = 500;
const FORCE_KILL_MS = 10_000;

const log = (message) => console.log(`\n[dev] ${message}\n`);

const readDependencies = (dir) => {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    return JSON.stringify([pkg.dependencies, pkg.peerDependencies]);
  } catch {
    return undefined;
  }
};

const hashServerBundle = () => {
  try {
    const bundle = fs.readFileSync(path.join(dist, 'server/index.js'));
    return crypto.createHash('sha256').update(bundle).digest('hex');
  } catch {
    return undefined;
  }
};

const setup = () => {
  const envFile = path.join(playground, '.env');
  if (!fs.existsSync(envFile)) {
    fs.copyFileSync(path.join(playground, '.env.example'), envFile);
    log('Created playground/.env from .env.example');
  }

  // It must be a symlink: Vite never notices changes to a real folder inside node_modules.
  const isLinked =
    fs.existsSync(strapiBin) &&
    fs.lstatSync(linked, { throwIfNoEntry: false })?.isSymbolicLink() &&
    readDependencies(linked) === readDependencies(root);
  if (isLinked) return;

  log('Building the plugin and linking it into the playground...');
  const { status } = spawnSync('npm', ['run', 'playground:link'], {
    cwd: root,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  if (status !== 0) process.exit(status ?? 1);
};

let strapi;
let runningBundle;
let stopping = false;

const startStrapi = () => {
  runningBundle = hashServerBundle();
  const child = spawn(process.execPath, [strapiBin, 'develop'], {
    cwd: playground,
    stdio: 'inherit',
  });
  strapi = child;
  child.once('exit', () => {
    if (strapi !== child) return;
    strapi = undefined;
    if (!stopping) log('Strapi exited. It will start again after the next server change.');
  });
};

const stop = (child) =>
  new Promise((resolve) => {
    if (!child || child.exitCode !== null || child.signalCode !== null) return resolve();
    const timer = setTimeout(() => child.kill('SIGKILL'), FORCE_KILL_MS);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill('SIGTERM');
  });

const pushToPlayground = () =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [yalcBin, 'push', '--changed'], {
      cwd: root,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    child.once('exit', (code) => resolve(code === 0));
  });

const sync = async () => {
  if (!(await pushToPlayground())) {
    log('Could not push the plugin to the playground.');
    return;
  }
  const bundle = hashServerBundle();
  if (stopping || !bundle || bundle === runningBundle) return;

  log(runningBundle ? 'Server code changed, restarting Strapi...' : 'Starting Strapi...');
  const previous = strapi;
  strapi = undefined;
  await stop(previous);
  if (!stopping) startStrapi();
};

let settleTimer;
let syncing = false;
let syncAgain = false;

const runSync = async () => {
  if (syncing) {
    syncAgain = true;
    return;
  }
  syncing = true;
  do {
    syncAgain = false;
    await sync();
  } while (syncAgain && !stopping);
  syncing = false;
};

setup();

// The watch build starts by rebuilding both bundles. Wait for both, so Strapi starts only once.
const pendingBundles = new Set(['server', 'admin']);

// Watch each folder on its own: a recursive watcher crashes when a rebuild deletes subfolders.
const watchers = [...pendingBundles].map((name) => {
  const dir = path.join(dist, name);
  fs.mkdirSync(dir, { recursive: true });
  return fs.watch(dir, (_event, filename) => {
    if (!filename || !/\.m?js$/.test(filename)) return;
    if (filename === 'index.js') pendingBundles.delete(name);
    if (pendingBundles.size > 0) return;
    clearTimeout(settleTimer);
    settleTimer = setTimeout(runSync, SETTLE_MS);
  });
});

const build = spawn(process.execPath, [pluginBin, 'watch'], { cwd: root, stdio: 'inherit' });

const shutdown = async (code) => {
  if (stopping) return;
  stopping = true;
  watchers.forEach((watcher) => watcher.close());
  clearTimeout(settleTimer);
  await Promise.all([stop(strapi), stop(build)]);
  process.exit(code);
};

build.once('exit', (code, signal) => {
  if (stopping) return;
  log(`The plugin build stopped unexpectedly (${signal ?? `exit code ${code}`}).`);
  shutdown(code || 1);
});
process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
