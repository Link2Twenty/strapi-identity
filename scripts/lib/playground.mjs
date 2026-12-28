// Shared by the dev, test and playground scripts: keeps the build fresh and the playground linked.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
export const playground = path.join(root, 'playground');
export const dist = path.join(root, 'dist');
export const strapiBin = path.join(playground, 'node_modules/@strapi/strapi/bin/strapi.js');
export const yalcBin = path.join(root, 'node_modules/yalc/src/yalc.js');

// yalc's default store is shared by the whole machine, so a second clone of this repository would
// push its build into this one's playground. Each clone keeps its own store instead.
const yalcStore = path.join(root, '.yalc-store');
export const yalcArgs = (...args) => [yalcBin, ...args, '--store-folder', yalcStore];

const linkedPlugin = path.join(playground, 'node_modules/strapi-identity');
const yalcPlugin = path.join(playground, '.yalc/strapi-identity');

const run = (command, args, options) => {
  const { status } = spawnSync(command, args, { cwd: root, stdio: 'inherit', ...options });
  if (status !== 0) process.exit(status ?? 1);
};

const runNpm = (args, options) =>
  run('npm', args, { shell: process.platform === 'win32', ...options });

const readJson = (file) => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return undefined;
  }
};

// Folders count too: deleting a file only changes the time on the folder that held it.
const newestChange = (target) => {
  const stats = fs.statSync(target);
  if (!stats.isDirectory()) return stats.mtimeMs;
  const children = fs.readdirSync(target).map((name) => newestChange(path.join(target, name)));
  return Math.max(stats.mtimeMs, ...children);
};

const isBundleStale = (name) => {
  const outputs = ['index.js', 'index.mjs'].map((file) => path.join(dist, name, file));
  if (!outputs.every((file) => fs.existsSync(file))) return true;

  const built = Math.min(...outputs.map((file) => fs.statSync(file).mtimeMs));
  const changed = Math.max(
    newestChange(path.join(root, name)),
    newestChange(path.join(root, 'package.json'))
  );
  return changed > built;
};

export const ensureBuilt = () => {
  if (!['server', 'admin'].some(isBundleStale)) return;
  console.log('The source changed since the last build, rebuilding the plugin...');
  runNpm(['run', 'build']);
};

const readDependencies = (dir) => {
  const pkg = readJson(path.join(dir, 'package.json'));
  return pkg && JSON.stringify([pkg.dependencies, pkg.peerDependencies]);
};

const isLinked = () => {
  if (!fs.existsSync(strapiBin) || !fs.existsSync(yalcPlugin)) return false;

  // It must be a symlink: Vite never notices changes to a real folder inside node_modules.
  if (!fs.lstatSync(linkedPlugin, { throwIfNoEntry: false })?.isSymbolicLink()) return false;

  // A copied or moved clone can still point at the original's playground.
  if (!fs.existsSync(linkedPlugin)) return false;
  if (fs.realpathSync(linkedPlugin) !== fs.realpathSync(yalcPlugin)) return false;

  // yalc only pushes to the folders listed here.
  const installations = readJson(path.join(yalcStore, 'installations.json'));
  if (!installations?.['strapi-identity']?.includes(playground)) return false;

  return readDependencies(linkedPlugin) === readDependencies(root);
};

export const linkPlayground = () => {
  ensureBuilt();
  // Without --no-scripts, yalc runs prepublishOnly, which is only meant for npm releases.
  run(process.execPath, yalcArgs('publish', '--no-scripts'));
  run(process.execPath, yalcArgs('add', 'strapi-identity'), { cwd: playground });
  run(process.execPath, yalcArgs('link', 'strapi-identity'), { cwd: playground });
  runNpm(['install', '--prefer-offline', '--no-audit', '--no-fund'], { cwd: playground });
};

export const ensureLinked = () => {
  if (isLinked()) return;
  console.log('Linking the plugin into the playground...');
  linkPlayground();
};

export const pushToPlayground = () => run(process.execPath, yalcArgs('push', '--changed'));
