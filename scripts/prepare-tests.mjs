// Tests run against the built plugin, so rebuild it first if the source has changed. With
// --playground, the playground gets the same build.
import { ensureBuilt, ensureLinked, pushToPlayground } from './lib/playground.mjs';

ensureBuilt();

if (process.argv.includes('--playground')) {
  ensureLinked();
  pushToPlayground();
}
