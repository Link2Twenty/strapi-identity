import hasMFA from './has-mfa';
import isInteractiveAdmin from './is-interactive-admin';

import type { Plugin } from '@strapi/types';

const policies: Plugin.LoadedPlugin['policies'] = {
  'has-mfa': hasMFA,
  'is-interactive-admin': isInteractiveAdmin,
};

export default policies;
