import rateLimit from './rate-limit';

import type { Plugin } from '@strapi/types';

const middlewares: Plugin.LoadedPlugin['middlewares'] = {
  'rate-limit': rateLimit,
};

export default middlewares;
