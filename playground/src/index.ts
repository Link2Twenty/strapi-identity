import { printEmails } from './print-emails';
import { seed } from './seed';

export default {
  register() {},

  async bootstrap({ strapi }) {
    if (process.env.NODE_ENV !== 'development') return;

    printEmails(strapi);
    await seed(strapi);
  },
};
