import mdx from '@astrojs/mdx';
import { defineConfig } from 'astro/config';

export default defineConfig({
  site: 'https://link2twenty.github.io',
  base: '/strapi-identity',
  trailingSlash: 'always',
  // The default also removes the space between a word and a link on the next line
  compressHTML: true,
  integrations: [mdx()],
  redirects: { '/docs': '/strapi-identity/docs/getting-started/' },
  markdown: {
    shikiConfig: {
      themes: { light: 'github-light-high-contrast', dark: 'github-dark-high-contrast' },
    },
  },
  devToolbar: { enabled: false },
});
