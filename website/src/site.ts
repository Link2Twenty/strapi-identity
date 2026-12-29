export const repository = 'https://github.com/Link2Twenty/strapi-identity';

/** Returns the URL of a page on this site, which is served from a subfolder */
export const url = (path = '') => `${import.meta.env.BASE_URL.replace(/\/$/, '')}/${path}`;

// The docs pages in the order they appear in the menu. A page has to be listed here to be published.
export const docsMenu = [
  {
    title: 'Using the plugin',
    pages: [
      'getting-started',
      'settings',
      'enforcement-rules',
      'encryption-key',
      'signing-in',
      'lost-access',
      'api-tokens',
      'upgrading',
    ],
  },
  {
    title: 'Developing the plugin',
    pages: [
      'development/local-setup',
      'development/how-it-works',
      'development/http-api',
      'development/making-changes',
    ],
  },
];
