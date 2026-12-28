export default ({ env }) => ({
  email: {
    config: {
      provider: 'nodemailer',
      // Tests must never send real email. In development, messages go to a local catcher
      // such as Mailpit.
      providerOptions:
        env('NODE_ENV') === 'test'
          ? { jsonTransport: true }
          : { host: env('SMTP_HOST', '127.0.0.1'), port: env.int('SMTP_PORT', 1025) },
      settings: {
        defaultFrom: 'playground@example.com',
        defaultReplyTo: 'playground@example.com',
      },
    },
  },
  'strapi-identity': {
    enabled: true,
  },
});
