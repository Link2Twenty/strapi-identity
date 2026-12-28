// Prints every email to the terminal, so reading a passcode needs no extra setup. Emails are still
// sent to the SMTP server from config/plugins.ts, if one is running.
export const printEmails = (strapi) => {
  const { provider } = strapi.plugin('email');
  const send = provider.send.bind(provider);

  provider.send = async (options) => {
    strapi.log.info(`[playground] Email to ${options.to}: ${options.subject}\n${options.text}`);

    try {
      await send(options);
    } catch (error) {
      // No SMTP server is running
      if (error.command !== 'CONN') throw error;
    }
  };
};
