import { useEffect, useState } from 'react';

// Components
import { Box, Button, Flex, Typography } from '@strapi/design-system';
import { Layouts, Page, isFetchError, useAuth, useFetchClient } from '@strapi/strapi/admin';
import EmailOTPModal from '../components/EmailOTPModal/EmailOTPModal';
import TotpSetupModal from '../components/TotpSetupModal';

// Helpers
import { getTranslation } from '../utils/getTranslation';

// Hooks
import { useIntl } from 'react-intl';

// Types
import type { StrapiApp } from '@strapi/strapi/admin';
import type { RouteObject } from 'react-router-dom';

export interface InjectPublicRouter extends Omit<StrapiApp['router'], 'router'> {
  router: { routes: RouteObject[] };
}

type Options = {
  email_enabled?: boolean;
  has_password?: boolean;
};

const adminPath = process.env.ADMIN_PATH || '/admin';

/**
 * Inject the enforced MFA page route into the Strapi admin router
 */
export const InjectEnforced = async (app: StrapiApp) => {
  const _router = app.router as unknown as InjectPublicRouter;

  // Wait for the router to be initialized
  while (!_router.router) await new Promise((resolve) => setTimeout(resolve, 10));

  _router.router.routes?.[0].children?.push({
    path: 'strapi-identity/enforced',
    element: <EnforcedPage />,
  });
};

const EnforcedPage = () => {
  const { formatMessage } = useIntl();

  const [loading, setLoading] = useState(true);
  const [options, setOptions] = useState<Options>({});
  const [userEmail, setUserEmail] = useState('');

  const [totpModalOpen, setTotpModalOpen] = useState(false);
  const [emailModalOpen, setEmailModalOpen] = useState(false);

  const { get } = useFetchClient();
  const logout = useAuth('EnforcedPage', (auth) => auth.logout);

  // On mount: redirect to /admin if MFA is already fully set up
  useEffect(() => {
    const ac = new AbortController();

    (async () => {
      try {
        const [statusRes, optionsRes, meRes] = await Promise.all([
          get<{ data?: { status?: string } }>('/strapi-identity/status', { signal: ac.signal }),
          get<{ data?: Options }>('/strapi-identity/options', {
            signal: ac.signal,
          }),
          get<{ data?: { email?: string } }>(`${adminPath}/users/me`, { signal: ac.signal }),
        ]);

        if (statusRes.data.data?.status === 'full') {
          window.location.replace(adminPath);
          return;
        }

        setOptions(optionsRes.data.data ?? {});
        setUserEmail(meRes.data.data?.email || '');
        setLoading(false);
      } catch (error) {
        if ((error as Error).name === 'AbortError') return;

        if (isFetchError(error) && error.status === 401) {
          await logout();
          return;
        }

        console.error('Failed to check MFA status:', error);
        setLoading(false);
      }
    })();

    return () => ac.abort();
  }, [get, logout]);

  if (loading) return null;

  return (
    <>
      <Page.Title>
        {formatMessage({
          id: getTranslation('enforced.page_title'),
          defaultMessage: 'MFA Required',
        })}
      </Page.Title>
      <Page.Main>
        <Layouts.Header
          title={formatMessage({
            id: getTranslation('enforced.title'),
            defaultMessage: 'Multi-Factor Authentication Required',
          })}
          subtitle={formatMessage({
            id: getTranslation('enforced.subtitle'),
            defaultMessage:
              'Your administrator requires MFA to be configured before you can access the CMS.',
          })}
        />
        <Layouts.Content>
          <Box
            background="neutral0"
            hasRadius
            shadow="tableShadow"
            paddingTop={6}
            paddingBottom={6}
            paddingLeft={7}
            paddingRight={7}
          >
            <Flex direction="column" alignItems="stretch" gap={4}>
              <Flex direction="column" alignItems="stretch" gap={1}>
                <Typography variant="delta" tag="h2">
                  {formatMessage({
                    id: getTranslation('enforced.card_title'),
                    defaultMessage: 'Set Up Two-Factor Authentication',
                  })}
                </Typography>
                <Typography>
                  {formatMessage({
                    id: getTranslation('enforced.description'),
                    defaultMessage:
                      'To continue using the CMS, you must enable at least one Multi-Factor Authentication method. Choose an option below to get started.',
                  })}
                </Typography>
              </Flex>

              <Flex gap={3} wrap="wrap">
                <Button size="L" onClick={() => setTotpModalOpen(true)}>
                  {formatMessage({
                    id: getTranslation('enforced.setup_totp'),
                    defaultMessage: 'Set up Authenticator App',
                  })}
                </Button>

                {options.email_enabled && (
                  <Button size="L" variant="secondary" onClick={() => setEmailModalOpen(true)}>
                    {formatMessage({
                      id: getTranslation('enforced.setup_email'),
                      defaultMessage: 'Set up Email OTP',
                    })}
                  </Button>
                )}
              </Flex>
            </Flex>
          </Box>
        </Layouts.Content>
      </Page.Main>

      {totpModalOpen && (
        <TotpSetupModal
          hasPassword={options.has_password !== false}
          onClose={(completed) => {
            if (completed) window.location.replace(adminPath);
            else setTotpModalOpen(false);
          }}
        />
      )}

      <EmailOTPModal
        mode="setup"
        open={emailModalOpen}
        email={userEmail}
        hasPassword={options.has_password !== false}
        onOpenChange={(open) => {
          if (!open) setEmailModalOpen(false);
        }}
        onSuccess={() => {
          window.location.replace(adminPath);
        }}
      />
    </>
  );
};

export { EnforcedPage };
