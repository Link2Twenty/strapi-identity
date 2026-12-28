import { useEffect, useState } from 'react';
import { useDispatch, useSelector } from 'react-redux';
import styled from 'styled-components';

// Components
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from '../components/InputOTP';
import { Box, Button, Flex, Main } from '@strapi/design-system';
import { SingleSelect, SingleSelectOption, TextInput, Typography } from '@strapi/design-system';
import { RESPONSIVE_DEFAULT_SPACING, useAuth } from '@strapi/strapi/admin';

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

const adminPath = process.env.ADMIN_PATH || '/admin';

/**
 * Inject the verify page route into the Strapi router
 * @param router StrapiApp router instance
 */
export const InjectVerify = async (app: StrapiApp) => {
  const _router = app.router as unknown as InjectPublicRouter;

  // Wait for the router to be initialized
  while (!_router.router) await new Promise((resolve) => setTimeout(resolve, 10));

  _router.router.routes?.[0].children?.unshift({
    path: 'strapi-identity/verify',
    element: <VerifyPage fallbackIcon={app.configurations?.authLogo || ''} />,
  });
};

const Wrapper = styled(Box)`
  margin: 0 auto;
  width: 100%;
  max-width: 55.2rem;
`;

const LocaleToggle = () => {
  const { formatMessage, locale } = useIntl();
  const localeNames = useSelector(
    (state: { admin_app: { language: { localeNames: Record<string, string> } } }) =>
      state.admin_app.language.localeNames
  );
  const dispatch = useDispatch();

  return (
    <SingleSelect
      aria-label={formatMessage({
        id: 'global.localeToggle.label',
        defaultMessage: 'Select interface language',
      })}
      value={locale}
      onChange={(language) => dispatch({ type: 'admin/setLocale', payload: language })}
    >
      {Object.entries(localeNames).map(([language, name]) => (
        <SingleSelectOption key={language} value={language}>
          {name}
        </SingleSelectOption>
      ))}
    </SingleSelect>
  );
};

const Img = styled.img`
  height: 7.2rem;
`;

const Logo = ({ fallbackIcon }: { fallbackIcon: string }) => {
  const [icon, setIcon] = useState<string | null>(null);

  // Get the icon from the backend
  useEffect(() => {
    const ac = new AbortController();

    (async () => {
      try {
        const response = await fetch(`${adminPath}/init`, { signal: ac.signal });

        if (!response.ok) {
          throw new Error(`Failed to fetch icon: ${response.status} ${response.statusText}`);
        }

        const data = await response.json();
        setIcon(data.data.authLogo || fallbackIcon);
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          // Fetch was aborted, no need to do anything
          return;
        }

        setIcon(fallbackIcon);
      }
    })();
  }, [fallbackIcon]);

  return <Img src={icon || ''} aria-hidden alt="" />;
};

const VerifyPage = ({ fallbackIcon }: { fallbackIcon: string }) => {
  const auth = useAuth('MFA', (auth) => auth);
  const dispatch = useDispatch();
  const { formatMessage } = useIntl();

  const [error, setError] = useState<string | null>(null);
  // Changing the key of the code field gives the user a new, empty one
  const [failedAttempts, setFailedAttempts] = useState(0);
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [mfaType, setMfaType] = useState<'totp' | 'email' | null>(null);
  const [verified, setVerified] = useState(false);
  const [resendLoading, setResendLoading] = useState(false);
  const [resendSuccess, setResendSuccess] = useState(false);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();

    const formData = new FormData(event.currentTarget as HTMLFormElement);
    const code = formData.get('code');

    try {
      const response = await fetch('/strapi-identity/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          `${response.status} ${response.statusText}: ${data.error || 'Unknown error'}`
        );
      }

      const { token, rememberMe } = data.data;
      setVerified(true);
      dispatch({ type: 'admin/login', payload: { token, persist: rememberMe } });
    } catch {
      setError(
        formatMessage({
          id: getTranslation('verify_page.error'),
          defaultMessage: 'Invalid code. Please try again.',
        })
      );
      setFailedAttempts((count) => count + 1);
    }
  };

  useEffect(() => {
    if (verified && auth?.token) {
      window.location.replace(adminPath);
    }
  }, [verified, auth?.token]);

  // Redirect to admin if no MFA session is active; fetch mfaType from the server
  useEffect(() => {
    const ac = new AbortController();

    (async () => {
      try {
        const response = await fetch('/strapi-identity/verify/info', { signal: ac.signal });

        if (!response.ok) {
          // No valid MFA cookie — go back to login
          window.location.replace(adminPath);
          return;
        }

        // Clear any stale client token (e.g. from an earlier expired session before SSO/reset-password)
        if (auth?.token) {
          dispatch({ type: 'admin/logout' });
        }

        const data = await response.json();
        setMfaType(data.data?.mfaType || null);
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') return;
        window.location.replace(adminPath);
      }
    })();

    return () => ac.abort();
    // Only on mount: running again once the user is verified would clear their new token
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleResend = async () => {
    setResendLoading(true);
    setResendSuccess(false);
    setError(null);

    try {
      const response = await fetch('/strapi-identity/verify/resend', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });

      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.error || 'Failed to resend code');
      }

      setResendSuccess(true);
    } catch {
      setError(
        formatMessage({
          id: getTranslation('verify_page.resend_error'),
          defaultMessage: 'Failed to resend the code. Please try again.',
        })
      );
    } finally {
      setResendLoading(false);
    }
  };

  return (
    <div>
      <Flex tag="header" justifyContent="flex-end">
        <Box paddingTop={6} paddingRight={RESPONSIVE_DEFAULT_SPACING}>
          <LocaleToggle />
        </Box>
      </Flex>

      <Box
        paddingTop={2}
        paddingBottom={RESPONSIVE_DEFAULT_SPACING}
        marginLeft={RESPONSIVE_DEFAULT_SPACING}
        marginRight={RESPONSIVE_DEFAULT_SPACING}
      >
        <Main>
          <Wrapper
            shadow="tableShadow"
            hasRadius
            paddingTop={RESPONSIVE_DEFAULT_SPACING}
            paddingBottom={RESPONSIVE_DEFAULT_SPACING}
            paddingLeft={RESPONSIVE_DEFAULT_SPACING}
            paddingRight={RESPONSIVE_DEFAULT_SPACING}
            background="neutral0"
          >
            <Flex direction="column">
              <Logo fallbackIcon={fallbackIcon} />

              <Box paddingTop={6} paddingBottom={1}>
                <Typography variant="alpha" tag="h1" textAlign="center">
                  {formatMessage({
                    id: getTranslation('verify_page.title'),
                    defaultMessage: 'Verify Your Identity',
                  })}
                </Typography>
              </Box>

              <Box paddingBottom={7}>
                <Typography
                  variant="epsilon"
                  textColor="neutral600"
                  textAlign="center"
                  display="block"
                >
                  {mfaType === 'email'
                    ? formatMessage({
                        id: getTranslation('verify_page.subtitle_email'),
                        defaultMessage: 'Enter the code we sent to your email address.',
                      })
                    : formatMessage({
                        id: getTranslation('verify_page.subtitle'),
                        defaultMessage: 'Enter your verification code to continue.',
                      })}
                </Typography>
              </Box>
            </Flex>

            <Box>
              <form onSubmit={handleSubmit}>
                <Flex direction="column" alignItems="stretch" gap={6}>
                  {error ? (
                    <Typography role="alert" tabIndex={-1} textColor="danger600" textAlign="center">
                      {error}
                    </Typography>
                  ) : null}
                  {useRecoveryCode ? (
                    <TextInput key={failedAttempts} name="code" id="code" autoFocus />
                  ) : (
                    <InputOTP key={failedAttempts} maxLength={6} name="code" id="code" autoFocus>
                      <InputOTPGroup>
                        <InputOTPSlot index={0} />
                        <InputOTPSlot index={1} />
                        <InputOTPSlot index={2} />
                      </InputOTPGroup>
                      <InputOTPSeparator />
                      <InputOTPGroup>
                        <InputOTPSlot index={3} />
                        <InputOTPSlot index={4} />
                        <InputOTPSlot index={5} />
                      </InputOTPGroup>
                    </InputOTP>
                  )}
                  <Button
                    fullWidth
                    size="L"
                    variant="default"
                    style={{ height: '3.2rem' }}
                    type="submit"
                  >
                    {formatMessage({
                      id: getTranslation('verify_page.submit'),
                      defaultMessage: 'Submit Code',
                    })}
                  </Button>
                </Flex>
              </form>
            </Box>
          </Wrapper>

          <Flex justifyContent="center">
            <Box paddingTop={4}>
              {mfaType === 'email' ? (
                <Button
                  variant="ghost"
                  onClick={handleResend}
                  loading={resendLoading}
                  disabled={resendLoading}
                >
                  {resendSuccess
                    ? formatMessage({
                        id: getTranslation('verify_page.resend_success'),
                        defaultMessage: 'Code sent!',
                      })
                    : formatMessage({
                        id: getTranslation('email_otp.resend_code'),
                        defaultMessage: 'Resend code',
                      })}
                </Button>
              ) : (
                <Button variant="ghost" onClick={() => setUseRecoveryCode((prev) => !prev)}>
                  {useRecoveryCode
                    ? formatMessage({
                        id: getTranslation('general.use_verification_code'),
                        defaultMessage: 'Use verification code',
                      })
                    : formatMessage({
                        id: getTranslation('general.use_recovery_code'),
                        defaultMessage: 'Use recovery code',
                      })}
                </Button>
              )}
            </Box>
          </Flex>
        </Main>
      </Box>
    </div>
  );
};
