import { useEffect, useState } from 'react';

// Compoenents
import { Box, Button, Field, Flex, Grid, Toggle, Typography } from '@strapi/design-system';
import RecoveryCodesModal from '../components/RecoveryCodesModal';
import TotpSetupModal from '../components/TotpSetupModal';
import RemoveModal from '../components/RemoveModal';
import EmailOTPModal from '../components/EmailOTPModal/EmailOTPModal';

// Helpers
import { getToken } from '../utils/tokenHelpers';
import { getTranslation } from '../utils/getTranslation';

// Hooks
import { useIntl } from 'react-intl';

const adminPath = process.env.ADMIN_PATH || '/admin';

// Below this, the user should get new codes before they run out
const LOW_RECOVERY_CODES = 3;
const RECOVERY_CODE_COUNT = 8;

const ProfileToggle = () => {
  const { formatDate, formatMessage } = useIntl();

  const [enabled, setEnabled] = useState<'full' | null>(null);
  const [mfaType, setMfaType] = useState<'totp' | 'email' | null>(null);
  const [mfaEnabled, setMfaEnabled] = useState<boolean>(false);
  const [emailConfigured, setEmailConfigured] = useState<boolean>(false);
  const [userEmail, setUserEmail] = useState<string>('');
  const [hasPassword, setHasPassword] = useState<boolean>(true);
  const [recoveryCodesLeft, setRecoveryCodesLeft] = useState<number | null>(null);

  // Set if the user's role needs them to set up MFA, or to replace email passcodes
  const [setupRequired, setSetupRequired] = useState<boolean>(false);
  const [graceUntil, setGraceUntil] = useState<string | null>(null);

  const [disableDialogOpen, setDisableDialogOpen] = useState(false);
  const [emailSetupOpen, setEmailSetupOpen] = useState(false);
  const [emailDisableOpen, setEmailDisableOpen] = useState(false);
  const [totpSetupOpen, setTotpSetupOpen] = useState(false);
  const [recoveryCodesOpen, setRecoveryCodesOpen] = useState(false);

  /**
   * Handle toggle of the TOTP MFA switch
   */
  const handleToggle = ({ target }: { target: HTMLInputElement }) => {
    if (target?.checked) setTotpSetupOpen(true);
    else if (enabled === 'full') setDisableDialogOpen(true);
  };

  const handleTotpSetupClose = (completed: boolean) => {
    setTotpSetupOpen(false);
    if (!completed) return;

    setEnabled('full');
    setMfaType('totp');
    setRecoveryCodesLeft(RECOVERY_CODE_COUNT);
    setSetupRequired(false);
  };

  /**
   * Handle toggle of the email OTP switch
   */
  const handleEmailToggle = ({ target }: { target: HTMLInputElement }) => {
    const enable = target?.checked || false;

    if (!enable && enabled === 'full' && mfaType === 'email') {
      setEmailDisableOpen(true);
      return;
    }

    if (enable && enabled === 'full') {
      // Another MFA method is already active — do nothing (UI prevents this visually)
      return;
    }

    if (enable) {
      setEmailSetupOpen(true);
    }
  };

  const handleDisable = async (e: React.FormEvent) => {
    e.preventDefault();

    const form = e.target as HTMLFormElement;
    const formData = new FormData(form);
    const code = formData.get('otp');

    const token = getToken();

    try {
      const response = await fetch('/strapi-identity/disable', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify({ code }),
      });

      const body = await response.json();

      if (!response.ok) {
        throw new Error(`${response.status} - ${body.error || 'Failed to disable MFA'}`);
      }

      setDisableDialogOpen(false);
      setEnabled(null);
      setMfaType(null);
    } catch (error) {
      console.error(error);
    }
  };

  // get starting status of MFA for the user
  useEffect(() => {
    const ac = new AbortController();

    (async () => {
      const token = getToken();

      try {
        const [statusRes, optionsRes, meRes] = await Promise.all([
          fetch('/strapi-identity/status', {
            method: 'GET',
            headers: { 'Content-Type': 'application/json', authorization: `Bearer ${token}` },
            signal: ac.signal,
          }),
          fetch('/strapi-identity/options', {
            method: 'GET',
            headers: { 'Content-Type': 'application/json', authorization: `Bearer ${token}` },
            signal: ac.signal,
          }),
          fetch(`${adminPath}/users/me`, {
            method: 'GET',
            headers: { 'Content-Type': 'application/json', authorization: `Bearer ${token}` },
            signal: ac.signal,
          }),
        ]);

        const statusBody = await statusRes.json();
        const optionsBody = await optionsRes.json();

        if (!statusRes.ok) {
          throw new Error(
            `${statusRes.status} - ${statusBody.error || 'Failed to get MFA status'}`
          );
        }

        if (!optionsRes.ok) {
          throw new Error(
            `${optionsRes.status} - ${optionsBody.error || 'Failed to get MFA options'}`
          );
        }

        setMfaEnabled(!!optionsBody.data?.enabled);
        setEmailConfigured(!!optionsBody.data?.email_enabled);
        setEnabled(statusBody.data?.status || null);
        setMfaType(statusBody.data?.type || null);
        setRecoveryCodesLeft(statusBody.data?.recovery_codes_left ?? null);
        setHasPassword(optionsBody.data?.has_password !== false);
        setSetupRequired(!!optionsBody.data?.setup_required);
        setGraceUntil(optionsBody.data?.grace_until || null);

        if (meRes.ok) {
          const meBody = await meRes.json();
          setUserEmail(meBody.data?.email || '');
        }
      } catch (error) {
        if ((error as Error).name === 'AbortError') return;

        console.error('Failed to fetch MFA status:', error);
      }
    })();

    return () => ac.abort();
  }, []);

  if (!mfaEnabled) return null;

  const totpChecked = totpSetupOpen || (enabled !== null && mfaType === 'totp');
  const emailChecked = enabled !== null && mfaType === 'email';
  // An authenticator app can take over from email passcodes if the user's role doesn't allow those
  const totpDisabled = emailChecked && !setupRequired;
  const emailDisabled = enabled !== null && mfaType === 'totp';

  return (
    <>
      <Box
        background="neutral0"
        hasRadius
        shadow="filterShadow"
        paddingTop={6}
        paddingBottom={6}
        paddingLeft={7}
        paddingRight={7}
      >
        <Flex direction="column" alignItems="stretch" gap={4}>
          <Flex direction="column" alignItems="stretch" gap={1}>
            <Typography variant="delta" tag="h2">
              {formatMessage({
                id: getTranslation('profile.title'),
                defaultMessage: 'Two-Factor Authentication',
              })}
            </Typography>
            <Typography>
              {formatMessage({
                id: getTranslation('profile.subtitle'),
                defaultMessage: 'Add an additional layer of security to your account.',
              })}
            </Typography>
            {setupRequired && graceUntil && (
              <Typography textColor="warning700" fontWeight="semiBold">
                {formatMessage(
                  {
                    id: getTranslation('enforced.deadline'),
                    defaultMessage: 'You need to do this by {date}.',
                  },
                  { date: formatDate(graceUntil, { dateStyle: 'long' }) }
                )}
              </Typography>
            )}
          </Flex>
          <Grid.Root tag="div" gap={5}>
            <Grid.Item col={6} s={12} xs={12} alignItems="stretch">
              <Field.Root
                width="100%"
                name="two-factor-authentication"
                id="two-factor-authentication"
                hint={
                  totpDisabled
                    ? formatMessage({
                        id: getTranslation('profile.totp_disabled_hint'),
                        defaultMessage: 'Disable Email OTP first to enable the authenticator app.',
                      })
                    : undefined
                }
              >
                <Field.Label>
                  {formatMessage({
                    id: getTranslation('profile.toggle_label'),
                    defaultMessage: 'Enable Two-Factor Authentication',
                  })}
                </Field.Label>
                <Toggle
                  offLabel={formatMessage({
                    id: 'app.components.ToggleCheckbox.off-label',
                    defaultMessage: 'False',
                  })}
                  onLabel={formatMessage({
                    id: 'app.components.ToggleCheckbox.on-label',
                    defaultMessage: 'True',
                  })}
                  checked={totpChecked}
                  onChange={handleToggle}
                  disabled={totpDisabled}
                />
                <Field.Hint />
              </Field.Root>
            </Grid.Item>

            {(emailConfigured || emailChecked) && (
              <Grid.Item col={6} s={12} xs={12} alignItems="stretch">
                <Field.Root
                  width="100%"
                  name="email-otp"
                  id="email-otp"
                  hint={
                    emailDisabled
                      ? formatMessage({
                          id: getTranslation('profile.email_otp_disabled_hint'),
                          defaultMessage:
                            'Disable the authenticator app first to enable Email OTP.',
                        })
                      : undefined
                  }
                >
                  <Field.Label>
                    {formatMessage({
                      id: getTranslation('profile.email_otp_label'),
                      defaultMessage: 'Enable Email OTP',
                    })}
                  </Field.Label>
                  <Toggle
                    offLabel={formatMessage({
                      id: 'app.components.ToggleCheckbox.off-label',
                      defaultMessage: 'False',
                    })}
                    onLabel={formatMessage({
                      id: 'app.components.ToggleCheckbox.on-label',
                      defaultMessage: 'True',
                    })}
                    checked={emailChecked}
                    onChange={handleEmailToggle}
                    disabled={emailDisabled}
                  />
                  <Field.Hint />
                </Field.Root>
              </Grid.Item>
            )}
          </Grid.Root>
          {enabled === 'full' && recoveryCodesLeft !== null && (
            <Flex justifyContent="space-between" alignItems="center" gap={4} wrap="wrap">
              <Flex direction="column" alignItems="flex-start" gap={1}>
                <Typography variant="pi" fontWeight="bold">
                  {formatMessage({
                    id: getTranslation('recovery.title'),
                    defaultMessage: 'Recovery codes',
                  })}
                </Typography>
                <Typography
                  variant="pi"
                  textColor={recoveryCodesLeft < LOW_RECOVERY_CODES ? 'danger600' : 'neutral600'}
                >
                  {formatMessage(
                    {
                      id: getTranslation('recovery.left'),
                      defaultMessage: '{count} of {total} left',
                    },
                    { count: recoveryCodesLeft, total: RECOVERY_CODE_COUNT }
                  )}
                </Typography>
              </Flex>
              <Button type="button" variant="secondary" onClick={() => setRecoveryCodesOpen(true)}>
                {formatMessage({
                  id: getTranslation('recovery.generate'),
                  defaultMessage: 'Generate new codes',
                })}
              </Button>
            </Flex>
          )}
        </Flex>
      </Box>

      {totpSetupOpen && <TotpSetupModal hasPassword={hasPassword} onClose={handleTotpSetupClose} />}

      {recoveryCodesOpen && (
        <RecoveryCodesModal
          onClose={(newCodeCount) => {
            setRecoveryCodesOpen(false);
            if (newCodeCount) setRecoveryCodesLeft(newCodeCount);
          }}
        />
      )}

      <RemoveModal
        open={disableDialogOpen}
        onOpenChange={setDisableDialogOpen}
        onSubmit={handleDisable}
      />

      <EmailOTPModal
        mode="setup"
        open={emailSetupOpen}
        email={userEmail}
        hasPassword={hasPassword}
        onOpenChange={(open) => {
          if (!open) setEmailSetupOpen(false);
        }}
        onSuccess={() => {
          setEnabled('full');
          setMfaType('email');
          setRecoveryCodesLeft(null);
          setSetupRequired(false);
          setEmailSetupOpen(false);
        }}
      />

      <EmailOTPModal
        mode="disable"
        open={emailDisableOpen}
        email={userEmail}
        onOpenChange={(open) => {
          if (!open) setEmailDisableOpen(false);
        }}
        onSuccess={() => {
          setEnabled(null);
          setMfaType(null);
          setEmailDisableOpen(false);
        }}
      />
    </>
  );
};

export default ProfileToggle;
