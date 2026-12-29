import { useState } from 'react';
import styled, { useTheme } from 'styled-components';

// Components
import { Button, Flex, Modal, Typography } from '@strapi/design-system';
import { QRCodeCanvas } from 'qrcode.react';
import CodeField from '../CodeField';
import ErrorText from '../ErrorText';
import PasswordField from '../PasswordField';
import RecoveryCodeList from '../RecoveryCodeList';

// Helpers
import { post } from '../../utils/api';
import { getTranslation } from '../../utils/getTranslation';

// Hooks
import { useIntl } from 'react-intl';
import { useErrorMessage } from '../../utils/useErrorMessage';

// Types
export interface TotpSetupModalProps {
  /** Whether to ask for a password. Users who only sign in with SSO don't have one. */
  hasPassword: boolean;
  /** Called when the dialog closes, with whether the authenticator app was set up */
  onClose: (completed: boolean) => void;
}

/**
 * Sets up an authenticator app: confirm the password, scan the QR code, then save the recovery codes.
 * Render it only while it is open, so that it starts from the first step every time.
 */
export default function TotpSetupModal({ hasPassword, onClose }: TotpSetupModalProps) {
  const { formatMessage } = useIntl();
  const getErrorMessage = useErrorMessage();
  const theme = useTheme();

  const [setup, setSetup] = useState<{ uri: string; secret: string } | null>(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Changing the key of the code field gives the user a new, empty one
  const [failedAttempts, setFailedAttempts] = useState(0);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);

    setLoading(true);
    setError(null);

    try {
      if (setup) {
        const data = await post<{ recoveryCodes: string[] }>('/setup', {
          code: formData.get('otp'),
        });
        setRecoveryCodes(data.recoveryCodes);
      } else {
        setSetup(await post('/enable', { enable: true, password: formData.get('password') }));
      }
    } catch (error) {
      setError(getErrorMessage(error));
      setFailedAttempts((count) => count + 1);
    } finally {
      setLoading(false);
    }
  };

  const handleClose = () => {
    // Delete the unused secret from the server
    if (setup && !recoveryCodes) void post('/enable', { enable: false }).catch(() => {});

    onClose(Boolean(recoveryCodes));
  };

  return (
    <Modal.Root open onOpenChange={handleClose}>
      <Modal.Content>
        <form onSubmit={handleSubmit}>
          <Modal.Header>
            <Modal.Title>
              {formatMessage({
                id: getTranslation('profile.setup'),
                defaultMessage: 'Set up Two-Factor Authentication',
              })}
            </Modal.Title>
          </Modal.Header>
          <Modal.Body>
            {recoveryCodes ? (
              <RecoveryCodeList codes={recoveryCodes} />
            ) : setup ? (
              <Flex direction="column">
                <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
                  <Typography textAlign="center">
                    {formatMessage({
                      id: getTranslation('profile.scan_qr'),
                      defaultMessage:
                        'You will need an authenticator app to scan the QR code below.',
                    })}
                  </Typography>
                  <QRCodeCanvas
                    value={setup.uri}
                    size={256}
                    fgColor={theme.colors.neutral1000}
                    bgColor={theme.colors.neutral0}
                  />
                  <Typography variant="pi">{setup.secret}</Typography>
                </Flex>
                <Rule />
                <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
                  <Typography textAlign="center">
                    {formatMessage({
                      id: getTranslation('profile.enter_otp'),
                      defaultMessage:
                        'Enter the 6-digit code from your authenticator app to confirm.',
                    })}
                  </Typography>
                  <CodeField key={failedAttempts} />
                  <ErrorText>{error}</ErrorText>
                </Flex>
              </Flex>
            ) : (
              <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
                <Typography textAlign="center">
                  {hasPassword
                    ? formatMessage({
                        id: getTranslation('password.description'),
                        defaultMessage: 'Enter your current password to continue.',
                      })
                    : formatMessage({
                        id: getTranslation('profile.subtitle'),
                        defaultMessage: 'Add an additional layer of security to your account.',
                      })}
                </Typography>
                {hasPassword && <PasswordField key={failedAttempts} />}
                <ErrorText>{error}</ErrorText>
              </Flex>
            )}
          </Modal.Body>
          <Modal.Footer>
            {recoveryCodes && <span />}
            <Modal.Close>
              <Button variant={recoveryCodes ? undefined : 'tertiary'}>
                {recoveryCodes
                  ? formatMessage({ id: 'global.close', defaultMessage: 'Close' })
                  : formatMessage({ id: 'app.components.Button.cancel', defaultMessage: 'Cancel' })}
              </Button>
            </Modal.Close>
            {!recoveryCodes && (
              <Button type="submit" loading={loading}>
                {setup
                  ? formatMessage({
                      id: 'app.components.Button.confirm',
                      defaultMessage: 'Confirm',
                    })
                  : formatMessage({ id: 'global.continue', defaultMessage: 'Continue' })}
              </Button>
            )}
          </Modal.Footer>
        </form>
      </Modal.Content>
    </Modal.Root>
  );
}

const Rule = styled.hr`
  height: 1px;
  border: 0;
  background-color: ${({ theme }) => theme.colors.neutral150};
`;
