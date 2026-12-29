import { useState } from 'react';

import { Button, Flex, Modal, Typography } from '@strapi/design-system';
import CodeField from '../CodeField';
import ErrorText from '../ErrorText';
import PasswordField from '../PasswordField';

import { useIntl } from 'react-intl';
import { post } from '../../utils/api';
import { getTranslation } from '../../utils/getTranslation';
import { useErrorMessage } from '../../utils/useErrorMessage';

export interface EmailOTPModalProps {
  mode: 'setup' | 'disable';
  open: boolean;
  email: string;
  /** Whether to ask for a password during setup. Users who only sign in with SSO don't have one. */
  hasPassword?: boolean;
  onOpenChange: (open: boolean) => void;
  onSuccess: () => void;
}

export default function EmailOTPModal({
  mode,
  open,
  email,
  hasPassword = false,
  onOpenChange,
  onSuccess,
}: EmailOTPModalProps) {
  const { formatMessage } = useIntl();
  const getErrorMessage = useErrorMessage();
  const askForPassword = mode === 'setup' && hasPassword;

  const [step, setStep] = useState<'send' | 'confirm'>('send');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Kept while the dialog is open, because sending another code needs the password again
  const [password, setPassword] = useState<string | null>(null);

  const handleOpenChange = (nextOpen: boolean) => {
    if (!nextOpen) {
      setStep('send');
      setError(null);
      setPassword(null);
    }
    onOpenChange(nextOpen);
  };

  const sendCode = async (currentPassword: string | null) => {
    setLoading(true);
    setError(null);

    try {
      if (mode === 'setup') await post('/enable-email', { password: currentPassword });
      else await post('/disable-email/request');

      setPassword(currentPassword);
      setStep('confirm');
    } catch (error) {
      setError(getErrorMessage(error));
    } finally {
      setLoading(false);
    }
  };

  const handleSend = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    return sendCode(new FormData(event.currentTarget).get('password') as string | null);
  };

  const handleConfirm = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const code = new FormData(event.currentTarget).get('otp');

    setLoading(true);
    setError(null);

    try {
      await post(mode === 'setup' ? '/setup-email' : '/disable', { code });

      handleOpenChange(false);
      onSuccess();
    } catch (error) {
      setError(getErrorMessage(error));
    } finally {
      setLoading(false);
    }
  };

  const title =
    mode === 'setup'
      ? formatMessage({
          id: getTranslation('email_otp.setup_title'),
          defaultMessage: 'Enable Email OTP',
        })
      : formatMessage({
          id: getTranslation('email_otp.disable_title'),
          defaultMessage: 'Disable Email OTP',
        });

  return (
    <Modal.Root open={open} onOpenChange={handleOpenChange}>
      <Modal.Content>
        <Modal.Header>
          <Modal.Title>{title}</Modal.Title>
        </Modal.Header>

        {step === 'send' ? (
          <form onSubmit={handleSend}>
            <Modal.Body>
              <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
                <Typography textAlign="center">
                  {mode === 'setup'
                    ? formatMessage(
                        {
                          id: getTranslation('email_otp.setup_description'),
                          defaultMessage:
                            "We'll send a 6-digit verification code to {email}. Enter it to enable Email OTP.",
                        },
                        { email: <strong>{email}</strong> }
                      )
                    : formatMessage(
                        {
                          id: getTranslation('email_otp.disable_description'),
                          defaultMessage:
                            "We'll send a 6-digit verification code to {email}. Enter it to disable Email OTP.",
                        },
                        { email: <strong>{email}</strong> }
                      )}
                </Typography>
                {askForPassword && <PasswordField />}
                <ErrorText>{error}</ErrorText>
              </Flex>
            </Modal.Body>
            <Modal.Footer>
              <Modal.Close>
                <Button variant="tertiary">
                  {formatMessage({ id: 'app.components.Button.cancel', defaultMessage: 'Cancel' })}
                </Button>
              </Modal.Close>
              <Button type="submit" loading={loading}>
                {formatMessage({
                  id: getTranslation('email_otp.send_code'),
                  defaultMessage: 'Send verification email',
                })}
              </Button>
            </Modal.Footer>
          </form>
        ) : (
          <form onSubmit={handleConfirm}>
            <Modal.Body>
              <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
                <Typography textAlign="center">
                  {formatMessage(
                    {
                      id: getTranslation('email_otp.confirm_description'),
                      defaultMessage: 'Enter the 6-digit code sent to {email}.',
                    },
                    { email: <strong>{email}</strong> }
                  )}
                </Typography>
                <CodeField />
                <ErrorText>{error}</ErrorText>
                <Button variant="ghost" type="button" onClick={() => sendCode(password)}>
                  {formatMessage({
                    id: getTranslation('email_otp.resend_code'),
                    defaultMessage: 'Resend code',
                  })}
                </Button>
              </Flex>
            </Modal.Body>
            <Modal.Footer>
              <Modal.Close>
                <Button variant="tertiary">
                  {formatMessage({
                    id: 'app.components.Button.cancel',
                    defaultMessage: 'Cancel',
                  })}
                </Button>
              </Modal.Close>
              <Button type="submit" loading={loading}>
                {formatMessage({
                  id: 'app.components.Button.confirm',
                  defaultMessage: 'Confirm',
                })}
              </Button>
            </Modal.Footer>
          </form>
        )}
      </Modal.Content>
    </Modal.Root>
  );
}
