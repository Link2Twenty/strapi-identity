import { useState } from 'react';

// Components
import { Button, Flex, Modal, TextInput, Typography } from '@strapi/design-system';
import CodeField from '../CodeField';
import ErrorText from '../ErrorText';
import RecoveryCodeList from '../RecoveryCodeList';

// Helpers
import { post } from '../../utils/api';
import { getTranslation } from '../../utils/getTranslation';

// Hooks
import { useIntl } from 'react-intl';
import { useErrorMessage } from '../../utils/useErrorMessage';

// Types
export interface RecoveryCodesModalProps {
  /** Called when the dialog closes, with how many codes were made if the user got new ones */
  onClose: (newCodeCount?: number) => void;
}

/**
 * Replaces the user's recovery codes. Render it only while it is open, so that the codes are gone
 * once it closes.
 */
export default function RecoveryCodesModal({ onClose }: RecoveryCodesModalProps) {
  const { formatMessage } = useIntl();
  const getErrorMessage = useErrorMessage();

  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Changing the key of the code field gives the user a new, empty one
  const [failedAttempts, setFailedAttempts] = useState(0);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const code = new FormData(event.currentTarget).get('otp');

    setLoading(true);
    setError(null);

    try {
      const data = await post<{ recoveryCodes: string[] }>('/recovery-codes', { code });
      setRecoveryCodes(data.recoveryCodes);
    } catch (error) {
      setError(getErrorMessage(error));
      setFailedAttempts((count) => count + 1);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal.Root open onOpenChange={() => onClose(recoveryCodes?.length)}>
      <Modal.Content>
        <form onSubmit={handleSubmit}>
          <Modal.Header>
            <Modal.Title>
              {formatMessage({
                id: getTranslation('recovery.title'),
                defaultMessage: 'Recovery codes',
              })}
            </Modal.Title>
          </Modal.Header>
          <Modal.Body>
            {recoveryCodes ? (
              <RecoveryCodeList codes={recoveryCodes} />
            ) : (
              <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
                <Typography textAlign="center">
                  {formatMessage({
                    id: getTranslation('recovery.description'),
                    defaultMessage:
                      'Enter the 6-digit code from your authenticator app to get new recovery codes. Your old recovery codes will stop working.',
                  })}
                </Typography>
                {useRecoveryCode ? (
                  <TextInput key={failedAttempts} name="otp" id="otp" autoFocus />
                ) : (
                  <CodeField key={failedAttempts} />
                )}
                <ErrorText>{error}</ErrorText>
                <Button
                  variant="ghost"
                  type="button"
                  onClick={() => setUseRecoveryCode((current) => !current)}
                >
                  {useRecoveryCode
                    ? formatMessage({
                        id: getTranslation('general.use_verification_code'),
                        defaultMessage: 'Use authenticator app',
                      })
                    : formatMessage({
                        id: getTranslation('general.use_recovery_code'),
                        defaultMessage: 'Use recovery code',
                      })}
                </Button>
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
                {formatMessage({ id: 'app.components.Button.confirm', defaultMessage: 'Confirm' })}
              </Button>
            )}
          </Modal.Footer>
        </form>
      </Modal.Content>
    </Modal.Root>
  );
}
