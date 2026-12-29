import { useIntl } from 'react-intl';

import { ApiError } from './api';
import { getTranslation } from './getTranslation';

/**
 * Returns a function that turns an error from the plugin's API into a translated message
 */
export const useErrorMessage = () => {
  const { formatMessage } = useIntl();

  return (error: unknown): string => {
    const { status, message } = error instanceof ApiError ? error : { status: 0, message: '' };

    if (status === 429) {
      return formatMessage({
        id: getTranslation('general.too_many_attempts'),
        defaultMessage: 'Too many attempts. Please try again later.',
      });
    }

    if (message === 'Invalid password') {
      return formatMessage({
        id: getTranslation('password.error'),
        defaultMessage: 'That password is wrong. Please try again.',
      });
    }

    if (message === 'Invalid MFA code' || message === 'Invalid or expired verification code') {
      return formatMessage({
        id: getTranslation('verify_page.error'),
        defaultMessage: 'Invalid code. Please try again.',
      });
    }

    return formatMessage({ id: 'notification.error', defaultMessage: 'An error occured' });
  };
};
