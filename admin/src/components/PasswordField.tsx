import { Box, Field, TextInput } from '@strapi/design-system';
import { useIntl } from 'react-intl';

/**
 * Field for the user's current password. Submits its value as `password`.
 */
const PasswordField = () => {
  const { formatMessage } = useIntl();

  return (
    <Box width="100%">
      <Field.Root name="password">
        <Field.Label>
          {formatMessage({ id: 'global.password', defaultMessage: 'Password' })}
        </Field.Label>
        <TextInput type="password" name="password" autoComplete="current-password" autoFocus />
      </Field.Root>
    </Box>
  );
};

export default PasswordField;
