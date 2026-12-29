import { Flex, Grid, Typography } from '@strapi/design-system';
import { useIntl } from 'react-intl';
import styled from 'styled-components';

import { getTranslation } from '../utils/getTranslation';

// Some characters, such as I and l, look the same in the admin panel's own font
const Code = styled(Typography)`
  font-family: monospace;
`;

/**
 * Shows new recovery codes. The server only keeps hashes, so this is the only time they are visible.
 */
const RecoveryCodeList = ({ codes }: { codes: string[] }) => {
  const { formatMessage } = useIntl();

  return (
    <Flex direction="column" alignItems="center" gap={4} marginTop={4} marginBottom={4}>
      <Typography textAlign="center">
        {formatMessage({
          id: getTranslation('profile.recovery_codes'),
          defaultMessage:
            'Please save the following recovery codes in a safe place. Each code can only be used once to access your account if you lose access to your authenticator app.',
        })}
      </Typography>
      <Grid.Root gap={4} marginTop={4} marginBottom={4}>
        {codes.map((code) => (
          <Grid.Item key={code} col={6} xs={6}>
            <Code>{code}</Code>
          </Grid.Item>
        ))}
      </Grid.Root>
      <Typography variant="pi" textAlign="center">
        {formatMessage({
          id: getTranslation('profile.recovery_codes_warning'),
          defaultMessage:
            'If you lose both your authenticator app and your recovery codes, you will need to contact an administrator to regain access to your account.',
        })}
      </Typography>
    </Flex>
  );
};

export default RecoveryCodeList;
