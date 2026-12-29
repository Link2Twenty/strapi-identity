import { Typography } from '@strapi/design-system';

const ErrorText = ({ children }: { children: string | null }) =>
  children ? (
    <Typography role="alert" textColor="danger600" textAlign="center">
      {children}
    </Typography>
  ) : null;

export default ErrorText;
