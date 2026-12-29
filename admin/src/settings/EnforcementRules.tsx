import { useId } from 'react';

// Components
import {
  Box,
  Field,
  Flex,
  Grid,
  NumberInput,
  SingleSelect,
  SingleSelectOption,
  Toggle,
  Typography,
} from '@strapi/design-system';

// Helpers
import { omit } from 'lodash';
import { getTranslation } from '../utils/getTranslation';

// Hooks
import { useIntl } from 'react-intl';

// Types
export type Rule = {
  enforce: boolean;
  grace_days: number;
  allow_email: boolean;
};

export type Rules = {
  default: Rule;
  /** Rules by role code. Roles without one use the default. */
  roles: Record<string, Rule>;
};

export type Role = { code: string; name: string; usersCount: number };

type RuleRowProps = {
  name: string;
  description?: string;
  /** The rule, or undefined if the role uses the default */
  rule?: Rule;
  /** What the role starts with when it gets a rule of its own. The default rule doesn't have this. */
  defaultRule?: Rule;
  emailEnabled: boolean;
  disabled: boolean;
  onChange: (rule: Rule | undefined) => void;
};

const MAX_GRACE_DAYS = 365;

const RuleRow = ({
  name,
  description,
  rule,
  defaultRule,
  emailEnabled,
  disabled,
  onChange,
}: RuleRowProps) => {
  const { formatMessage } = useIntl();
  const id = useId();

  const handleRequirementChange = (value: string | number) => {
    if (value === 'default') return onChange(undefined);

    const current = rule ?? defaultRule;
    if (current) onChange({ ...current, enforce: value === 'required' });
  };

  return (
    <Box
      role="group"
      aria-labelledby={id}
      paddingTop={5}
      paddingBottom={5}
      borderColor="neutral150"
      borderStyle="solid"
      borderWidth="1px 0 0 0"
    >
      <Grid.Root gap={5}>
        <Grid.Item col={3} s={12} xs={12} direction="column" alignItems="flex-start" gap={1}>
          <Typography id={id} fontWeight="semiBold">
            {name}
          </Typography>
          {description && (
            <Typography variant="pi" textColor="neutral600">
              {description}
            </Typography>
          )}
        </Grid.Item>

        <Grid.Item col={3} s={12} xs={12} direction="column" alignItems="stretch">
          <Field.Root>
            <Field.Label>
              {formatMessage({
                id: getTranslation('settings.enforce'),
                defaultMessage: 'Enforce MFA',
              })}
            </Field.Label>
            <SingleSelect
              value={rule ? (rule.enforce ? 'required' : 'optional') : 'default'}
              onChange={handleRequirementChange}
              disabled={disabled}
            >
              {defaultRule && (
                <SingleSelectOption value="default">
                  {formatMessage({
                    id: getTranslation('rules.use_default'),
                    defaultMessage: 'Use default',
                  })}
                </SingleSelectOption>
              )}
              <SingleSelectOption value="optional">
                {formatMessage({
                  id: getTranslation('rules.optional'),
                  defaultMessage: 'Optional',
                })}
              </SingleSelectOption>
              <SingleSelectOption value="required">
                {formatMessage({
                  id: getTranslation('rules.required'),
                  defaultMessage: 'Required',
                })}
              </SingleSelectOption>
            </SingleSelect>
          </Field.Root>
        </Grid.Item>

        {rule?.enforce && (
          <Grid.Item col={3} s={12} xs={12} direction="column" alignItems="stretch">
            <Field.Root>
              <Field.Label>
                {formatMessage({
                  id: getTranslation('rules.grace_days'),
                  defaultMessage: 'Grace period (days)',
                })}
              </Field.Label>
              <NumberInput
                value={rule.grace_days}
                disabled={disabled}
                onValueChange={(value) =>
                  onChange({
                    ...rule,
                    grace_days: Math.min(Math.max(Math.trunc(value ?? 0), 0), MAX_GRACE_DAYS),
                  })
                }
              />
            </Field.Root>
          </Grid.Item>
        )}

        {rule && emailEnabled && (
          <Grid.Item col={3} s={12} xs={12} direction="column" alignItems="stretch">
            <Field.Root>
              <Field.Label>
                {formatMessage({
                  id: getTranslation('rules.allow_email'),
                  defaultMessage: 'Allow Email OTP',
                })}
              </Field.Label>
              <Toggle
                checked={rule.allow_email}
                disabled={disabled}
                onChange={({ target }) => onChange({ ...rule, allow_email: target.checked })}
                offLabel={formatMessage({
                  id: 'app.components.ToggleCheckbox.off-label',
                  defaultMessage: 'False',
                })}
                onLabel={formatMessage({
                  id: 'app.components.ToggleCheckbox.on-label',
                  defaultMessage: 'True',
                })}
              />
            </Field.Root>
          </Grid.Item>
        )}
      </Grid.Root>
    </Box>
  );
};

type EnforcementRulesProps = {
  rules: Rules;
  roles: Role[];
  emailEnabled: boolean;
  /** Shows the rules without letting the user change them */
  disabled: boolean;
  onChange: (rules: Rules) => void;
};

/**
 * Lets an administrator choose who has to use MFA, with a default and rules for each role.
 */
const EnforcementRules = ({
  rules,
  roles,
  emailEnabled,
  disabled,
  onChange,
}: EnforcementRulesProps) => {
  const { formatMessage } = useIntl();

  const setRoleRule = (code: string, rule: Rule | undefined) => {
    const others = omit(rules.roles, code);
    onChange({ ...rules, roles: rule ? { ...others, [code]: rule } : others });
  };

  return (
    <Box
      hasRadius
      background="neutral0"
      shadow="tableShadow"
      paddingTop={6}
      paddingBottom={2}
      paddingRight={7}
      paddingLeft={7}
    >
      <Flex direction="column" alignItems="stretch" gap={1} paddingBottom={5}>
        <Typography variant="delta" tag="h2">
          {formatMessage({
            id: getTranslation('rules.title'),
            defaultMessage: 'Enforcement rules',
          })}
        </Typography>
        <Typography textColor="neutral600">
          {formatMessage({
            id: getTranslation('rules.description'),
            defaultMessage:
              'Choose who has to use MFA. If someone has several roles, the strictest rules apply.',
          })}
        </Typography>
        <Typography textColor="neutral600">
          {formatMessage({
            id: getTranslation('rules.grace_hint'),
            defaultMessage:
              'Grace periods start when the rule is turned on, or when the account is created if that is later.',
          })}
        </Typography>
      </Flex>

      <RuleRow
        name={formatMessage({ id: getTranslation('rules.default'), defaultMessage: 'Default' })}
        rule={rules.default}
        emailEnabled={emailEnabled}
        disabled={disabled}
        onChange={(rule) => rule && onChange({ ...rules, default: rule })}
      />

      {roles.map(({ code, name, usersCount }) => (
        <RuleRow
          key={code}
          name={name}
          description={formatMessage(
            {
              id: 'Roles.RoleRow.user-count',
              defaultMessage: '{number, plural, =0 {# user} one {# user} other {# users}}',
            },
            { number: usersCount }
          )}
          rule={rules.roles[code]}
          defaultRule={rules.default}
          emailEnabled={emailEnabled}
          disabled={disabled}
          onChange={(rule) => setRoleRule(code, rule)}
        />
      ))}
    </Box>
  );
};

export default EnforcementRules;
