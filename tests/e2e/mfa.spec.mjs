import crypto from 'node:crypto';
import fs from 'node:fs';
import { expect, test } from '@playwright/test';
import { Secret, TOTP } from 'otpauth';

const { password, users } = JSON.parse(
  fs.readFileSync(new URL('../../playground/src/seed.json', import.meta.url), 'utf8')
);
const seededUser = (email) => users.find((user) => user.email === email);
const totpCode = (secret) => new TOTP({ secret: Secret.fromBase32(secret) }).generate();

const login = async (page, email) => {
  await page.goto('/admin/auth/login');
  await page.getByLabel(/^Email/).fill(email);
  await page.getByLabel(/^Password/).fill(password);
  await page.getByRole('button', { name: 'Login' }).click();
};

const expectDashboard = (page) => expect(page).toHaveURL(/\/admin\/?$/);

// Creates a user whose only role has the given permissions, and returns their email address
const createUserWithPermissions = async (request, actions) => {
  const send = async (method, url, data, token) => {
    const headers = token ? { authorization: `Bearer ${token}` } : {};
    const response = await request.fetch(url, { method, data, headers });
    expect(response.ok(), `${method} ${url} returned ${response.status()}`).toBe(true);
    return (await response.json()).data;
  };

  const { token } = await send('POST', '/admin/login', { email: 'admin@example.com', password });
  const name = `Role ${crypto.randomUUID()}`;
  const role = await send('POST', '/admin/roles', { name, description: '' }, token);
  const permissions = actions.map((action) => ({ action, subject: null, conditions: [] }));
  await send('PUT', `/admin/roles/${role.id}/permissions`, { permissions }, token);

  const email = `${crypto.randomUUID()}@example.com`;
  const profile = { firstname: 'Test', lastname: 'User' };
  const user = await send('POST', '/admin/users', { ...profile, email, roles: [role.id] }, token);
  const { registrationToken } = user;
  await send('POST', '/admin/register', { registrationToken, userInfo: { ...profile, password } });
  return email;
};

test('asks enrolled users for a code when they log in', async ({ page }) => {
  const user = seededUser('mfa@example.com');
  await login(page, user.email);

  await expect(page.getByRole('heading', { name: 'Verify Your Identity' })).toBeVisible();
  await page.locator('input[name="code"]').fill('000000');
  await page.getByRole('button', { name: 'Submit Code' }).click();
  await expect(page.getByText('Invalid code. Please try again.')).toBeVisible();
  await expect(page.locator('input[name="code"]')).toHaveValue('');

  await page.locator('input[name="code"]').fill(totpCode(user.totpSecret));
  await page.getByRole('button', { name: 'Submit Code' }).click();
  await expectDashboard(page);
});

test('accepts a recovery code instead of an authenticator code', async ({ page }) => {
  const user = seededUser('mfa@example.com');
  await login(page, user.email);

  await page.getByRole('button', { name: 'Use recovery code' }).click();
  await page.locator('input[name="code"]').fill(user.recoveryCodes[0]);
  await page.getByRole('button', { name: 'Submit Code' }).click();
  await expectDashboard(page);
});

test('replaces recovery codes from the profile page', async ({ page }) => {
  const user = seededUser('mfa@example.com');
  await login(page, user.email);
  await page.getByRole('button', { name: 'Use recovery code' }).click();
  await page.locator('input[name="code"]').fill(user.recoveryCodes[1]);
  await page.getByRole('button', { name: 'Submit Code' }).click();
  await expectDashboard(page);
  await page.goto('/admin/me');

  await page.getByRole('button', { name: 'Generate new codes' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Use recovery code' }).click();
  await dialog.locator('input[name="otp"]').fill(user.recoveryCodes[2]);
  await dialog.getByRole('button', { name: 'Confirm' }).click();

  await expect(dialog.getByText('Please save the following recovery codes')).toBeVisible();
  await dialog.getByRole('button', { name: 'Close' }).last().click();
  await expect(page.getByText('8 of 8 left')).toBeVisible();
});

test('requires MFA for one role, after a grace period', async ({ browser, page }) => {
  await login(page, 'admin@example.com');
  await expectDashboard(page);
  await page.goto('/admin/settings/strapi-identity');

  const author = page.getByRole('group', { name: 'Author' });
  const save = page.getByRole('button', { name: 'Save' });
  const setRequirement = async (name) => {
    await author.getByRole('combobox').click();
    await page.getByRole('option', { name }).click();
  };

  await expect(save).toBeDisabled();
  await setRequirement('Required');
  await author.getByLabel('Grace period (days)').fill('14');
  await save.click();
  await expect(page.getByText('Saved')).toBeVisible();
  await expect(save).toBeDisabled();
  await page.reload();
  await expect(author.getByLabel('Grace period (days)')).toHaveValue('14');

  const authorPage = await (await browser.newContext()).newPage();
  await login(authorPage, 'author@example.com');
  await expect(authorPage.getByText(/^You need to do this by/)).toBeVisible();
  await authorPage.getByRole('button', { name: 'Set up later' }).click();
  await expectDashboard(authorPage);
  await authorPage.context().close();

  await setRequirement('Use default');
  await save.click();
  await expect(save).toBeDisabled();
});

test('fills the width of the settings page on a wide screen', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await login(page, 'admin@example.com');
  await expectDashboard(page);
  await page.goto('/admin/settings/strapi-identity');

  // The panels line up with the title on the left and the save button on the right
  const panel = page.getByRole('group', { name: 'Default' }).locator('..');
  await expect(panel).toBeVisible();
  const title = await page.getByRole('heading', { name: 'Strapi Identity' }).boundingBox();
  const save = await page.getByRole('button', { name: 'Save' }).boundingBox();
  const { x, width } = await panel.boundingBox();
  expect(x).toBeCloseTo(title.x, 0);
  expect(x + width).toBeCloseTo(save.x + save.width, 0);
});

test('sets up an authenticator app from the profile page', async ({ page }) => {
  await login(page, 'author@example.com');
  await expectDashboard(page);
  await page.goto('/admin/me');

  await expect(page.getByRole('heading', { name: 'Two-Factor Authentication' })).toBeVisible();
  const toggle = page.getByLabel('Enable Two-Factor Authentication');
  await expect(toggle).not.toBeChecked();
  await toggle.click({ force: true });

  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Password').fill('not-my-password');
  await dialog.getByRole('button', { name: 'Continue' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('That password is wrong. Please try again.');
  await dialog.getByLabel('Password').fill(password);
  await dialog.getByRole('button', { name: 'Continue' }).click();

  const secret = await dialog.getByText(/^[A-Z2-7]{32}$/).textContent();
  await dialog.locator('input[name="otp"]').fill(totpCode(secret));
  await dialog.getByRole('button', { name: 'Confirm' }).click();

  await expect(dialog.getByText('Please save the following recovery codes')).toBeVisible();
  await dialog.getByRole('button', { name: 'Close' }).last().click();
  await expect(toggle).toBeChecked();
});

test("resets another user's MFA from their settings page", async ({ page }) => {
  const user = seededUser('lostphone@example.com');
  await login(page, 'admin@example.com');
  await expectDashboard(page);
  await page.goto('/admin/settings/users');
  await page.getByRole('gridcell', { name: user.email }).click();

  await expect(page.getByRole('heading', { name: 'Two-Factor Authentication' })).toBeVisible();
  const reset = page.getByRole('button', { name: 'Reset', exact: true });
  await expect(reset).toBeEnabled();
  await reset.click();
  await page.getByRole('alertdialog').getByRole('button', { name: 'Confirm' }).click();
  await expect(reset).toBeDisabled();

  // Without MFA, the password is enough
  await page.context().clearCookies();
  await page.evaluate(() => localStorage.clear());
  await login(page, user.email);
  await expectDashboard(page);
});

test('shows the settings to a role with only the read permission, without letting them change anything', async ({
  page,
  request,
}) => {
  const email = await createUserWithPermissions(request, ['plugin::strapi-identity.settings.read']);
  await login(page, email);
  await expectDashboard(page);
  await page.goto('/admin/settings');
  await page.getByRole('link', { name: 'Strapi Identity' }).click();

  const defaultRule = page.getByRole('group', { name: 'Default' });
  await expect(defaultRule).toBeVisible();
  await expect(defaultRule.getByRole('combobox')).toBeDisabled();
  await expect(page.getByLabel('Issuer Name')).toHaveValue('Playground');

  const fields = page.locator('main :is(input, textarea)');
  for (const field of await fields.all()) await expect(field).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Save' })).toBeDisabled();
});

test('hides screens that a role has too few permissions for', async ({ page, request }) => {
  const email = await createUserWithPermissions(request, [
    'plugin::strapi-identity.settings.update',
    'admin::users.read',
  ]);
  await login(page, email);
  await expectDashboard(page);

  // Loading the settings needs the read permission too
  await page.goto('/admin/settings/strapi-identity');
  await expect(
    page.getByText("You don't have the permissions to access that content")
  ).toBeVisible();
  await expect(page.getByRole('link', { name: 'Users' })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Strapi Identity' })).toHaveCount(0);

  await page.getByRole('link', { name: 'Users' }).click();
  await page.getByRole('gridcell', { name: 'mfa@example.com' }).click();
  await expect(page.getByLabel(/^First name/)).toBeVisible();
  await page.waitForLoadState('networkidle');
  await expect(page.getByRole('heading', { name: 'Two-Factor Authentication' })).toHaveCount(0);
});
