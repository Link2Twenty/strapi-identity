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
