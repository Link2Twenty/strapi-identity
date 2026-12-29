// Takes the website's screenshots from the playground, in Strapi's light and dark themes. It uses the
// same temporary server as the browser tests, so it never touches the development database.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from '@playwright/test';
import { Secret, TOTP } from 'otpauth';
import sharp from 'sharp';

const website = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = path.resolve(website, '..');
const output = path.join(website, 'src/assets/screenshots');
const baseURL = 'http://127.0.0.1:14338';

const { password } = JSON.parse(
  fs.readFileSync(path.join(root, 'playground/src/seed.json'), 'utf8')
);

const startServer = async () => {
  const server = spawn(process.execPath, [path.join(root, 'tests/e2e/server.mjs')], {
    cwd: root,
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise((resolve, reject) => {
    server.stdout.on('data', (data) => {
      if (String(data).includes('Strapi started successfully')) resolve();
    });
    server.once('exit', (code) => reject(new Error(`The playground stopped with code ${code}`)));
  });
  return server;
};

const request = async (method, url, { token, body } = {}) => {
  const response = await fetch(`${baseURL}${url}`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(token && { authorization: `Bearer ${token}` }),
    },
    body: body && JSON.stringify(body),
  });
  const json = await response.json();
  if (!response.ok) throw new Error(`${method} ${url}: ${JSON.stringify(json)}`);
  return json.data;
};

const createUser = async (token, { email, role }) => {
  const roles = await request('GET', '/admin/roles', { token });
  const { registrationToken } = await request('POST', '/admin/users', {
    token,
    body: {
      firstname: 'Sam',
      lastname: 'Editor',
      email,
      roles: [roles.find(({ code }) => code === role).id],
    },
  });
  await request('POST', '/admin/register', {
    body: { registrationToken, userInfo: { firstname: 'Sam', lastname: 'Editor', password } },
  });
};

const signIn = async (page, email) => {
  await page.goto('/admin/auth/login');
  await page.getByLabel(/^Email/).fill(email);
  await page.getByLabel(/^Password/).fill(password);
  await page.getByRole('button', { name: 'Login' }).click();
};

const signInWithoutMfa = async (page, email) => {
  await signIn(page, email);
  await page.waitForURL(/\/admin\/?$/);
};

// The white panel around a heading, which is the nearest element with a shadow
const panel = async (page, name) => {
  const heading = page.getByRole('heading', { name, exact: true });
  await heading.waitFor();
  const handle = await heading.evaluateHandle((element) => {
    let node = element;
    while (node.parentElement && getComputedStyle(node).boxShadow === 'none')
      node = node.parentElement;
    return node;
  });
  return handle.asElement();
};

const save = async (page, theme, name, { element, padding = 0, bottom = padding } = {}) => {
  // Lets fonts, focus rings and dialog animations settle
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(400);

  let clip;
  if (element) {
    await element.scrollIntoViewIfNeeded();
    const box = await element.boundingBox();
    clip = {
      x: box.x - padding,
      y: box.y - padding,
      width: box.width + padding * 2,
      height: box.height + padding + bottom,
    };
  }
  const png = await page.screenshot({ clip, animations: 'disabled' });
  await sharp(png)
    .webp({ lossless: true, effort: 6 })
    .toFile(path.join(output, `${name}-${theme}.webp`));
};

const newPage = async (browser, theme, viewport = { width: 1280, height: 860 }) => {
  const context = await browser.newContext({
    baseURL,
    viewport,
    locale: 'en-US',
    deviceScaleFactor: 2,
  });
  await context.addInitScript((value) => {
    localStorage.setItem('STRAPI_THEME', value);
    localStorage.setItem(
      'STRAPI_GUIDED_TOUR',
      JSON.stringify({ enabled: false, tours: {}, completedActions: [] })
    );
  }, theme);
  return context.newPage();
};

const captureVerify = async (browser, theme, email) => {
  const page = await newPage(browser, theme);
  await signIn(page, email);
  const card = await panel(page, 'Verify Your Identity');
  await page.locator('input[name="code"]').pressSequentially('4829');
  await save(page, theme, 'verify', { element: card, padding: 32, bottom: 80 });
};

const captureSetup = async (browser, theme, email) => {
  const page = await newPage(browser, theme, { width: 1000, height: 1400 });
  await signInWithoutMfa(page, email);
  await page.goto('/admin/me');

  await page.getByLabel('Enable Two-Factor Authentication').click({ force: true });
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Password').fill(password);
  await dialog.getByRole('button', { name: 'Continue' }).click();
  const secret = await dialog.getByText(/^[A-Z2-7]{32}$/).textContent();
  await save(page, theme, 'setup', { element: dialog });

  const code = new TOTP({ secret: Secret.fromBase32(secret) }).generate();
  await dialog.locator('input[name="otp"]').fill(code);
  await dialog.getByRole('button', { name: 'Confirm' }).click();
  await dialog.getByText('Please save the following recovery codes').waitFor();
  await save(page, theme, 'recovery-codes', { element: dialog });

  await dialog.getByRole('button', { name: 'Close' }).last().click();
  await dialog.waitFor({ state: 'hidden' });
  await save(page, theme, 'profile-enabled', {
    element: await panel(page, 'Two-Factor Authentication'),
    padding: 20,
  });
};

const captureAdmin = async (browser, theme) => {
  const page = await newPage(browser, theme);
  await signInWithoutMfa(page, 'admin@example.com');

  await page.goto('/admin/settings/users');
  await page.getByRole('gridcell', { name: 'lostphone@example.com' }).click();
  await page.getByRole('button', { name: 'Reset', exact: true }).waitFor();
  await page.setViewportSize({ width: 1280, height: 1600 });
  await save(page, theme, 'admin-reset', {
    element: await panel(page, 'Two-Factor Authentication'),
    padding: 20,
  });
  return page;
};

const captureSettings = async (page, theme) => {
  await page.setViewportSize({ width: 1280, height: 860 });
  await page.goto('/admin/settings/strapi-identity');
  const rules = await panel(page, 'Enforcement rules');
  await save(page, theme, 'settings');

  // Tall enough to show each panel without the page header on top of it
  await page.setViewportSize({ width: 1180, height: 2400 });
  await save(page, theme, 'rules', { element: rules, padding: 20 });
  await save(page, theme, 'email-settings', {
    element: await panel(page, 'Email Settings'),
    padding: 20,
  });
};

const captureEnforced = async (browser, theme) => {
  const page = await newPage(browser, theme, { width: 1100, height: 420 });
  await signIn(page, 'author@example.com');
  await page.getByRole('button', { name: 'Set up later' }).waitFor();
  await save(page, theme, 'enforced');
};

fs.mkdirSync(output, { recursive: true });
const [server, browser] = await Promise.all([startServer(), chromium.launch()]);

try {
  const { token } = await request('POST', '/admin/login', {
    body: { email: 'admin@example.com', password },
  });
  for (const theme of ['light', 'dark'])
    await createUser(token, { email: `${theme}@example.com`, role: 'strapi-editor' });

  // Each theme has its own user where signing in or setting up MFA would affect the other one
  const [light, dark] = await Promise.all([
    captureAdmin(browser, 'light'),
    captureAdmin(browser, 'dark'),
    captureVerify(browser, 'light', 'mfa@example.com'),
    captureVerify(browser, 'dark', 'lostphone@example.com'),
    captureSetup(browser, 'light', 'light@example.com'),
    captureSetup(browser, 'dark', 'dark@example.com'),
  ]);

  await request('PUT', '/strapi-identity/config', {
    token,
    body: {
      issuer: 'Acme CMS',
      role_rules: [
        { role: 'strapi-super-admin', enforce: true, grace_days: 7, allow_email: false },
        { role: 'strapi-author', enforce: true, grace_days: 14, allow_email: true },
      ],
    },
  });

  await Promise.all([
    captureSettings(light, 'light'),
    captureSettings(dark, 'dark'),
    captureEnforced(browser, 'light'),
    captureEnforced(browser, 'dark'),
  ]);
  console.log(`Saved the screenshots to ${path.relative(process.cwd(), output)}`);
} finally {
  await browser.close();
  server.removeAllListeners('exit');
  server.kill('SIGTERM');
}
