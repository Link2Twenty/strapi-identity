# Strapi Plugin Strapi Identity

Detailed Multi-Factor Authentication (MFA) plugin for Strapi v5+. Secure your Strapi Admin panel with TOTP-based 2FA, fully integrated into the Strapi interface.

![verification screen](https://raw.githubusercontent.com/Link2Twenty/strapi-identity/refs/heads/main/screenshots/login-verification.webp)

## Features

- **MFA Login Interception**: Seamlessly integrates with the default Strapi login flow, as well as password resets and Enterprise SSO.
- **Session-Bound Verification**: Each admin session of a user with MFA must pass verification before it can access the admin API.
- **Encrypted Secrets**: TOTP secrets are encrypted at rest.
- **TOTP Compatibility**: Works with all major authenticator apps (Google Authenticator, Authy, 1Password, etc.).
- **Recovery Codes**: Generates secure recovery codes for emergency access.
- **Email Passcode**: Option to receive a one-time passcode via email as an alternative MFA method.
- **Enforced mode**: Prevent a user from accessing the CMS until 2FA is setup on their account.
- **Native UI Integration**:
  - Matches Strapi's design system.
  - Profile integration for easy setup.
  - Dedicated verification page.
- **Global Configuration**:
  - Enable/Disable globally.
  - Custom "Issuer" name for authenticator apps.
- **Role-Based Access Control**: Granular permissions for managing plugin settings.
- **Multi-language Support**: Fully localized interface.

## Requirements

- Strapi `5.67.0` or later

## Installation

To install this plugin, you'll need to include it in your Strapi project.

1. **Install the dependency**:

```bash
npm install strapi-identity
# or
yarn add strapi-identity
```

2. **Enable the plugin** in `config/plugins.ts`:

```typescript
export default {
  // ...
  'strapi-identity': {
    enabled: true,
  },
  // ...
};
```

3. **Build the admin panel**:

```bash
npm run build
```

4. **Restart Strapi**:

```bash
npm run develop
```

5. **Set an encryption key** (recommended). See [Encryption key](#encryption-key).

If you already use the plugin, read [Upgrading from 0.8.x](#upgrading-from-08x) first.

## Configuration

Access the global settings via the admin panel:
**Settings** -> **Global Settings** -> **Strapi Identify Settings**

| Option      | Description                                                                                |
| ----------- | ------------------------------------------------------------------------------------------ |
| **Enabled** | Master switch to enable or disable the MFA interception logic globally.                    |
| **Enforce** | Force all users to set up MFA before accessing the dashboard.                              |
| **Issuer**  | The name that appears in the authenticator app (e.g., "My Project"). Defaults to "Strapi". |

### Permissions

Go to **Settings** -> **Administration Panel** -> **Roles** to configure who can manage these settings:

- `plugins::strapi-identity.settings.read`: View configuration.
- `plugins::strapi-identity.settings.update`: Modify configuration.

Users don't need either permission to set up MFA on their own account. The setup screens use `GET /strapi-identity/options`, which any signed-in admin can call and which only returns whether MFA, enforcement and email passcodes are turned on.

### Encryption key

TOTP secrets are encrypted with Strapi's admin encryption key. New Strapi projects usually have this set up already. If yours doesn't, add it to `config/admin.ts`:

```typescript
export default ({ env }) => ({
  // ...
  secrets: {
    encryptionKey: env('ENCRYPTION_KEY'),
  },
  // ...
});
```

Then set `ENCRYPTION_KEY` in your environment to a long random value, for example the output of `openssl rand -base64 32`.

Without this key, the plugin logs a warning at startup and derives a key from `admin.auth.secret` (usually `ADMIN_JWT_SECRET`) instead. If you add an encryption key later, each user's secret is re-encrypted with it the next time they enter a valid authenticator code.

> [!WARNING]
> If the key that encrypted a TOTP secret changes or is lost, codes from that user's authenticator app stop working.
>
> - Keep a backup of `ENCRYPTION_KEY`, and don't change it while users have MFA set up.
> - If you haven't set `ENCRYPTION_KEY`, the same applies to `ADMIN_JWT_SECRET`, so changing it to sign everyone out also breaks their authenticator codes.
>
> Affected users can sign in with a recovery code, use a second one to disable MFA from their profile, and then set it up again. Users without recovery codes need an [admin reset](#admin-reset). Email passcodes are not affected.

### Admin API tokens

Admin API tokens can't complete an MFA prompt, so they are handled separately:

- If the token's owner has set up MFA, the token works without a code. Treat these tokens as sensitive credentials.
- If **Enforce** is on and the owner has not set up MFA, requests are rejected with a `403` until they do.

Content API tokens are not affected.

## Upgrading from 0.8.x

1. **Update Strapi** to `5.67.0` or later.
2. **Back up your database.** TOTP secrets are encrypted as users sign in, and 0.8.x can't read encrypted secrets if you roll back.
3. **Set an [encryption key](#encryption-key)** before you deploy, if you don't have one.
4. **Update the plugin**, rebuild the admin panel and restart Strapi.

What to expect afterwards:

- **Users with MFA have to sign in again.** Sessions from before the upgrade have no record of passing MFA, so they are rejected.
- **Existing authenticator apps and recovery codes keep working.** A user's stored secret stays unencrypted until the next time they enter a valid authenticator code.
- **Resetting a password now requires MFA.** Users with MFA are asked for a code before they are signed in.
- **Strapi may refuse to start** if the plugin can't attach to Strapi's login and password reset routes. This is deliberate, so that MFA never turns off silently.

## User Guide

### Setting up MFA (User)

1. Log in to the Strapi Admin panel.
2. Click on your **User Profile** avatar in the top-right corner.
3. Click **Profile**.
4. In the "Two-Factor Authentication" section, toggle the switch to **Enable Two-Factor Authentication**.
5. A modal will appear:
   - **Scan the QR Code** with your authenticator app.
   - Enter the **6-digit code** displayed in your app.
   - **Save your Recovery Codes** in a safe place. You will not see them again!
6. Click **Finish**.

### Signing In

1. Enter your Email and Password on the standard Strapi login page.
2. If credentials are correct and MFA is enabled, you will be redirected to the Verification Page.
3. Enter the code from your authenticator app.
4. Upon success, you will be redirected to the dashboard.

### Admin Reset

Administrators with both the plugin's `settings.update` permission and Strapi's permission to update users can reset MFA for other users. Only a Super Admin can reset another Super Admin, and nobody can reset their own MFA this way.

1. Navigate to **Settings** -> **Administration Panel** -> **Users**.
2. Click the **Edit** (pencil) icon for the user you wish to manage.
3. Locate the **Two-Factor Authentication** section in the user form.
4. If MFA is enabled for that user, click the **Reset** button.
   - This will disable 2FA for the user and sign them out everywhere, allowing them to log in with just their password and set up MFA again.

## Development

The `playground` folder is a small Strapi app for developing and testing the plugin. It installs the plugin from a local [yalc](https://github.com/wclr/yalc) package, so it runs the same files that get published to npm.

You need Node.js 22 or 24. From the root of this repository, run:

```bash
npm install
npm run dev
```

The first run sets up the playground, which takes a minute or so. Strapi then starts on http://localhost:1337/admin, and the plugin is rebuilt whenever you change its source:

- **Server changes** restart Strapi.
- **Admin changes** reload the page in your browser.

To use another port, change `PORT` in `playground/.env`. The playground sends email to `127.0.0.1:1025`, so run a local mail catcher such as [Mailpit](https://mailpit.axllent.org) to read email passcodes.

### Tests

Tests run against the built plugin, so rebuild after changing the source. GitHub Actions also runs them, along with type checks, on every pull request and every push to `main`.

| Command                                     | What it does                                                            |
| ------------------------------------------- | ----------------------------------------------------------------------- |
| `npm run build && npm test`                 | Runs the unit tests with a mocked Strapi.                               |
| `npm run build && npm run test:integration` | Starts the playground with a temporary database and tests it over HTTP. |
| `npm run playground:build`                  | Builds the playground's admin panel with the plugin installed.          |

Before running the integration tests for the first time, or after changing the plugin's dependencies, run `npm run playground:link`. `npm run dev` does this for you.

## Roadmap & Status

Below is the implementation status of planned features.

- [x] **MFA Login**: Intercepts admin login securely.
- [x] **Recovery Codes**: Backup access method.
- [x] **TOTP App Compatibility**: Standard RFC 6238 implementation.
- [x] **Integrated Setup Screen**: User-friendly wizard in profile settings.
- [x] **MFA Page Matches Theme**: Consistent UI/UX.
- [x] **Custom Issuer**: Configurable app label.
- [x] **Multi-language Support**: i18n ready.
- [x] **Admin Reset**: Allow administrators to reset MFA for other users who lost access.
- [x] **Email Passcode**: Alternative MFA method via Email.
- [x] **Enforced Mode**: Mandatory MFA for all users.
