# Strapi Identity

Free, open source multi-factor authentication (MFA) for the Strapi 5 admin panel.

- **Free for every project.** There is no licence key, no account to create, and no limit on projects, environments or users.
- **Every feature included.** That covers enforcement by role, grace periods and recovery codes.
- **Open source.** The code is MIT licensed, so you can read exactly how it protects your logins.

![The page that asks for a code after signing in](https://raw.githubusercontent.com/Link2Twenty/strapi-identity/refs/heads/main/screenshots/login-verification.webp)

## Quick start

You need Strapi `5.67.0` or later.

1. **Install the plugin**:

   ```bash
   npm install strapi-identity
   # or
   yarn add strapi-identity
   ```

2. **Turn it on** in `config/plugins.ts`:

   ```typescript
   export default {
     // ...
     'strapi-identity': {
       enabled: true,
     },
     // ...
   };
   ```

3. **Set an [encryption key](#encryption-key)**, if your project doesn't have one yet.

4. **Rebuild the admin panel and restart Strapi**:

   ```bash
   npm run build
   npm run start
   ```

5. **Turn on MFA** in **Settings** -> **Global Settings** -> **Strapi Identity**. Each user can then set it up from their profile.

If you already use the plugin, read the [changelog](CHANGELOG.md) before you update, and [Upgrading from 0.8.x](#upgrading-from-08x) if you are on an older version.

## Features

**Signing in**

- **Authenticator apps**: works with Google Authenticator, Authy, 1Password and any other TOTP app.
- **Email passcodes**: an optional alternative for people who can't use an app.
- **Recovery codes**: eight single-use codes for when a phone is lost. Users can replace them at any time.
- **Every way in is covered**: password logins, password resets and Strapi's Enterprise SSO all ask for a code.

**For administrators**

- **[Enforcement rules](#enforcement-rules)**: require MFA for everyone or only for some roles, with a grace period, and choose who can use email passcodes.
- **[Admin reset](#resetting-mfa-for-someone-else)**: help a user who has lost access to their codes.
- **Permissions**: control who can see and change the settings.

**Security**

- **Checked for each session**: once a user has MFA, a session can't use the admin API until it has passed MFA.
- **Password needed for setup**: a stolen session isn't enough to set up MFA on someone's account.
- **Encrypted secrets**: authenticator secrets are encrypted in the database, and recovery codes are hashed.
- **Limited attempts**: repeated wrong codes and passwords are blocked for a while.

It also matches Strapi's design, works on mobile, and is translated into more than 30 languages.

> [!NOTE]
> The plugin protects **admin panel** accounts. It doesn't add MFA for the users of your website or app, such as those from the Users & Permissions plugin.
>
> SSO from other plugins isn't supported. With `strapi-plugin-oidc` installed, users who have set up MFA can't sign in.

## Configuration

Go to **Settings** -> **Global Settings** -> **Strapi Identity**.

| Option                | Description                                                                                                                    |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| **Enabled**           | Turns MFA on or off for the whole project. Turning it off deletes everyone's MFA setup.                                        |
| **Issuer Name**       | The name that appears in authenticator apps, such as "My Project". Defaults to "Strapi".                                       |
| **Enforcement rules** | Who has to use MFA. See [below](#enforcement-rules).                                                                           |
| **Email Settings**    | Turns email passcodes on, and sets the sender and content of the email. You need a Strapi email provider that can send emails. |

### Enforcement rules

![The enforcement rules, with a different rule for each role](https://raw.githubusercontent.com/Link2Twenty/strapi-identity/refs/heads/main/screenshots/admin.webp)

The **Default** rule applies to every role, unless you give a role its own rule.

| Setting                 | Description                                                                                                           |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| **Enforce MFA**         | **Optional** lets people choose. **Required** means they can't use the admin panel until they have set up MFA.        |
| **Grace period (days)** | How long people can put off a required setup. With `0`, they have to do it straight away.                             |
| **Allow Email OTP**     | Whether people can use email passcodes. Turn it off for roles that should use an authenticator app, like Super Admin. |

- **Several roles:** the strictest rules apply. MFA is required if any of the user's roles requires it, the shortest grace period counts, and email passcodes need to be allowed for all of their roles.
- **Grace periods** start when the rule is turned on, or when the account is created if that is later. Until then, people see the setup page each time they sign in, and can choose **Set up later**.
- **People who already use email passcodes** have to switch to an authenticator app if their role requires MFA but doesn't allow email passcodes. They stay protected while they switch.

### Permissions

Go to **Settings** -> **Administration Panel** -> **Roles** to choose who can manage the plugin:

- `plugin::strapi-identity.settings.read`: see the settings.
- `plugin::strapi-identity.settings.update`: change the settings, which needs `settings.read` as well. This includes turning MFA off for everyone, so only give it to people you trust with that.

Users don't need either permission to set up MFA on their own account. The setup screens use `GET /strapi-identity/options`, which any signed-in admin can call. It only returns what applies to them, such as whether they have to set up MFA and by when.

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
> Affected users can sign in with a recovery code, use a second one to disable MFA from their profile, and then set it up again. Users without recovery codes need an [admin reset](#resetting-mfa-for-someone-else). Email passcodes are not affected.

### Admin API tokens

Admin API tokens can't complete an MFA prompt, so they are handled separately:

- If the token's owner has set up MFA, the token works without a code. Treat these tokens as sensitive credentials.
- If the [enforcement rules](#enforcement-rules) say that the owner still has to set up MFA, requests are rejected with a `403` once their grace period has ended.

Content API tokens are not affected.

## User guide

### Setting up MFA

1. Click your avatar, then **Profile**.
2. Under **Two-Factor Authentication**, turn on **Enable Two-Factor Authentication**.
3. Enter your password.
4. Scan the QR code with your authenticator app, and enter the 6-digit code it shows.
5. Save your recovery codes in a safe place, such as a password manager. You won't see them again.

If email passcodes are available to you, you can turn on **Enable Email OTP** instead. Email passcodes don't come with recovery codes.

### Signing in

1. Sign in with your email and password as usual.
2. Enter the code from your authenticator app or email. If you have lost your phone, choose **Use recovery code**.

### Replacing your recovery codes

![The Two-Factor Authentication section of a user's profile](https://raw.githubusercontent.com/Link2Twenty/strapi-identity/refs/heads/main/screenshots/user-profile.webp)

Your profile shows how many recovery codes you have left. To get a new set, choose **Generate new codes** and enter a code from your authenticator app, or one of your remaining recovery codes. All of your old codes stop working.

### Resetting MFA for someone else

You need both of the plugin's [permissions](#permissions), and Strapi's permissions to read and update users. Only a Super Admin can reset another Super Admin, and nobody can reset their own MFA this way.

1. Go to **Settings** -> **Administration Panel** -> **Users** and open the user.
2. Under **Two-Factor Authentication**, click **Reset**.

This turns off MFA for the user and signs them out everywhere. They can then sign in with only their password, and set up MFA again.

If your only Super Admin is locked out, someone with access to the server can reset them from Strapi's console:

1. Back up the database.
2. Stop Strapi, because the console uses the same port.
3. Run `npm run strapi console` in your project, and wait for the prompt. If your project has several databases, such as one for each site or customer, open the console for the one that the user is in. The documentation of whatever adds them says how.
4. Run this with the user's email address:

   ```js
   await (async (email) => {
     const user = await strapi.db.query('admin::user').findOne({ where: { email } });
     await strapi.service('plugin::strapi-identity.admin').reset(String(user.id));
   })('you@example.com');
   ```

5. Type `.exit`, and start Strapi again.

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to run the plugin locally, test it and release it. To report a security problem, see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE)
