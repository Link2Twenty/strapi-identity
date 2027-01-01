# Changelog

Notable changes to this plugin, newest first. Versions before 0.8.0 are in the [commit history](https://github.com/Link2Twenty/strapi-identity/commits/main).

## 0.10.3

### Patch Changes

- 68359ce: People who are already signed in when MFA becomes required are sent to the setup page, also if Strapi signs its tokens with another key than `admin.auth.secret`. Before, they saw an almost empty admin panel without an explanation.
- 68359ce: If the plugin is turned off for some requests while it is running, users with MFA can sign in there with their password. Before, they were asked for a code, but there was no page to enter it.

## 0.10.2 - 2026-12-31

### Fixed

- With the [strapi-tenanted](https://github.com/Link2Twenty/strapi-tenanted) plugin, wrong passwords and other attempts are counted for each tenant. Before, someone at one tenant could lock out an admin with the same user ID at another. A correct password at one tenant also reset the count at the others.

## 0.10.1 - 2026-12-29

### Fixed

- The settings page fills the full width of the screen, like Strapi's other settings pages.

## 0.10.0 - 2026-12-29

### Added

- Enforcement rules for each role. MFA can be optional or required, with a grace period, and email passcodes can be allowed or not. The strictest rules apply to users with several roles.
- Users can replace their recovery codes from their profile, which also shows how many they have left.
- Setup now shows an error when a code is wrong.

### Changed

- Setting up MFA asks for the user's current password. If you call `POST /strapi-identity/enable` or `POST /strapi-identity/enable-email` yourself, add `password` to the request body.
- **Enforce MFA** is now the default enforcement rule. If it was on, MFA is still required for everyone straight away.
- `GET /strapi-identity/options` returns what applies to the signed-in user, so `enforce` and `email_enabled` now depend on their roles.

### Fixed

- Danish text is now shown. The file had the wrong language code, so it never loaded.
- Roles with only the `settings.read` permission can open the settings page from the menu. They can see the settings, but not change them.
- Roles with only the `settings.update` permission no longer see a settings page that doesn't load. Give them `settings.read` as well.
- The reset button on a user's page is only shown to people who have every permission it needs.
- The labels in the email settings are translated into every supported language, and "Shipper" is now "Sender".

## 0.9.1 - 2026-12-28

### Fixed

- The verification page clears the code field after a wrong code, so you can type the next one straight away.
- "Reset" and "Are you sure?" now use Strapi's own translations instead of always showing in English.
- The email settings and the hint for turning on an authenticator app are translated into every supported language.
- The two-factor sections on the profile and user pages load more reliably, thanks to an update to `strapi-admin-portal`.

## 0.9.0 - 2026-12-28

Read [Upgrading from 0.8.x](README.md#upgrading-from-08x) before you update.

### Changed

- Strapi 5.67.0 or later is required.
- MFA is tied to each admin session, so users with MFA have to sign in again after the update.
- Users with MFA are asked for a code after resetting their password and when they sign in with SSO.
- TOTP secrets are encrypted in the database.
- Only a Super Admin can reset another Super Admin's MFA, and nobody can reset their own.
- Strapi refuses to start if the plugin can't protect the login routes.

### Fixed

- MFA challenges, recovery codes and email passcodes can only be used once, even by requests sent at the same time.
- Changing the email address in a request no longer gets around the rate limit.
- Email settings can no longer be used to inject headers.
- Closing the setup window part way through removes the unused secret.

## 0.8.1 - 2026-11-24

### Fixed

- An authenticator code can't be used twice.
- Wrong codes are counted per user, with a temporary lockout.
- Enforcement checks the same token that Strapi authenticates.
- Updating the settings without the `enabled` field no longer turns MFA off for everyone.
- Enforcement works when `server.url` is an absolute URL.

## 0.8.0 - 2026-11-18

### Fixed

- Enforced MFA also applies to admin API requests that use a bearer token.
