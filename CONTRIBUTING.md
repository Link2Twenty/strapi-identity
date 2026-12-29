# Contributing

## Getting started

You need Node.js 22 or 24. From the root of this repository, run:

```bash
npm install
npm run dev
```

This starts the `playground` folder, a small Strapi app with the plugin installed, on http://localhost:1337/admin. The first run sets it up, which takes a minute or so. After that, the plugin is rebuilt whenever you change its source:

- **Server changes** restart Strapi.
- **Admin changes** reload the page in your browser.

To use another port, change `PORT` in `playground/.env`.

### Users

A new playground has MFA turned on and these users. They all have the password `Password123!`.

| Email                   | Role        | MFA                                                                      |
| ----------------------- | ----------- | ------------------------------------------------------------------------ |
| `admin@example.com`     | Super Admin | Not set up                                                               |
| `mfa@example.com`       | Editor      | Authenticator app. The recovery codes are `recover1` to `recover4`.      |
| `lostphone@example.com` | Editor      | Authenticator app, with no recovery codes. Use it to try an admin reset. |
| `author@example.com`    | Author      | Not set up                                                               |

Run `npm run playground:otp` to get the current authenticator codes. Each code and each recovery code works once.

To start again with a new database, stop the playground and run `npm run playground:reset`.

### Emails

The playground prints every email in the terminal, including passcodes. If a mail catcher such as [Mailpit](https://mailpit.axllent.org) is running on `127.0.0.1:1025`, emails go there too.

### Debugging the server

Run `npm run dev -- --inspect`, then start **Attach to the playground** in VS Code. In another debugger, connect to `127.0.0.1:9230`.

## Checking your changes

Run `npm run check` before you open a pull request. It checks formatting, lints, checks types, runs the unit and integration tests, and verifies the package.

| Command                    | What it does                                                            |
| -------------------------- | ----------------------------------------------------------------------- |
| `npm run format`           | Formats every file.                                                     |
| `npm run lint`             | Runs ESLint.                                                            |
| `npm run test:ts`          | Checks types.                                                           |
| `npm test`                 | Runs the unit tests with a mocked Strapi.                               |
| `npm run test:integration` | Starts the playground with a temporary database and tests it over HTTP. |
| `npm run test:e2e`         | Tests the playground's admin panel in Chromium.                         |

The test commands rebuild the plugin if you have changed it. Stop `npm run dev` before running the integration or browser tests, because they use the same playground files.

To run a single integration test, use part of its name. This doesn't rebuild the plugin, so run `npm run test:integration` once first.

```bash
node --test --test-name-pattern="password reset" tests/integration/security.test.mjs
```

The browser tests are not part of `npm run check`, but they do run on every pull request. If Chromium doesn't start on Linux, install the system libraries it needs with `sudo npx playwright install-deps chromium`.

## Translations

Text lives in `admin/src/translations`. When you add a key, add it to every locale. If you can't translate it, add it to `en.json` only and list it under `UNTRANSLATED` in `tests/unit/translations.test.mjs`.

## Website

The website and its documentation are in the `website` folder. To see your changes as you make them, run `npm --prefix website install` once, then `npm run website`.

The docs pages are MDX files in `website/src/content/docs`. A new page also needs a line in `website/src/site.ts`, which sets the order of the menu.

If you change how a screen looks, run `npm run website:screenshots` to take the screenshots again. It uses the playground with a temporary database.

## Releasing

1. Move the changes under **Unreleased** in `CHANGELOG.md` to a new version, and commit.
2. Run `npm version <patch|minor|major>`. It runs `npm run check` first, then pushes the commit and tag.
3. Run `npm publish`. It makes a new build before publishing.
