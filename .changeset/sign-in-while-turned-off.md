---
'strapi-identity': patch
---

If the plugin is turned off for some requests while it is running, users with MFA can sign in there with their password. Before, they were asked for a code, but there was no page to enter it.
