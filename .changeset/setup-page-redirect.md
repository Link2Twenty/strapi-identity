---
'strapi-identity': patch
---

People who are already signed in when MFA becomes required are sent to the setup page, also if Strapi signs its tokens with another key than `admin.auth.secret`. Before, they saw an almost empty admin panel without an explanation.
