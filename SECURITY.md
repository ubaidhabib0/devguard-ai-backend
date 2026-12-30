# Reporting a security concern

DevGuard-AI is a development candidate. Include the component, commit or
build number, platform, observed impact and a minimal synthetic example.
Use the repository's Security tab to report privately when available.
If that option is unavailable, ask the maintainer for a private channel
without disclosing details in a public issue.

Never attach real projects, account passwords, access tokens, live URLs
containing personal data, signing keys, verification codes or database dumps.
If a credential was exposed, revoke it at the provider and notify the
maintainer through a private channel.

## Maintainer verification

Reproduce with synthetic data on an isolated instance. Restrict access to
the report, preserve redacted evidence and add a regression test before
closing it. Validate the patched revision through CI and confirm the
deployed version before marking a live issue resolved. Keep staging and
production configuration and credentials separate.
