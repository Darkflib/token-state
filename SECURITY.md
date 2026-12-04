# Security policy

## Supported versions

Security fixes target the latest release and the `main` branch. Upgrade to the
latest release before reporting a vulnerability.

## Reporting a vulnerability

Email the maintainer at darkflib@gmail.com with a description, affected version,
impact, and reproduction steps. Use synthetic tokens and redact credentials,
local account names, and private paths. Please report vulnerabilities privately
and coordinate disclosure with the maintainer before opening a public issue.

This tool inspects local credentials. Keep its output private and use
`--show-full` only when necessary. Decoded JWT claims are unverified metadata;
they do not prove that a service accepts a token or that its signature is valid.
