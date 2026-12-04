# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **Report a vulnerability** option on the
repository's Security tab (private vulnerability reporting). Do not open a public issue for a
security problem.

Include the affected version or commit, steps to reproduce, and the impact you expect. Do not include
real credentials, firewall configuration files or logs.

## Scope

SecWatch is a read-only monitor. Reports about any of these are especially welcome:

- a code path that writes to or changes the firewall
- secrets (API keys, passwords, certificates) reaching a model, a log line, an API response or a notification
- the web UI accepting cross-site requests or unexpected `Host` headers
- unsafe handling of data returned by the firewall or by a model

Known limitations, such as the web UI having no login of its own, are listed in the
[README](README.md#limitations).
