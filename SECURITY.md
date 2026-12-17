# Security

## Reporting a vulnerability

Report it privately on GitHub: the tab **Security** of this repository, then **Report a vulnerability**. Do not open a public issue.

Say what you did, what happened, what you expected, and which commit and operating system you used.

Never paste credentials, tokens, account identifiers, plan files, state files or the contents of a client repository. A made-up example that shows the same behaviour is enough. A trace made with `INFRA_DEBUG=1` contains paths of your computer, and possibly your user name: read it before you send it.

## Supported versions

There is no stable release. Only the newest commit on `main` is looked at. Do not use the tool for production infrastructure.

## What the tool does with credentials

`infra` stores no credentials. Files of a client repository hold references to secrets, never values, and the tool rejects files with values that look like secrets. If a secret was committed, revoke it at its issuer: deleting it from the repository does not make it safe again.
