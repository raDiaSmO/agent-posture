# Security policy

agent-posture reads files written by strangers, so a flaw that lets one of them turn it
against you is a security issue: a file that makes it run code, write to disk, reach the
network, read outside the path it was given, print a secret of a kind it recognizes or drive
the terminal, or one that breaks a check without the FS02 finding the README promises.

A hostile pattern it does not know yet is a limitation, not a vulnerability: open an issue.

## Reporting

Use GitHub's private reporting: the **Security** tab of this repository, then **Report a
vulnerability**. Do not open a public issue for it. Include the commit you tested and a file
or steps that reproduce it.

Only the latest commit on `main` is supported.
