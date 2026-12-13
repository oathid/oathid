# Security policy

OathId is an identity server. A security problem in OathId can put the accounts of
many persons at risk. Thus each report gets attention from the maintainers.

## Report a vulnerability

Do not open a public issue, a discussion or a pull request for a vulnerability.

Report each vulnerability privately through GitHub private vulnerability reporting:

1. Open [the security advisories of the repository](https://github.com/oathid/oathid/security/advisories/new).
2. Write the report. Give the version or the commit, the steps to reproduce the
   problem, and its effect.
3. Submit the report. Only the maintainers can read it.

During the developer preview, the repository is private. If you cannot open the link,
send a private message to a maintainer in [MAINTAINERS.md](MAINTAINERS.md). In the
message, tell the maintainer that you have a security report. Do not send the details
in that message.

## What occurs after a report

1. A maintainer sends a first reply in 14 days or less.
2. The maintainers examine the report and tell you if they accept it.
3. The maintainers prepare a correction in a private fork. They tell you the planned
   release date.
4. The maintainers publish a release and a GitHub security advisory. The advisory gives
   your name, if you want it.

Do not disclose the vulnerability before the advisory is public.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (developer preview) | Yes. Corrections go into the next 0.1 or 0.2 release. |

A developer preview is not for production use.

## Scope

These items are in scope:

- The `oathid` server, its CLI and its container images
- The Compose stack in `deploy/`, but not its public development secrets

Report a problem of the first-party UIs or the npm packages in the repository
`oathid/sdk-node`.

The development stack uses public secrets and plain HTTP on `localhost` by design. Do
not report these.
