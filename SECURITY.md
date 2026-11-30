# Security Policy

## Supported versions

This repository publishes the sources of each deployed version of oCCAM's
decision plane, one tag `dp-<first 12 hex of the measurement>` per version.
A fix is a new deployed version with a new tag; an earlier tag is a record
and is never patched or moved.

| Version | Supported |
|---|---|
| the tags whose measurement a region has in service (its `/.well-known/decision-plane-bundle`) | yes |
| earlier tags | no, kept as a record |

## Reporting a vulnerability

Please do not report security vulnerabilities through public GitHub issues,
discussions or pull requests.

Report them privately through GitHub:
[Report a vulnerability](https://github.com/ovh/occam-transparency/security/advisories/new).

**A rebuild that does not reproduce is a security report.** If the binaries
you build from a tag differ from those inside the launch bundle's archive,
if a measurement the release log names has no tag here, or if a tag's
`MANIFEST.json` disagrees with its files, report it privately the same way.

Please include:

- the tag and the measurement
- what you ran, your operating system and `rustc --version`
- the digests you obtained and those you expected
- the impact you observed or expect

## What to expect

- We acknowledge your report.
- We keep you informed of the progress towards a fix.
- Once a fix is deployed, we publish a GitHub security advisory and credit
  you, unless you prefer to stay anonymous.

## Scope

In scope: the code in this repository (the decision plane's sources, the
agent's, the build procedure) and its documentation.

Out of scope:

- the Python SDK: see the
  [occam-sdk security policy](https://github.com/ovh/occam-sdk/blob/main/SECURITY.md);
- vulnerabilities in OVHcloud products and services themselves, the oCCAM
  service included. Report these to the OVHcloud CSIRT
  (csirt@ovhcloud.com) or through the
  [OVHcloud bug bounty program](https://yeswehack.com/programs/ovh).
