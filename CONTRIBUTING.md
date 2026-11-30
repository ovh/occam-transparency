# Contributing to occam-transparency

Thank you for your interest. Issues are welcome.

This project follows OVHcloud's [Code of Conduct](CODE_OF_CONDUCT.md): by
taking part, you agree to respect it.

## How this repository works

This repository is **written by oCCAM's deployment, never by hand**. Each
deployed version of the decision plane adds one commit holding the sources
its binaries were built from, byte for byte, and the tag
`dp-<first 12 hex of the measurement>`. History is never rewritten and a tag
never moves.

So no pull request is merged here: a change to these files would no longer
be the sources of the deployed binaries. oCCAM is developed in OVHcloud's
internal repository; a change made there reaches this repository with the
next deployed version.

## Reporting a problem

Open an issue for a procedure that is unclear or does not run, with the
tag, your operating system, `rustc --version`, what you ran and what you
expected. A proposal for oCCAM's code is welcome as an issue too: describe
the change, or link a branch of yours.

A rebuild that **does not reproduce** (other digests than the archive's) and
any **security** problem are never issues: see [SECURITY.md](SECURITY.md).

## Licence

By contributing, you agree that your contribution is licensed under the
Apache License 2.0, as the rest of this repository (`LICENSE`).
