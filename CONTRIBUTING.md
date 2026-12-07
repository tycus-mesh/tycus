# Contributing to Tycus

Tycus is **open source, not open contribution**.

Bug reports, security reports, interoperability test results, and protocol feedback are very welcome via issues and discussions. However, we generally do not accept unsolicited pull requests.

## Why

Tycus ships both permissive core crates/specs (`MIT OR Apache-2.0` / `Apache-2.0`) and a copyleft mobile/desktop application (`AGPL-3.0-or-later`) that is also distributed through app stores and alongside Circuit Dojo hardware. Keeping copyright ownership cleanly consolidated with Circuit Dojo LLC avoids licensing conflicts (such as Apple App Store terms vs. third-party AGPLv3 copyright) and keeps the security-critical core tightly reviewed.

## Exceptions

If a pull request is ever invited or accepted, contributors will be asked to sign a Contributor License Agreement (CLA) granting Circuit Dojo LLC the rights needed to distribute the contribution across all supported platforms and licensing tiers.

## Licensing overview

See [LICENSE](LICENSE) for the full breakdown:

- `spec/` — `Apache-2.0`
- Core crates, daemon, simulator, fuzzers, benchmarks, scripts, and tools — `MIT OR Apache-2.0`
- `app/`, `crates/app-core/`, `crates/app-ffi/` — `AGPL-3.0-or-later`
