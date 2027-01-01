# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1](https://github.com/joshtgl/blockmerge/compare/v0.2.0...v0.2.1) - 2027-01-01

### Fixed

- *(deps)* update rust dependencies ([#45](https://github.com/joshtgl/blockmerge/pull/45))
- *(deps)* update rust crate tokio to 1.55.1 ([#43](https://github.com/joshtgl/blockmerge/pull/43))

## [0.2.0](https://github.com/joshtgl/blockmerge/compare/v0.1.3...v0.2.0) - 2026-12-29

### Added

- [**breaking**] remove blockmerge-web
- serve lists, lookups and status from the daemon
- [**breaking**] generate any number of named lists
- allowlist the current addresses of DNS names
- record last generation metadata in state file
- add Nix flake, package and NixOS module

### Fixed

- *(deps)* update rust dependencies
- *(deps)* update rust dependencies ([#36](https://github.com/joshtgl/blockmerge/pull/36))
- *(deps)* resolve RustSec advisories
- *(deps)* update rust dependencies
- make the state file world-readable
- use the async reqwest client
- *(deps)* update rust crate static-web-server to 2.44.2 ([#23](https://github.com/joshtgl/blockmerge/pull/23))
- *(deps)* update rust dependencies ([#19](https://github.com/joshtgl/blockmerge/pull/19))
- *(deps)* update rustls, rustls-webpki, webpki-root-certs, h2 and libz-sys for security advisories
- *(geoip)* handle fallible ZipFile::name() in zip v9
- *(deps)* update rust crate zip to v9
- *(deps)* update rust dependencies ([#13](https://github.com/joshtgl/blockmerge/pull/13))

### Other

- *(deps)* update github actions
- describe the API
- describe named lists and how to upgrade
- *(deps)* lock file maintenance flake.lock ([#41](https://github.com/joshtgl/blockmerge/pull/41))
- *(deps)* lock file maintenance cargo.lock ([#40](https://github.com/joshtgl/blockmerge/pull/40))
- *(deps)* update dependency cargo-zigbuild to 0.25.0 ([#39](https://github.com/joshtgl/blockmerge/pull/39))
- *(deps)* update alpine docker tag to v3.25.1 ([#38](https://github.com/joshtgl/blockmerge/pull/38))
- *(deps)* update debian docker tag to v13.8 ([#37](https://github.com/joshtgl/blockmerge/pull/37))
- *(renovate)* automerge lock file maintenance
- *(deps)* update dependency release-plz to 0.5.0
- *(deps)* update dependency cargo-deny to 0.22.0
- Merge pull request #31 from joshtgl/fix/security-advisories
- *(renovate)* open automerge PRs without waiting for branch checks
- Add the MIT and Apache-2.0 licence texts
- Merge pull request #28 from joshtgl/renovate/cargo-lock-maintenance
- update serde_json dependency
- check security advisories in a separate scheduled workflow
- *(deps)* lock file maintenance cargo.lock
- *(deps)* lock file maintenance flake.lock
- *(deps)* update cachix/install-nix-action action to v32
- deny panicking code with clippy
- *(config)* migrate config renovate.json
- Merge pull request #22 from joshtgl/renovate/release-plz-0.x
- Merge pull request #21 from joshtgl/renovate/cargo-zigbuild-0.x
- *(deps)* update dependency release-plz to 0.4.0
- *(deps)* update dependency cargo-zigbuild to 0.24.0
- *(deps)* update github actions
- *(deps)* update debian docker tag to v13.7 ([#20](https://github.com/joshtgl/blockmerge/pull/20))
- *(deps)* update alpine docker tag to v3.24.4 ([#17](https://github.com/joshtgl/blockmerge/pull/17))
- *(deps)* lock file maintenance cargo.lock
- enable lock file maintenance and advisory checks
- *(deps)* update github actions ([#12](https://github.com/joshtgl/blockmerge/pull/12))
- *(deps)* update github actions ([#9](https://github.com/joshtgl/blockmerge/pull/9))

## [0.1.3](https://github.com/joshtgl/blockmerge/compare/v0.1.2...v0.1.3) - 2026-08-21

### Added

- implement conditional downloads, do not re-download if list not modified

## [0.1.2](https://github.com/joshtgl/blockmerge/compare/v0.1.1...v0.1.2) - 2026-08-21

### Added

- reduce memory usage, manually union ip lists and subtract allowlists

## [0.1.1](https://github.com/joshtgl/blockmerge/compare/v0.1.0...v0.1.1) - 2026-08-19

### Fixed

- *(deps)* adapt to sha2 and static-web-server API changes
- *(deps)* update rust dependencies
- *(deps)* update rust dependencies

### Other

- enable crate publishing

## [0.1.0](https://github.com/joshtgl/blockmerge/releases/tag/v0.1.0) - 2026-08-19

### Added

- initial commit, tool that can generate blocklists

### Other

- add license, description, authors
