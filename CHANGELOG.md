# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Built-in `ES_ID` detector for Spanish DNI and NIE numbers, validated with the mod 23 check letter. Other identity documents are still not detected.
- Added `redact`/`restore` with EMAIL, PHONE, CARD (Luhn), IBAN (ISO 13616) and IPV4 detectors, custom `Detector` support, a reversible `Vault`, typed `RedactorError` codes, input size limits and a written threat model.


### Added

- Initial project structure from the factory utility template.
