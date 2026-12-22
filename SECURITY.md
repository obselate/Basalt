# Security Policy

## Reporting a Vulnerability

Use GitHub Private Vulnerability Reporting on this repository to submit security reports privately. Do not open public issues for suspected vulnerabilities.

Include the affected component, architecture (`x86_64` or `ARM64`), commit SHA or release version, and minimal reproduction steps.

## Scope

Security reports cover:

- `src/Basalt.Kernel/` and `src/Basalt.ZeroCore/`
- `user/Base/` (the seven Base OS Ring-3 services and shared code)
- `user/Sdk/` and `tools/Basalt.ImageBuilder/`

Experimental packages under `user/Packages/` and test fixtures under `user/Verify/` are out of scope for production security guarantees.

## Development Keys Notice

Verification builds use deterministic development keys for QEMU testing. Production releases require external release signing keys supplied via `--release-signing` and `--release-keys-dir`. Do not enroll development keys on production hardware.
