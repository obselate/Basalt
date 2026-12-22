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

Default verification builds use deterministic development keys for QEMU testing. Production releases require external release keys generated and stored outside the repository via `dotnet run scripts/release.cs -- keygen` and `build` (or `Basalt.ImageBuilder --release-signing --release-keys-dir`). Reproducible unsigned verification builds use public anchors only via `--release-anchors-dir`. UEFI Secure Boot enrollment is optional, and development keys must never be enrolled on production hardware.
