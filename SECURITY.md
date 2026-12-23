# Security Policy

## Reporting a Vulnerability

We prefer suspected vulnerabilities to be submitted privately through GitHub Private Vulnerability Reporting on this repository rather than through public issues.

Include the affected component, architecture (`x86_64` or `ARM64`), commit SHA or release version, and minimal reproduction steps.

## Scope

Security reports cover:

- `src/Basalt.Kernel/` and `src/Basalt.ZeroCore/`
- `user/Base/` (the seven Base OS Ring-3 services and shared code)
- `user/Sdk/` and `tools/Basalt.ImageBuilder/`

Test fixtures under `user/Verify/` are out of scope for production security guarantees.

## Known Security Limits

- **Recovery-slot pairing.** Fallback to `\EFI\BASALT.PREV` checks signatures on the previous service set but continues running the newer kernel already started by firmware. Use `install rollback` to restore a matched kernel and service pair.
- **Secure Boot revocation of v0.1.0.** Signed v0.1.0 kernels are not yet revoked via a UEFI `dbx` update, so write access to the EFI System Partition allows replacing the v0.1.1 kernel with a signed v0.1.0 binary.

## Development Keys Notice

Default verification builds use deterministic development keys for QEMU testing. Production releases require external release keys generated and stored outside the repository via `dotnet run scripts/release.cs -- keygen` and `build` (or `Basalt.ImageBuilder --release-signing --release-keys-dir`). Reproducible unsigned verification builds use public anchors only via `--release-anchors-dir`. UEFI Secure Boot enrollment is optional. Development keys are publicly derivable from the repository and are intended only for disposable test environments.
