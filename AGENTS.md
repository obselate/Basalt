# Basalt Agent Directory

Read `docs/engineering-invariants.md` before designing or editing code. Consult the relevant specification before modifying a subsystem. Preserve all existing implementation and verification requirements.

## Documentation

| Path | Scope |
| --- | --- |
| `docs/engineering-invariants.md` | Required memory, scheduling, driver and verification rules |
| `docs/architecture.md` | Kernel ABI, service responsibilities and Base OS contents |
| `docs/base-os-catalog.json` | Machine-checked project inventory, platform evidence, limits and remaining work |
| `docs/try-basalt.md` | Building the x64 ISO and booting the console in QEMU or VMware |
| `docs/faq.md` | Common questions on installation, RAM-disk mode and permissions |
| `docs/release-status.md` | Tested platforms and current limits |
| `docs/roadmap.md` | Release requirements and optional package maturity |
| `docs/verification.md` | Toolchain, build commands, QEMU checks and release builds |

When the private engineering archive is present, also read the full `Review/engineering/engineering-invariants.md` before design or code edits. For subsystem work, consult the archived architecture, kernel proof specifications and disk or package design as applicable. Use the current catalog for release status.

## Repository layout

| Path | Responsibility |
| --- | --- |
| `global.json`, `Directory.Build.props`, `build/` | SDK and toolchain versions, warnings as errors |
| `src/Basalt.Kernel/`, `src/Basalt.ZeroCore/` | x86_64 and ARM64 kernel and minimal core library |
| `user/Sdk/`, `samples/` | C# and C bindings, runtime, SDK, drivers and example applications |
| `user/Base/` | Seven boot services and their shared code |
| `user/Packages/` | Experimental packages excluded from the Base OS |
| `user/Verify/` | Test services, kernel checks and guest binaries |
| `tests/Basalt.Kernel.Tests/` | 25 suites, the 100,000-step ABI model test and a 50,000-operation fuzzer |
| `tools/Basalt.ImageBuilder/` | Native compilation, signing and disk images |
| `tools/Basalt.Sdk.Cli/` | Project creation, build, packaging and local testing |
| `tools/Basalt.Verify/`, `scripts/` | Source audits, image checks, QEMU/VMware launchers and release automation (`verify.sh`, `release.cs`, `run-qemu.*`) |

## Non-Negotiable Rules

- **Kernel design** Never introduce legacy PC fallbacks, single-core globals, fixed periodic ticks in `mode=boot`, or temporary shortcuts that violate `docs/engineering-invariants.md`.
- **Base OS contents** Keep `user/Base/` and the Base OS ESP restricted to the kernel, `BOOT.CFG`, and the 7 Base SIPs. Update `docs/base-os-catalog.json` whenever projects, Base OS limits, console nouns, or tracked gaps change (`BaseOsCatalogAudit` fails on drift).
- **File ownership** Split files strictly along clear ownership and subsystem boundaries rather than bundling unrelated logic into monoliths or loose `tools/*.cs` scripts. Do not impose arbitrary per-file or total line-count caps.
- **XML documentation** Every type, enum, enum member, field, constant, property, indexer, constructor, method, `<typeparam>`, `<param>`, and non-void `<returns>` across all 39 compiled assemblies (including both `x86_64` and `ARM64` `Basalt.Kernel` builds) must have `///` XML docs (`0` warnings, `0` non-`///` comments).
- **Warnings as errors** Treat any compiler, NativeAOT, assembler, linter, MSBuild or linker warning as a failure even when a command returns 0. Keep `dotnet build -warnaserror`, `clang -Werror`, `lld-link /WX` and `gslint --strict`. Never use `<NoWarn>` or `#pragma warning disable`.
- **Deterministic builds** Never create separate test kernel builds. One `BOOTX64.EFI` and one `BOOTAA64.EFI` plus deterministic Ring-3 `SIP`s and foreign test binaries must pass `/Brepro` and `--build-id=none` matching SHA-256 rebuilds and select runtime profiles via `\EFI\BASALT\BOOT.CFG` or UEFI `LoadOptions`.
- **Verification before merge** Work on a feature branch (no worktrees), run `bash scripts/verify.sh`, and merge to `main` only when every gate exits `0`.
- **Documentation style** Use direct technical prose with zero em-dashes, en-dashes, semicolons, dollar signs, emojis, or overused reproducibility clichés.

## Verification

Use `bash scripts/verify.sh catalog` to check the inventory. Run `bash scripts/verify.sh` before merge. Confirm that both live architecture suites ran. See [build and verification](docs/verification.md) for focused checks and [VerifyOptions.cs](tools/Basalt.Verify/VerifyOptions.cs) for all supported modes.
