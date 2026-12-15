# Basalt Agent Directory

Basalt is a capability-based hybrid microkernel operating system built in `.NET 11` NativeAOT (`C# 15` in Ring 0 with `Basalt.ZeroCore`, `G#` in Ring 3 `SIPs`, Vulkan-only graphics and compute, hardware `IOMMU` isolation, and Ring-3 Pico-processes). Read the relevant specification below before designing or modifying any subsystem.

## Documentation Directory

| Document | Path | When to Read |
|---|---|---|
| **Engineering Invariants (`MUST` / `NEVER`)** | `docs/engineering-invariants.md` | Read first before any design or code edit. Lists banned shortcuts, mandatory first-time-right designs, modularity limits (`VER-02`), and the Pre-Stage-3 remediation gate |
| **OS Architecture Specification** | `docs/architecture.md` | Read for system topology, Ring-0/Ring-3 boundary, virtual memory split, Ring-3 Vulkan GPU capsule, and foreign Pico-process Library-OS design |
| **Six-Stage Kernel Proof Specifications** | `docs/kernel-proof-specifications.md` | Read for the 2020+ `x86_64` hardware floor, 64-bit generational handle layout, 15-call syscall ABI, virtual address table, five verification pillars, and Stage 1 to 6 pass gates |
| **Quickstart and Build Guide** | `README.md` | Read for installed toolchain prerequisites, verified milestone status, and verification commands |

## Repository Layout

| Path | Responsibility |
|---|---|
| `global.json` | Pins `.NET 11.0.100` SDK (`latestPatch`) and `Gsharp.NET.Sdk 0.6.85` |
| `Directory.Build.props` | Enforces `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` and `<MSBuildTreatWarningsAsErrors>true</MSBuildTreatWarningsAsErrors>` across all `.csproj` and `.gsproj` projects |
| `src/Basalt.ZeroCore/` | Minimal `<NoStdLib>true</NoStdLib>` core library for zero-GC Ring-0 `C# 15` and Ring-3 `G#` `SIPs` |
| `src/Basalt.Kernel/` | Ring-0 dual-architecture (`x86_64` and `ARM64`) capability microkernel (`Uefi/`, `Arch/`, `Arch/x86_64/`, `Arch/Arm64/`, `Platform/`, `Sync/`, `Capabilities/`, `Memory/`, `Ipc/`, `Io/`, `Tasks/`, `Sched/`, `Audit/`) |
| `user/` | Four-tier Ring-3 layout (`Sdk/`, `Base/`, `Packages/`, `Verify/`) with `G#` NativeAOT `SIPs` (`SUPERVISOR`, `NVME`, `AHCI`, `FS`, `XHCI`, `NET`, `CONSOLE`, plus optional desktop/PicoHost packages and verification harnesses), per-SIP VMO heap (`Basalt.Sip.Heap`), ReadyToRun runtime (`Basalt.Sip.Runtime`), `x64` and `arm64` syscall stubs, and unmodified foreign test guests |
| `tests/Basalt.Kernel.Tests/` | Dual-target Linux host unit tests (22 suites including `AcpiMadt`, `TicklessPolicy`, `PeImageLoader`, `ChannelStore` IPC/wait-set/linear-move, 8-thread parallel spinlock and revoke-race stress, `PicoTrap` reflection/validation, `AcpiIommu`/`PciConfig`/`IommuDomainStore` VT-d/AMD-Vi/SMMUv3 tests, `FrozenTaskSnapshot`/epoch-cache/ABI hardening, `AbiModelOracleTests` 100,000-step stateful differential ABI model checker, Zircon/NT universal dynamic scaling Suite 21, ARM64 ACPI `IORT` and `SMMUv3` Suite 22, plus a 50,000-step deterministic seeded fuzzer over pure Ring-0 modules with zero `#if`) |
| `tools/Basalt.ImageBuilder/` | Modular `.NET 11` build tool driving `ilc 11.0.0` (`x64` and `arm64`), `clang -Werror`, `lld-link /Brepro /WX`, `ld.lld --build-id=none`, `Gsharp.NET.Sdk` `SIP` builds, foreign guest builds, and pure-C# deterministic `256 MiB` GPT/FAT32 UEFI ESP packing (`Fat32PartitionWriter.cs`, zero `mtools` dependency) |
| `tools/Basalt.Verify/` | Modular `.NET 11` verification suite (`PeImageAudit`, `XmlDocCoverageAudit`, `SourceHygieneAudit`, `InvariantCodeAudit`, `TelemetryParser`, `QemuCheckRunner`, `QemuArm64CheckRunner`, `DesktopFrameRenderer`) |
| `scripts/verify.sh` | Top-level entry script running documentation lint and the full `Basalt.Verify` pipeline with `-warnaserror` |
| `build/Basalt.Toolchain.csproj` | Restores pinned `runtime.linux-x64.microsoft.dotnet.ilcompiler` (`11.0.0`) |

## Non-Negotiable Rules

- **Build first-time-right:** Never introduce legacy PC fallbacks, single-core globals, fixed periodic ticks in `mode=boot`, or temporary shortcuts that violate `docs/engineering-invariants.md`.
- **Single-responsibility files (`VER-02`):** Split files strictly along clear ownership and subsystem boundaries rather than bundling unrelated logic into monoliths or loose `tools/*.cs` scripts. Do not impose arbitrary per-file or total line-count caps.
- **100% XML documentation and zero narration comments:** Every type, enum, enum member, field, constant, property, indexer, constructor, method, `<typeparam>`, `<param>`, and non-void `<returns>` across all 28 compiled assemblies (including both `x86_64` and `ARM64` `Basalt.Kernel` builds) must have `///` XML docs (`0` warnings, `0` non-`///` comments).
- **Warnings treated as errors everywhere (`VER-01`):** `Directory.Build.props`, `dotnet build -warnaserror`, `clang -Werror`, `lld-link /WX`, and `gslint --strict` enforce zero warnings across C#, G#, MSBuild, assembly, and PE32+ linking with no `<NoWarn>` or `#pragma warning disable` suppressions.
- **One binary per architecture, deterministic builds:** Never create separate test kernel builds. One `BOOTX64.EFI` and one `BOOTAA64.EFI` plus deterministic Ring-3 `SIP`s and foreign test binaries must pass `/Brepro` and `--build-id=none` matching SHA-256 rebuilds and select runtime profiles via `\EFI\BASALT\BOOT.CFG` or UEFI `LoadOptions`.
- **Verification before merge:** Work on a feature branch (no worktrees), run `bash scripts/verify.sh`, and merge to `main` only when every gate exits `0`.
- **Markdown and XML doc style:** Use direct technical prose with zero em-dashes, en-dashes, semicolons, dollar signs, emojis, or overused reproducibility clichés.

## Verification Commands

```sh
bash scripts/verify.sh
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage1
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage2 --seed 0x123456789ABCDEF0
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage3a
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage3b
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage4
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage5
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- stage6
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- boot
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- arm64-checks
dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release
```
