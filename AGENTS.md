# Basalt Agent Directory

Basalt is a capability-based microkernel operating system built in `.NET 11` NativeAOT (`C# 15` in Ring 0 with `Basalt.ZeroCore`, `G#` in Ring 3 `SIPs`, hardware `IOMMU` isolation, and optional Ring-3 Vulkan and Pico-process packages). Read the relevant specification below before designing or modifying any subsystem.

## Documentation Directory

| Document | Path | When to Read |
|---|---|---|
| **Engineering Invariants (`MUST` / `NEVER`)** | `docs/engineering-invariants.md` | Read first before any design or code edit. Lists banned shortcuts, mandatory first-time-right designs, modularity limits (`VER-02`), and tier rules (`TIER-01`) |
| **OS Architecture Specification** | `docs/architecture.md` | Read for the hard Base OS boundary (`TIER-01`), Ring-0 requirements (`ARCH-K01..K07`), bare-minimum Base SIP contracts (`ARCH-B01..B06`), and `.bpkg` extension contracts |
| **Base OS Catalog and Gap Ledger** | `docs/base-os-catalog.json` | Machine-checked inventory of all 40 projects, 7 Base SIP ESP binaries, console nouns, verified subsystems, bounded limits, and remaining bare-metal qualification items |
| **v1.0 Base OS Roadmap** | `docs/roadmap.md` | Read for `BasaltFS v2` disk layout, hybrid `Ed448 + ML-DSA-87` (`BSLTSIG2`) `.bpkg` v2 design, completed Milestones 1 to 10 and SDK Phases 1 to 5, and remaining bare-metal qualification |
| **Six-Stage Kernel Proof Specifications** | `docs/kernel-proof-specifications.md` | Read for the universal 64-bit `x86_64` and `ARM64` hardware floor, 64-bit generational handle layout, frozen 15-call syscall ABI, virtual address table, and verification gates |
| **Quickstart and Build Guide** | `README.md` | Read for toolchain prerequisites, verified status summary, and verification commands |

## Repository Layout

| Path | Responsibility |
|---|---|
| `global.json` | Pins `.NET 11.0.100` SDK (`latestPatch`) and `Gsharp.NET.Sdk 0.6.85` |
| `Directory.Build.props` | Enforces `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` and `<MSBuildTreatWarningsAsErrors>true</MSBuildTreatWarningsAsErrors>` across all `.csproj` and `.gsproj` projects |
| `src/Basalt.ZeroCore/` | Minimal `<NoStdLib>true</NoStdLib>` core library for zero-GC Ring-0 `C# 15` and Ring-3 `G#` `SIPs` |
| `src/Basalt.Kernel/` | Ring-0 dual-architecture (`x86_64` and `ARM64`) capability microkernel (`Uefi/`, `Arch/`, `Arch/x86_64/`, `Arch/Arm64/`, `Platform/`, `Sync/`, `Capabilities/`, `Memory/`, `Ipc/`, `Io/`, `Tasks/`, `Sched/`, `Audit/`) |
| `user/` | Four-tier Ring-3 layout (`Sdk/`, `Base/`, `Packages/`, `Verify/`) with Layer-0 C#/C11 ABI (`Basalt.Sdk.Abi`, `include/basalt_abi.h`), CLR-compatible `Basalt.Sdk`, standalone MSBuild SDK and Full-BCL `.NET 11` NativeAOT PAL (`user/Sdk/Build/`, `user/Sdk/Pal/`), `Basalt.BaseInternal`, 7 Base `G#` NativeAOT `SIPs` (`SUPERVISOR`, `NVME`, `AHCI`, `FS`, `XHCI`, `NET`, `CONSOLE`), optional packages (`Basalt.Desktop.Sdk`, desktop compositor/GPU/shell, `PicoHost`, `Iwlwifi`, `SurfaceSam`), verification harnesses (`Basalt.Verify.PkgFixture` and `KERNCHK`/`SYSQUAL`), per-SIP VMO heap (`Basalt.Sip.Heap`), ReadyToRun runtime (`Basalt.Sip.Runtime`), `x64`/`arm64` syscall stubs, and unmodified foreign test guests |
| `samples/` | Standalone SDK sample apps, services, and drivers (`HelloApp`, `EchoService`, `MinimalDriver`, `FullBclCSharpApp`, `FullBclFSharpApp`) |
| `tests/Basalt.Kernel.Tests/` | Dual-target Linux host unit tests (25 suites including `AcpiMadt`, `TicklessPolicy`, `PeImageLoader`, `ChannelStore` IPC/wait-set/linear-move, 8-thread parallel spinlock and revoke-race stress, `PicoTrap` reflection/validation, `AcpiIommu`/`PciConfig`/`IommuDomainStore` VT-d/AMD-Vi/SMMUv3 tests, `FrozenTaskSnapshot`/epoch-cache/ABI hardening, `AbiModelOracleTests` 100,000-step stateful differential ABI model checker, Suite 21 Zircon/NT dynamic scaling, Suite 22 ARM64 `IORT`/`SMMUv3`, Suite 23 RFC 8032 `Ed448` + FIPS 204 `ML-DSA-87` (`BSLTSIG2`) `.bpkg` v2, Suite 24 Authenticode/Secure Boot installer, Suite 25 adversarial ACPI/S5/FlightRecorder/QR corpus, `BasaltSdkTests`, plus a 50,000-step seeded fuzzer with zero `#if`) |
| `tools/Basalt.ImageBuilder/` | Modular `.NET 11` build tool driving `ilc 11.0.0` (`x64` and `arm64`), `clang -Werror`, `lld-link /Brepro /WX`, `ld.lld --build-id=none`, `Gsharp.NET.Sdk` `SIP` builds, PE32+ Authenticode, UEFI Secure Boot, `Ed448 + ML-DSA-87` (`BSLTSIG2`) `.bpkg` v2 and Base OS OTA bundle signing, foreign guest builds, and pure-C# deterministic `256 MB` GPT/FAT32 UEFI ESP packing (`Fat32PartitionWriter.cs`) |
| `tools/Basalt.Sdk.Cli/` | Standalone external developer CLI (`basalt-sdk new`, `build`, `pack`, `sign`, `keygen`, `run`) targeting `zero-gc` (`C#`/`G#`) and `full-bcl` (`C#`/`F#`) profiles |
| `tools/Basalt.Verify/` | Modular `.NET 11` verification suite (`PeImageAudit`, `XmlDocCoverageAudit`, `SourceHygieneAudit`, `InvariantCodeAudit`, `BaseOsCatalogAudit`, `TelemetryParser`, `QemuCheckRunner`, `QemuArm64CheckRunner`, `DesktopFrameRenderer`) |
| `scripts/verify.sh` | Top-level entry script running Markdown/JSON docs lint and the full `Basalt.Verify` pipeline with `-warnaserror` |
| `build/Basalt.Toolchain.csproj` | Restores pinned `runtime.linux-x64.microsoft.dotnet.ilcompiler`, `Microsoft.DotNet.ILCompiler`, and `Microsoft.NETCore.App.Runtime.NativeAOT.win-x64`/`win-arm64` (`11.0.0`) |

## Non-Negotiable Rules

- **Build first-time-right:** Never introduce legacy PC fallbacks, single-core globals, fixed periodic ticks in `mode=boot`, or temporary shortcuts that violate `docs/engineering-invariants.md`.
- **Enforce the Base OS hard line (`TIER-01`):** Keep `user/Base/` and the Base OS ESP restricted to the kernel, `BOOT.CFG`, and the 7 Base SIPs. Update `docs/base-os-catalog.json` whenever projects, Base OS limits, console nouns, or tracked gaps change (`BaseOsCatalogAudit` fails on drift).
- **Single-responsibility files (`VER-02`):** Split files strictly along clear ownership and subsystem boundaries rather than bundling unrelated logic into monoliths or loose `tools/*.cs` scripts. Do not impose arbitrary per-file or total line-count caps.
- **100% XML documentation and zero narration comments:** Every type, enum, enum member, field, constant, property, indexer, constructor, method, `<typeparam>`, `<param>`, and non-void `<returns>` across all 39 compiled assemblies (including both `x86_64` and `ARM64` `Basalt.Kernel` builds) must have `///` XML docs (`0` warnings, `0` non-`///` comments).
- **Warnings treated as errors everywhere (`VER-01`):** `Directory.Build.props`, `dotnet build -warnaserror`, `clang -Werror`, `lld-link /WX`, and `gslint --strict` enforce zero warnings across C#, G#, MSBuild, assembly, and PE32+ linking with no `<NoWarn>` or `#pragma warning disable` suppressions.
- **One binary per architecture, deterministic builds:** Never create separate test kernel builds. One `BOOTX64.EFI` and one `BOOTAA64.EFI` plus deterministic Ring-3 `SIP`s and foreign test binaries must pass `/Brepro` and `--build-id=none` matching SHA-256 rebuilds and select runtime profiles via `\EFI\BASALT\BOOT.CFG` or UEFI `LoadOptions`.
- **Verification before merge:** Work on a feature branch (no worktrees), run `bash scripts/verify.sh`, and merge to `main` only when every gate exits `0`.
- **Markdown, JSON, and XML doc style:** Use direct technical prose with zero em-dashes, en-dashes, semicolons, dollar signs, emojis, or overused reproducibility clichés.

## Verification Commands

```sh
bash scripts/verify.sh
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- catalog
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- early-boot
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- memory-caps --seed 0x123456789ABCDEF0
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- smp-preempt
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- ipc-supervisor
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- pico-isolation
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- iommu-dma
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- abi-chaos
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- quota-fairness
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- full-bcl
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- boot
dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- arm64-checks
dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release
```
