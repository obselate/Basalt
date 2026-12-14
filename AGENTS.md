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
| `src/Basalt.Kernel/` | Ring-0 `x86_64` capability microkernel (`Uefi/`, `Arch/x86_64/`, `Platform/`, `Sync/`, `Capabilities/`, `Memory/`, `Ipc/`, `Io/`, `Tasks/`, `Sched/`, `Audit/`) |
| `user/` | Ring-3 `G#` NativeAOT `SIPs` (`Basalt.Sip.Supervisor`, `Basalt.Sip.RingBench`, `Basalt.Sip.PicoHost`, `Basalt.Sip.NvmeDriver`, `Basalt.Sip.Fs`, `Basalt.Sip.Shell`, `Basalt.Sip.GpuDriver`, `Basalt.Sip.Compositor`, `Basalt.Sip.AbiFuzzer`, `Basalt.Sip.ChaosInspector`, `Basalt.Sip.AbiClient`, `Basalt.Sip.Wave3Probe`), Ring-3 VMO-backed per-SIP heap and ReadyToRun runtime (`Runtime/Basalt.Sip.Runtime`, `Interop/Basalt.Sip.Heap`), unmodified foreign guests and apps (`Guests/guest_elf.S`, `Guests/guest_pe.S`, `Guests/app_linux_vulkan.S`, `Guests/app_win64_gamecore.S`, `Guests/win64_*.def`), shared `Common/` ABI, service ring, Vulkan capsule, and Pico launcher protocols (`SipAbi.gs`, `SipServiceProtocol.gs`, `VulkanCapsuleProtocol.gs`, `PicoLauncherProtocol.gs`), and `Interop/` `ZeroCore` type-forwarder facades |
| `tests/Basalt.Kernel.Tests/` | Dual-target Linux host unit tests (17 suites including `AcpiMadt`, `TicklessPolicy`, `PeImageLoader`, `ChannelStore` IPC/wait-set/linear-move, 8-thread parallel spinlock and `ChannelStore` revoke-race stress, Pre-Stage-4 hardening tests, Stage 4 `PicoTrap` reflection/validation tests, Stage 5 `AcpiIommu`/`PciConfig`/`IommuDomainStore` VT-d/AMD-Vi tests, Stage 6 `FrozenTaskSnapshot`/epoch-cache/ABI hardening and 31-level iterative task-chain teardown tests, Suite 16 `AbiModelOracleTests` with VT-d completion fault injection and 100,000-step stateful differential ABI model checker, Suite 17 Wave 3A platform scaling/GOP/PCIe tests, plus a 50,000-step deterministic seeded fuzzer over pure Ring-0 modules with zero `#if`) |
| `tools/Basalt.ImageBuilder/` | Modular `.NET 11` build tool driving `ilc 11.0.0`, `clang -Werror`, `lld-link /Brepro /WX`, `ld.lld --build-id=none`, `Gsharp.NET.Sdk` `SIP` builds, foreign guest and app builds (including `lld-link /def:`), and pure-C# deterministic `256 MiB` GPT/FAT32 UEFI ESP packing (`Fat32PartitionWriter.cs`, zero `mtools` dependency) |
| `tools/Basalt.Verify/` | Modular `.NET 11` verification suite (`PeImageAudit`, `XmlDocCoverageAudit`, `SourceHygieneAudit`, `InvariantCodeAudit`, `TelemetryParser`, `QemuStageRunner`, `Wave3CFrameOracle`, `Wave3DFrameOracle`) |
| `scripts/verify.sh` | Top-level entry script running documentation lint and the full `Basalt.Verify` pipeline with `-warnaserror` |
| `build/Basalt.Toolchain.csproj` | Restores pinned `runtime.linux-x64.microsoft.dotnet.ilcompiler` (`11.0.0`) |

## Non-Negotiable Rules

- **Build first-time-right:** Never introduce legacy PC fallbacks, single-core globals, fixed periodic ticks in `mode=boot`, or temporary shortcuts that violate `docs/engineering-invariants.md`.
- **Single-responsibility files (`VER-02`):** Split files strictly along clear ownership and subsystem boundaries rather than bundling unrelated logic into monoliths or loose `tools/*.cs` scripts. Do not impose arbitrary per-file or total line-count caps.
- **100% XML documentation and zero narration comments:** Every type, enum, enum member, field, constant, property, indexer, constructor, method, `<typeparam>`, `<param>`, and non-void `<returns>` across all 19 compiled assemblies must have `///` XML docs (`0` warnings, `0` non-`///` comments).
- **Warnings treated as errors everywhere (`VER-01`):** `Directory.Build.props`, `dotnet build -warnaserror`, `clang -Werror`, `lld-link /WX`, and `gslint --strict` enforce zero warnings across C#, G#, MSBuild, assembly, and PE32+ linking with no `<NoWarn>` or `#pragma warning disable` suppressions.
- **One binary, deterministic builds:** Never create separate test kernel builds. One `BOOTX64.EFI` plus deterministic `SUPERVISOR.EXE`, `RINGBENCH.EXE`, `PICOHOST.EXE`, `NVME.EXE`, `FS.EXE`, `SHELL.EXE`, `GPUDRV.EXE`, `COMP.EXE`, `ABIFUZZ.EXE`, `CHAOS.EXE`, `WAVE3A.EXE`, `ABICLIENT.EXE` (plus immutable pinned `tests/AbiSnapshots/ABICLIENT_V1.EXE` staged as `ABIV1.EXE`), `GUESTELF.ELF`, `GUESTPE.EXE`, `APPELF.ELF`, and `APPPE.EXE` must pass `/Brepro` and `--build-id=none` matching SHA-256 rebuilds and execute `stage1`, `stage2`, `stage3a`, `stage3b`, `stage4`, `stage5`, `stage6`, and `boot` modes via `\EFI\BASALT\BOOT.CFG` or UEFI `LoadOptions`.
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
dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release
```
