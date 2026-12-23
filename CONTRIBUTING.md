# Contributing to Basalt

Read the [architecture guide](docs/architecture.md) before changing the kernel or a system service. Report suspected vulnerabilities through the [security policy](SECURITY.md).

## Before you open a pull request

- Run `bash scripts/verify.sh` on a Linux x64 host and confirm that the x86_64 and ARM64 QEMU suites both ran. The [build and test guide](docs/verification.md) lists the tools you need.
- Update the [Base OS catalog](docs/base-os-catalog.json) when you add or remove a project, a console command group or a system limit.

## Kernel and service rules

- Keep kernel code, data, stacks and descriptor tables in the supervisor-only upper half with a 64 KB null guard, write protection enabled and strict W^X mappings.
- Access shared user data only through pinned physical frames with SMAP preserved.
- Use UEFI, ACPI, per-CPU state, IRQ-safe ranked locks and tickless one-shot deadlines without legacy PC fallbacks.
- Keep the 15-call kernel ABI stable and keep drivers, filesystems, networking, graphics and runtimes outside the kernel.
- Require active DMA and interrupt remapping before granting device access, mediate interrupts and invalidate translations before freeing DMA memory.

## Code rules

- Document every type and member with `///` comments. The source check rejects other comments.
- Treat compiler, linter and linker warnings as errors. Do not suppress them with `NoWarn` or `#pragma warning disable`.
- Build one kernel per architecture. Select test profiles through `BOOT.CFG`.
- Keep the Base OS image limited to the kernel, `BOOT.CFG` and the seven system services.
- Two builds of the same source must produce the same SHA-256 hashes.

## Documentation style

Use short, direct sentences and KB, MB or GB for sizes. The documentation check rejects long dashes, semicolons and dollar signs.
