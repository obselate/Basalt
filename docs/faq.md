# Basalt OS FAQ

Plain answers to common questions. For technical specs, see [architecture.md](architecture.md) and [engineering-invariants.md](engineering-invariants.md).

## Why is there no Windows-style Registry?

Windows needed a global database because driver bindings, settings, and ACLs were scattered everywhere. In Basalt, services discover each other through Supervisor, and app configs are plain files inside the app's own folder (install or delete an app by adding or removing its folder). Windows apps that expect a registry can use an optional Ring-3 `.NET` package with an isolated per-app overlay and zero kernel code.

## How do permissions work without `chmod +x` or `sudo`?

Native tasks start empty except for one channel back to their parent, and foreign Windows or Linux tasks start with zero kernel handles. A process can only touch resources whose handles its parent or Supervisor gave it, enforced by Ring 0 on every call. Disk files have no `rwx` or owner bits: launching a binary maps it read-execute in memory, and passing a file to a viewer grants read-only access to just that app.

## How are organizational policies enforced?

A Ring-3 Policy Broker sits between Supervisor and the user's desktop, with zero policy code in Ring 0. At login it hands the session a filtered service directory and scoped folders, checks app signatures against org allowlists before launching, and can revoke live access immediately if policy changes.

## Isn't a central capability broker a single point of failure?

Yes, if it gets bloated. A tiny broker is far easier to audit than millions of lines of scattered ACL hooks, though five risks matter: untrusted parsers (certs, JSON, archives) inside the broker mean one bug equals full takeover, transfer rights left on leaf handles let apps leak permissions behind the broker's back, buggy shared services can leak across sessions if sessions are not pinned, a deadlocked broker halts new launches (while open peer-to-peer rings keep running), and software cannot defeat broken PCIe hardware, firmware backdoors, or CPU side channels.

## Does all of Ring 0 and Ring 3 have to be bulletproof?

No. Only Ring 0 (~38k executable lines) and root Supervisor (~12.6k lines) hold machine-wide authority, versus 20 to 50 million lines in monolithic kernels. The rest of Ring 3 (USB, NVMe, network, GPU drivers, filesystems, and apps) sits behind hardware IOMMU locks and scoped handles, containing any crash or exploit to that one component.

## Can `C#` and `.NET` NativeAOT power a full OS?

Yes. Unlike interpreted or JIT-based managed OS attempts with global GC pauses, Basalt compiles Ring-0 `C#` and Ring-3 `G#` base services ahead of time into native `x86_64` and `ARM64` machine code. Ring 0 and all 7 Base OS services have zero garbage collection, while third-party Ring-3 apps can choose either the `zero-gc` profile (`C#`/`G#`) or the `full-bcl` `.NET 11` NativeAOT profile (`C#`/`F#` with per-process isolated GC over `Basalt.Sdk.Abi`).

## Why are `clang`, `lld-link`, and `ld.lld` needed if Basalt avoids C dependencies?

Native Basalt links zero `libc`, zero C runtime, and zero C libraries. `clang` only assembles small `.S` CPU stubs (and foreign test binaries), and `lld-link` / `ld.lld` link NativeAOT objects into reproducible binaries. Disk image packing is pure C#, so no C package version can hold builds hostage.

## How do unmodified Linux and Windows apps run without a VM?

Foreign apps run natively on the CPU inside isolated Ring-3 Pico-processes. When the binary executes `syscall`, Ring 0 bounces its registers back to that process's own Ring-3 host library to translate the call onto Basalt memory, IPC rings, and Vulkan. Basalt only implements the thin bottom OS boundary while unmodified user-mode `.dll` and `.so` libraries (including DirectX-to-Vulkan layers) run untouched above it.

## Does every GPU and device still need its own driver?

Standard classes (NVMe, USB 2.0/3.x xHCI controllers, hubs, keyboards, mice, USB drives, and UEFI display scanout) each need only one universal Ring-3 driver. Vendor GPUs for 3D acceleration, Wi-Fi chips, and proprietary buses (like the Surface Type Cover) still need hardware-specific drivers, which can be installed as unprivileged Ring-3 `.NET` packages.

## Why doesn't the console copy Linux shell syntax?

Unix shells mix decades of inconsistent flags and fragile text scraping. Basalt uses one `<noun> <verb> [target] [key:value]` grammar with structured tables and four universal pipe stages (`where`, `sort`, `select`, `take`), while still letting you run unmodified Linux or Windows CLI tools when needed.

## How do `.bpkg` packages avoid `npm`, Linux `/usr/lib`, and `NixOS` store bloat?

Authors compile standard `.csproj` or `.gsproj` projects with `dotnet publish` NativeAOT, where whole-program dead-code trimming strips unused library code down to roughly 35 to 160 KB per core service. Each package installs into one clean `/pkgs/<publisher>.<name>/` folder with zero runtime dependency solver, zero `/nix/store` hash paths, and zero garbage collection. Heavy subsystems (`GPU.VK`, `UI.COMP`, `NET.EXE`, `FS.EXE`) are shared over Ring-3 IPC rather than bundled per app, and identical read-only assets can deduplicate by `SHA-256` hash in `BasaltFS v2`.

## Why pair `Ed448` with post-quantum `ML-DSA-87` for package signing?

Classically, `Ed448` provides ~224-bit elliptic-curve security, but any curve signature alone is vulnerable to future quantum computers running Shor's algorithm. Pairing cofactored RFC 8032 `Ed448` with NIST FIPS 204 `ML-DSA-87` (Category 5) over a unified constant-time `SHAKE256` engine (`BSLTSIG2`, `14,848`-byte trailer holding signer plus delegation or rotation keys and signatures) forces an attacker to break both classical curves and post-quantum lattices. Publisher keys pin `<publisher>.*` namespaces on first install, while local developer builds auto-sign with a local machine key for zero ceremony.

## Can Basalt run JIT `.NET` applications or only NativeAOT?

Base OS services stay 100% NativeAOT for fast startup and zero JIT attack surface. Standard JIT `.NET` workloads can still run through an optional `basalt.dotnet.jit` package because Ring 0 already supports strict `W^X` `RW` to `RX` page transitions (`MapProt.Replace`, never simultaneous `RWX`), gated by an explicit `codegen.wx` capability in `manifest.json`.

## How do file formats, duplicate filenames, and foreign disk formats work?

`BasaltFS v2` stores any raw byte stream, while user actions (`file read`, `file info`, `file open`, `task run`, `pkg install`) validate actual header magic bytes instead of trusting filename extensions or a registry, passing only a single-file handle to declared viewer apps. Same-directory duplicate names fail with `RpcErrExists` on create/mkdir/rename or swap atomically via Copy-on-Write on overwrite. Foreign filesystems like NTFS or ext4 are left untouched by `FS.EXE` and can be added as unprivileged Ring-3 `.bpkg` drivers bound only to one partition block ring.
