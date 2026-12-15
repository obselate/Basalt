# Basalt OS Frequently Asked Questions

Plain-language answers to architectural, security, permission, compatibility, and toolchain questions that sit behind the formal specifications in [architecture.md](architecture.md), [engineering-invariants.md](engineering-invariants.md), and [kernel-proof-specifications.md](kernel-proof-specifications.md).

---

## 1. Why is there no Windows-style Registry, and what happens when a Windows app expects one?

Windows introduced the Registry in the 1990s as a single global database gluing together driver bindings, COM/protocol lookups, machine and user settings, and key ACLs because those components were scattered everywhere. In Basalt, a global shared registry is unnecessary and would introduce registry bloat, single-point corruption, and ambient authority.

- **Native Basalt design:** Drivers and services register and broker connections live through `SUP.DIR` in `user/Basalt.Sip.Supervisor/ServiceBus.gs`. Application and service configuration lives as plain files inside that app's own directory on `BasaltFS`. Installing or removing an app means adding or removing its folder, leaving zero orphaned machine-wide keys behind.
- **When legacy Windows binaries expect `HKLM` or `HKCU`:** Zero Ring-0 kernel code is needed. Registry emulation belongs strictly in Ring 3 as an optional `.NET` compatibility package (for example `Basalt.Compat.WinRegistry`).
- **Isolated execution model:** For an isolated Win64 guest, the package runs inside `user/Basalt.Sip.PicoHost/PicoHostProgram.gs` answering reflected `NtOpenKey`, `NtQueryValueKey`, and `NtSetValueKey` traps against a read-only default hive plus a per-app copy-on-write overlay backed by `BasaltFS`. If cross-process key sharing is ever needed, it runs as a normal on-demand Ring-3 service over a 4 KiB IPC ring. One app can never corrupt global OS state or read another app's keys without an explicit capability grant.

---

## 2. How do permissions work without user/admin ACLs, `chmod +x`, or `sudo`?

Traditional operating systems (Windows and Linux) use **ambient authority**: every process you launch runs under your user identity (`xaz` or `Administrator`), so any random binary inherits access to all of your files, network connections, clipboard, and settings unless an ACL explicitly blocks it.

Basalt replaces ambient identity ACLs with **object capabilities**:

- **Empty by default:** A new native Ring-3 task created via `src/Basalt.Kernel/Tasks/TaskManager.cs` starts with an empty handle table except for at most **one** bootstrap channel in slot `0` back to the parent that spawned it. A foreign Windows or Linux Pico-process (`TaskFlagPicoProcess` in `src/Basalt.Kernel/Tasks/PicoTrap.cs`) literally starts with **zero** kernel handles and cannot invoke native kernel syscalls at all because every `syscall` traps back to its Ring-3 host.
- **Who hands out handles vs who enforces them:** After handing initial boot capabilities to `Supervisor`, Ring 0 never decides policy or hands out handles on its own. The parent process or `Supervisor` (`ServiceBus.gs`) transfers only the specific handles the child needs, while Ring 0 (`src/Basalt.Kernel/Capabilities/CapabilityTableOps.cs`) validates those 64-bit generational handles on every operation. If an app tries to touch anything it was not handed, it is denied immediately.
- **Shrink-only rights and instant revocation:** Every capability handle carries a 7-bit rights mask (`Read`, `Write`, `Execute`, `Map`, `Grant`, `Transfer`, `Manage` in `user/Common/SipAbi.gs`). Deriving a child handle via `CapGrant` or `VmoGrant` can only strip rights away, never widen them. Calling `CapRevoke` on a parent lease immediately invalidates every handle derived from it and unmaps its memory and DMA pages.
- **What this means for a user (`chmod`, read-only, execute):**
  - `user/Basalt.Sip.Fs/BasaltFsVolume.gs` stores **zero** `rwx` or `uid/gid` permission bits on disk. You never have to `chmod +x` a binary before running it. Execution vs data access is determined by how the loader maps memory pages (`ProtReadExec` under hardware `W^X` vs `ProtRead` for data).
  - Read-only access is **per-app**, not a global lock on the file. Passing a document to an untrusted viewer hands that viewer a read-only zero-copy VMO grant (`FsOpReadFileRoVmo` in `user/Basalt.Sip.Fs/FsProgram.gs`) for just that file. The viewer cannot edit the file or browse other folders, while your own editor or console edits the file normally without touching file attributes.
  - Instead of all-or-nothing Administrator/root elevation popups, apps only receive the specific capabilities granted to them (for example `gpu`, `net`, or one device or folder).
- **Current status:** Single-file read-only grants (`FsOpReadFileRoVmo`), hardware `W^X`, and per-device `IOMMU` capability leases work today. Per-folder directory capabilities and interactive package grant manifests are the user-space policy layer planned alongside the `.NET` package manager.

---

## 3. How are organizational and enterprise policies enforced (who can run which apps with what access)?

Organizational policy lives in Ring 3 at the single choke point that hands out handles, with zero policy code inside Ring 0:

- **Scoped login sessions:** A Ring-3 Policy or Session Broker sits between `ServiceBus.gs` (`SUP.DIR`) and the user's `DesktopSession.gs`. When a user authenticates, the broker reads a signed org policy bundle and hands that desktop session a **policy-filtered** service directory handle and a scoped `BasaltFS` folder handle instead of raw machine-wide `SUP.DIR` or `FS.ROOT`.
- **Application allowlisting:** Before spawning a native package or foreign binary via `TaskManager.cs`, the broker checks the binary or package signature against the user's allowlist. Even if a restricted user downloads an unapproved executable, the broker refuses to attach network, storage, GPU, or device handles to it.
- **Per-user, per-app capability matrix:** Org policy maps `(user or role, signed app) -> allowed handles` (for example `role:analyst` running `app:report-tool` receives read-only `/org/reports` and an internal proxy handle, with zero USB storage or raw device handles).
- **Live revocation and zero base-OS bloat:** Because every session and app holds derived child leases, changing org policy or locking an account calls `CapRevoke` in `CapabilityTableOps.cs` to sever live access without rebooting. Enterprise policy can ship as an optional Ring-3 `.NET` package so personal and developer machines carry zero MDM complexity.

---

## 4. Is a central capability broker a single point of failure, and what are the catastrophic failure modes?

It is not black and white. A single broker choke point is far easier to audit than millions of lines of scattered ACL hooks **only if that broker stays tiny and simple**. If it grows complex, compromising it hands an attacker every root capability on the machine. Five concrete failure modes must be engineered against:

| Failure mode | How it breaks the system | Required mitigation |
|---|---|---|
| **1. "God-broker" parser compromise** | `ServiceBus.gs` holds the master handles to hardware, tasks, and services. Putting complex untrusted parsers (X.509 certs, JSON policy, ZIP/NuGet archives, network auth) inside that process turns one parser bug into full machine takeover. | Keep `Supervisor` minimal and fixed-format. Run all untrusted parsing and signature verification inside disposable zero-handle worker sandboxes that return only a pass/fail result. |
| **2. Unauthorized handle delegation (leakage)** | If the broker leaves `RightsTransfer` or `RightsGrant` (`SipAbi.gs`) set on a handle given to App A, and App A has an IPC channel to App B, App A can pass that permission straight to App B behind the broker's back. | Strip `RightsGrant` and `RightsTransfer` from leaf handles handed to untrusted apps, and confine IPC channel creation so isolated apps cannot reach each other. |
| **3. Confused-deputy bugs in shared services** | Ring 0 only verifies that an app holds a valid channel to `FsProgram.gs` or `NET.EXE`. If `FS.EXE` has a bug in session isolation (such as `..` path traversal or buffer reuse across clients), a client can escape into another client's data without breaking Ring 0. | Pin every accepted client channel endpoint inside shared services strictly to its authorized root inode and rights mask, or run separate service instances per security domain. |
| **4. Broker availability collapse** | Already-connected peer-to-peer 4 KiB session rings keep running at full speed without the broker, so active I/O does not stall. If the broker deadlocks or crashes, however, no new apps can launch, no new connections can be brokered, and crashed drivers cannot respawn. | Keep the broker non-blocking, tickless (`WaitSetWait`), and free of blocking waits on untrusted clients. |
| **5. Hardware and firmware below Ring 0** | Capabilities and `IommuDomainStore.cs` (`VT-d` / `AMD-Vi`) cannot stop a Ring-0 kernel bug, broken motherboard PCIe ACS isolation (devices DMA-talking directly below the IOMMU), UEFI/ME/PSP firmware backdoors, or CPU speculative side channels across sibling SMT threads. | Keep Ring 0 tiny, enforce strict `VT-d`/`AMD-Vi` default-deny + Interrupt Remapping (`SVT=01b`), and validate hardware ACS/platform hygiene on target machines. |

---

## 5. Does all of Ring 0 and Ring 3 have to be bulletproof?

No. Only the **Trusted Computing Base (TCB)** has to be bulletproof: **Ring 0** (~26,600 lines of allocation-free `C# 15` plus minimal assembly in `src/Basalt.Kernel/`) and **one small Ring-3 process** (root `Supervisor` at ~2,500 lines in `user/Basalt.Sip.Supervisor/`). The other 99% of Ring 3 can have bugs, crash, or get compromised without busting the machine.

- **Monolithic OS (Windows / Linux):** Kernel, USB stack, NVMe driver, Wi-Fi driver, GPU kernel driver, filesystems, and TCP/IP (~20 to 50 million lines) all run in Ring 0. One bad USB packet or GPU driver bug yields full machine compromise.
- **Contained Ring-3 driver blast radius in Basalt:** If a malicious USB device completely hijacks `XHCI.EXE` (`user/Basalt.Sip.UsbInput/UsbInputProgram.gs`), the attacker only owns `XHCI.EXE`. Hardware `VT-d`/`AMD-Vi` in `src/Basalt.Kernel/Io/IommuDomainStore.cs` blocks its DMA from reading system RAM, it holds zero NVMe or network handles, and `Supervisor` can revoke its leases and respawn a fresh instance cleanly.
- **Contained service and app blast radius:** A bug in `NET.EXE` only affects networking, a bug in `FS.EXE` only affects the mounted volume, and a compromised Windows or Linux app inside `PicoHostProgram.gs` stays trapped inside the specific file and window handles granted to that single app.

---

## 6. Can `C#` and `.NET` NativeAOT power a full desktop and server OS, or is this just a lightweight device proof of concept?

Basalt targets a full desktop and server operating system, not a constrained micro-device runtime. Earlier managed OS attempts (such as JavaOS) struggled because they relied on bytecode interpretation or heavy runtime JIT compilation, global stop-the-world garbage collection, and weak low-level memory control.

- **Ahead-of-time native `x86_64` machine code:** Both Ring-0 `C# 15` and Ring-3 `G#` compile directly to standalone native `x86_64` instructions via `.NET 11` `ilc` (`NativeAOT`) with zero JIT warmup, zero bytecode interpreter, and explicit value-type layout (`StructLayout`, `Span<T>`, `unsafe` MMIO where needed).
- **Zero Ring-0 garbage collection:** Ring 0 compiles against `Basalt.ZeroCore` (`<NoStdLib>true</NoStdLib>`) with zero managed heap and zero GC threads, hitting ~160 to 650 CPU cycles across hot syscalls and ~190 cycles for Pico-process trap reflection.
- **Per-SIP `O(1)` local heaps in Ring 3:** Each user-space service runs on its own private VMO-backed arena and segregated free-list heap (`user/Runtime/Basalt.Sip.Runtime/`) with zero background GC threads. Stopping or restarting a service reclaims its entire memory footprint in `O(1)` time via Ring-0 task teardown without global GC pauses.

---

## 7. Why are `clang`, `lld-link`, and `ld.lld` in the build prerequisites if Basalt avoids C library dependencies?

Basalt does **not** link `libc`, a C runtime (`CRT`), or any version-pinned third-party C libraries into its native OS binaries:

- **`clang`:** Used strictly as an assembler for small `.S` CPU stub files (`boot_trap.S`, `sip_abi.S`, `pico_trap.S`) that emit privileged or raw instructions unavailable in CIL (`LGDT`, `LIDT`, `CR3`, `sysretq`, `iretq`), plus compiling self-contained foreign Linux/Windows test binaries.
- **`lld-link` and `ld.lld`:** Standard LLVM linkers invoked with `/nodefaultlib`, `/Brepro`, and `--build-id=none` to link `ilc` COFF object files into deterministic `PE32+` (`BOOTX64.EFI`, Ring-3 `.EXE` SIPs) and `ELF64` binaries.
- **No `mtools` or C packaging lock-in:** GPT/FAT32 UEFI ESP disk packing is implemented in pure C# (`tools/Basalt.ImageBuilder/Fat32PartitionWriter.cs`). No external C library upgrade can hold native Basalt builds hostage.

---

## 8. How do unmodified Linux (`glibc`) and Windows (`WinAPI` / DirectX) binaries run without a VM, and how do we avoid rewriting millions of Win32 APIs?

Foreign binaries execute natively on the host CPU inside Ring-3 **Pico-processes** using the Drawbridge per-process Library-OS model:

- **What "syscall trap reflection" means in plain terms:** When an unmodified Linux or Windows program executes the CPU's `syscall` instruction (for example inside `glibc` `pthread_create` or `getaddrinfo`), the CPU hands control to Ring 0. Because the task is flagged as `TaskFlagPicoProcess`, Ring 0 does **not** run a Linux or Windows kernel handler. Instead, Ring 0 saves all CPU registers into a shared trap frame and bounces execution straight back to that process's own Ring-3 `PicoHost` handler (`user/Basalt.Sip.PicoHost/`) in ~190 cycles. `PicoHost` translates the request into normal Basalt IPC calls (to `FS.EXE`, `NET.EXE`, `GPU.VK`, `UI.COMP`, or `HID.IN`) and resumes the guest instruction.
- **How Basalt avoids rewriting millions of Win32 APIs:** Rather than reimplementing every high-level Windows `.dll`, `PicoHost` implements only a thin bottom OS boundary (~5 modules: `ntdll.dll`, `kernelbase.dll`/`kernel32.dll`, `vulkan-1.dll`, and minimal `user32`/`ws2_32`/`wasapi` projected from one shared read-only `G#` NativeAOT VMO). Higher-level user-mode libraries (`ucrtbase.dll`, `vcruntime140.dll`, C++ runtimes, `DXVK`/`vkd3d-proton` for DirectX-to-Vulkan translation, game engines, and Linux `musl`/`glibc`/dynamic `.so` libraries) load and run as **unmodified machine code** directly on top of that thin boundary.
- **What "unmodified" concretely means:** Stock `x86_64` Linux `ELF64` and Windows `PE32+` binaries compiled with standard upstream toolchains (`gcc`, `clang`, `rustc`, `msvc`) using zero Basalt headers, zero SDK patches, and zero source edits, as long as their runtime calls fall within the supported GameCore / POSIX / Vulkan / DirectX boundary (legacy 1990s Win32 GDI, COM/OLE, and 32-bit `WoW64` are deliberately outside the base target).

---

## 9. Does every GPU and hardware device still need its own driver, and how does `.NET` package extensibility fit in?

Standard hardware class protocols cover broad device families with one universal Ring-3 driver, while vendor-specific hardware still needs a hardware-specific driver, running safely in Ring 3 rather than Ring 0:

- **Universal class drivers (already in Ring 3):** `NVME.EXE` (NVMe PCIe storage), `XHCI.EXE` (multi-controller PCIe xHCI USB 2.0/3.x, cascading USB hubs, live hotplug/unplug, HID keyboards/mice, USB BOT mass storage), and UEFI `GOP` display scanout work across compliant hardware from any vendor.
- **Hardware-specific Ring-3 drivers:** Native 3D/compute acceleration (`GPU.VK` on Intel Iris Xe, AMD RDNA, NVIDIA GSP), vendor Wi-Fi chipsets, and proprietary buses (such as the Surface Pro 9 magnetic Type Cover connected over Intel Alder Lake LPSS UART `00:1e.0` `8086:51a8`) require device-specific Ring-3 drivers.
- **Modular `.NET` / `G#` package extensibility:** Because drivers and OS compatibility layers are unprivileged Ring-3 SIPs communicating over standard capability syscalls (`DeviceCap`, `MmioMapBar`, `IommuBindVmo`, `IrqBindEvent`) and service protocols (such as `HidOpInjectEvent` in `user/Common/InputNetworkProtocol.gs`), hardware-specific drivers (like a `surface-sam` Type Cover package) and optional OS personalities (like `Basalt.Compat.WinRegistry` or BSD/POSIX user-space packages) can be installed as standalone `.NET` / `G#` packages without modifying Ring 0 or bloating the base OS image.

---

## 10. Why doesn't the Basalt console copy Linux/POSIX shell conventions?

Traditional Unix shells grew organically across five decades of independent text utilities (`ps aux`, `ls -la`, `find -name`, `grep`, `awk`) with incompatible flag conventions and fragile whitespace-parsed text output.

Basalt's native interactive console (`user/Basalt.Sip.Shell/`) uses one uniform, consistent grammar across the entire OS:

```text
<noun> <verb> [target] [key:value ...] | where <col> <op> <val> | sort <col> [desc] | select <cols> | take <n>
```

- **Learn once, use everywhere:** All 8 core nouns (`system`, `service`, `task`, `device`, `file`, `storage`, `net`, `app`) share the same predictable verb structure (`list`, `info`, `start`, `stop`, `restart`, `audit`, `halt`, `reboot`, `run`, `read`, `write`, `mkdir`, `delete`, `move`, `format`), interactive 4-stage `Tab` completion, and structured tables rather than unstructured text scraping.
- **Clean separation from foreign CLI tools:** Native Basalt administration stays clean and consistent, while unmodified Linux or Windows CLI binaries can still be launched directly via `app run` inside isolated Pico-processes whenever needed.
