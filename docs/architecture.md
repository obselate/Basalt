# How Basalt works

Basalt separates the code that controls access to hardware from the services that use it. The kernel manages memory, schedules threads and checks capabilities. Drivers and other services run in separate user processes.

## Reading a file

![Exploded view of a file read. The shell requests a file, the filesystem and storage driver fetch the data, the kernel checks access rights and the IOMMU limits where the device can write.](images/basalt-file-read.svg)

1. An application asks the filesystem service for a file through a directory session. The session limits which paths the application can reach.
2. The filesystem checks the request. If it needs data from disk, it asks a block driver to read the relevant blocks.
3. The driver can use only the memory granted to its device through the IOMMU, the hardware that controls direct memory access.
4. The application can receive a read-only handle to a buffer. It can map the data without gaining access to the storage controller.

The kernel checks the rights on a handle. The filesystem interprets paths and enforces the directory boundary. This division keeps filesystem formats and device protocols out of the kernel.

## System services

UEFI starts `BOOTX64.EFI` on x86_64 or `BOOTAA64.EFI` on ARM64. The default `BOOT.CFG` starts Supervisor, which brings up the console and the services needed for available devices.

| Service | Responsibility |
| --- | --- |
| `SUPERVISOR.EXE` | Starts services, connects clients and manages packages |
| `NVME.EXE` | Provides NVMe storage or a temporary RAM disk |
| `AHCI.EXE` | Provides SATA storage |
| `FS.EXE` | Manages BasaltFS volumes, files and directory sessions |
| `XHCI.EXE` | Handles USB input, storage and Ethernet adapters |
| `NET.EXE` | Provides IP networking, DNS, TCP, TLS and HTTPS |
| `CONSOLE.EXE` | Runs the administrative shell and installer |

The [image inventory](../docs/base-os-catalog.json) lists the exact files. The [roadmap](roadmap.md) lists the remaining release work.

## Kernel interface

The kernel exposes 15 system calls. Applications generally use the [SDK](../user/Sdk/Basalt.Sdk/). The [C# bindings](../user/Sdk/Basalt.Sdk.Abi/BasaltAbi.cs) and [C header](../user/Sdk/Include/basalt_abi.h) define the interface.

| Purpose | Calls |
| --- | --- |
| Memory and capabilities | `VmoCreate`, `VmoMap`, `CapGrant`, `CapRevoke` |
| Communication | `ChannelCreate`, `RingSignal`, `HandleTransfer` |
| Tasks and threads | `ThreadSpawn`, `ThreadYield`, `WaitSetWait`, `TaskCreate`, `PicoTrapRegister` |
| Device access | `IommuBindVmo`, `MmioMapBar`, `IrqBindEvent` |

A virtual memory object (VMO) represents memory a process can map. Services share data through VMOs and use channels to pass handles. A process can grant fewer rights than it holds. Transferring a handle moves it to the receiver.

## System limits

These are design limits. The [platform results](release-status.md) describe the configurations tested so far.

| Component | Limit |
| --- | --- |
| Kernel | 1,024 CPUs, 64 TB of RAM and 1,048,576 handles per task |
| BasaltFS | 16 TB per volume, about 8.38 million inodes and 255 bytes per UTF-8 filename |
| Filesystem service | 256 client sessions and 4 secondary volumes |
| Package manager | 256 installed packages, 64 dynamic services and 32 MB per `.bpkg` archive |
| Network service | 8 concurrent TCP connections |
