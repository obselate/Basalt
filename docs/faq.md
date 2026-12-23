# Frequently asked questions

## Can I install Basalt on my computer?

Use a [disposable VM](try-basalt.md) for now. The installer and update rollback pass QEMU tests, including refusal on non-blank disks and data preservation on reinstall, but physical hardware testing is limited and images built from source use development keys.

## What can I do at the console?

Run `system version` to check the OS version and build commit, and `system status` to see CPUs, memory, IOMMU state and storage backend. Run `pkg list` to list installed packages, `install inspect` to inspect attached disks, `install run` to install onto an attached blank disk or free GPT space when an IOMMU is active, and `system halt` to stop the VM.

## Why am I using a RAM disk?

The console can run without persistent storage. When a VM has no IOMMU, Basalt keeps PCIe drivers disabled and the temporary filesystem disappears at shutdown. Use `scripts/run-qemu.sh` or `scripts/run-qemu.ps1` if you want VT-d and a persistent virtual NVMe disk.

## How do permissions work?

A capability is a handle with specific rights. For example, a service can give an application read access to one file without granting access to the rest of the volume. The [architecture guide](architecture.md) explains how the kernel and services share that work.

## Do I need .NET on the target machine?

No. The build machine compiles the kernel and services ahead of time. The [C#](../samples/FullBclCSharpApp/) and [F#](../samples/FullBclFSharpApp/) samples also show how an application can include its own runtime.

## Can I run Linux or Windows programs?

No. The Base OS runs programs built for Basalt. Use the [Basalt SDK](sdk-cli.md) to build one.
