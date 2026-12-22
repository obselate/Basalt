# Frequently asked questions

## Can I install Basalt on my computer?

Use a [disposable VM](verification.md#boot-the-x64-console) for now. The installer can write to disk, the images use development keys and recovery after an interrupted update is unfinished.

## What can I do at the console?

Try `system status` to see the CPU count, memory and storage backend. Run `pkg list` to see installed packages and `system halt` to stop the VM.

## Why am I using a RAM disk?

The console can run without persistent storage. In the x64 example, Basalt keeps PCIe drivers disabled because the VM has no IOMMU. The temporary filesystem disappears at shutdown.

## How do permissions work?

A capability is a handle with specific rights. For example, a service can give an application read access to one file without granting access to the rest of the volume. The [architecture guide](architecture.md) explains how the kernel and services share that work.

## Do I need .NET on the target machine?

No. The build machine compiles the kernel and services ahead of time. The [C#](../samples/FullBclCSharpApp/) and [F#](../samples/FullBclFSharpApp/) samples also show how an application can include its own runtime.

## Can I run Linux or Windows programs?

The experimental compatibility host runs selected [test programs](../user/Verify/Guests/). General application compatibility is unconfirmed. See [optional packages](roadmap.md#outside-the-base-os).
