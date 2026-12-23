# Tests that run inside Basalt

These programs run as user processes in a booted test image. They exercise the same kernel that boots the Base OS. The seven-service Base OS image excludes them.

The [host runner](../../tools/Basalt.Verify/) builds the test images, starts QEMU and checks the results. The [host unit tests](../../tests/Basalt.Kernel.Tests/) run directly on the build machine.

## Where to start

| Directory | What runs inside the guest |
| --- | --- |
| [KernelChecks](Basalt.Sip.KernelChecks/) | `KERNCHK.EXE` exercises memory, scheduling, IPC, capabilities and device isolation. |
| [SystemQualification](Basalt.Sip.SystemQualification/) | `SYSQUAL.EXE` tests how services work together, including storage, networking and package management. |
| [AbiClient](Basalt.Sip.AbiClient/) | Calls the kernel through the published ABI. The [pinned binary](../../tests/AbiSnapshots/) checks compatibility with older builds. |
| [AbiFuzzer](Basalt.Sip.AbiFuzzer/) | Sends randomized system calls and checks return values and register state. |
| [ChaosInspector](Basalt.Sip.ChaosInspector/) | Checks fault snapshots and driver cleanup during device transfers. |
| [PicoTrapHost](Basalt.Verify.PicoTrapHost/) | Minimal Ring-3 syscall-11 trap host (`PICOTRAP.EXE`) for kernel Pico-process isolation checks. |
| [RingBench](Basalt.Sip.RingBench/) | Measures communication through shared memory and checks thread state across context switches. |
| [PkgFixture](Basalt.Verify.PkgFixture/) | Supplies a sample service and application for package tests. |
| [Guests](Guests/) | Contains minimal ELF64 and PE32+ test binaries for syscall-11 trap isolation checks. |

## Run a check

From the repository root on a [configured build host](../../docs/verification.md), run the memory and capability checks with a fixed seed.

```sh
bash scripts/verify.sh memory-caps --seed 0x123456789ABCDEF0
```

To try the regular console instead, [boot the Base OS](../../docs/try-basalt.md).
