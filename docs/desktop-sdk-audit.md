# Desktop and SDK Audit

Audit of `Basalt.Sdk`, `Basalt.Desktop.Sdk`, the compositor, shell, GPU driver, and supporting Base SIPs at commit `45406be`, dated 2026-12-21. No fixes have been made.

## Summary

- 12 problems were reproduced in the running OS.
- 6 more were tested, but the test proved only part of the claim. One of them, the FS crash, did not occur.
- Everything else comes from reading the code. Treat those entries as leads until a test reproduces them.
- No usable full-desktop performance numbers exist yet, and base OS against base plus desktop was not measured.

## How it was tested

A probe app ran once per case inside Basalt under QEMU with KVM on `halo-strix` (Ryzen AI Max+ 395, 4 virtual CPUs, 512 MB, 1280x800 display). Each case booted its own copy of a disk with the desktop, four default apps, sample app, and probe installed.

- Most cases ran once, with up to five VMs at a time on a shared machine. Timings show scale, not benchmark-quality results.
- Cases described as a second client used a second session in the same probe process, not a separate app.
- The 25 host test suites passed on the uncommitted working tree shortly before `45406be`, not on the commit itself. `scripts/verify.sh` was not run.

## Reproduced

| ID | Problem | Measured result | Where |
|---|---|---|---|
| R1 | One client can use every window slot | One session created 62 windows, then a second session was refused with no space (`-5`) | [CompositorScene.gs](../user/Packages/Basalt.Sip.Compositor/CompositorScene.gs) `MaxWindows` |
| R2 | Two command buffers in one GPU session break | Submitting the first buffer ran the second one and wrote its color | [BasaltGpuSession.cs:1121](../user/Packages/Basalt.Desktop.Sdk/BasaltGpuSession.cs) |
| R3 | Window IDs are reused at once | A window closed by one session and a new window in another both had ID 3 | [CompositorScene.gs:435](../user/Packages/Basalt.Sip.Compositor/CompositorScene.gs) |
| R4 | Default `Present()` is about 22 times slower | 3,457 us by default against 157 us with `PresentFlagSkipHash`, for a 64x64 window | [BasaltDesktop.cs:643](../user/Packages/Basalt.Desktop.Sdk/BasaltDesktop.cs) |
| R5 | A zero timeout never sleeps | `WaitEvent(out ev, 0UL)` returned 1,004,074 times in 100 ms. All four default apps call it this way in their main loop | [FilesProgram.gs:112](../user/Packages/Basalt.App.Files/FilesProgram.gs) |
| R6 | Freed 4 KB to 64 KB heap blocks are never reused | 400 allocate and free cycles of 32 KB grew the heap from 1 to 50 segments of 256 KB. Reported live bytes did not change. The 2 KB control did not grow | [SipLocalHeap.cs:228](../user/Sdk/Runtime/Basalt.Sip.Runtime/SipLocalHeap.cs) |
| R7 | Non-ASCII names delete the wrong file | Removing the name U+0141 followed by `.txt` returned success and deleted `A.txt` | [ServiceSession.cs:355](../user/Sdk/Basalt.Sdk/ServiceSession.cs) |
| R8 | Abandoned write streams are not released | After 8 streams were disposed without a commit, the ninth open failed with no space (`-5`). Slots returned when the app exited | [BasaltFs.cs:246](../user/Sdk/Basalt.Sdk/BasaltFs.cs) |
| R9 | A full handle inbox is not retried | The kernel returned busy (`-11`), and `SendHandleBlocking` gave up after 570 cycles because it retries only on `-6` | [SipServiceProtocol.cs:808](../user/Sdk/Basalt.Sdk/SipServiceProtocol.cs) |
| R10 | App wall clock reads zero | `BasaltClock.NowUtcSeconds()` returned 0 while the directory clock returned 1797884097 | [BasaltServiceHost.cs:451](../user/Sdk/Basalt.Sdk/BasaltServiceHost.cs) |
| R11 | `VmoBuffer.Write` is about 53 times slower than a bulk copy | 846 us per MB against 16 us per MB with `MemCopy` | [VmoBuffer.cs:189](../user/Sdk/Basalt.Sdk/VmoBuffer.cs) |
| R12 | Package random numbers have no hardware entropy | `EntropyFlags` was 0 in all three runs, leaving timer readings as the only seed | [HardwareCsprng.cs:88](../user/Sdk/Basalt.Sdk/HardwareCsprng.cs) |

For R12, recovering the seed from the output was not attempted, so how easily keys could be guessed is unproven.

## Tested, but not fully proven

| ID | Claim | What happened | Still needed |
|---|---|---|---|
| P1 | Revoking a live window surface crashes the GPU driver and stops the whole desktop | The probe hung until its 5 s limit. Afterward the desktop worked and reported 0 GPU reconnects. A driver crash and a desktop-wide stop were not shown | Record which call hung, and present from a separate app during the hang |
| P2 | A wrapping path offset can crash FS or expose another client's path | FS returned invalid (`-1`) and stayed online with 0 restarts. The 64-bit wrap is present in the code, but no crash or leak was shown | Test with the ring slot below both mapped and unmapped, and check the bytes read |
| P3 | Large allocations fail after 16 GB in total | The probe faulted at address 0 during 17,000 allocate and free cycles of 1 MB. The failing count was not captured | Record the index of the failing allocation |
| P4 | An app can block another app with a modal window | The compositor accepted the cross-owner modal relation | Send a click and show that the victim does not receive it |
| P5 | An app can cover the desktop with a popup | An unprivileged full-screen popup was created and presented without error | Capture the screen to confirm it covers the shell |
| P6 | Default apps use a full CPU core while idle | R5 proves the call does not sleep. CPU use of the real apps was not measured | Compare CPU use with each app open and closed |

## Code reading only

None of these has been reproduced.

### Reliability and security

- **Supervisor deadlock:** the Supervisor waits on the compositor without a deadline while accepting a client ([GraphicsServiceHost.gs:404](../user/Base/Basalt.Sip.Supervisor/GraphicsServiceHost.gs)). If the compositor is calling the Supervisor to reconnect to the GPU, both could wait forever.
- **Block driver crash:** a client that revokes a registered buffer could fault the driver on the next request ([BlockDriverHost.cs:317](../user/Sdk/Basalt.Sdk/Driver/BlockDriverHost.cs)).
- **Shell privilege:** control of any window is granted to packages with `usb.hid`, although `sys.shell` exists ([CompositorProgram.gs:93](../user/Packages/Basalt.Sip.Compositor/CompositorProgram.gs)).
- **Shell self-test:** any app with `ui.window` can start it, and it injects input and closes windows by title ([ShellProgram.gs:40](../user/Packages/Basalt.Sip.Shell/ShellProgram.gs)).
- **Dropped clients:** a stale port event could close a new client that reused the slot ([BasaltServiceHost.cs:755](../user/Sdk/Basalt.Sdk/BasaltServiceHost.cs)).

### Input and shell

- Shell overlays do not receive keyboard focus, and newly launched apps are not focused ([CompositorScene.gs:2588](../user/Packages/Basalt.Sip.Compositor/CompositorScene.gs)).
- Both Alt+Tab directions step backward, number selection leaves the switcher open, and Escape does not close shell popups ([DesktopSession.gs:461](../user/Packages/Basalt.Sip.Shell/DesktopSession.gs)).
- Input is attached only at compositor startup, so it would not return after a USB driver restart ([CompositorProgram.gs:683](../user/Packages/Basalt.Sip.Compositor/CompositorProgram.gs)).
- Fast clicks can be lost because only the current button state is kept. The 64-entry event rings drop the newest event when full.
- Keyboard window actions do not trigger a repaint ([CompositorProgram.gs:519](../user/Packages/Basalt.Sip.Compositor/CompositorProgram.gs)).
- The shell is not told when windows are created, closed, or focused.
- Default apps ignore resize events. Menu Close and recovery Force Close remove the window but do not end the process.
- The Power button halts the machine without confirmation ([StartView.gs:286](../user/Packages/Basalt.Sip.Shell/StartView.gs)).
- The trusted permission prompt is opened only by the self-test.
- Recovery Resume does not restore full screen.

### Rendering and GPU

- `GPU.VK` is a CPU rasterizer with private opcodes. It has no SPIR-V, pipelines, or descriptors, which conflicts with `HW-02`.
- A virtio timeout abandons the command without a reset, so a late completion could be matched to the next command ([VirtioGpuDevice.gs:909](../user/Packages/Basalt.Sip.GpuDriver/VirtioGpuDevice.gs)).
- VSync is calculated from the timer at a fixed 60 Hz. A wait for a future frame could block forever on an idle desktop ([GpuDriverProgram.gs:1216](../user/Packages/Basalt.Sip.GpuDriver/GpuDriverProgram.gs)).
- Damage is one rectangle per buffer. Drags redraw the full screen, pointer moves recompose, and covered windows are not skipped.
- Windows have one surface buffer, so a partly drawn frame can be shown.
- Display hotplug is not handled, and a second display exists only as a simulation.

### SDK and runtime

- Full-BCL waits are yield loops, only 16 threads can be created per process, and the clock is a constant plus uptime ([basalt_pal_sync.c:370](../user/Sdk/Pal/basalt_pal_sync.c)).
- A garbage collection may hang while another thread is blocked in an SDK call. This is a suspicion, not a traced failure.
- SDK filesystem drivers return lookup fields in a different order from the one clients read ([FsDriverHost.cs:152](../user/Sdk/Basalt.Sdk/Driver/FsDriverHost.cs)).
- Sessions, block drivers, and filesystem drivers handle one request at a time.
- `NetDriverBridge` treats a malformed frame as an empty queue, which can stall sending ([NetDriverBridge.cs:186](../user/Sdk/Basalt.Sdk/Driver/NetDriverBridge.cs)).
- Two threads could cache the wrong interface method. No trigger was found in the repository ([SipRuntime.cs:428](../user/Sdk/Runtime/Basalt.Sip.Runtime/SipRuntime.cs)).

## Hardcoded limits

Only the window limit was tested (R1). This is not an inventory of the whole codebase.

| Value | Effect |
|---|---|
| Displays above 4096 wide, 2160 high, or 64 MB | Fall back to 640x480 ([CompositorScene.gs:275](../user/Packages/Basalt.Sip.Compositor/CompositorScene.gs)) |
| UI scale of 1 or 2, chosen at 1920 pixels wide | 1080p and 4K both use 2 |
| 2 GHz timer assumption | Double-click timing changes with the CPU ([CompositorInputRouter.gs:32](../user/Packages/Basalt.Sip.Compositor/CompositorInputRouter.gs)) |
| 64 windows, 256 images, 256 timelines, 64 waiters, 16 VSync waiters | Shared by all clients with no per-client quota, which conflicts with `SMP-03` |
| 16 detached apps, 32 MB each | One 4K surface needs almost the full memory quota |
| 7 package IDs in the shell launcher | Other installed apps are listed but cannot be launched ([ShellStateStore.gs:414](../user/Packages/Basalt.Sip.Shell/ShellStateStore.gs)) |
| 32 packages and 128 services per listing | Extra entries are omitted without notice ([BasaltSystemDirectory.cs:252](../user/Sdk/Basalt.Sdk/BasaltSystemDirectory.cs)) |
| 16-byte window titles and an uppercase ASCII bitmap font | No Unicode text |

## Performance coverage

The committed baseline has one desktop metric, `rpc_comp_present`. It updates 16x16 pixels and takes 24 samples, so its P99 is simply the slowest sample. The boot pacing gate redraws 64x48 pixels.

| Load | P50 | P99 |
|---|---|---|
| Idle | 113 us | 169 us |
| Light | 117 us | 147 us |
| Heavy | 157 us | 4,170 us |

Still to measure:

- Full-screen redraw, window drag, scrolling, and cursor movement at 1080p and 4K.
- Input-to-display latency and missed frames.
- Idle CPU use, frame pacing, and kernel latency for the base OS alone against base plus desktop.

## Suggested order

1. Fix R1 to R12, adding a regression test for each.
2. Finish the tests for P1 to P6, starting with P1 and P2.
3. Reproduce the Supervisor deadlock, input, and full-BCL entries before changing them.
4. Build the desktop benchmarks before changing rendering, so improvements can be measured.
5. Decide on real GPU submission and frame scheduling before patching the current rasterizer.
