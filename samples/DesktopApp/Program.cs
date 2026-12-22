using System;
using System.Runtime.InteropServices;
using Basalt.Desktop.Sdk;
using Basalt.Sdk;
using Basalt.Sdk.Abi;
using Basalt.Sip.Common;

namespace Basalt.Sample.DesktopApp
{
    /// <summary>Minimal zero-GC C# Ring-3 graphical `KindApp` sample built over `Basalt.Desktop.Sdk` verifying live `UI.COMP` and `UI.SHELL`.</summary>
    public static class DesktopAppProgram
    {
        /// <summary>Primary SIP entry point invoked by `SipStart`.</summary>
        /// <param name="ctrlEp">Supervisor bootstrap channel endpoint handle.</param>
        /// <param name="reserved">Unused secondary entry argument.</param>
        [UnmanagedCallersOnly(EntryPoint = "SipMain")]
        public static void Main(ulong ctrlEp, ulong reserved)
        {
            _ = reserved;
            if (!BasaltApp.TryAttach(ctrlEp, out BasaltApp app))
            {
                return;
            }

            int exitCode = RunDesktopCheck(app);
            app.Exit(exitCode);
            app.Dispose();
        }

        /// <summary>Queries `UI.SHELL`, creates and presents a window on `UI.COMP` via `BasaltDesktopCanvas`, and persists verification markers.</summary>
        /// <param name="app">Attached foreground `KindApp` runtime context.</param>
        /// <returns>Zero on success, or a non-zero diagnostic error code.</returns>
        private static int RunDesktopCheck(BasaltApp app)
        {
            bool isRebootCheck = app.ArgCount > 0 && app.ArgEquals(0, "reboot");

            if (ServiceSession.Connect(app.Directory, ServiceTags.UiShell, out ServiceSession shellSession) != SipServiceProtocol.RpcOk ||
                shellSession == null)
            {
                app.WriteLine("ERR: UI.SHELL connect failed");
                return 2;
            }
            RpcReply shellReply = shellSession.Call(VulkanCapsuleProtocol.ShellOpQueryStatus);
            if (!shellReply.IsOk || (shellReply.Res1 & 1UL) == 0UL || (shellReply.Res1 & 256UL) == 0UL)
            {
                shellSession.Dispose();
                app.WriteLine("ERR: UI.SHELL status invalid");
                return 3;
            }

            if (BasaltDesktopSession.Connect(app.Directory, out BasaltDesktopSession desktop) != SipServiceProtocol.RpcOk ||
                desktop == null)
            {
                shellSession.Dispose();
                app.WriteLine("ERR: UI.COMP connect failed");
                return 4;
            }

            int gpuCheck = RunGpuVkPrimitivesCheck(app);
            if (gpuCheck != 0)
            {
                desktop.Dispose();
                shellSession.Dispose();
                return gpuCheck;
            }

            try
            {
                if (desktop.QueryDesktopGeometry(out BasaltDesktopGeometry geom) != SipServiceProtocol.RpcOk ||
                    geom.Width < 320U || geom.Height < 200U)
                {
                    app.WriteLine("ERR: QueryDesktopGeometry failed");
                    return 5;
                }
                if (desktop.QueryDisplayInfo(out BasaltDisplayInfo compDisp) != SipServiceProtocol.RpcOk ||
                    compDisp.Width != geom.Width ||
                    compDisp.Height != geom.Height ||
                    compDisp.DisplayCount == 0 ||
                    compDisp.RefreshMilliHz == 0U)
                {
                    app.WriteLine("ERR: UI.COMP QueryDisplayInfo failed");
                    return 12;
                }
                if (desktop.QueryStats(out BasaltDesktopStats beforeStats) != SipServiceProtocol.RpcOk)
                {
                    app.WriteLine("ERR: QueryStats before failed");
                    return 6;
                }
                if (desktop.SubscribeEvents() != SipServiceProtocol.RpcOk)
                {
                    app.WriteLine("ERR: SubscribeEvents failed");
                    return 7;
                }

                BasaltWindow deniedTrust = null;
                BasaltWindow deniedShell = null;
                if (desktop.CreateWindow(0U, 0U, 120U, 80U, 10U, out deniedTrust, VulkanCapsuleProtocol.WindowFlagTrustedOverlay, "BAD") != SipServiceProtocol.RpcErrDenied ||
                    desktop.CreateWindow(0U, 0U, 120U, 80U, 10U, out deniedShell, VulkanCapsuleProtocol.WindowFlagShellOverlay, "BAD") != SipServiceProtocol.RpcErrDenied)
                {
                    deniedTrust?.Dispose();
                    deniedShell?.Dispose();
                    app.WriteLine("ERR: unprivileged overlay flag not denied");
                    return 13;
                }
                if (desktop.CreateWorkspace("BadWs", out _) != SipServiceProtocol.RpcErrDenied ||
                    desktop.SendPointerWheel(10U, 10U, 0, 120) != SipServiceProtocol.RpcErrDenied)
                {
                    app.WriteLine("ERR: unprivileged WM opcode not denied");
                    return 14;
                }

                uint winW = geom.Width >= 520U ? 360U : 240U;
                uint winH = geom.Height >= 360U ? 220U : 160U;
                if (desktop.CreateWindow(80U, 80U, winW, winH, 10U, out BasaltWindow win, VulkanCapsuleProtocol.WindowFlagSharedTitleBar | VulkanCapsuleProtocol.WindowFlagAlwaysOnTop, "SAMPLE.GUI") != SipServiceProtocol.RpcOk ||
                    win == null)
                {
                    app.WriteLine("ERR: CreateWindow failed");
                    return 8;
                }

                try
                {
                    BasaltDesktopCanvas.FillLinearGradientRect(win, 0, 0, win.Width, win.Height, 0xFF0F172AU, 0xFF1E293BU, false);
                    BasaltDesktopCanvas.FillRoundedRect(win, 16, 16, win.Width - 32U, 74U, 10U, 2U, 0xFF162033U, 0xFF38BDF8U);
                    BasaltDesktopCanvas.DrawTextAa(win, 28, 30, "BASALT DESKTOP SDK", 0xFF38BDF8U, 2U);
                    BasaltDesktopCanvas.DrawTextAa(win, 28, 60, "Zero-GC GUI bpkg sample", 0xFFE2E8F0U, 1U);

                    if (win.Present(VulkanCapsuleProtocol.PresentFlagMirrorGop | VulkanCapsuleProtocol.PresentFlagSkipHash) != SipServiceProtocol.RpcOk)
                    {
                        app.WriteLine("ERR: Present failed");
                        return 9;
                    }
                    if (win.SetTitle("SAMPLE.OK") != SipServiceProtocol.RpcOk)
                    {
                        app.WriteLine("ERR: SetTitle failed");
                        return 10;
                    }
                    if (win.SetSharedTitleBarRegion(40, 2, 120, 22) != SipServiceProtocol.RpcOk ||
                        win.RequestAttention(true) != SipServiceProtocol.RpcOk ||
                        win.Snap(VulkanCapsuleProtocol.WindowActionSnapLeft) != SipServiceProtocol.RpcOk ||
                        win.Maximize() != SipServiceProtocol.RpcOk ||
                        win.RestoreStep() != SipServiceProtocol.RpcOk ||
                        win.RestoreStep() != SipServiceProtocol.RpcOk)
                    {
                        app.WriteLine("ERR: owner Desktop GUI v1 window ops failed");
                        return 15;
                    }
                    if (geom.FocusedWindowId != 0U && geom.FocusedWindowId != win.WindowId)
                    {
                        if (win.Focus() != SipServiceProtocol.RpcOk ||
                            desktop.QueryDesktopGeometry(out BasaltDesktopGeometry afterFocus) != SipServiceProtocol.RpcOk ||
                            afterFocus.FocusedWindowId == win.WindowId)
                        {
                            app.WriteLine("ERR: background client stole focus from UI.SHELL");
                            return 18;
                        }
                    }
                    if (desktop.CreateWindow(100U, 100U, 160U, 100U, 11U, out BasaltWindow modal, VulkanCapsuleProtocol.WindowFlagModal, "MODAL") != SipServiceProtocol.RpcOk ||
                        modal == null ||
                        modal.SetRelation(win.WindowId, 0x1234UL, isModal: true) != SipServiceProtocol.RpcOk)
                    {
                        modal?.Dispose();
                        app.WriteLine("ERR: modal SetRelation failed");
                        return 16;
                    }
                    modal.Dispose();

                    if (desktop.QueryStats(out BasaltDesktopStats afterStats) != SipServiceProtocol.RpcOk ||
                        afterStats.ActiveWindows <= beforeStats.ActiveWindows ||
                        afterStats.CompositedFrames <= beforeStats.CompositedFrames)
                    {
                        app.WriteLine("ERR: QueryStats after mismatch");
                        return 11;
                    }

                    app.Write("DESKTOP_GUI_OK wins=");
                    app.WriteUInt64(afterStats.ActiveWindows);
                    app.Write(" frames=");
                    app.WriteUInt64(afterStats.CompositedFrames);
                    app.WriteLine("");
                }
                finally
                {
                    win.Dispose();
                }

                BasaltPackageSummary[] deniedPkgs = new BasaltPackageSummary[4];
                BasaltServiceEntry[] deniedSvcs = new BasaltServiceEntry[4];
                if (BasaltSystemDirectory.ListPackages(app.Directory, deniedPkgs, out _) != SipServiceProtocol.RpcErrDenied ||
                    BasaltSystemDirectory.ListServices(app.Directory, deniedSvcs, out _) != SipServiceProtocol.RpcErrDenied ||
                    BasaltSystemDirectory.RequestPower(app.Directory, false) != SipServiceProtocol.RpcErrDenied)
                {
                    app.WriteLine("ERR: unprivileged sys.shell SUP.DIR op not denied");
                    return 19;
                }
                if (BasaltSystemDirectory.QueryUtcClock(app.Directory, out ulong appUtcSec, out _, out _) != SipServiceProtocol.RpcOk ||
                    appUtcSec == 0UL)
                {
                    app.WriteLine("ERR: QueryUtcClock failed for KindApp");
                    return 20;
                }

                RpcReply v1Reply = shellSession.Call(VulkanCapsuleProtocol.ShellOpVerifyDesktopV1);
                RpcReply themeReply = shellSession.Call(VulkanCapsuleProtocol.ShellOpSetTheme, 0U, 1UL);
                RpcReply toggleReply = shellSession.Call(VulkanCapsuleProtocol.ShellOpToggleWindow, 0U, 1UL);
                if (v1Reply.Status != SipServiceProtocol.RpcErrDenied ||
                    themeReply.Status != SipServiceProtocol.RpcErrDenied ||
                    toggleReply.Status != SipServiceProtocol.RpcErrDenied)
                {
                    app.WriteLine("ERR: unprivileged UI.SHELL op not denied");
                    return 17;
                }

                if (app.AppFs != null)
                {
                    string marker = isRebootCheck ? "DESKTOP_GUI_REBOOT_OK\n" : "DESKTOP_GUI_OK\n";
                    byte[] buf = new byte[marker.Length];
                    for (int i = 0; i < marker.Length; i++)
                    {
                        buf[i] = (byte)marker[i];
                    }
                    string fileName = isRebootCheck ? "reboot.txt" : "result.txt";
                    _ = app.AppFs.WriteAllBytes("/data", fileName, buf, buf.Length);
                }
            }
            finally
            {
                desktop.Dispose();
                shellSession.Dispose();
            }

            return 0;
        }

        /// <summary>Verifies unprivileged `ui.window` offscreen `GPU.VK` rendering (scissor stack, rounded border, scaled bilinear blit, AA line, transparent alpha) and cross-session deferred timeline sync.</summary>
        /// <param name="app">Attached foreground `KindApp` runtime context.</param>
        /// <returns>Zero on success, or a non-zero diagnostic error code.</returns>
        private static int RunGpuVkPrimitivesCheck(BasaltApp app)
        {
            if (BasaltGpuSession.Connect(app.Directory, out BasaltGpuSession gpu) != SipServiceProtocol.RpcOk || gpu == null)
            {
                app.WriteLine("ERR: GPU.VK connect failed");
                return 20;
            }
            BasaltGpuSession gpu2 = null;
            BasaltGpuCommandBuffer cmd = null;
            BasaltGpuTimeline tlA = null;
            BasaltGpuTimeline tlRo = null;
            VmoBuffer srcVmo = null;
            VmoBuffer dstVmo = null;
            ulong srcVa = 0UL;
            ulong dstVa = 0UL;
            uint srcImgId = 0U;
            uint dstImgId = 0U;

            try
            {
                if (gpu.CreateCommandBuffer(4096UL, out cmd) != SipServiceProtocol.RpcOk || cmd == null)
                {
                    app.WriteLine("ERR: GPU.VK CreateCommandBuffer failed");
                    return 21;
                }
                if (gpu.QueryDisplayInfo(out BasaltDisplayInfo gpuDisp) != SipServiceProtocol.RpcOk ||
                    gpuDisp.Width < 320U ||
                    gpuDisp.Height < 200U ||
                    gpuDisp.DisplayCount == 0 ||
                    gpuDisp.RefreshMilliHz == 0U)
                {
                    app.WriteLine("ERR: GPU.VK QueryDisplayInfo failed");
                    return 36;
                }
                if (gpu.WaitVSync(0UL, out _, out ulong vsyncNow, out ulong vsyncNext, out uint vsyncMhz) != SipServiceProtocol.RpcOk ||
                    vsyncNext < vsyncNow ||
                    vsyncMhz == 0U)
                {
                    app.WriteLine("ERR: GPU.VK WaitVSync failed");
                    return 37;
                }

                ulong srcBytes = 4096UL;
                ulong dstBytes = 16384UL;
                srcVa = BasaltVaAllocator.Allocate(srcBytes);
                dstVa = BasaltVaAllocator.Allocate(dstBytes);
                if (srcVa == 0UL || dstVa == 0UL ||
                    VmoBuffer.CreateAndMap(srcBytes, srcVa, MapProt.ReadWrite, out srcVmo) != BasaltStatus.Ok ||
                    VmoBuffer.CreateAndMap(dstBytes, dstVa, MapProt.ReadWrite, out dstVmo) != BasaltStatus.Ok)
                {
                    app.WriteLine("ERR: GPU.VK VMO alloc failed");
                    return 22;
                }

                for (uint y = 0U; y < 16U; y++)
                {
                    for (uint x = 0U; x < 16U; x++)
                    {
                        uint col = ((x + y) & 1U) == 0U ? 0xFF2080F0U : 0xFF80F020U;
                        srcVmo.WriteUInt32(((ulong)y * 64UL) + ((ulong)x * 4UL), col);
                    }
                }
                BasaltAbi.MemoryFence();

                if (gpu.RegisterImage(srcVmo, 16U, 16U, 64U, writable: false, out srcImgId, out _) != SipServiceProtocol.RpcOk ||
                    gpu.RegisterImage(dstVmo, 64U, 64U, 256U, writable: true, out dstImgId, out _) != SipServiceProtocol.RpcOk)
                {
                    app.WriteLine("ERR: GPU.VK RegisterImage failed");
                    return 23;
                }

                if (gpu.PresentScanout(dstImgId, 0U, 0U, 64U, 64U, out _, out _) != SipServiceProtocol.RpcErrDenied)
                {
                    app.WriteLine("ERR: GPU.VK unprivileged PresentScanout was not denied");
                    return 24;
                }

                if (gpu.CreateTimelineSemaphore(1UL, out tlA) != SipServiceProtocol.RpcOk || tlA == null)
                {
                    app.WriteLine("ERR: GPU.VK CreateTimelineSemaphore failed");
                    return 25;
                }

                if (BasaltGpuSession.Connect(app.Directory, out gpu2) != SipServiceProtocol.RpcOk || gpu2 == null ||
                    gpu2.ImportTimelineSemaphore(tlA.Vmo, writable: false, out tlRo) != SipServiceProtocol.RpcOk || tlRo == null)
                {
                    app.WriteLine("ERR: GPU.VK ImportTimelineSemaphore failed");
                    return 26;
                }

                if (tlRo.Signal(2UL, out _) != SipServiceProtocol.RpcErrDenied)
                {
                    app.WriteLine("ERR: GPU.VK RO timeline signal was not denied");
                    return 27;
                }

                if (tlRo.Wait(1UL, out ulong initObs) != SipServiceProtocol.RpcOk || initObs != 1UL)
                {
                    app.WriteLine("ERR: GPU.VK immediate timeline wait failed");
                    return 28;
                }

                cmd.Reset();
                bool recOk =
                    cmd.BeginRendering(dstImgId, clear: true, 0x00000000U) &&
                    cmd.PushScissor(4U, 4U, 56U, 56U) &&
                    cmd.DrawRoundedRect(6, 6, 20U, 20U, 4U, 2U, 0x80204080U, 0xFFFFFFFFU) &&
                    cmd.PushScissor(32U, 8U, 20U, 20U) &&
                    cmd.ClearColorRect(0U, 0U, 64U, 64U, 0xFF102030U) &&
                    cmd.PopScissor() &&
                    cmd.BlitImageScaled(
                        srcImgId,
                        VulkanCapsuleProtocol.VkBlendOpaque,
                        VulkanCapsuleProtocol.VkFilterBilinear,
                        0U,
                        0U,
                        16U,
                        16U,
                        8,
                        34,
                        24U,
                        24U,
                        0xFFFFFFFFU) &&
                    cmd.DrawLine(40, 36, 56, 52, 512U, 0xFF38BDF8U) &&
                    cmd.PopScissor() &&
                    cmd.EndRendering();
                if (!recOk)
                {
                    app.WriteLine("ERR: GPU.VK command recording failed");
                    return 29;
                }

                if (gpu.Submit(cmd, out ulong execCmds, out _, VulkanCapsuleProtocol.SubmitFlagSkipHash, tlA.TimelineId, 1UL, tlA.TimelineId, 2UL) != SipServiceProtocol.RpcOk ||
                    execCmds != 10UL || tlA.ReadValue() != 2UL)
                {
                    app.WriteLine("ERR: GPU.VK Submit failed");
                    return 30;
                }

                BasaltAbi.MemoryFence();
                uint outsidePx = dstVmo.ReadUInt32((2UL * 256UL) + (2UL * 4UL));
                uint roundInteriorPx = dstVmo.ReadUInt32((16UL * 256UL) + (16UL * 4UL));
                uint scissorClearPx = dstVmo.ReadUInt32((10UL * 256UL) + (34UL * 4UL));
                uint scaledPx = dstVmo.ReadUInt32((44UL * 256UL) + (18UL * 4UL));
                uint lineMidPx = dstVmo.ReadUInt32((44UL * 256UL) + (48UL * 4UL));
                if (outsidePx != 0U ||
                    ((roundInteriorPx >> 24) & 0xFFU) != 0x80U ||
                    scissorClearPx != 0xFF102030U ||
                    ((scaledPx >> 24) & 0xFFU) != 0xFFU ||
                    lineMidPx != 0xFF38BDF8U)
                {
                    app.WriteLine("ERR: GPU.VK rendered pixel verification failed");
                    return 31;
                }

                if (SipServiceProtocol.SendRequestAndSignal(
                    gpu2.Session.Endpoint,
                    gpu2.Session.RingAddress,
                    VulkanCapsuleProtocol.VkOpWaitTimeline,
                    0U,
                    777UL,
                    tlRo.TimelineId,
                    10UL,
                    0UL,
                    0UL,
                    0UL,
                    0UL) != SipServiceProtocol.RpcOk)
                {
                    app.WriteLine("ERR: GPU.VK deferred wait send failed");
                    return 32;
                }

                if (gpu.QueryPhysicalDevice(out _) != SipServiceProtocol.RpcOk ||
                    gpu.QueryPhysicalDevice(out _) != SipServiceProtocol.RpcOk)
                {
                    app.WriteLine("ERR: GPU.VK blocked while deferred wait was parked");
                    return 35;
                }

                if (tlA.Signal(10UL, out ulong sigCur) != SipServiceProtocol.RpcOk || sigCur != 10UL)
                {
                    app.WriteLine("ERR: GPU.VK Signal(10) failed");
                    return 33;
                }

                bool woke = false;
                for (int spin = 0; spin < 200; spin++)
                {
                    if (SipServiceProtocol.TryPopResponse(
                        gpu2.Session.RingAddress,
                        out int st,
                        out ulong reqId,
                        out ulong res0,
                        out _,
                        out _,
                        out _))
                    {
                        woke = st == SipServiceProtocol.RpcOk && reqId == 777UL && res0 == 10UL;
                        break;
                    }
                    _ = BasaltAbi.WaitSetWait(0UL, gpu2.Session.Endpoint, 1UL, WaitMode.Any, 1_000_000UL, out _);
                }
                if (!woke)
                {
                    app.WriteLine("ERR: GPU.VK cross-session deferred timeline wakeup failed");
                    return 34;
                }

                return 0;
            }
            finally
            {
                if (dstImgId != 0U)
                {
                    _ = gpu.UnregisterImage(dstImgId);
                }
                if (srcImgId != 0U)
                {
                    _ = gpu.UnregisterImage(srcImgId);
                }
                if (tlRo != null)
                {
                    tlRo.Dispose();
                }
                if (gpu2 != null)
                {
                    gpu2.Dispose();
                }
                if (tlA != null)
                {
                    tlA.Dispose();
                }
                if (cmd != null)
                {
                    cmd.Dispose();
                }
                if (dstVmo != null)
                {
                    dstVmo.Dispose();
                    BasaltVaAllocator.Release(dstVa, 16384UL);
                }
                if (srcVmo != null)
                {
                    srcVmo.Dispose();
                    BasaltVaAllocator.Release(srcVa, 4096UL);
                }
                gpu.Dispose();
            }
        }
    }
}
