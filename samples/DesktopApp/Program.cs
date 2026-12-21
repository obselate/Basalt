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
            shellSession.Dispose();
            if (!shellReply.IsOk || (shellReply.Res1 & 7UL) != 7UL)
            {
                app.WriteLine("ERR: UI.SHELL status invalid");
                return 3;
            }

            if (BasaltDesktopSession.Connect(app.Directory, out BasaltDesktopSession desktop) != SipServiceProtocol.RpcOk ||
                desktop == null)
            {
                app.WriteLine("ERR: UI.COMP connect failed");
                return 4;
            }

            try
            {
                if (desktop.QueryDesktopGeometry(out BasaltDesktopGeometry geom) != SipServiceProtocol.RpcOk ||
                    geom.Width < 320U || geom.Height < 200U)
                {
                    app.WriteLine("ERR: QueryDesktopGeometry failed");
                    return 5;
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

                uint winW = geom.Width >= 520U ? 360U : 240U;
                uint winH = geom.Height >= 360U ? 220U : 160U;
                if (desktop.CreateWindow(80U, 80U, winW, winH, 10U, out BasaltWindow win, 0U, "SAMPLE.GUI") != SipServiceProtocol.RpcOk ||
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
                    win.Dispose();
                }
            }
            finally
            {
                desktop.Dispose();
            }

            return 0;
        }
    }
}
