package Basalt.Sip.Shell

import Basalt.Sdk
import Basalt.Sdk.Abi
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Request and lifecycle handler serving UI.SHELL status RPCs and Event Port compositor input over <see cref="BasaltServiceHost"/>.
public class ShellServiceHandler : IServiceRequestHandler, IServiceLifecycleHandler {
    /// True once <see cref="OnShutdown"/> has torn down the active desktop session.
    public var SessionShutDown bool = false

    /// Active service host reference used by `ShellOpVerifyDesktopV1` to access `SUP.DIR`.
    public var Host BasaltServiceHost? = nil

    /// Initializes a new UI.SHELL service handler.
    public init() { }

    /// Handles one decoded UI.SHELL client RPC request.
    /// @param request Decoded client RPC request.
    /// @returns Structured four-word RPC reply.
    public func HandleRequest(request ServiceRequest) RpcReply {
        let op = request.OpCode
        let a0 = request.Arg0
        let isPrivOrShell = request.IsPrivilegedCaller ||
            ((request.CallerCapabilities & PackageCapability.SysShell) != PackageCapability.None)
        var status int32 = SipServiceProtocol.RpcOk
        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL

        if op == VulkanCapsuleProtocol.ShellOpQueryStatus {
            r0 = (uint64(DesktopSession.DeskHeight) << 32) | uint64(DesktopSession.DeskWidth)
            r1 = (uint64(DesktopSession.ActiveTheme) << 32) | uint64(DesktopSession.OpenWindowMask())
            r2 = (uint64(DesktopSession.FocusedWinId) << 32) | uint64(DesktopSession.UiScale)
            r3 = DesktopSession.LastFrameUs
        } else if op == VulkanCapsuleProtocol.ShellOpSetTheme {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                status = DesktopSession.SetTheme(uint32(a0 & 0xFFFFFFFFUL))
                r0 = uint64(DesktopSession.ActiveTheme)
            }
        } else if op == VulkanCapsuleProtocol.ShellOpToggleWindow {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                status = DesktopSession.ToggleWindow(uint32(a0 & 0xFFFFFFFFUL))
                r0 = uint64(DesktopSession.OpenWindowMask())
            }
        } else if op == VulkanCapsuleProtocol.ShellOpVerifyDesktopV1 {
            if !isPrivOrShell {
                status = SipServiceProtocol.RpcErrDenied
            } else {
                let activeHost BasaltServiceHost? = Host
                if activeHost == nil {
                    status = SipServiceProtocol.RpcErrPeerClosed
                } else {
                    status = DesktopSession.VerifyDesktopV1(activeHost, out r0)
                }
            }
        } else {
            status = SipServiceProtocol.RpcErrInvalid
        }

        return RpcReply(status, r0, r1, r2, r3)
    }

    /// Drains queued UI.COMP SPSC events whenever the subscribed event wake handle fires on the Event Port.
    /// @param host Active service host instance.
    /// @returns True when at least one compositor event was processed.
    public func OnPoll(host BasaltServiceHost) bool -> DesktopSession.PumpCompositorEvents(host)

    /// Handles client session closure (stateless UI.SHELL queries require no per-client cleanup).
    /// @param clientSlot Zero-based disconnected client session slot.
    public func OnClientDisconnected(clientSlot int32) void {
        let _ = clientSlot
    }

    /// Tears down all shell windows and the UI.COMP session prior to replying to `CtrlOpShutdown`.
    /// @param host Active service host instance.
    /// @returns Cumulative compositor events processed by this shell session.
    public func OnShutdown(host BasaltServiceHost) uint64 {
        DesktopSession.Shutdown(host)
        SessionShutDown = true
        return DesktopSession.EventCount
    }

    /// Handles closure of the UI.COMP event wake endpoint when the compositor restarts or stops.
    /// @param host Active service host instance.
    /// @param handle Closed extra handle.
    public func OnExtraHandleClosed(host BasaltServiceHost, handle uint64) void {
        DesktopSession.HandleExtraHandleClosed(host, handle)
    }
}

/// Ring-3 G# optional desktop shell package hosting the interactive desktop session over <see cref="BasaltServiceHost"/> and <see cref="Basalt.Desktop.Sdk"/>.
public shared class ShellProgram {
    /// Primary SIP entry point invoked by SipStart with the Supervisor control channel endpoint in slot 0.
    /// @param ctrlEp Packed Supervisor control channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        let host BasaltServiceHost? = BasaltServiceHost.Bootstrap(ctrlEp, 0)
        if host == nil {
            return
        }

        if !DesktopSession.Initialize(host) {
            host.SignalFailure(
                if DesktopSession.LastInitError != 0UL {
                    DesktopSession.LastInitError
                } else {
                    0xDEAD9001UL
                }
            )
            host.Dispose()
            return
        }

        let handler = ShellServiceHandler()
        handler.Host = host
        host.SignalReady()
        host.Run(handler)
        if !handler.SessionShutDown {
            DesktopSession.Shutdown(host)
        }
        host.Dispose()
    }
}
