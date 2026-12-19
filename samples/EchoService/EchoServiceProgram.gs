package Basalt.Sample.EchoService

import Basalt.Sdk
import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Request handler implementing a minimal `SVC.ECHO` service over <see cref="BasaltServiceHost"/>.
public class EchoRequestHandler : IServiceRequestHandler {
    /// Opcode echoing `Arg0` and `Arg1` back to the caller along with cumulative request count.
    public const OpEcho uint32 = 1U

    /// Total echo requests served since startup.
    private var _count uint64 = 0UL

    /// Handles one decoded client RPC request.
    /// @param request Decoded client request.
    /// @returns Structured RPC reply.
    public func HandleRequest(request ServiceRequest) RpcReply {
        if request.OpCode == OpEcho {
            _count = _count + 1UL
            return RpcReply(SipServiceProtocol.RpcOk, request.Arg0, request.Arg1, _count, 0UL)
        }
        return RpcReply(SipServiceProtocol.RpcErrInvalid, 0UL, 0UL, 0UL, 0UL)
    }

    /// Idle poll hook (echo service sleeps ticklessly between RPCs).
    /// @param host Active service host.
    /// @returns Always false.
    public func OnPoll(host BasaltServiceHost) bool {
        let _ = host
        return false
    }

    /// Client disconnect hook.
    /// @param clientSlot Zero-based disconnected client slot.
    public func OnClientDisconnected(clientSlot int32) void {
        let _ = clientSlot
    }
}

/// Minimal G# Ring-3 `KindService` sample demonstrating `BasaltServiceHost`.
public shared class EchoServiceProgram {
    /// Primary SIP entry point invoked by `SipStart`.
    /// @param ctrlEp Supervisor bootstrap channel endpoint handle.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(ctrlEp uint64, reserved uint64) void {
        let _ = reserved
        let host BasaltServiceHost? = BasaltServiceHost.Bootstrap(ctrlEp, 4)
        if host == nil {
            return
        }
        let handler = EchoRequestHandler()
        host.Run(handler)
        host.Dispose()
    }
}
