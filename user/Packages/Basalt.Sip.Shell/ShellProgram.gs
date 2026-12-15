package Basalt.Sip.Shell

import Basalt.Sip.Common
import System.Runtime.InteropServices

/// Ring-3 G# optional desktop shell package hosting the full-resolution HiDPI interactive desktop session.
public shared class ShellProgram {
    /// Virtual base address for the 4 KiB Supervisor directory ring.
    private const DirRingBase uint64 = 0x0000008004000000UL

    /// Virtual base address for the 4 KiB shell handoff result VMO.
    private const ResultBase uint64 = 0x0000008004010000UL

    /// Virtual base address for the client-owned 4 KiB FS.ROOT session ring.
    private const FsRingBase uint64 = 0x0000008004020000UL

    /// Virtual base address for temporary VMO scratch mappings up to 64 KiB.
    private const ScratchBase uint64 = 0x0000008004100000UL

    /// Primary SIP entry point invoked by SipStart with the Supervisor bootstrap channel handle in slot 0.
    /// @param childBootEp Packed bootstrap channel endpoint handle connected to Supervisor.
    /// @param reserved Unused secondary entry argument.
    @UnmanagedCallersOnly(EntryPoint: "SipMain")
    public func Main(childBootEp uint64, reserved uint64) void {
        let _ = reserved
        var dirEp uint64 = 0UL
        var dirRingVmo uint64 = 0UL
        var resVmo uint64 = 0UL
        if !SipServiceProtocol.RecvHandleBlocking(childBootEp, out dirEp) || !SipServiceProtocol.RecvHandleBlocking(
            childBootEp,
            out dirRingVmo
        ) ||
            !SipServiceProtocol.RecvHandleBlocking(childBootEp, out resVmo) {
            return
        }

        var mapped uint64 = 0UL
        if SipAbi.VmoMap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L ||
            SipAbi.VmoMap(0UL, resVmo, ResultBase, 0UL, 4096UL, SipAbi.ProtReadWrite, out mapped) != 0L {
            CleanupBootstrap(dirEp, dirRingVmo, resVmo, 0UL, 0UL)
            return
        }

        let gopByteLen = SipAbi.ReadU64(ResultBase + 0x60UL)
        let gopDims = SipAbi.ReadU64(ResultBase + 0x68UL)
        let tscHz = SipAbi.ReadU64(ResultBase + 0x78UL)
        let picoHostImgBytes = SipAbi.ReadU64(ResultBase + 0x80UL)
        let appElfImgBytes = SipAbi.ReadU64(ResultBase + 0x88UL)
        let appPeImgBytes = SipAbi.ReadU64(ResultBase + 0x90UL)
        let appRustImgBytes = SipAbi.ReadU64(ResultBase + 0x98UL)
        let appCElfImgBytes = SipAbi.ReadU64(ResultBase + 0xA0UL)
        let appCWinImgBytes = SipAbi.ReadU64(ResultBase + 0xA8UL)
        let sceneDllImgBytes = SipAbi.ReadU64(ResultBase + 0xB0UL)
        let qoiconvImgBytes = SipAbi.ReadU64(ResultBase + 0xD8UL)
        let brotliImgBytes = SipAbi.ReadU64(ResultBase + 0xE0UL)
        let ldBasaltImgBytes = SipAbi.ReadU64(ResultBase + 0x120UL)
        let libCppImgBytes = SipAbi.ReadU64(ResultBase + 0x128UL)
        let appCppImgBytes = SipAbi.ReadU64(ResultBase + 0x130UL)
        let mathCpImgBytes = SipAbi.ReadU64(ResultBase + 0x138UL)
        let engineCpImgBytes = SipAbi.ReadU64(ResultBase + 0x140UL)
        let addonCpImgBytes = SipAbi.ReadU64(ResultBase + 0x148UL)
        let appDx12ImgBytes = SipAbi.ReadU64(ResultBase + 0x150UL)
        let bootInfoBytes = SipAbi.ReadU64(ResultBase + 0x1A8UL)
        let gopWidth = uint32(gopDims & 0xFFFFFFFFUL)
        let gopHeight = uint32(gopDims >> 32)

        var gopRoVmo uint64 = 0UL
        if gopByteLen > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out gopRoVmo)
        }
        var picoHostRoVmo uint64 = 0UL
        var appElfRoVmo uint64 = 0UL
        var appPeRoVmo uint64 = 0UL
        if picoHostImgBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out picoHostRoVmo)
        }
        if appElfImgBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appElfRoVmo)
        }
        if appPeImgBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appPeRoVmo)
        }

        var appRustRoVmo uint64 = 0UL
        var appCElfRoVmo uint64 = 0UL
        var appCWinRoVmo uint64 = 0UL
        var sceneDllRoVmo uint64 = 0UL
        var qoiconvRoVmo uint64 = 0UL
        var brotliRoVmo uint64 = 0UL
        if appRustImgBytes > 0UL {
            let _ = SipAbi.RingSignal(childBootEp)
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appRustRoVmo)
            if appCElfImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appCElfRoVmo)
            }
            if appCWinImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appCWinRoVmo)
            }
            if sceneDllImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out sceneDllRoVmo)
            }
            if qoiconvImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out qoiconvRoVmo)
            }
            if brotliImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out brotliRoVmo)
            }
        }

        var ldBasaltRoVmo uint64 = 0UL
        var libCppRoVmo uint64 = 0UL
        var appCppRoVmo uint64 = 0UL
        var mathCpRoVmo uint64 = 0UL
        var engineCpRoVmo uint64 = 0UL
        var addonCpRoVmo uint64 = 0UL
        var appDx12RoVmo uint64 = 0UL
        if ldBasaltImgBytes > 0UL {
            let _ = SipAbi.RingSignal(childBootEp)
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out ldBasaltRoVmo)
            if libCppImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out libCppRoVmo)
            }
            if appCppImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appCppRoVmo)
            }
            if mathCpImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out mathCpRoVmo)
            }
            if engineCpImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out engineCpRoVmo)
            }
            if addonCpImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out addonCpRoVmo)
            }
            if appDx12ImgBytes > 0UL {
                let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out appDx12RoVmo)
            }
        }

        var bootInfoRoVmo uint64 = 0UL
        if bootInfoBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out bootInfoRoVmo)
        }
        if gopRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(gopRoVmo, 1UL)
        }

        var fsEp uint64 = 0UL
        var fsRingVmo uint64 = 0UL
        if !ShellServiceConnector.ConnectService(
            dirEp,
            DirRingBase,
            SipServiceProtocol.ServiceTagFsRoot,
            FsRingBase,
            1UL,
            out fsEp,
            out fsRingVmo
        ) {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xDEAD4001UL)
            SipAbi.MemoryFence()
            CleanupBootstrap(dirEp, dirRingVmo, resVmo, fsEp, fsRingVmo)
            return
        }

        let ctx = ShellContext(dirEp, DirRingBase, fsEp, FsRingBase, ScratchBase)
        ctx.NextReqId = 2UL
        let stageVmos = [16]uint64{}
        let stageBytes = [16]uint64{}
        stageVmos[0] = appElfRoVmo
        stageBytes[0] = appElfImgBytes
        stageVmos[1] = appPeRoVmo
        stageBytes[1] = appPeImgBytes
        stageVmos[2] = appRustRoVmo
        stageBytes[2] = appRustImgBytes
        stageVmos[3] = appCElfRoVmo
        stageBytes[3] = appCElfImgBytes
        stageVmos[4] = appCWinRoVmo
        stageBytes[4] = appCWinImgBytes
        stageVmos[5] = sceneDllRoVmo
        stageBytes[5] = sceneDllImgBytes
        stageVmos[6] = qoiconvRoVmo
        stageBytes[6] = qoiconvImgBytes
        stageVmos[7] = brotliRoVmo
        stageBytes[7] = brotliImgBytes
        stageVmos[8] = ldBasaltRoVmo
        stageBytes[8] = ldBasaltImgBytes
        stageVmos[9] = libCppRoVmo
        stageBytes[9] = libCppImgBytes
        stageVmos[10] = appCppRoVmo
        stageBytes[10] = appCppImgBytes
        stageVmos[11] = mathCpRoVmo
        stageBytes[11] = mathCpImgBytes
        stageVmos[12] = engineCpRoVmo
        stageBytes[12] = engineCpImgBytes
        stageVmos[13] = addonCpRoVmo
        stageBytes[13] = addonCpImgBytes
        stageVmos[14] = appDx12RoVmo
        stageBytes[14] = appDx12ImgBytes
        DesktopSession.Run(
            ctx,
            childBootEp,
            ResultBase,
            bootInfoRoVmo,
            bootInfoBytes,
            tscHz,
            gopWidth,
            gopHeight,
            picoHostRoVmo,
            picoHostImgBytes,
            stageVmos,
            stageBytes
        )
    }

    /// Unmaps and closes all client session and bootstrap handles on early SHELL.EXE startup failure.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param dirRingVmo Derived directory ring VMO handle.
    /// @param resVmo Derived shell result VMO handle.
    /// @param fsEp Connected FS.ROOT client endpoint handle, or 0.
    /// @param fsRingVmo Client-owned FS.ROOT ring VMO handle, or 0.
    private func CleanupBootstrap(dirEp uint64, dirRingVmo uint64, resVmo uint64, fsEp uint64, fsRingVmo uint64) void {
        if fsEp != 0UL {
            let _ = SipAbi.CapRevoke(fsEp, 0UL)
        }
        if fsRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, fsRingVmo, FsRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(fsRingVmo, 1UL)
        }
        if dirRingVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, dirRingVmo, DirRingBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(dirRingVmo, 1UL)
        }
        if dirEp != 0UL {
            let _ = SipAbi.CapRevoke(dirEp, 0UL)
        }
        if resVmo != 0UL {
            let _ = SipAbi.VmoUnmap(0UL, resVmo, ResultBase, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(resVmo, 1UL)
        }
    }
}
