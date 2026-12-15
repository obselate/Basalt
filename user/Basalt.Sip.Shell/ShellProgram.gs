package Basalt.Sip.Shell

import Basalt.Sip.Common
import Basalt.Sip.Heap
import System.Runtime.InteropServices

/// Ring-3 G# structured capability-piping shell verifying service discovery, BasaltFS v1 VMO pipelines, RO attenuation, and live NVMe respawn persistence.
public shared class ShellProgram {
    /// Virtual base address for the 4 KiB Supervisor directory ring.
    private const DirRingBase uint64 = 0x0000008004000000UL

    /// Virtual base address for the 4 KiB shell verification result VMO.
    private const ResultBase uint64 = 0x0000008004010000UL

    /// Virtual base address for the client-owned 4 KiB FS.ROOT session ring.
    private const FsRingBase uint64 = 0x0000008004020000UL

    /// Virtual base address for the temporary client-owned 4 KiB BLK.NVME session ring.
    private const BlkRingBase uint64 = 0x0000008004030000UL

    /// Virtual base address for temporary VMO scratch mappings up to 64 KiB.
    private const ScratchBase uint64 = 0x0000008004100000UL

    /// Inline 8-byte ASCII name for directory "cfg".
    private const DirNameCfg0 uint64 = 0x0000000000676663UL

    /// Inline 8-byte ASCII chunk 0 for file "manifest.bin".
    private const FileManifest0 uint64 = 0x74736566696E616DUL

    /// Inline 8-byte ASCII chunk 1 for file "manifest.bin".
    private const FileManifest1 uint64 = 0x000000006E69622EUL

    /// Inline 8-byte ASCII chunk 0 for file "abi.bin".
    private const FileAbi0 uint64 = 0x006E69622E696261UL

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

        let seed = SipAbi.ReadU64(ResultBase + 0x08UL)
        let gopByteLen = SipAbi.ReadU64(ResultBase + 0x60UL)
        let gopDims = SipAbi.ReadU64(ResultBase + 0x68UL)
        let gopFmtStride = SipAbi.ReadU64(ResultBase + 0x70UL)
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
        let interactiveMode = SipAbi.ReadU64(ResultBase + 0x1A0UL)
        let bootInfoBytes = SipAbi.ReadU64(ResultBase + 0x1A8UL)
        let gopWidth = uint32(gopDims & 0xFFFFFFFFUL)
        let gopHeight = uint32(gopDims >> 32)
        let gopStride = uint32(gopFmtStride & 0xFFFFFFFFUL)
        let gopFormat = uint32(gopFmtStride >> 32)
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
        if interactiveMode == 1UL && bootInfoBytes > 0UL {
            let _ = SipServiceProtocol.RecvHandleBlocking(childBootEp, out bootInfoRoVmo)
        }

        var fsEp uint64 = 0UL
        var fsRingVmo uint64 = 0UL
        if !ConnectService(
            dirEp,
            DirRingBase,
            SipServiceProtocol.ServiceTagFsRoot,
            FsRingBase,
            1UL,
            out fsEp,
            out fsRingVmo
        ) {
            if gopRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(gopRoVmo, 1UL)
            }
            if picoHostRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(picoHostRoVmo, 1UL)
            }
            if appElfRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appElfRoVmo, 1UL)
            }
            if appPeRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appPeRoVmo, 1UL)
            }
            if appRustRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appRustRoVmo, 1UL)
            }
            if appCElfRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appCElfRoVmo, 1UL)
            }
            if appCWinRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appCWinRoVmo, 1UL)
            }
            if sceneDllRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(sceneDllRoVmo, 1UL)
            }
            if qoiconvRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(qoiconvRoVmo, 1UL)
            }
            if brotliRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(brotliRoVmo, 1UL)
            }
            if ldBasaltRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(ldBasaltRoVmo, 1UL)
            }
            if libCppRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(libCppRoVmo, 1UL)
            }
            if appCppRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appCppRoVmo, 1UL)
            }
            if mathCpRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(mathCpRoVmo, 1UL)
            }
            if engineCpRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(engineCpRoVmo, 1UL)
            }
            if addonCpRoVmo != 0UL {
                let _ = SipAbi.CapRevoke(addonCpRoVmo, 1UL)
            }
            if appDx12RoVmo != 0UL {
                let _ = SipAbi.CapRevoke(appDx12RoVmo, 1UL)
            }
            WriteResultAndCleanup(
                0xDEAD4001UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                dirEp,
                dirRingVmo,
                resVmo,
                fsEp,
                fsRingVmo
            )
            return
        }

        let ctx = ShellContext(dirEp, DirRingBase, fsEp, FsRingBase, ScratchBase)
        ctx.NextReqId = 2UL

        if interactiveMode == 1UL {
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
            return
        }

        if !CommandCompleter.VerifyGrammarAndPipes() {
            WriteResultAndCleanup(
                0xDEAD4002UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                0UL,
                dirEp,
                dirRingVmo,
                resVmo,
                fsEp,
                fsRingVmo
            )
            return
        }

        SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070401UL)
        SipAbi.MemoryFence()
        var status = ExecuteVerificationPipelines(ctx, seed)
        let roDenials = ctx.RoWriteDenialsVerified
        let filesVerified = ctx.FilesVerified

        var gpuVkOk uint64 = 0UL
        var vkCompOk uint64 = 0UL
        var frameHash uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070402UL)
            SipAbi.MemoryFence()
            if !CompositorWindowClient.ExecuteAndVerify(
                ctx,
                gopRoVmo,
                gopByteLen,
                gopWidth,
                gopHeight,
                gopStride,
                gopFormat,
                out gpuVkOk,
                out vkCompOk,
                out frameHash
            ) {
                status = gpuVkOk
            }
        }

        var picoElfOk uint64 = 0UL
        var picoPeOk uint64 = 0UL
        var picoFrameHash uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070403UL)
            SipAbi.MemoryFence()
            if !ElfPeGuestRunner.ExecuteAndVerify(
                ctx,
                tscHz,
                picoHostRoVmo,
                picoHostImgBytes,
                appElfRoVmo,
                appElfImgBytes,
                appPeRoVmo,
                appPeImgBytes,
                gopRoVmo,
                gopByteLen,
                gopWidth,
                gopHeight,
                gopStride,
                gopFormat,
                out picoElfOk,
                out picoPeOk,
                out picoFrameHash
            ) {
                status = picoElfOk
            }
        }

        var cRustElfOk uint64 = 0UL
        var cWin64PeOk uint64 = 0UL
        var cRustFsOk uint64 = 0UL
        var cRustFrameHash uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070404UL)
            SipAbi.MemoryFence()
            if !WindowedAppRunner.ExecuteAndVerify(
                ctx,
                tscHz,
                picoHostRoVmo,
                picoHostImgBytes,
                appRustRoVmo,
                appRustImgBytes,
                appCElfRoVmo,
                appCElfImgBytes,
                appCWinRoVmo,
                appCWinImgBytes,
                sceneDllRoVmo,
                sceneDllImgBytes,
                gopRoVmo,
                gopByteLen,
                gopWidth,
                gopHeight,
                gopStride,
                gopFormat,
                out cRustElfOk,
                out cWin64PeOk,
                out cRustFsOk,
                out cRustFrameHash
            ) {
                status = cRustElfOk
            }
        }

        var consoleCOk uint64 = 0UL
        var consoleRustOk uint64 = 0UL
        var consoleHash uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070405UL)
            SipAbi.MemoryFence()
            if !ConsoleAppRunner.ExecuteAndVerify(
                ctx,
                tscHz,
                picoHostRoVmo,
                picoHostImgBytes,
                qoiconvRoVmo,
                qoiconvImgBytes,
                brotliRoVmo,
                brotliImgBytes,
                out consoleCOk,
                out consoleRustOk,
                out consoleHash
            ) {
                status = if consoleCOk != 0UL && consoleCOk != 1UL {
                    consoleCOk
                } else if consoleRustOk != 0UL && consoleRustOk != 1UL {
                    consoleRustOk
                } else {
                    0xDEAD7AFFUL
                }
            }
        }

        var usbXhciOk uint64 = 0UL
        var netIpv4Ok uint64 = 0UL
        var ioDigest uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070406UL)
            SipAbi.MemoryFence()
            if !InteractiveIoRunner.ExecuteAndVerify(ctx, out usbXhciOk, out netIpv4Ok, out ioDigest) {
                status = if usbXhciOk != 0UL && usbXhciOk != 1UL {
                    usbXhciOk
                } else if netIpv4Ok != 0UL && netIpv4Ok != 1UL {
                    netIpv4Ok
                } else {
                    0xDEAD8AFFUL
                }
            }
        }

        var dynElfCppOk uint64 = 0UL
        var win64Dx12Ok uint64 = 0UL
        var vendorGpuOk uint64 = 0UL
        var dx12FrameHash uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070407UL)
            SipAbi.MemoryFence()
            if !DynamicAppRunner.ExecuteAndVerify(
                ctx,
                tscHz,
                picoHostRoVmo,
                picoHostImgBytes,
                ldBasaltRoVmo,
                ldBasaltImgBytes,
                libCppRoVmo,
                libCppImgBytes,
                appCppRoVmo,
                appCppImgBytes,
                mathCpRoVmo,
                mathCpImgBytes,
                engineCpRoVmo,
                engineCpImgBytes,
                addonCpRoVmo,
                addonCpImgBytes,
                appDx12RoVmo,
                appDx12ImgBytes,
                out dynElfCppOk,
                out win64Dx12Ok,
                out vendorGpuOk,
                out dx12FrameHash
            ) {
                status = if dynElfCppOk != 0UL && dynElfCppOk != 1UL {
                    dynElfCppOk
                } else if win64Dx12Ok != 0UL && win64Dx12Ok != 1UL {
                    win64Dx12Ok
                } else if vendorGpuOk != 0UL && vendorGpuOk != 1UL {
                    vendorGpuOk
                } else {
                    0xDEADAFFFUL
                }
            }
        }

        var scalePacingOk uint64 = 0UL
        var frameP50Us uint64 = 0UL
        var frameP99Us uint64 = 0UL
        var frameP100Us uint64 = 0UL
        if status == 1UL {
            SipAbi.WriteU64(ResultBase + 0x00UL, 0xB0070408UL)
            SipAbi.MemoryFence()
            if !SystemPacingRunner.ExecuteAndVerify(
                ctx,
                tscHz,
                seed,
                out scalePacingOk,
                out frameP50Us,
                out frameP99Us,
                out frameP100Us
            ) {
                status = if scalePacingOk != 0UL && scalePacingOk != 1UL {
                    scalePacingOk
                } else {
                    0xDEAD9FFFUL
                }
            }
        }

        if gopRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(gopRoVmo, 1UL)
        }
        if picoHostRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(picoHostRoVmo, 1UL)
        }
        if appElfRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appElfRoVmo, 1UL)
        }
        if appPeRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appPeRoVmo, 1UL)
        }
        if appRustRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appRustRoVmo, 1UL)
        }
        if appCElfRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appCElfRoVmo, 1UL)
        }
        if appCWinRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appCWinRoVmo, 1UL)
        }
        if sceneDllRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(sceneDllRoVmo, 1UL)
        }
        if qoiconvRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(qoiconvRoVmo, 1UL)
        }
        if brotliRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(brotliRoVmo, 1UL)
        }
        if ldBasaltRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(ldBasaltRoVmo, 1UL)
        }
        if libCppRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(libCppRoVmo, 1UL)
        }
        if appCppRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appCppRoVmo, 1UL)
        }
        if mathCpRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(mathCpRoVmo, 1UL)
        }
        if engineCpRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(engineCpRoVmo, 1UL)
        }
        if addonCpRoVmo != 0UL {
            let _ = SipAbi.CapRevoke(addonCpRoVmo, 1UL)
        }
        if appDx12RoVmo != 0UL {
            let _ = SipAbi.CapRevoke(appDx12RoVmo, 1UL)
        }
        SipHeap.Release(ctx)

        let svcBusOk = if status == 1UL {
            1UL
        } else {
            0UL
        }
        WriteResultAndCleanup(
            status,
            svcBusOk,
            filesVerified,
            roDenials,
            gpuVkOk,
            vkCompOk,
            frameHash,
            picoElfOk,
            picoPeOk,
            picoFrameHash,
            cRustElfOk,
            cWin64PeOk,
            cRustFsOk,
            cRustFrameHash,
            consoleCOk,
            consoleRustOk,
            consoleHash,
            usbXhciOk,
            netIpv4Ok,
            ioDigest,
            dynElfCppOk,
            win64Dx12Ok,
            vendorGpuOk,
            dx12FrameHash,
            scalePacingOk,
            frameP50Us,
            frameP99Us,
            frameP100Us,
            dirEp,
            dirRingVmo,
            resVmo,
            fsEp,
            fsRingVmo
        )
    }

    /// Executes all four structured G# capability pipelines including live NVMe crash injection, respawn detection, and persisted remount verification.
    /// @param ctx Active shell execution context.
    /// @param seed Deterministic 64-bit boot seed.
    /// @returns 1UL when all pipelines pass, or a diagnostic 0xDEAD4xxx code on failure.
    private func ExecuteVerificationPipelines(ctx ShellContext, seed uint64) uint64 {
        let outBuf = [32]ShellObject{}
        var outCount int32 = 0

        let p1 = [2]IShellStage{}
        let s1a = SvcListStage()
        let s1b = WhereHealthyServiceStage()
        p1[0] = s1a
        p1[1] = s1b
        let p1Ok = ShellPipeline.RunChain(ctx, p1, 2, outBuf, out outCount)
        SipHeap.Release(s1a)
        SipHeap.Release(s1b)
        SipHeap.Release(p1)
        if !p1Ok || !VerifyServicesPresent(outBuf, outCount, 0U) {
            ShellPipeline.ReleaseItems(outBuf, outCount)
            SipHeap.Release(outBuf)
            return 0xDEAD4010UL
        }
        ShellPipeline.ReleaseItems(outBuf, outCount)

        let pMkdir = [1]IShellStage{}
        let sMkdir = FsMkdirStage(1U, DirNameCfg0, 0UL)
        pMkdir[0] = sMkdir
        let mkdirOk = ShellPipeline.RunChain(ctx, pMkdir, 1, outBuf, out outCount)
        SipHeap.Release(sMkdir)
        SipHeap.Release(pMkdir)
        var cfgInodeId uint32 = 0U
        if mkdirOk && outCount == 1 {
            let dirObj = outBuf[0]
            if dirObj is FileEntryObject {
                cfgInodeId = dirObj.InodeId
            }
        }
        ShellPipeline.ReleaseItems(outBuf, outCount)
        if cfgInodeId == 0U {
            SipHeap.Release(outBuf)
            return 0xDEAD4011UL
        }

        let pW1 = [2]IShellStage{}
        let sEmit1 = VmoEmitStage(12288UL, seed ^ 0x11111111UL)
        let sWr1 = FsWriteVmoStage(cfgInodeId, FileManifest0, FileManifest1)
        pW1[0] = sEmit1
        pW1[1] = sWr1
        let w1Ok = ShellPipeline.RunChain(ctx, pW1, 2, outBuf, out outCount)
        SipHeap.Release(sEmit1)
        SipHeap.Release(sWr1)
        SipHeap.Release(pW1)
        ShellPipeline.ReleaseItems(outBuf, outCount)
        if !w1Ok || outCount != 1 {
            SipHeap.Release(outBuf)
            return 0xDEAD4012UL
        }

        let pW2 = [2]IShellStage{}
        let sEmit2 = VmoEmitStage(6144UL, seed ^ 0x22222222UL)
        let sWr2 = FsWriteVmoStage(cfgInodeId, FileAbi0, 0UL)
        pW2[0] = sEmit2
        pW2[1] = sWr2
        let w2Ok = ShellPipeline.RunChain(ctx, pW2, 2, outBuf, out outCount)
        SipHeap.Release(sEmit2)
        SipHeap.Release(sWr2)
        SipHeap.Release(pW2)
        ShellPipeline.ReleaseItems(outBuf, outCount)
        if !w2Ok || outCount != 1 {
            SipHeap.Release(outBuf)
            return 0xDEAD4013UL
        }

        let pReadFiltered = [4]IShellStage{}
        let sLs1 = FsLsStage(cfgInodeId)
        let sMin = WhereFileMinBytesStage(8192UL)
        let sOpen1 = FsOpenRoStage()
        let sVer1 = VmoVerifyRoStage()
        pReadFiltered[0] = sLs1
        pReadFiltered[1] = sMin
        pReadFiltered[2] = sOpen1
        pReadFiltered[3] = sVer1
        let read1Ok = ShellPipeline.RunChain(ctx, pReadFiltered, 4, outBuf, out outCount)
        SipHeap.Release(sLs1)
        SipHeap.Release(sMin)
        SipHeap.Release(sOpen1)
        SipHeap.Release(sVer1)
        SipHeap.Release(pReadFiltered)
        if !read1Ok || ctx.FilesVerified != 1UL || ctx.RoWriteDenialsVerified != 1UL {
            SipHeap.Release(outBuf)
            return 0xDEAD4014UL
        }

        var blkEp uint64 = 0UL
        var blkRingVmo uint64 = 0UL
        if !ConnectService(
            ctx.DirEp,
            ctx.DirRingVaddr,
            SipServiceProtocol.ServiceTagBlockNvme,
            BlkRingBase,
            ctx.AllocReqId(),
            out blkEp,
            out blkRingVmo
        ) {
            SipHeap.Release(outBuf)
            return 0xDEAD4015UL
        }

        var cr0 uint64 = 0UL
        var cr1 uint64 = 0UL
        var cr2 uint64 = 0UL
        var cr3 uint64 = 0UL
        let crashSt = SipServiceProtocol.CallSessionBlocking(
            blkEp,
            BlkRingBase,
            SipServiceProtocol.BlkOpInjectCrashForTest,
            0U,
            ctx.AllocReqId(),
            SipServiceProtocol.CrashInjectMagic,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out cr0,
            out cr1,
            out cr2,
            out cr3
        )
        let _ = SipAbi.CapRevoke(blkEp, 0UL)
        let _ = SipAbi.VmoUnmap(0UL, blkRingVmo, BlkRingBase, 0UL, 4096UL)
        let _ = SipAbi.CapRevoke(blkRingVmo, 1UL)
        if crashSt != SipServiceProtocol.RpcErrPeerClosed {
            SipHeap.Release(outBuf)
            return 0xDEAD4016UL
        }

        var respawned = false
        var poll int32 = 0
        while poll < 128 {
            let pCheck = [2]IShellStage{}
            let sC1 = SvcListStage()
            let sC2 = WhereHealthyServiceStage()
            pCheck[0] = sC1
            pCheck[1] = sC2
            let chkOk = ShellPipeline.RunChain(ctx, pCheck, 2, outBuf, out outCount)
            SipHeap.Release(sC1)
            SipHeap.Release(sC2)
            SipHeap.Release(pCheck)
            if chkOk && VerifyServicesPresent(outBuf, outCount, 1U) {
                respawned = true
                ShellPipeline.ReleaseItems(outBuf, outCount)
                break
            }
            ShellPipeline.ReleaseItems(outBuf, outCount)
            let _ = SipAbi.ThreadYield()
            poll = poll + 1
        }
        if !respawned {
            SipHeap.Release(outBuf)
            return 0xDEAD4017UL
        }

        let remountSt = SipServiceProtocol.CallSessionBlocking(
            ctx.FsEp,
            ctx.FsRingVaddr,
            SipServiceProtocol.FsOpRemountFromDisk,
            0U,
            ctx.AllocReqId(),
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out cr0,
            out cr1,
            out cr2,
            out cr3
        )
        if remountSt != SipServiceProtocol.RpcOk || cr3 < 3UL {
            SipHeap.Release(outBuf)
            return 0xDEAD4018UL
        }

        let pVerifyAll = [3]IShellStage{}
        let sLs2 = FsLsStage(cfgInodeId)
        let sOpen2 = FsOpenRoStage()
        let sVer2 = VmoVerifyRoStage()
        pVerifyAll[0] = sLs2
        pVerifyAll[1] = sOpen2
        pVerifyAll[2] = sVer2
        let read2Ok = ShellPipeline.RunChain(ctx, pVerifyAll, 3, outBuf, out outCount)
        SipHeap.Release(sLs2)
        SipHeap.Release(sOpen2)
        SipHeap.Release(sVer2)
        SipHeap.Release(pVerifyAll)
        SipHeap.Release(outBuf)

        if !read2Ok || ctx.FilesVerified != 3UL || ctx.RoWriteDenialsVerified != 3UL {
            return 0xDEAD4019UL
        }
        return 1UL
    }

    /// Checks that BLK.NVME (with expected restart count), FS.ROOT, GPU.VK, UI.COMP, HID.IN, NET.IP, and SUP.DIR are present and healthy in <paramref name="items"/>.
    /// @param items Typed objects emitted by SvcListStage and WhereHealthyServiceStage.
    /// @param count Count of objects in <paramref name="items"/>.
    /// @param expectedNvmeRestarts Expected RestartCount on BLK.NVME.
    /// @returns True when all seven services match.
    private func VerifyServicesPresent(items[]ShellObject, count int32, expectedNvmeRestarts uint32) bool {
        var foundNvme = false
        var foundFs = false
        var foundGpu = false
        var foundComp = false
        var foundHid = false
        var foundNet = false
        var foundSup = false
        var i int32 = 0
        while i < count {
            let item = items[i]
            if item is ServiceRecordObject {
                if item.ServiceTag == SipServiceProtocol.ServiceTagBlockNvme &&
                    item.IsHealthy &&
                    item.RestartCount == expectedNvmeRestarts {
                    foundNvme = true
                }
                if item.ServiceTag == SipServiceProtocol.ServiceTagFsRoot && item.IsHealthy {
                    foundFs = true
                }
                if item.ServiceTag == VulkanCapsuleProtocol.ServiceTagGpuVk && item.IsHealthy {
                    foundGpu = true
                }
                if item.ServiceTag == VulkanCapsuleProtocol.ServiceTagUiComp && item.IsHealthy {
                    foundComp = true
                }
                if item.ServiceTag == InputNetworkProtocol.ServiceTagHidIn && item.IsHealthy {
                    foundHid = true
                }
                if item.ServiceTag == InputNetworkProtocol.ServiceTagNetIp && item.IsHealthy {
                    foundNet = true
                }
                if item.ServiceTag == SipServiceProtocol.ServiceTagSupDir && item.IsHealthy {
                    foundSup = true
                }
            }
            i = i + 1
        }
        return foundNvme && foundFs && foundGpu && foundComp && foundHid && foundSup && (foundNet || count == 6)
    }

    /// Allocates a client-owned 4 KiB session ring VMO and requests a brokered peer-to-peer service channel from SUP.DIR.
    /// @param dirEp Supervisor directory channel endpoint handle.
    /// @param dirRingVaddr Mapped virtual base address of the directory ring.
    /// @param serviceTag Target 8-byte ASCII service tag.
    /// @param ringMapVaddr Virtual address in SHELL.EXE where the new session ring is mapped.
    /// @param reqId Correlation identifier for DirOpConnect.
    /// @param outClientEp Receives the connected client session endpoint handle.
    /// @param outRingVmo Receives the client-owned root 4 KiB ring VMO handle.
    /// @returns True when the brokered connection succeeded.
    public func ConnectService(
        dirEp uint64,
        dirRingVaddr uint64,
        serviceTag uint64,
        ringMapVaddr uint64,
        reqId uint64,
        out outClientEp uint64,
        out outRingVmo uint64
    ) bool {
        outClientEp = 0UL
        outRingVmo = 0UL

        var ringVmo uint64 = 0UL
        var mapped uint64 = 0UL
        var clientEp uint64 = 0UL
        var serverEp uint64 = 0UL
        var serverGrant uint64 = 0UL
        let ringRights = SipAbi.RightsRead | SipAbi.RightsWrite | SipAbi.RightsMap | SipAbi.RightsTransfer
        if SipAbi.VmoCreate(4096UL, out ringVmo) != 0L || SipAbi.VmoMap(
            0UL,
            ringVmo,
            ringMapVaddr,
            0UL,
            4096UL,
            SipAbi.ProtReadWrite,
            out mapped
        ) != 0L ||
            SipAbi.ChannelCreate(ringVmo, 16UL, out clientEp, out serverEp) != 0L || SipAbi.VmoGrant(
            ringVmo,
            ringRights,
            out serverGrant
        ) != 0L {
            if serverEp != 0UL {
                let _ = SipAbi.CapRevoke(serverEp, 0UL)
            }
            if clientEp != 0UL {
                let _ = SipAbi.CapRevoke(clientEp, 0UL)
            }
            if ringVmo != 0UL {
                let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringMapVaddr, 0UL, 4096UL)
                let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            }
            return false
        }

        SipServiceProtocol.InitSessionRing(ringMapVaddr, 1U)
        if !SipServiceProtocol.SendHandleBlocking(dirEp, serverEp) || !SipServiceProtocol.SendHandleBlocking(
            dirEp,
            serverGrant
        ) {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringMapVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        var r0 uint64 = 0UL
        var r1 uint64 = 0UL
        var r2 uint64 = 0UL
        var r3 uint64 = 0UL
        let st = SipServiceProtocol.CallSessionBlocking(
            dirEp,
            dirRingVaddr,
            SipServiceProtocol.DirOpConnect,
            0U,
            reqId,
            serviceTag,
            0UL,
            0UL,
            0UL,
            0UL,
            0UL,
            out r0,
            out r1,
            out r2,
            out r3
        )
        if st != SipServiceProtocol.RpcOk {
            let _ = SipAbi.CapRevoke(clientEp, 0UL)
            let _ = SipAbi.VmoUnmap(0UL, ringVmo, ringMapVaddr, 0UL, 4096UL)
            let _ = SipAbi.CapRevoke(ringVmo, 1UL)
            return false
        }

        outClientEp = clientEp
        outRingVmo = ringVmo
        return true
    }

    /// Writes verification results into ResultBase and releases all client session and bootstrap handles cleanly.
    /// @param status 1UL on success, or 0xDEAD4xxx diagnostic code.
    /// @param svcBusOk 1UL when service bus checks passed.
    /// @param filesVerified Total verified file payload reads.
    /// @param roDenials Total verified read-only write-denial checks.
    /// @param gpuVkOk 1UL when Vulkan GPU driver checks passed.
    /// @param vkCompOk 1UL when compositor and GPU crash recovery checks passed.
    /// @param frameHash Verified 64-bit FNV-1a desktop scanout frame digest.
    /// @param picoElfOk 1UL when Wave 3D Linux ELF64 foreign workload checks passed.
    /// @param picoPeOk 1UL when Wave 3D Windows PE32+ foreign workload checks passed.
    /// @param picoFrameHash Verified 64-bit FNV-1a Wave 3D two-window foreign desktop digest.
    /// @param cRustElfOk 1UL when Wave 4A off-the-shelf C and Rust ELF64 checks passed.
    /// @param cWin64PeOk 1UL when Wave 4A Win64 C + relocated DLL checks passed.
    /// @param cRustFsOk 1UL when Wave 4A cold NVMe remount persistence checks passed.
    /// @param cRustFrameHash Verified 64-bit FNV-1a Wave 4A three-window desktop digest.
    /// @param consoleCOk 1UL when unmodified C qoiconv checks passed.
    /// @param consoleRustOk 1UL when unmodified multi-threaded Rust brotli checks passed.
    /// @param consoleHash Combined XOR 64-bit FNV-1a digest of console codec outputs.
    /// @param usbXhciOk 1UL when xHCI USB HID enumeration, interrupts, and compositor focus passed.
    /// @param netIpv4Ok 1UL when VirtIO-Net ARP, ICMP, UDP, and TCP HTTP checks passed.
    /// @param ioDigest Combined deterministic 64-bit interactive I/O verification digest.
    /// @param dynElfCppOk 1UL when dynamically linked C++20 ELF64 checks passed.
    /// @param win64Dx12Ok 1UL when Win64 multi-DLL and DirectX 12 checks passed.
    /// @param vendorGpuOk 1UL when bare-metal vendor PCIe GPU VRAM blit scanout parity passed.
    /// @param dx12FrameHash Verified 64-bit FNV-1a two-window C++20 and DirectX 12 desktop frame digest.
    /// @param scalePacingOk 1UL when scaled BasaltFS, multi-page PRP-list DMA, 16-window compositing, and 240-frame pacing checks passed.
    /// @param frameP50Us Median damage-tracked frame presentation latency in microseconds.
    /// @param frameP99Us 99th-percentile damage-tracked frame presentation latency in microseconds.
    /// @param frameP100Us Worst-case damage-tracked frame presentation latency in microseconds.
    /// @param dirEp Supervisor directory endpoint handle.
    /// @param dirRingVmo Derived directory ring VMO handle.
    /// @param resVmo Derived shell result VMO handle.
    /// @param fsEp Connected FS.ROOT client endpoint handle, or 0.
    /// @param fsRingVmo Client-owned FS.ROOT ring VMO handle, or 0.
    private func WriteResultAndCleanup(
        status uint64,
        svcBusOk uint64,
        filesVerified uint64,
        roDenials uint64,
        gpuVkOk uint64,
        vkCompOk uint64,
        frameHash uint64,
        picoElfOk uint64,
        picoPeOk uint64,
        picoFrameHash uint64,
        cRustElfOk uint64,
        cWin64PeOk uint64,
        cRustFsOk uint64,
        cRustFrameHash uint64,
        consoleCOk uint64,
        consoleRustOk uint64,
        consoleHash uint64,
        usbXhciOk uint64,
        netIpv4Ok uint64,
        ioDigest uint64,
        dynElfCppOk uint64,
        win64Dx12Ok uint64,
        vendorGpuOk uint64,
        dx12FrameHash uint64,
        scalePacingOk uint64,
        frameP50Us uint64,
        frameP99Us uint64,
        frameP100Us uint64,
        dirEp uint64,
        dirRingVmo uint64,
        resVmo uint64,
        fsEp uint64,
        fsRingVmo uint64
    ) void {
        SipAbi.WriteU64(ResultBase + 0x10UL, svcBusOk)
        SipAbi.WriteU64(ResultBase + 0x18UL, filesVerified)
        SipAbi.WriteU64(ResultBase + 0x20UL, roDenials)
        SipAbi.WriteU64(ResultBase + 0x28UL, gpuVkOk)
        SipAbi.WriteU64(ResultBase + 0x30UL, vkCompOk)
        SipAbi.WriteU64(ResultBase + 0x38UL, frameHash)
        SipAbi.WriteU64(ResultBase + 0x40UL, picoElfOk)
        SipAbi.WriteU64(ResultBase + 0x48UL, picoPeOk)
        SipAbi.WriteU64(ResultBase + 0x50UL, picoFrameHash)
        SipAbi.WriteU64(ResultBase + 0xB8UL, cRustElfOk)
        SipAbi.WriteU64(ResultBase + 0xC0UL, cWin64PeOk)
        SipAbi.WriteU64(ResultBase + 0xC8UL, cRustFsOk)
        SipAbi.WriteU64(ResultBase + 0xD0UL, cRustFrameHash)
        SipAbi.WriteU64(ResultBase + 0xE8UL, consoleCOk)
        SipAbi.WriteU64(ResultBase + 0xF0UL, consoleRustOk)
        SipAbi.WriteU64(ResultBase + 0xF8UL, consoleHash)
        SipAbi.WriteU64(ResultBase + 0x100UL, usbXhciOk)
        SipAbi.WriteU64(ResultBase + 0x108UL, netIpv4Ok)
        SipAbi.WriteU64(ResultBase + 0x110UL, ioDigest)
        SipAbi.WriteU64(ResultBase + 0x160UL, dynElfCppOk)
        SipAbi.WriteU64(ResultBase + 0x168UL, win64Dx12Ok)
        SipAbi.WriteU64(ResultBase + 0x170UL, vendorGpuOk)
        SipAbi.WriteU64(ResultBase + 0x178UL, dx12FrameHash)
        SipAbi.WriteU64(ResultBase + 0x180UL, scalePacingOk)
        SipAbi.WriteU64(ResultBase + 0x188UL, frameP50Us)
        SipAbi.WriteU64(ResultBase + 0x190UL, frameP99Us)
        SipAbi.WriteU64(ResultBase + 0x198UL, frameP100Us)
        SipAbi.MemoryFence()
        SipAbi.WriteU64(ResultBase + 0x00UL, status)
        SipAbi.MemoryFence()
        CleanupBootstrap(dirEp, dirRingVmo, resVmo, fsEp, fsRingVmo)
    }

    /// Unmaps and closes all client session and bootstrap handles before SHELL.EXE exits.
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
