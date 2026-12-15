package Basalt.Sip.Shell

import Basalt.Sip.Common

/// Deterministic file format classifier inspecting actual magic headers and UTF-8 byte structure rather than trusting filename extensions.
public shared class FileFormatInspector {
    /// Format code for a zero-byte file.
    public const FormatEmpty uint32 = 0U

    /// Format code for validated UTF-8 plain text.
    public const FormatUtf8Text uint32 = 1U

    /// Format code for a signed Basalt `.bpkg` bundle ("BSLTBPKG").
    public const FormatBpkg uint32 = 2U

    /// Format code for a 64-bit x86_64 PE32+ executable.
    public const FormatPe64X64 uint32 = 3U

    /// Format code for a 64-bit ARM64 PE32+ executable.
    public const FormatPe64Arm64 uint32 = 4U

    /// Format code for a 64-bit PE32+ dynamic library (DLL).
    public const FormatPe64Dll uint32 = 5U

    /// Format code for a 64-bit x86_64 ELF executable.
    public const FormatElf64X64 uint32 = 6U

    /// Format code for a 64-bit ARM64 ELF executable.
    public const FormatElf64Arm64 uint32 = 7U

    /// Format code for a 64-bit ELF shared object library.
    public const FormatElf64Shared uint32 = 8U

    /// Format code for a PNG image.
    public const FormatPng uint32 = 9U

    /// Format code for a JPEG image.
    public const FormatJpeg uint32 = 10U

    /// Format code for a QOI image.
    public const FormatQoi uint32 = 11U

    /// Format code for a PDF document.
    public const FormatPdf uint32 = 12U

    /// Format code for a ZIP archive.
    public const FormatZip uint32 = 13U

    /// Format code for a Zstandard compressed stream.
    public const FormatZstd uint32 = 14U

    /// Format code for a SQLite 3 database.
    public const FormatSqlite uint32 = 15U

    /// Format code for a WebAssembly binary module.
    public const FormatWasm uint32 = 16U

    /// Format code for unrecognized non-UTF-8 binary data.
    public const FormatBinary uint32 = 17U

    /// Classifies a file from its leading mapped bytes (<paramref name="bufAddr"/>, <paramref name="sampleLen"/>) and total size.
    /// @param bufAddr Mapped readable virtual base address of the leading file sample (up to 4 KiB).
    /// @param sampleLen Valid leading sample byte count mapped at <paramref name="bufAddr"/>.
    /// @param totalBytes Total file size in bytes.
    /// @returns One of the Format* constants.
    public func Classify(bufAddr uint64, sampleLen uint64, totalBytes uint64) uint32 {
        if totalBytes == 0UL || sampleLen == 0UL {
            return FormatEmpty
        }

        if sampleLen >= 8UL && SipAbi.ReadU64(bufAddr) == 0x474B5042544C5342UL {
            return FormatBpkg
        }
        if sampleLen >= 24UL && SipAbi.ReadU32(bufAddr) == 0x464C457FU {
            let eiClass = SipAbi.ReadU8(bufAddr + 4UL)
            let eType = SipAbi.ReadU16(bufAddr + 16UL)
            let eMachine = SipAbi.ReadU16(bufAddr + 18UL)
            if eiClass == 2U {
                if eType == 3U && eMachine != 0x3EU && eMachine != 0xB7U {
                    return FormatElf64Shared
                }
                if eMachine == 0xB7U {
                    return FormatElf64Arm64
                }
                if eMachine == 0x3EU {
                    return FormatElf64X64
                }
            }
            return FormatBinary
        }
        if sampleLen >= 64UL && SipAbi.ReadU16(bufAddr) == 0x5A4DU {
            let peOff = uint64(SipAbi.ReadU32(bufAddr + 0x3CUL))
            if peOff <= (sampleLen - 24UL) && SipAbi.ReadU32(bufAddr + peOff) == 0x00004550U {
                let machine = SipAbi.ReadU16(bufAddr + peOff + 4UL)
                let chars = SipAbi.ReadU16(bufAddr + peOff + 22UL)
                if (chars & 0x2000U) != 0U {
                    return FormatPe64Dll
                }
                if machine == 0xAA64U {
                    return FormatPe64Arm64
                }
                if machine == 0x8664U {
                    return FormatPe64X64
                }
            }
            return FormatBinary
        }
        if sampleLen >= 8UL && SipAbi.ReadU64(bufAddr) == 0x0A1A0A0D474E5089UL {
            return FormatPng
        }
        if sampleLen >= 3UL && SipAbi.ReadU8(bufAddr) == 0xFFU && SipAbi.ReadU8(bufAddr + 1UL) == 0xD8U &&
            SipAbi.ReadU8(bufAddr + 2UL) == 0xFFU {
            return FormatJpeg
        }
        if sampleLen >= 4UL && SipAbi.ReadU32(bufAddr) == 0x66696F71U {
            return FormatQoi
        }
        if sampleLen >= 4UL && SipAbi.ReadU32(bufAddr) == 0x46445025U {
            return FormatPdf
        }
        if sampleLen >= 4UL && SipAbi.ReadU32(bufAddr) == 0x04034B50U {
            return FormatZip
        }
        if sampleLen >= 4UL && SipAbi.ReadU32(bufAddr) == 0xFD2FB528U {
            return FormatZstd
        }
        if sampleLen >= 16UL && SipAbi.ReadU64(bufAddr) == 0x66206574694C5153UL && SipAbi.ReadU64(
            bufAddr + 8UL
        ) == 0x00332074616D726FUL {
            return FormatSqlite
        }
        if sampleLen >= 4UL && SipAbi.ReadU32(bufAddr) == 0x6D736100U {
            return FormatWasm
        }

        if IsValidUtf8Text(bufAddr, sampleLen) {
            return FormatUtf8Text
        }
        return FormatBinary
    }

    /// Returns true when <paramref name="code"/> is human-readable UTF-8 text or empty.
    /// @param code Format code returned by <see cref="Classify"/>.
    /// @returns True when safe to display directly as terminal text.
    public func IsTextFormat(code uint32) bool -> code == FormatUtf8Text || code == FormatEmpty

    /// Returns a concise human-readable format label for <paramref name="code"/>.
    /// @param code Format code returned by <see cref="Classify"/>.
    /// @returns Descriptive format string.
    public func FormatLabel(code uint32) string {
        if code == FormatEmpty {
            return "Empty File"
        }
        if code == FormatUtf8Text {
            return "UTF-8 Text"
        }
        if code == FormatBpkg {
            return "Basalt Package (.bpkg)"
        }
        if code == FormatPe64X64 {
            return "PE32+ Executable (x86_64)"
        }
        if code == FormatPe64Arm64 {
            return "PE32+ Executable (ARM64)"
        }
        if code == FormatPe64Dll {
            return "PE32+ Shared Library (DLL)"
        }
        if code == FormatElf64X64 {
            return "Linux ELF64 Executable (x86_64)"
        }
        if code == FormatElf64Arm64 {
            return "Linux ELF64 Executable (ARM64)"
        }
        if code == FormatElf64Shared {
            return "ELF64 Shared Library"
        }
        if code == FormatPng {
            return "PNG Image"
        }
        if code == FormatJpeg {
            return "JPEG Image"
        }
        if code == FormatQoi {
            return "QOI Image"
        }
        if code == FormatPdf {
            return "PDF Document"
        }
        if code == FormatZip {
            return "ZIP Archive"
        }
        if code == FormatZstd {
            return "Zstandard Archive"
        }
        if code == FormatSqlite {
            return "SQLite 3 Database"
        }
        if code == FormatWasm {
            return "WebAssembly Module"
        }
        return "Raw Binary Data"
    }

    /// Returns the Base OS or optional package handler recommendation for <paramref name="code"/>.
    /// @param code Format code returned by <see cref="Classify"/>.
    /// @returns Concise handler hint string.
    public func DefaultHandler(code uint32) string {
        if code == FormatUtf8Text || code == FormatEmpty {
            return "builtin:console-text"
        }
        if code == FormatBpkg {
            return "builtin:pkg-inspector"
        }
        if code == FormatPe64X64 || code == FormatElf64X64 {
            return "pkg:basalt.picohost (or native x86_64)"
        }
        if code == FormatPe64Arm64 || code == FormatElf64Arm64 {
            return "arch:arm64-executable"
        }
        if code == FormatWasm {
            return "none (install optional wasm runtime .bpkg)"
        }
        return "none (no installed viewer .bpkg)"
    }

    /// Validates that all sampled bytes are well-formed UTF-8 without NUL or binary control bytes.
    /// @param bufAddr Readable virtual base address.
    /// @param sampleLen Byte length to inspect.
    /// @returns True when the sample is clean UTF-8 text.
    private func IsValidUtf8Text(bufAddr uint64, sampleLen uint64) bool {
        var i uint64 = 0UL
        while i < sampleLen {
            let b0 = uint32(SipAbi.ReadU8(bufAddr + i))
            if b0 == 0U {
                return false
            }
            if b0 < 0x20U {
                if b0 != 0x09U && b0 != 0x0AU && b0 != 0x0DU {
                    return false
                }
                i = i + 1UL
                continue
            }
            if b0 < 0x80U {
                if b0 == 0x7FU {
                    return false
                }
                i = i + 1UL
                continue
            }
            if b0 >= 0xC2U && b0 <= 0xDFU {
                if (i + 1UL) >= sampleLen {
                    return (sampleLen - i) < 2UL
                }
                if (uint32(SipAbi.ReadU8(bufAddr + i + 1UL)) & 0xC0U) != 0x80U {
                    return false
                }
                i = i + 2UL
                continue
            }
            if b0 >= 0xE0U && b0 <= 0xEFU {
                if (i + 2UL) >= sampleLen {
                    return (sampleLen - i) < 3UL
                }
                let b1 = uint32(SipAbi.ReadU8(bufAddr + i + 1UL))
                let b2 = uint32(SipAbi.ReadU8(bufAddr + i + 2UL))
                if (b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U {
                    return false
                }
                if (b0 == 0xE0U && b1 < 0xA0U) || (b0 == 0xEDU && b1 >= 0xA0U) {
                    return false
                }
                i = i + 3UL
                continue
            }
            if b0 >= 0xF0U && b0 <= 0xF4U {
                if (i + 3UL) >= sampleLen {
                    return (sampleLen - i) < 4UL
                }
                let b1 = uint32(SipAbi.ReadU8(bufAddr + i + 1UL))
                let b2 = uint32(SipAbi.ReadU8(bufAddr + i + 2UL))
                let b3 = uint32(SipAbi.ReadU8(bufAddr + i + 3UL))
                if (b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U {
                    return false
                }
                if (b0 == 0xF0U && b1 < 0x90U) || (b0 == 0xF4U && b1 >= 0x90U) {
                    return false
                }
                i = i + 4UL
                continue
            }
            return false
        }
        return true
    }

    /// Runs deterministic self-verification across BPKG, ELF64, PE32+, PNG, UTF-8 text, and raw binary headers using <paramref name="scratchVaddr"/>.
    /// @param scratchVaddr Mapped writable 4 KiB Ring-3 scratch page.
    /// @returns True when every format header classification matches expected outputs.
    public func VerifySelfTest(scratchVaddr uint64) bool {
        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU64(scratchVaddr, 0x474B5042544C5342UL)
        if Classify(scratchVaddr, 64UL, 1024UL) != FormatBpkg {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU64(scratchVaddr, 0x0A1A0A0D474E5089UL)
        if Classify(scratchVaddr, 64UL, 512UL) != FormatPng {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU32(scratchVaddr, 0x464C457FU)
        SipAbi.WriteU8(scratchVaddr + 4UL, 2U)
        SipAbi.WriteU16(scratchVaddr + 16UL, 2U)
        SipAbi.WriteU16(scratchVaddr + 18UL, 0xB7U)
        if Classify(scratchVaddr, 64UL, 4096UL) != FormatElf64Arm64 {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU16(scratchVaddr, 0x5A4DU)
        SipAbi.WriteU32(scratchVaddr + 0x3CUL, 0x40U)
        SipAbi.WriteU32(scratchVaddr + 0x40UL, 0x00004550U)
        SipAbi.WriteU16(scratchVaddr + 0x44UL, 0x8664U)
        if Classify(scratchVaddr, 128UL, 8192UL) != FormatPe64X64 {
            return false
        }

        SipAbi.MemZero(scratchVaddr, 256UL)
        SipAbi.WriteU8(scratchVaddr + 0UL, 0x48U)
        SipAbi.WriteU8(scratchVaddr + 1UL, 0x69U)
        SipAbi.WriteU8(scratchVaddr + 2UL, 0xC3U)
        SipAbi.WriteU8(scratchVaddr + 3UL, 0xA9U)
        SipAbi.WriteU8(scratchVaddr + 4UL, 0x0AU)
        if Classify(scratchVaddr, 5UL, 5UL) != FormatUtf8Text {
            return false
        }

        SipAbi.WriteU8(scratchVaddr + 2UL, 0xFFU)
        if Classify(scratchVaddr, 5UL, 5UL) != FormatBinary {
            return false
        }
        return true
    }
}
