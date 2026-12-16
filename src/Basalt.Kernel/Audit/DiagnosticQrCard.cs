using Basalt.Kernel.Arch;
using Basalt.Kernel.Io;
using Basalt.Kernel.Platform;
using Basalt.Kernel.Uefi;
using Basalt.ZeroCore;

namespace Basalt.Kernel.Audit
{
    /// <summary>Renders HiDPI UEFI GOP diagnostic cards with embedded scannable Version 4-L QR codes for fatal boot faults and hardware compatibility summaries.</summary>
    internal static unsafe class DiagnosticQrCard
    {
        /// <summary>Renders a high-contrast red diagnostic card and scannable Version-4 QR code for a fatal Ring-0 boot or root failure.</summary>
        /// <param name="stageLabel">Short uppercase ASCII stage failure label.</param>
        /// <param name="statusWord">Primary 64-bit diagnostic status or fault code.</param>
        /// <param name="detailWord">Secondary 64-bit diagnostic detail code.</param>
        internal static void RenderFatalCard(string stageLabel, ulong statusWord, ulong detailWord)
        {
            if (GopConsole.FrameBufferBase == 0 || GopConsole.Width < 320u || GopConsole.Height < 220u || GopConsole.Stride < GopConsole.Width)
            {
                return;
            }
            byte* qrPayload = stackalloc byte[QrCodeV4.MaxPayloadBytes];
            int qrLen = FlightRecorder.BuildQrPayload(qrPayload, QrCodeV4.MaxPayloadBytes, stageLabel, statusWord);
            if (!QrCodeV4.Encode(qrPayload, qrLen, out QrMatrix33 matrix))
            {
                return;
            }

            uint scale = GopConsole.Width >= 1920u ? 2u : 1u;
            uint modPx = GopConsole.Width >= 1920u ? 6u : 4u;
            uint quietMods = 4u;
            uint qrBoxSize = ((uint)QrMatrix33.Dimension + (quietMods * 2u)) * modPx;
            uint cardX = 16u;
            uint cardY = 40u;
            uint cardW = GopConsole.Width > 32u ? (GopConsole.Width - 32u) : GopConsole.Width;
            uint cardH = qrBoxSize + 32u;
            if (cardY + cardH > GopConsole.Height)
            {
                cardH = GopConsole.Height - cardY;
            }

            const uint bg = 0x00450A0Au;
            const uint fg = 0x00FEE2E2u;
            const uint muted = 0x00FCA5A5u;
            GopConsole.FillRect(cardX, cardY, cardW, cardH, bg);

            uint qrX = cardX + cardW > qrBoxSize + 16u ? (cardX + cardW - qrBoxSize - 16u) : cardX + 8u;
            uint qrY = cardY + 16u;
            DrawQrMatrix(qrX, qrY, modPx, quietMods, in matrix);

            uint tx = cardX + 16u;
            uint ty = cardY + 16u;
            uint lineStep = 22u * scale;
            uint x = GopConsole.DrawText(tx, ty, "[FAIL] BASALT OS DIAGNOSTIC: ", fg, bg, scale);
            GopConsole.DrawText(x, ty, stageLabel, fg, bg, scale);

            ty += lineStep;
            x = GopConsole.DrawText(tx, ty, "STATUS=", muted, bg, scale);
            x = GopConsole.DrawHex(x, ty, statusWord, fg, bg, scale);
            x = GopConsole.DrawText(x, ty, " DETAIL=", muted, bg, scale);
            GopConsole.DrawHex(x, ty, detailWord, fg, bg, scale);

            ty += lineStep;
            DrawAsciiPayloadLine(tx, ty, qrPayload, qrLen, fg, bg, scale);

            ty += lineStep;
            GopConsole.DrawText(tx, ty, "SCAN QR OR INSPECT \\EFI\\BASALT\\LASTBOOT.LOG", muted, bg, scale);
        }

        /// <summary>Renders a green read-only Hardware Compatibility Summary card with an embedded Version-4 QR code on the GOP framebuffer.</summary>
        /// <param name="compatFlagsMask">Bitmask of verified hardware probes (bit 0=NVMe, bit 1=AHCI, bit 2=xHCI, bit 3=NET, bit 4=GOP, bit 5=SecBoot).</param>
        /// <param name="verifiedImages">Count of verified staged Base OS PE32+ images.</param>
        internal static void RenderHardwareCompatCard(uint compatFlagsMask, ulong verifiedImages)
        {
            if (GopConsole.FrameBufferBase == 0 || GopConsole.Width < 320u || GopConsole.Height < 220u || GopConsole.Stride < GopConsole.Width)
            {
                return;
            }
            uint iommuUnits = AcpiIommu.DrhdCount + AcpiIommu.IvhdCount;
            if (iommuUnits == 0u && IommuDomainStore.IsHardwareActive)
            {
                iommuUnits = 1u;
            }
            FlightRecorder.UpdatePlatformState(
                UefiSipImageReader.ActiveBootSlot,
                UefiBootVariables.SecureBootActive,
                UefiBootVariables.SetupModeActive,
                1,
                ArchHal.OnlineCpuCount,
                ArchHal.CycleFrequencyHz,
                (byte)IommuDomainStore.BackendKind,
                (byte)iommuUnits,
                (ushort)IommuDomainStore.DeviceCount);

            byte* qrPayload = stackalloc byte[QrCodeV4.MaxPayloadBytes];
            int qrLen = FlightRecorder.BuildQrPayload(qrPayload, QrCodeV4.MaxPayloadBytes, "HWCOMPAT", compatFlagsMask);
            if (!QrCodeV4.Encode(qrPayload, qrLen, out QrMatrix33 matrix))
            {
                return;
            }

            uint scale = GopConsole.Width >= 1920u ? 2u : 1u;
            uint modPx = GopConsole.Width >= 1920u ? 6u : 4u;
            uint quietMods = 4u;
            uint qrBoxSize = ((uint)QrMatrix33.Dimension + (quietMods * 2u)) * modPx;
            uint cardX = 16u;
            uint cardY = 40u;
            uint cardW = GopConsole.Width > 32u ? (GopConsole.Width - 32u) : GopConsole.Width;
            uint cardH = qrBoxSize + 32u;
            if (cardY + cardH > GopConsole.Height)
            {
                cardH = GopConsole.Height - cardY;
            }

            const uint bg = 0x000F291Eu;
            const uint fg = 0x00ECFDF5u;
            const uint accent = 0x006EE7B7u;
            GopConsole.FillBanner(0x0022AA44u, 24u);
            GopConsole.FillRect(cardX, cardY, cardW, cardH, bg);

            uint qrX = cardX + cardW > qrBoxSize + 16u ? (cardX + cardW - qrBoxSize - 16u) : cardX + 8u;
            uint qrY = cardY + 16u;
            DrawQrMatrix(qrX, qrY, modPx, quietMods, in matrix);

            uint tx = cardX + 16u;
            uint ty = cardY + 16u;
            uint lineStep = 22u * scale;
            GopConsole.DrawText(tx, ty, "[PASS] BASALT OS HARDWARE COMPATIBILITY (READ-ONLY)", accent, bg, scale);

            ty += lineStep;
            uint x = GopConsole.DrawText(tx, ty, "FLAGS=", accent, bg, scale);
            x = GopConsole.DrawHex(x, ty, compatFlagsMask, fg, bg, scale);
            x = GopConsole.DrawText(x, ty, " IMAGES=", accent, bg, scale);
            GopConsole.DrawHex(x, ty, verifiedImages, fg, bg, scale);

            ty += lineStep;
            DrawAsciiPayloadLine(tx, ty, qrPayload, qrLen, fg, bg, scale);

            ty += lineStep;
            GopConsole.DrawText(tx, ty, "ZERO BYTES WRITTEN TO INTERNAL STORAGE", accent, bg, scale);
        }

        /// <summary>Draws a single ASCII byte buffer onto the GOP framebuffer using <see cref="GopConsole.DrawChar"/>.</summary>
        /// <param name="x">Left pixel coordinate.</param>
        /// <param name="y">Top pixel coordinate.</param>
        /// <param name="ascii">Pointer to ASCII bytes.</param>
        /// <param name="len">Number of ASCII bytes.</param>
        /// <param name="fg">Foreground BGRA color.</param>
        /// <param name="bg">Background BGRA color.</param>
        /// <param name="scale">Integer glyph scale.</param>
        private static void DrawAsciiPayloadLine(uint x, uint y, byte* ascii, int len, uint fg, uint bg, uint scale)
        {
            uint step = 8u * scale;
            for (int i = 0; i < len; i++)
            {
                GopConsole.DrawChar(x, y, ascii[i], fg, bg, scale);
                x += step;
            }
        }

        /// <summary>Renders a Version 4 QR matrix with a solid white quiet zone onto the GOP framebuffer.</summary>
        /// <param name="left">Left pixel coordinate of the quiet zone.</param>
        /// <param name="top">Top pixel coordinate of the quiet zone.</param>
        /// <param name="modPx">Pixel width and height per QR module.</param>
        /// <param name="quietMods">Quiet-zone border width in modules (typically 4).</param>
        /// <param name="matrix">Encoded 33x33 QR matrix.</param>
        private static void DrawQrMatrix(uint left, uint top, uint modPx, uint quietMods, in QrMatrix33 matrix)
        {
            uint totalPx = ((uint)QrMatrix33.Dimension + (quietMods * 2u)) * modPx;
            GopConsole.FillRect(left, top, totalPx, totalPx, 0x00FFFFFFu);
            uint originX = left + (quietMods * modPx);
            uint originY = top + (quietMods * modPx);
            for (int y = 0; y < QrMatrix33.Dimension; y++)
            {
                for (int x = 0; x < QrMatrix33.Dimension; x++)
                {
                    if (QrCodeV4.GetModule(in matrix, x, y))
                    {
                        GopConsole.FillRect(
                            originX + ((uint)x * modPx),
                            originY + ((uint)y * modPx),
                            modPx,
                            modPx,
                            0x00000000u);
                    }
                }
            }
        }
    }
}
