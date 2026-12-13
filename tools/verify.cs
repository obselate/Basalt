using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;

string stage = args.Length > 0 ? args[0].ToLowerInvariant() : "stage2";
if (stage != "stage1" && stage != "stage2")
{
    Console.Error.WriteLine($"Unsupported verification stage: {stage}");
    return 1;
}

string repoRoot = Directory.GetCurrentDirectory();
string bootEfi = Path.Combine(repoRoot, "artifacts", "efi", "EFI", "BOOT", "BOOTX64.EFI");
string espImg = Path.Combine(repoRoot, "artifacts", "basalt-esp.img");
string ovmfCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd";
string ovmfVarsSrc = "/usr/share/edk2/x64/OVMF_VARS.4m.fd";
string ovmfVarsDst = Path.Combine(repoRoot, "artifacts", "OVMF_VARS.4m.fd");
string serialLog = Path.Combine(repoRoot, "artifacts", "serial.log");

RunChecked("dotnet", ["run", "--file", Path.Combine(repoRoot, "tools", "mkimage.cs")], repoRoot);

VerifyPe32PlusWxAndSize(bootEfi, 256 * 1024);
VerifyRing0LineBudget(Path.Combine(repoRoot, "src"), 5500);

if (!File.Exists(ovmfCode) || !File.Exists(ovmfVarsSrc))
{
    Console.Error.WriteLine("Missing OVMF firmware files under /usr/share/edk2/x64");
    return 1;
}

File.Copy(ovmfVarsSrc, ovmfVarsDst, overwrite: true);
if (File.Exists(serialLog))
{
    File.Delete(serialLog);
}

bool useKvm = CanAccessKvm();
var qemuArgs = new List<string>
{
    "-nodefaults",
    "-nographic",
    "-monitor", "none",
    "-no-reboot",
    "-machine", "q35",
    "-m", "512M",
    "-drive", $"if=pflash,format=raw,readonly=on,file={ovmfCode}",
    "-drive", $"if=pflash,format=raw,file={ovmfVarsDst}",
    "-drive", $"format=raw,file={espImg}",
    "-serial", $"file:{serialLog}",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"
};

if (useKvm)
{
    qemuArgs.AddRange(["-accel", "kvm", "-cpu", "host,+x2apic,+tsc-deadline"]);
}
else
{
    qemuArgs.AddRange(["-accel", "tcg", "-cpu", "max"]);
}

Console.WriteLine($"[VERIFY] Launching QEMU ({(useKvm ? "KVM" : "TCG")}) for {stage}...");
var psi = new ProcessStartInfo("qemu-system-x86_64")
{
    WorkingDirectory = repoRoot,
    RedirectStandardOutput = true,
    RedirectStandardError = true,
    UseShellExecute = false
};
foreach (string a in qemuArgs)
{
    psi.ArgumentList.Add(a);
}

using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start qemu-system-x86_64");
var stderrBuf = new StringBuilder();
proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) stderrBuf.AppendLine(e.Data); };
proc.BeginErrorReadLine();

if (!proc.WaitForExit(20000))
{
    proc.Kill(entireProcessTree: true);
    Console.Error.WriteLine($"[FAIL] QEMU {stage} timed out after 20s");
    if (File.Exists(serialLog))
    {
        Console.Error.WriteLine(File.ReadAllText(serialLog));
    }
    Console.Error.WriteLine(stderrBuf.ToString());
    return 1;
}

proc.WaitForExit();
string serialOutput = File.Exists(serialLog) ? File.ReadAllText(serialLog) : string.Empty;
Console.WriteLine(serialOutput);

if (stderrBuf.Length > 0)
{
    Console.Error.WriteLine(stderrBuf.ToString());
}

var requiredMarkers = new List<string>
{
    "[BASALT] CPUID floor verified",
    "[BASALT] ACPI 2.0+ RSDP verified",
    "[BASALT] ExitBootServices complete",
    "[BASALT] GDT/TSS/IDT active",
    "[BASALT] Physical allocator active",
    "[BASALT] PML4 W^X verified (0 RWX pages",
    "[BASALT] Self-test #PF caught (vec=14",
    "[BASALT] Self-test #GP caught (vec=13",
    "[PASS] STAGE1"
};

if (stage == "stage2")
{
    requiredMarkers.AddRange([
        "[BASALT] 2MiB frame alloc/free verified",
        "[BASALT] Ring-3 Task A VMO write + W^X/attenuation/trampoline checks ok",
        "[BASALT] Ring-3 Task B1 zero-copy read + RO write #PF -> KillAndNotify",
        "[BASALT] Ring-3 Task B2 post-VmoRevoke read #PF -> KillAndNotify",
        "[BASALT] Ring-3 Task B3 FreezeOnFault suspended at rip=",
        "[BASALT] Stage 2 frame accounting exact (leaked=0)",
        "[PASS] STAGE2"
    ]);
}

foreach (string marker in requiredMarkers)
{
    if (!serialOutput.Contains(marker, StringComparison.Ordinal))
    {
        Console.Error.WriteLine($"[FAIL] Missing required {stage} marker: {marker}");
        return 1;
    }
}

if (proc.ExitCode != 33)
{
    Console.Error.WriteLine($"[FAIL] Expected QEMU debug-exit code 33, got {proc.ExitCode}");
    return 1;
}

Console.WriteLine($"[VERIFY] {stage} passed all checks");
return 0;

static bool CanAccessKvm()
{
    try
    {
        using var fs = new FileStream("/dev/kvm", FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        return true;
    }
    catch
    {
        return false;
    }
}

static void VerifyPe32PlusWxAndSize(string efiPath, int maxBytes)
{
    byte[] bytes = File.ReadAllBytes(efiPath);
    if (bytes.Length > maxBytes)
    {
        throw new InvalidOperationException($"BOOTX64.EFI size {bytes.Length} exceeds budget {maxBytes}");
    }
    if (BitConverter.ToUInt16(bytes, 0) != 0x5A4D)
    {
        throw new InvalidOperationException("BOOTX64.EFI missing MZ header");
    }
    int peOffset = BitConverter.ToInt32(bytes, 0x3C);
    if (BitConverter.ToUInt32(bytes, peOffset) != 0x00004550u)
    {
        throw new InvalidOperationException("BOOTX64.EFI missing PE signature");
    }
    ushort sectionCount = BitConverter.ToUInt16(bytes, peOffset + 6);
    ushort optHeaderSize = BitConverter.ToUInt16(bytes, peOffset + 20);
    uint sectionAlign = BitConverter.ToUInt32(bytes, peOffset + 24 + 32);
    if (sectionAlign < 4096)
    {
        throw new InvalidOperationException($"SectionAlignment {sectionAlign} < 4096");
    }
    int secTable = peOffset + 24 + optHeaderSize;
    for (int i = 0; i < sectionCount; i++)
    {
        int off = secTable + (i * 40);
        string name = Encoding.ASCII.GetString(bytes, off, 8).TrimEnd('\0');
        uint chars = BitConverter.ToUInt32(bytes, off + 36);
        bool exec = (chars & 0x20000000u) != 0;
        bool write = (chars & 0x80000000u) != 0;
        if (exec && write)
        {
            throw new InvalidOperationException($"PE section {name} violates W^X (RWX)");
        }
    }
    Console.WriteLine($"[VERIFY] PE32+ W^X ok ({sectionCount} sections, align={sectionAlign}, size={bytes.Length} bytes)");
}

static void VerifyRing0LineBudget(string srcDir, int maxLines)
{
    int total = 0;
    foreach (string file in Directory.EnumerateFiles(srcDir, "*.*", SearchOption.AllDirectories))
    {
        if (file.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".S", StringComparison.Ordinal))
        {
            if (file.Contains("/obj/") || file.Contains("/bin/"))
            {
                continue;
            }
            total += File.ReadAllLines(file).Length;
        }
    }
    if (total > maxLines)
    {
        throw new InvalidOperationException($"Ring-0 LoC {total} exceeds budget {maxLines}");
    }
    Console.WriteLine($"[VERIFY] Ring-0 LoC budget ok ({total} / {maxLines} lines)");
}

static void RunChecked(string fileName, string[] args, string workDir)
{
    var psi = new ProcessStartInfo(fileName)
    {
        WorkingDirectory = workDir,
        UseShellExecute = false
    };
    foreach (string arg in args)
    {
        psi.ArgumentList.Add(arg);
    }
    using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to launch {fileName}");
    proc.WaitForExit();
    if (proc.ExitCode != 0)
    {
        throw new InvalidOperationException($"{fileName} exited with code {proc.ExitCode}");
    }
}
