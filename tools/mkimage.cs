using System;
using System.Diagnostics;
using System.IO;

string repoRoot = Directory.GetCurrentDirectory();
string artifactsDir = Path.Combine(repoRoot, "artifacts");
string objDir = Path.Combine(artifactsDir, "obj");
string efiBootDir = Path.Combine(artifactsDir, "efi", "EFI", "BOOT");
string kernelBinDir = Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "Release", "net11.0");
string kernelDll = Path.Combine(kernelBinDir, "Basalt.Kernel.dll");
string zeroCoreDll = Path.Combine(kernelBinDir, "Basalt.ZeroCore.dll");
string kernelObj = Path.Combine(objDir, "Basalt.Kernel.obj");
string trapAsm = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "boot_trap.S");
string trapObj = Path.Combine(objDir, "boot_trap.obj");
string bootEfi = Path.Combine(efiBootDir, "BOOTX64.EFI");
string espImg = Path.Combine(artifactsDir, "basalt-esp.img");

Directory.CreateDirectory(objDir);
Directory.CreateDirectory(efiBootDir);

string nugetRoot = Environment.GetEnvironmentVariable("NUGET_PACKAGES")
    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
string ilcPath = Path.Combine(nugetRoot, "runtime.linux-x64.microsoft.dotnet.ilcompiler", "11.0.0", "tools", "ilc");

if (!File.Exists(ilcPath))
{
    Run("dotnet", ["restore", Path.Combine(repoRoot, "build", "Basalt.Toolchain.csproj"), "-nologo"], repoRoot);
}

if (!File.Exists(ilcPath))
{
    Console.Error.WriteLine($"Missing ILCompiler at {ilcPath}");
    return 1;
}

Run("dotnet", ["build", Path.Combine(repoRoot, "src", "Basalt.Kernel", "Basalt.Kernel.csproj"), "-c", "Release", "-nologo"], repoRoot);

Run(ilcPath, [
    kernelDll,
    "-r", zeroCoreDll,
    "--systemmodule:Basalt.ZeroCore",
    "--targetos:windows",
    "--targetarch:x64",
    "--instruction-set:base,-optimistic",
    "--directpinvoke:boot_trap",
    "--export-unmanaged-entrypoints",
    "--reflectiondata:none",
    "--stacktracedata:none",
    "--noinlinetls",
    "--noscan",
    "--nativelib",
    "-O",
    "-o", kernelObj
], repoRoot);

Run("clang", [
    "--target=x86_64-pc-windows-msvc",
    "-x", "assembler",
    "-c", trapAsm,
    "-o", trapObj
], repoRoot);

Run("lld-link", [
    kernelObj,
    trapObj,
    $"/out:{bootEfi}",
    "/subsystem:efi_application",
    "/entry:EfiMain",
    "/nodefaultlib",
    "/base:0x100000",
    "/Brepro"
], repoRoot);

if (File.Exists(espImg))
{
    File.Delete(espImg);
}

using (var fs = new FileStream(espImg, FileMode.CreateNew, FileAccess.Write))
{
    fs.SetLength(64L * 1024L * 1024L);
}

Run("mformat", ["-i", espImg, "-F", "::"], repoRoot);
Run("mmd", ["-i", espImg, "::/EFI"], repoRoot);
Run("mmd", ["-i", espImg, "::/EFI/BOOT"], repoRoot);
Run("mcopy", ["-i", espImg, bootEfi, "::/EFI/BOOT/BOOTX64.EFI"], repoRoot);

long efiSize = new FileInfo(bootEfi).Length;
Console.WriteLine($"[MKIMAGE] Built {bootEfi} ({efiSize} bytes) and {espImg}");
return 0;

static void Run(string fileName, string[] args, string workDir)
{
    var psi = new ProcessStartInfo(fileName)
    {
        WorkingDirectory = workDir,
        RedirectStandardOutput = false,
        RedirectStandardError = false,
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
