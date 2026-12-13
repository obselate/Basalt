using System;
using System.Diagnostics;
using System.IO;
using System.Text;

return Basalt.Tools.ImageBuilder.Run(args);

namespace Basalt.Tools
{
    /// <summary>Compiles Basalt Ring-0 assemblies via ilc 11.0.0, links BOOTX64.EFI with /Brepro, and packs a FAT32 UEFI ESP image.</summary>
    internal static class ImageBuilder
    {
        /// <summary>Default \EFI\BASALT\BOOT.CFG payload written when no --boot-cfg argument is supplied.</summary>
        private const string DefaultBootCfg = "mode=verify stage=2 seed=0xBADA550000000001\n";

        /// <summary>Executes the UEFI image build or configuration-only repack workflow.</summary>
        /// <param name="args">Command-line arguments supporting --boot-cfg, --repack-cfg-only, --no-incremental, and --out-efi.</param>
        /// <returns>Zero on success, or non-zero on failure.</returns>
        internal static int Run(string[] args)
        {
            string bootCfgText = DefaultBootCfg;
            bool repackCfgOnly = false;
            bool noIncremental = false;
            string? customOutEfi = null;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--boot-cfg" && i + 1 < args.Length)
                {
                    bootCfgText = args[++i];
                }
                else if (args[i] == "--repack-cfg-only")
                {
                    repackCfgOnly = true;
                }
                else if (args[i] == "--no-incremental")
                {
                    noIncremental = true;
                }
                else if (args[i] == "--out-efi" && i + 1 < args.Length)
                {
                    customOutEfi = args[++i];
                }
                else
                {
                    Console.Error.WriteLine($"Unknown mkimage argument: {args[i]}");
                    return 1;
                }
            }

            string repoRoot = Directory.GetCurrentDirectory();
            string artifactsDir = Path.Combine(repoRoot, "artifacts");
            string objDir = Path.Combine(artifactsDir, "obj");
            string efiBootDir = Path.Combine(artifactsDir, "efi", "EFI", "BOOT");
            string efiBasaltDir = Path.Combine(artifactsDir, "efi", "EFI", "BASALT");
            string kernelBinDir = Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "Release", "net11.0");
            string kernelDll = Path.Combine(kernelBinDir, "Basalt.Kernel.dll");
            string zeroCoreDll = Path.Combine(kernelBinDir, "Basalt.ZeroCore.dll");
            string kernelObj = Path.Combine(objDir, "Basalt.Kernel.obj");
            string trapAsm = Path.Combine(repoRoot, "src", "Basalt.Kernel", "Arch", "x86_64", "boot_trap.S");
            string trapObj = Path.Combine(objDir, "boot_trap.obj");
            string bootEfi = customOutEfi ?? Path.Combine(efiBootDir, "BOOTX64.EFI");
            string bootCfgPath = Path.Combine(efiBasaltDir, "BOOT.CFG");
            string espImg = Path.Combine(artifactsDir, "basalt-esp.img");

            Directory.CreateDirectory(objDir);
            Directory.CreateDirectory(efiBootDir);
            Directory.CreateDirectory(efiBasaltDir);

            if (!repackCfgOnly)
            {
                string nugetRoot = Environment.GetEnvironmentVariable("NUGET_PACKAGES")
                    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
                string ilcPath = Path.Combine(nugetRoot, "runtime.linux-x64.microsoft.dotnet.ilcompiler", "11.0.0", "tools", "ilc");

                if (!File.Exists(ilcPath))
                {
                    RunProcess("dotnet", ["restore", Path.Combine(repoRoot, "build", "Basalt.Toolchain.csproj"), "-nologo"], repoRoot);
                }

                if (!File.Exists(ilcPath))
                {
                    Console.Error.WriteLine($"Missing ILCompiler at {ilcPath}");
                    return 1;
                }

                string[] buildArgs = noIncremental
                    ? ["build", Path.Combine(repoRoot, "src", "Basalt.Kernel", "Basalt.Kernel.csproj"), "-c", "Release", "--no-incremental", "-nologo"]
                    : ["build", Path.Combine(repoRoot, "src", "Basalt.Kernel", "Basalt.Kernel.csproj"), "-c", "Release", "-nologo"];
                RunProcess("dotnet", buildArgs, repoRoot);

                RunProcess(ilcPath, [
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

                RunProcess("clang", [
                    "--target=x86_64-pc-windows-msvc",
                    "-x", "assembler",
                    "-c", trapAsm,
                    "-o", trapObj
                ], repoRoot);

                string? outDir = Path.GetDirectoryName(bootEfi);
                if (!string.IsNullOrEmpty(outDir))
                {
                    Directory.CreateDirectory(outDir);
                }

                RunProcess("lld-link", [
                    kernelObj,
                    trapObj,
                    $"/out:{bootEfi}",
                    "/subsystem:efi_application",
                    "/entry:EfiMain",
                    "/nodefaultlib",
                    "/base:0x100000",
                    "/Brepro"
                ], repoRoot);
            }

            if (customOutEfi != null)
            {
                long customSize = new FileInfo(bootEfi).Length;
                Console.WriteLine($"[MKIMAGE] Built {bootEfi} ({customSize} bytes)");
                return 0;
            }

            if (!File.Exists(bootEfi))
            {
                Console.Error.WriteLine($"Missing {bootEfi} for ESP repacking");
                return 1;
            }

            File.WriteAllText(bootCfgPath, bootCfgText.EndsWith('\n') ? bootCfgText : bootCfgText + "\n", Encoding.ASCII);

            if (File.Exists(espImg))
            {
                File.Delete(espImg);
            }

            using (var fs = new FileStream(espImg, FileMode.CreateNew, FileAccess.Write))
            {
                fs.SetLength(64L * 1024L * 1024L);
            }

            RunProcess("mformat", ["-i", espImg, "-F", "::"], repoRoot);
            RunProcess("mmd", ["-i", espImg, "::/EFI"], repoRoot);
            RunProcess("mmd", ["-i", espImg, "::/EFI/BOOT"], repoRoot);
            RunProcess("mmd", ["-i", espImg, "::/EFI/BASALT"], repoRoot);
            RunProcess("mcopy", ["-i", espImg, bootEfi, "::/EFI/BOOT/BOOTX64.EFI"], repoRoot);
            RunProcess("mcopy", ["-i", espImg, bootCfgPath, "::/EFI/BASALT/BOOT.CFG"], repoRoot);

            long efiSize = new FileInfo(bootEfi).Length;
            string verb = repackCfgOnly ? "Repacked" : "Built";
            Console.WriteLine($"[MKIMAGE] {verb} {espImg} (efi={efiSize} bytes, cfg=\"{bootCfgText.Trim()}\")");
            return 0;
        }

        /// <summary>Executes an external toolchain command and throws on non-zero exit status.</summary>
        /// <param name="fileName">Executable file name or path.</param>
        /// <param name="args">Ordered process arguments.</param>
        /// <param name="workDir">Working directory for the child process.</param>
        private static void RunProcess(string fileName, string[] args, string workDir)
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
    }
}
