# SDK command reference

The Basalt SDK CLI (`basalt-sdk`) reads `basalt.pkg.json` from the package directory. External repositories install the self-contained .NET tool (`Basalt.Sdk.Cli`) and reference the `Basalt.Sdk` NuGet package without cloning the Base OS repository.

```sh
dotnet tool install -g Basalt.Sdk.Cli
basalt-sdk --help
```

From a Base OS repository checkout, run the CLI directly with the .NET 11 SDK:

```sh
dotnet run --project tools/Basalt.Sdk.Cli -c Release -- --help
```

Replace `--help` with a command and its arguments. For `build`, `pack` and `run`, specify the package directory immediately after the command or run from that directory.

| Command | Behavior |
| --- | --- |
| `new` | Creates an app, service, driver or bundle. Specify the template, destination directory and `--id`. Use `--lang` to select C# (`cs`), F# (`fs`) or [G#](https://github.com/davidobando/gsharp) (`gs`). C# apps and F# default to `full-bcl`, while services, drivers and G# default to `zero-gc`. Outside a Base OS checkout, generated projects use `PackageReference` for `Basalt.Sdk` (override with `--sdk-version`). |
| `build` | Compiles for `x64` by default. Use `--arch arm64` or `--arch both` to change the target. Uses the bundled Ring-3 substrate when installed as a tool and auto-restores pinned NativeAOT 11.0.0 packs on first run. Output goes to `dist` unless you specify `--out`. Optional manifest keys `image_base`, `extra_asm_x64` and `extra_asm_arm64` configure the link base address and extra assembly inputs. |
| `pack` | Packages files from `dist` or `--stage` into a signed `.bpkg`. Without `--key`, the tool uses a development key. Use `--alias <name.bpkg>` to write an identical release alias (for example `<repo>.bpkg` for `pkg install gh:owner/repo`). |
| `keygen` | Writes a publisher key to the specified file. Keep it outside the repository. The `--seed-label` option generates deterministic test keys. |
| `sign` | Signs an existing package with `--key`. Use `--out` to preserve the original file. |
| `run` | Starts the x64 Base OS in QEMU. The current launcher does not load the selected package into the guest. |
| `--version` | Prints the installed `basalt-sdk` semantic version. |

## Packing NuGet artifacts from the Base OS repository

```sh
dotnet pack user/Sdk/Basalt.Sdk/Basalt.Sdk.csproj -c Release -p:Version=0.1.2 -o artifacts/nuget
dotnet pack tools/Basalt.Sdk.Cli/Basalt.Sdk.Cli.csproj -c Release -p:Version=0.1.2 -o artifacts/nuget
```

`Basalt.Sdk` bundles `Basalt.Sdk.dll`, `Basalt.Sdk.Abi.dll`, `Basalt.Sip.Heap.dll`, XML documentation and transitive MSBuild defaults. `Basalt.Sdk.Cli` bundles the precompiled Ring-3 `x64` and `arm64` runtime substrate so out-of-tree packages build with only `dotnet` and `lld-link` (plus `clang` only when `extra_asm_*` is declared).

See [build requirements](verification.md) and the [SDK source](../user/Sdk/).
