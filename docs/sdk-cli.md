# SDK command reference

The Basalt SDK command line tool reads `basalt.pkg.json` from the package directory. From the repository root, use the .NET 11 SDK to display the command list.

```sh
dotnet run --project tools/Basalt.Sdk.Cli -c Release -- --help
```

Replace `--help` with a command and its arguments. For `build`, `pack` and `run`, specify the package directory immediately after the command or run from that directory.

| Command | Behavior |
| --- | --- |
| `new` | Creates an app, service, driver or bundle. Specify the template, destination directory and `--id`. Use `--lang` to select C# (`cs`), F# (`fs`) or [G#](https://github.com/davidobando/gsharp) (`gs`). F# requires the `full-bcl` profile. |
| `build` | Compiles for `x64` by default. Use `--arch arm64` or `--arch both` to change the target. Output goes to `dist` unless you specify `--out`. Optional manifest keys `image_base`, `extra_asm_x64` and `extra_asm_arm64` configure the link base address and extra assembly inputs. |
| `pack` | Packages files from `dist` or `--stage` into a signed `.bpkg`. Without `--key`, the tool uses a development key. |
| `keygen` | Writes a publisher key to the specified file. Keep it outside the repository. The `--seed-label` option generates deterministic test keys. |
| `sign` | Signs an existing package with `--key`. Use `--out` to preserve the original file. |
| `run` | Starts the x64 Base OS in QEMU. The current launcher does not load the selected package into the guest. |

See [build requirements](verification.md) and the [SDK source](../user/Sdk/).
