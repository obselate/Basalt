# SDK command reference

The Basalt SDK CLI (`basalt-sdk`) reads `basalt.pkg.json` from the package directory. Install the `Basalt.Sdk.Cli` .NET tool and reference the `Basalt.Sdk` NuGet package to build Basalt OS packages.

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
| `new` | Creates an app, service, driver or bundle. Specify the template, destination directory and `--id`. Use `--lang` to select C# (`cs`), F# (`fs`) or [G#](https://github.com/davidobando/gsharp) (`gs`). C# apps and F# default to `full-bcl`, while services, drivers and G# default to `zero-gc`. Generated projects reference the `Basalt.Sdk` NuGet package (override with `--sdk-version`). |
| `build` | Compiles for `x64` by default. Use `--arch arm64` or `--arch both` to change the target. Uses the bundled Ring-3 substrate when installed as a tool and auto-restores pinned NativeAOT 11.0.0 packs on first run. Output goes to `dist` unless you specify `--out`. Optional manifest keys `image_base`, `extra_asm_x64` and `extra_asm_arm64` configure the link base address and extra assembly inputs. |
| `pack` | Packages files from `dist` or `--stage` into a signed `.bpkg`. Without a signing flag, the tool uses a development Tier-2 key. Pass `--key <file>` for a Tier-2 publisher key, `--release-keys-dir <dir>` for an offline Tier-1 release key directory (`tier1-{root,rel}.{ed448,mldsa87}.seed`, strictly outside the repo), or `--official-test-key` for local QEMU Tier-1 testing. Optional `--timestamp <sec>` overrides the signature stamp and `--alias <name.bpkg>` writes an identical release alias (for example `<repo>.bpkg` for `pkg install gh:owner/repo`). |
| `keygen` | Writes a publisher key to the specified file. Keep it outside the repository. The `--seed-label` option generates deterministic test keys. |
| `sign` | Re-signs an existing `.bpkg` using `--key <file>`, `--release-keys-dir <dir>` or `--official-test-key`, with optional `--timestamp <sec>` and `--out <out.bpkg>`. |
| `run` | Starts the x64 Base OS in QEMU. The current launcher does not load the selected package into the guest. |
| `--version` | Prints the installed `basalt-sdk` semantic version. |

## Packing NuGet artifacts from the Base OS repository

```sh
dotnet pack user/Sdk/Basalt.Sdk/Basalt.Sdk.csproj -c Release -p:Version=0.1.3 -o artifacts/nuget
dotnet pack tools/Basalt.Sdk.Cli/Basalt.Sdk.Cli.csproj -c Release -p:Version=0.1.3 -o artifacts/nuget
```

`Basalt.Sdk` bundles `Basalt.Sdk.dll`, `Basalt.Sdk.Abi.dll`, `Basalt.Sip.Heap.dll`, XML documentation and transitive MSBuild defaults. `Basalt.Sdk.Cli` bundles the precompiled Ring-3 `x64` and `arm64` runtime substrate so packages build with `dotnet` and `lld-link` (`clang` is only required when `extra_asm_*` is declared).

## Publishing releases to GitHub and NuGet.org

SDK packing, verification, tagging and publishing live in [release-sdk.cs](../scripts/release-sdk.cs).

```sh
dotnet run scripts/release-sdk.cs -- pack --version 0.1.3 --out-dir ../basalt-release/sdk-v0.1.3
dotnet run scripts/release-sdk.cs -- tag --version 0.1.3 --remote origin --push
dotnet run scripts/release-sdk.cs -- publish --version 0.1.3 --sdk-dir ../basalt-release/sdk-v0.1.3 --github-tag sdk-v0.1.3 --create-release --not-latest --os-version 0.1.2 --skip-nuget
```

- `release-sdk.cs pack` packs `Basalt.Sdk.<ver>.nupkg` and `Basalt.Sdk.Cli.<ver>.nupkg`, verifies archive entries plus a dual-arch `/Brepro` and `W^X` build, and writes `SDK-SHA256SUMS`.
- `release-sdk.cs tag` creates an annotated (or `--sign`) `sdk-v<ver>` tag and optionally pushes it with `--push --remote <name>`.
- `release-sdk.cs publish` verifies checksums (`SDK-SHA256SUMS` or `SHA256SUMS`), uploads `.nupkg` assets to an existing GitHub Release (or creates one with `--create-release`, `--not-latest`, `--os-version`, and `--notes-file`), and pushes both packages to NuGet.org using `NUGET_API_KEY` (or `--nuget-api-key`). Pass `--skip-nuget` when delegating NuGet.org publishing to Trusted Publishing.
- Full Base OS releases (`dotnet run scripts/release.cs -- build`) delegate to `release-sdk.cs pack` (honoring `--sdk-version <ver>` when the SDK version differs from the OS version) so both `.nupkg` files are staged, checksummed in `SHA256SUMS`, and uploaded with the OS release.
- [publish-nuget.yml](../.github/workflows/publish-nuget.yml) detects the attached `Basalt.Sdk.<ver>.nupkg` and `Basalt.Sdk.Cli.<ver>.nupkg` pair on a published GitHub Release, verifies `SDK-SHA256SUMS` or `SHA256SUMS`, and pushes to NuGet.org via NuGet Trusted Publishing (`NuGet/login@v1` with repository variable `NUGET_USER`).

See [build requirements](verification.md) and the [SDK source](../user/Sdk/).
