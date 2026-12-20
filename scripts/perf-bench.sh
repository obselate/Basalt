#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

dotnet build tools/Basalt.Verify/Basalt.Verify.csproj -c Release -warnaserror -nologo
exec dotnet run --no-build --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- perf-suite "$@"
