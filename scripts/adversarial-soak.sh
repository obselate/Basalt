#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

ROUNDS=10
OPS=200000
RUN_LIVE_QEMU=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rounds)
            ROUNDS="$2"
            shift 2
            ;;
        --ops)
            OPS="$2"
            shift 2
            ;;
        --host-only)
            RUN_LIVE_QEMU=0
            shift
            ;;
        *)
            echo "Usage: $0 [--rounds N] [--ops N] [--host-only]" >&2
            exit 2
            ;;
    esac
done

dotnet build tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release -warnaserror -nologo
if [[ "$RUN_LIVE_QEMU" -eq 1 ]]; then
    dotnet build tools/Basalt.Verify/Basalt.Verify.csproj -c Release -warnaserror -nologo
fi

echo "[SOAK] Starting Basalt randomized adversarial soak (rounds=$ROUNDS, host_ops=$OPS, live_qemu=$RUN_LIVE_QEMU)"

for ((r = 1; r <= ROUNDS; r++)); do
    SEED="0x$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n' | tr 'a-f' 'A-F')"
    if [[ "$SEED" == "0x0000000000000000" ]]; then
        SEED="0xBADA550000000001"
    fi
    echo "[SOAK] Round $r/$ROUNDS seed=$SEED"

    if ! dotnet run --no-build --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release -- --seed "$SEED" --ops "$OPS"; then
        echo "[SOAK-FAIL] Host tests failed on round $r. Repro: dotnet run --project tests/Basalt.Kernel.Tests/Basalt.Kernel.Tests.csproj -c Release -- --seed $SEED --ops $OPS" >&2
        exit 1
    fi

    if [[ "$RUN_LIVE_QEMU" -eq 1 ]]; then
        if ! dotnet run --no-build --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- adversarial-r0 --seed "$SEED"; then
            echo "[SOAK-FAIL] Live adversarial-r0 failed on round $r. Repro: dotnet run --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- adversarial-r0 --seed $SEED" >&2
            exit 1
        fi
        if [[ "$r" -eq 1 ]]; then
            if ! dotnet run --no-build --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- full-bcl; then
                echo "[SOAK-FAIL] Live full-bcl PAL check failed on round $r." >&2
                exit 1
            fi
        fi
    fi
done

echo "[SOAK] Completed all $ROUNDS randomized adversarial rounds cleanly"
