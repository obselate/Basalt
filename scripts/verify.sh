#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - <<'EOF'
import re
from pathlib import Path
errors = []
iec_rx = re.compile(r"[KMGTPE][i][Bb]\b")
for p in [Path("AGENTS.md"), Path("README.md"), *sorted(Path("docs").glob("*.md")), *sorted(Path("docs").glob("*.json"))]:
    txt = p.read_text(encoding="utf-8")
    lower = txt.lower()
    for ch, name in [("\u2014", "em-dash"), ("\u2013", "en-dash"), (";", "semicolon"), ("$", "dollar")]:
        if ch in txt:
            errors.append(f"{p}: contains {name}")
    for phrase in ["byte-for-byte", "byte-identical"]:
        if phrase in lower:
            errors.append(f"{p}: contains {phrase}")
    if iec_rx.search(txt):
        errors.append(f"{p}: contains prohibited IEC binary size suffix")
if errors:
    print("\n".join(errors))
    raise SystemExit(1)
print("[VERIFY] Docs lint ok")
EOF

dotnet build tools/Basalt.Verify/Basalt.Verify.csproj -c Release -warnaserror -nologo
dotnet run --no-build --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- "${@:-all}"
