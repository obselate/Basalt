#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - <<'EOF'
import re
from pathlib import Path
errors = []
iec_rx = re.compile(r"[KMGTPE][i][Bb]\b")
link_rx = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
qemu_rx = re.compile(r"bash scripts/run-qemu\.sh\s+(?!-)")
md_files = [
    Path("README.md"),
    Path("CONTRIBUTING.md"),
    Path("SECURITY.md"),
    Path("user/Verify/README.md"),
    *sorted(Path("docs").glob("*.md")),
    *sorted(Path("docs/releases").glob("*.md")),
]
all_files = [*md_files, *sorted(Path("docs").glob("*.json"))]
for p in all_files:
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
    if p.suffix == ".md":
        if qemu_rx.search(txt):
            errors.append(f"{p}: run-qemu.sh invocation must pass an option starting with --")
        for m in link_rx.finditer(txt):
            raw = m.group(1).strip()
            if raw.startswith(("http://", "https://", "mailto:", "#")):
                continue
            rel = raw.split("#", 1)[0]
            if rel and not (p.parent / rel).exists():
                errors.append(f"{p}: broken relative link '{raw}'")
if errors:
    print("\n".join(errors))
    raise SystemExit(1)
print("[VERIFY] Docs lint ok")
EOF

dotnet build tools/Basalt.Verify/Basalt.Verify.csproj -c Release -warnaserror -nologo
dotnet run --no-build --project tools/Basalt.Verify/Basalt.Verify.csproj -c Release -- "${@:-all}"
