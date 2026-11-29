# One-off shape analysis for the real-Gradle evidence (B.9 quantification).
# Writes audit_output/real_gradle/logs/shape_analysis.txt
import re
from pathlib import Path

RG = Path(__file__).resolve().parent
LOGS = RG / "logs"
LOGS.mkdir(exist_ok=True)

TREE = re.compile(r"^[| +]*?(?:\+---|\\---) (.+)$")
OUT = []
def log(s=""):
    OUT.append(s)
    print(s, flush=True)

for name in ("micrometer", "mockito"):
    text = (RG / name / "raw_dependencies.txt").read_text(
        encoding="utf-8", errors="replace")
    lines = text.splitlines()
    noleft, withleft, nn, cc = [], 0, [], []
    for l in lines:
        m = TREE.match(l)
        if "(n)" in l:
            nn.append(l.strip())
        if "(c)" in l:
            cc.append(l.strip())
        if not m:
            continue
        body = m.group(1)
        if " -> " in body:
            left = body.split(" -> ")[0].strip()
            if left.count(":") == 1:
                noleft.append(l.strip())
            else:
                withleft += 1
    log(f"== {name} ==")
    log(f"  resolution lines with left version (g:a:requested -> v): {withleft}")
    log(f"  no-left-version resolution lines (g:a -> v): {len(noleft)}")
    for l in noleft[:10]:
        log(f"    {l[:100]}")
    log(f"  (n) marker lines: {len(nn)}; (c) marker lines: {len(cc)}")
    for l in nn[:4]:
        log(f"    (n) sample: {l[:110]}")
    for l in cc[:4]:
        log(f"    (c) sample: {l[:110]}")
    log("")

(LOGS / "shape_analysis.txt").write_text("\n".join(OUT), encoding="utf-8")
