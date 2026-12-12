#!/usr/bin/env python3
"""Write tests/fixtures/iis-replay.log: the exploit-shaped IIS request lines
from cases.py, ending with an output read-back from the same source so the
live lab also exercises correlation rule 114277."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cases import CASES, iis  # noqa: E402

WANTED = {114271, 114272, 114273}
lines, paths = [], set()
for _, events, exp in CASES:
    if exp and exp[0] in WANTED:
        for ev in events:
            path = ev.split()[4]      # one line per request path
            if path not in paths:
                paths.add(path)
                lines.append(ev)
lines.append(iis("/o_k3j9x2.txt"))
out = Path(__file__).resolve().parent / "fixtures" / "iis-replay.log"
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"{len(lines)} lines -> {out}")
