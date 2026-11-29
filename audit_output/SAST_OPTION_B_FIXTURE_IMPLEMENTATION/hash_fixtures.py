"""Hash the three V11-derived local fixture groups deterministically.

Read-only: walks the trees and records sha256 per file. Writes the given
output JSON. Boundary: never modifies anything under the fixture roots.
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone


def sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(out_path: str, note: str, purpose: str) -> None:
    groups = {}
    for root in ("reports", "quarantine", "backup"):
        entries = {}
        for dirpath, _, files in os.walk(root):
            for f in sorted(files):
                p = os.path.join(dirpath, f)
                rel = p.replace(os.sep, "/")
                entries[rel] = sha(p)
        groups[root] = {
            "file_count": len(entries),
            "files": dict(sorted(entries.items())),
        }
    manifest = {
        "schema": "rsecopsx.fixture_hash_manifest/v1",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "purpose": purpose,
        "groups": groups,
        "note": note,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    print("hashed:", {k: v["file_count"] for k, v in groups.items()})


if __name__ == "__main__":
    main(
        sys.argv[1],
        sys.argv[2],
        sys.argv[3],
    )
