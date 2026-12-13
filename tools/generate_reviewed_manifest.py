#!/usr/bin/env python3
"""Generate the reviewed production source manifest (tools/reviewed_sources.json).

This is a ONE-TIME, explicitly reviewable operation used ONLY to create a candidate manifest for mentor approval.
The release preflight (release_preflight.py) never regenerates the manifest; it only reads it and blocks on any
mismatch (content change, addition, removal, move). A coder must not self-approve changed sources: after any source
change, this script is re-run and the resulting diff is submitted for a separate review.

Scope: the production ArkTS graph (core and entry_prod) — every .ets file under core/src/main/ets/ and
entry_prod/src/main/ets/, plus the core HAR entry core/Index.ets.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
MANIFEST = ROOT / "tools" / "reviewed_sources.json"

SOURCE_ROOTS = [
    APP / "core" / "src" / "main" / "ets",
    APP / "entry_prod" / "src" / "main" / "ets",
]
CPP_ROOT = APP / "core" / "src" / "main" / "cpp"
CPP_SUFFIXES = {".cpp", ".cc", ".c", ".h", ".hpp", ".d.ts", ".txt"}
ENTRY_FILES = [
    APP / "core" / "Index.ets",
    APP / "core" / "build-profile.json5",
]


def main() -> int:
    if not APP.is_dir():
        print("app/ not found", file=sys.stderr)
        return 1
    paths: list[str] = []
    for root in SOURCE_ROOTS:
        if root.is_dir():
            for p in sorted(root.rglob("*.ets")):
                if p.is_file() and not p.is_symlink():
                    paths.append(p.relative_to(APP).as_posix())
    for entry in ENTRY_FILES:
        if entry.is_file() and not entry.is_symlink():
            paths.append(entry.relative_to(APP).as_posix())
    if CPP_ROOT.is_dir():
        for p in sorted(CPP_ROOT.rglob("*")):
            if p.is_file() and not p.is_symlink() and (p.suffix in CPP_SUFFIXES or p.name.endswith(".d.ts") or p.name == "CMakeLists.txt"):
                paths.append(p.relative_to(APP).as_posix())
    sources: dict[str, str] = {}
    for rel in sorted(set(paths)):
        data = (APP / rel).read_bytes()
        sources[rel] = hashlib.sha256(data).hexdigest()
    manifest = {
        "comment": (
            "Reviewed production ArkTS sources (core + entry_prod). This manifest is a candidate for mentor approval; "
            "the release preflight reads it and blocks on any mismatch (content change, addition, removal, move), and "
            "never regenerates it. Regeneration is a separate, explicitly reviewable operation."
        ),
        "sources": sources,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {MANIFEST} with {len(sources)} sources")
    return 0


if __name__ == "__main__":
    sys.exit(main())
