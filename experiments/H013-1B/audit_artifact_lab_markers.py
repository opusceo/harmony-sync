#!/usr/bin/env python3
"""Closing audit item 4: no laboratory substitute may reach the production artifact.

Scans every entry of the built core.har and of the production HAP for probe markers, overlay strings,
host test shims and the laboratory identities the release preflight forbids. Read only.
"""
import hashlib
import json
import re
import sys
import tarfile
import zipfile
from pathlib import Path

FORBIDDEN = {
    "probe marker": [b"H0131B_FDCHECK", b"H0131B_FDDIAG", b"H0131B_FDLIST", b"H0131B_REPEAT",
                     b"H0131B_MODE", b"H0131B_PASS", b"H0131B_AWAIT", b"H0131B_SIGNAL",
                     b"H0131B_INVALIDATED", b"H0131B_FDWINDOW", b"H0131B_PEAK_BEFORE_KB"],
    "laboratory bundle": [b"org.harmonysync.h013lab", b"org.harmonysync.probe", b"Harmony Sync Lab"],
    "fault overlay": [b"injectedReads", b"injected read error", b"inj-error", b"inj-short"],
    "host test shim": [b"grantUri", b"revokeUri", b"__shim_", b"shortRead", b"failReadAt",
                       b"failClose", b"no persistent permission"],
    "preflight laboratory bytes": [b"h008-test", b"h006-test", b"IndexA1Probe", b"MigrationLegacyDDL",
                                   b"F2_B1_0_LAB_MARKER"],
    "console call": [b"console.log(", b"console.info(", b"console.error(", b"console.warn(", b"console.debug("],
}
# Production CoreLog markers are expected: they follow the existing H011F24_* convention and the product
# installs no sink, so they are reported, not treated as laboratory leakage. The list is exact: every
# H0131*_ marker that is not on it is reported as leakage, so a laboratory probe marker cannot slip into a
# production artifact by being absent from a forbidden list.
EXPECTED_PRODUCTION = [b"H0131B_CLOSE_SECONDARY", b"H0131B_GENERATION_INVALIDATED", b"H0131C_STAGING_DISCARD",
                       b"H0131D_OPEN_CLOSE_UNCERTAIN", b"H0131D_GENERATION_DISCARDED",
                       b"H0131D_STAGING_STATE_LOST", b"H0131D_AVAILABLE_OMITTED",
                       b"H0131B_FRAME_REJECTED", b"H0131B_LINK_FAILED"]
LAB_MARKER = re.compile(rb"H0131[A-Z0-9]*_[A-Z0-9_]+")


def entries_of(path):
    if path.suffix == ".har":
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                if member.isfile():
                    handle = archive.extractfile(member)
                    if handle is not None:
                        yield member.name, handle.read()
    else:
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if not name.endswith("/"):
                    yield name, archive.read(name)


def scan(path):
    hits = {}
    expected = {}
    unknown = {}
    allowed = set(EXPECTED_PRODUCTION)
    count = 0
    for name, data in entries_of(path):
        count += 1
        for group, needles in FORBIDDEN.items():
            for needle in needles:
                if needle in data:
                    hits.setdefault(group, []).append({"entry": name, "needle": needle.decode()})
        for needle in EXPECTED_PRODUCTION:
            if needle in data:
                expected.setdefault(needle.decode(), []).append(name)
        for marker in LAB_MARKER.findall(data):
            if marker not in allowed:
                unknown.setdefault(marker.decode(), set()).add(name)
    for marker, names in sorted(unknown.items()):
        for name in sorted(names):
            hits.setdefault("marker outside the production allowlist", []).append(
                {"entry": name, "needle": marker})
    return {"artifact": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "entries": count, "forbidden_hits": hits, "production_log_markers": expected}


def main():
    directory = Path(sys.argv[1])
    report = {"scope": "production artifacts of the temporary build; laboratory substitutes must not appear",
              "artifacts": []}
    for name in ("core.har", "entry_prod-default-unsigned.hap"):
        artifact = directory / name
        if artifact.is_file():
            report["artifacts"].append(scan(artifact))
    report["clean"] = all(not item["forbidden_hits"] for item in report["artifacts"])
    print(json.dumps(report, indent=2))
    return 0 if report["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
