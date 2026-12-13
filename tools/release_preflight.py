#!/usr/bin/env python3
"""Conservative A07 / F2-B1.1 preflight. PASS is not approval to release.

Inspect selected build inputs, project dependency graph, HAR and HAP;
never extract archives or print contents.
No source rewrite, signing, upload, deletion or credential access outside inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

PROD_BUNDLE = "org.harmonysync.app"

CORE = frozenset("""
BatchPlan BatchReceive BepCodec BlockCodec BlockIntegrity CatalogDDL CatalogStore
CoreLog FsBoundary IndexAssembly IndexCodec LifecycleLease LiveCatalogDDL LiveCatalog
LocalReuse PartialResume SafeTree SandboxAssembly SessionAdmission SyncDiagnostics
SyncSession TransactionBoundary TrustedSyncAdapter
CertDer CertTime ConfigProvider DeviceId IdentityStore NativeEnroll NativeIdentity PeerStore
SerialQueue X509Builder
AbilityLifecycle OperationEnvelope ProcessOwner
""".split())
HAR_ALLOWED = CORE | frozenset({"CoreBridge"})
HAR_NESTED = frozenset({
    "outbound/ManifestBuilder.ets",
    "outbound/SourceScanner.ets",
    "outbound/ContentReader.ets",
    "outbound/BlockHasher.ets",
    "outbound/GenerationGuard.ets",
    "outbound/OutboundGeneration.ets",
    "outbound/SandboxAuthorization.ets",
    "outbound/VerifiedStaging.ets",
    "outbound/OutboundDDL.ets",
    "outbound/SendCatalog.ets",
    "outbound/FrameRules.ets",
    "outbound/Lz4.ets",
    "outbound/Wire.ets",
    "outbound/PeerLink.ets",
    "outbound/PinnedTlsTransport.ets",
    "outbound/NativeTlsPort.ets",
    "outbound/Deadline.ets",
    "outbound/MonoTime.ets",
    "outbound/Responder.ets",
    # H013.2 P1: process boot id (generation bound to the process); approved by the mentor with P1.1.
    "outbound/ProcessBoot.ets",
    # H013.2 P2: the version anchor of the outbound catalog (production versions); approved by the mentor with P2.
    "outbound/VersionAnchor.ets",
    # H013.2 P3: the backup status model (four claims, pure, no I/O); approved by the mentor with P3 (P3-M01..M04 in P4).
    "outbound/BackupStatus.ets",
    # H013.2 P4: the backup session owner behind TrustedSyncAdapter.startBackup and its atomic record; approved by the mentor at
    # the P4 acceptance (3de94cf), lifecycle reworked in P4.1.
    "outbound/BackupCoordinator.ets",
    "outbound/BackupRecordFile.ets",
    # H013.2 P5: the user-selected folder (grant keeper and record), its generation from the existing core, and the system side
    # (picker, fileShare). Approved by the mentor in the laboratory scope at the P5 acceptance (6bc6c6d); the P5.1 changes (grant
    # lifecycle, bounded listing, ownership, cancellation) were accepted as CONDITIONAL PASS (a1b9ae9); the P6 changes (P51-M01..M04,
    # grant management G1-G3) await review.
    "outbound/FolderGrant.ets",
    "outbound/FolderGeneration.ets",
    "outbound/NativeFolderGrant.ets",
    # H013.2 P6: the production backup ports behind PRODUCTION_BACKUP_ENABLED (false: no ports, every start BACKUP_DISABLED) and
    # their native construction. Started by the mentor's P6 approval; the code awaits review.
    "outbound/ProductionBackup.ets",
    "outbound/NativeBackupPorts.ets",
})

def reviewed_har_source(relative: str) -> bool:
    path = PurePosixPath(relative)
    return relative in HAR_NESTED or (
        "/" not in relative and path.suffix == ".ets" and path.stem in HAR_ALLOWED
    )

# Provisional boundary: new reviewed production modules must be explicitly added.
# F2-B3 product UI: view model + four screens + the localized diagnostic text
# mapping, all reviewed and listed here.
PLATFORM = frozenset({
    "ets/entryability/EntryAbility.ets",
    "ets/pages/Index.ets",
    "ets/pages/OverviewScreen.ets",
    "ets/pages/DevicesScreen.ets",
    "ets/pages/BackupScreen.ets",
    "ets/pages/SettingsScreen.ets",
    "ets/pages/DiagnosticText.ets",
    "ets/model/AppViewModel.ets",
    # H013.2 P6: the pure view model of the Backup screen (no imports, no I/O); awaits review.
    "ets/model/BackupViewModel.ets",
    "ets/model/LocalDiscovery.ets",  # Bounded announcement parser, pending independent review.
    # H013.2 P6.1 D2-C: the window capabilities held by AbilityLifecycle, never placed in LocalStorage; awaits review.
    "ets/model/WindowServices.ets",
})
KEY_SUFFIXES = frozenset({
    ".key", ".pem", ".der", ".crt", ".cer", ".p12", ".pfx", ".jks",
    ".keystore", ".p7b", ".pkcs8",
})
LAB_NAME = re.compile(r"(?:^|[/._-])(?:h00[68]-test|lab|fixtures?|tests?|probe)(?:$|[/._-])", re.I)
LAB_MODULE = re.compile(r"(?:Probe|Tests|Fixtures|MigrationLegacyDDL)\.ets$", re.I)
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
LAB_BYTES = re.compile(
    rb"h00[68]-test|org\.harmonysync\.probe|Harmony Sync Lab|IndexA1Probe|MigrationLegacyDDL|F2_B1_0_LAB_MARKER"
)
IMPORT_SPEC_RE = re.compile(
    r"""^\s*(?:import|export)\s+(?:[^;]*?\s+from\s+)?['"]([^'"]+)['"]""",
    re.M,
)
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
MAX_ENTRIES = 4096
# Exact lexical sentinels, not a parser or proof of non-reachability.
SOURCE_RULES = {
    "raw_sql_inspect": re.compile(r"\basync\s+inspect\s*\("),
    "raw_transaction_begin": re.compile(r"\basync\s+begin\s*\(\s*\)\s*:\s*Promise<relationalStore\.Transaction>"),
    "raw_sql_scalar": re.compile(r"\basync\s+scalar\s*\(\s*sql\s*:"),
    "fault_injection_hook": re.compile(r"\b(?:ackHook|releaseHook|FsFaultHook|beforeClose|CatalogFaultHook|commitHook|faultHook)\b"),
    # D2-E FINAL: fail-closed. Any checkpoint declaration is blocked by default; the one reviewed production authorization
    # checkpoint (the synchronous () => void callback, also spelled IdentityCheckpoint, or the field named checkpoint) is
    # allowed by the content-scoped checkpoint_exception, never by a whole-file or parameter-name rule.
    "session_checkpoint": re.compile(r"\bcheckpoint\s*\??\s*:"),
    "lab_database_policy": re.compile(r"invalid (?:live catalog|lab database) name"),
    "tls_validation_disabled": re.compile(r"skipRemoteValidation\s*:\s*true\b"),
    # F2-B4: the production artifacts must not log through the console and must
    # not install the laboratory logging sink of the core.
    "raw_console_logging": re.compile(r"\bconsole\.(?:log|info|warn|error|debug)\s*\("),
    "lab_log_sink_installed": re.compile(r"\bCoreLog\.install\s*\("),
    # H013.2 E-D: the Responder publishes only for a laboratory caller (ResponderConfig.labRun); a production artifact never sets it.
    # D2-E FINAL: any labRun value is blocked by default; the type declaration (labRun: boolean) is not a value, and the one
    # reviewed production value (labRun: this.deps.enabled, bound by productionBackupPorts to PRODUCTION_BACKUP_ENABLED)
    # is allowed only by the content-scoped labrun_exception in that exact construction.
    "responder_lab_run_enabled": re.compile(r"\blabRun\s*:\s*(?!\s*boolean\b)"),
}


# H017 first contact: the one reviewed place that may open a TLS connection without validation. It fetches the peer
# certificate, nothing is ever sent on that connection, and the certificate is accepted only after PeerStore compares its
# SHA-256 with the device ID the user typed. The exception is exact: this path, one occurrence, and no send call in the file.
ENROLL_PATH = "src/main/ets/NativeEnroll.ets"
SEND_CALL = re.compile(r"\.send\s*\(")

# D2-E / D1-19: the production entry must build its services only through the reviewed factories
# (createNativeIdentityStore, createNativePeerStore, nativeFolderKeeper, TrustedSyncAdapter.forAbility,
# productionBackupPorts, processAbilityLifecycle). The historical unguarded constructors are laboratory compatibility
# only; constructing them directly in the entry source is a blocked bypass of the ownership contract.
UNGUARDED_SERVICE_CONSTRUCTION = re.compile(
    r"\bnew\s+(?:IdentityStore|PeerStore|FolderGrantKeeper|TrustedSyncAdapter|OperationEnvelope|"
    r"ProductionBackupPorts|Responder)\s*\("
)

# D2-E FINAL / D1-19: the reviewed construction sites. Each factory must pass the OperationEnvelope to the guard/envelope
# (never an unguarded construction), and productionBackupPorts must bind enabled to PRODUCTION_BACKUP_ENABLED.
# These are exact lexical contracts, not a proof of non-reachability: an aliased import or a new helper still needs review,
# and the entry-side direct-construction ban (UNGUARDED_SERVICE_CONSTRUCTION) covers the caller side. A changed construction
# site is a blocked bypass.
CONSTRUCTION_CONTRACTS = {
    "NativeIdentity.ets": [
        (re.compile(r"new IdentityStore\(file,\s*nativeCertDigest,\s*nativeCheckIdentity,\s*nativeGenerateIdentity,\s*guard\)"),
         "createNativeIdentityStore must pass the guard"),
        (re.compile(r"new PeerStore\(file,\s*nativeCertDigest,\s*guard\)"),
         "createNativePeerStore must pass the guard"),
    ],
    "NativeBackupPorts.ets": [
        (re.compile(r"new FolderGrantKeeper\(platform,[\s\S]*?envelope,\s*ctx\.filesDir\)"),
         "nativeFolderKeeper must pass the envelope"),
        (re.compile(r"\benabled:\s*PRODUCTION_BACKUP_ENABLED\s*(?:[,}\n]|$)"),
         "productionBackupPorts must bind enabled to PRODUCTION_BACKUP_ENABLED"),
    ],
    "TrustedSyncAdapter.ets": [
        (re.compile(r"new TrustedSyncAdapter\(new NativeAdapterPlatform\(ctx\),[\s\S]*?ownership,\s*history\)"),
         "forAbility must pass the ownership"),
    ],
}


def check_construction_sites(name: str, text: str, issues: list[dict]) -> None:
    basename = name.replace("\\", "/").rsplit("/", 1)[-1]
    contracts = CONSTRUCTION_CONTRACTS.get(basename)
    if contracts is None:
        return
    for pattern, _why in contracts:
        if not pattern.search(text):
            issue(issues, name, "construction_contract_broken")
            return


# D2-E FINAL: the reviewed production source manifest. It pins the exact SHA-256 of every production ArkTS source
# (core and entry_prod). It is a safeguard against unreviewed changes — content change, addition, removal, move — never a
# proof of code correctness, and never an alternative to the lexical rules above. The preflight only reads it and blocks on
# any mismatch; it is never regenerated by the preflight or the build. Regeneration is a separate, explicitly reviewable
# operation (tools/generate_reviewed_manifest.py), and a coder must not self-approve changed sources.
REVIEWED_MANIFEST_PATH = Path(__file__).resolve().parent / "reviewed_sources.json"


def load_reviewed_manifest() -> dict[str, str] | None:
    if not REVIEWED_MANIFEST_PATH.is_file() or REVIEWED_MANIFEST_PATH.is_symlink():
        return None
    try:
        data = json.loads(REVIEWED_MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    sources = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(sources, dict):
        return None
    out: dict[str, str] = {}
    for k, v in sources.items():
        if isinstance(k, str) and isinstance(v, str) and len(v) == 64:
            out[k] = v
    return out


def sha256_of(p: Path) -> str | None:
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def manifest_source_check(project_root: Path, issues: list[dict]) -> None:
    manifest = load_reviewed_manifest()
    if manifest is None:
        issue(issues, "tools/reviewed_sources.json", "manifest_missing_or_invalid")
        return
    proj = project_root.resolve()
    # Every manifest entry must exist with the exact content (removal, move, or change is a block).
    for rel, want in manifest.items():
        p = proj / rel
        if not p.is_file() or p.is_symlink():
            issue(issues, rel, "source_manifest_removed")
            continue
        got = sha256_of(p)
        if got is None:
            issue(issues, rel, "source_manifest_unreadable")
        elif got != want:
            issue(issues, rel, "source_manifest_changed")
    # Every production ArkTS source must be in the manifest (addition is a block).
    expected = set(manifest.keys())
    roots = [
        proj / "core" / "src" / "main" / "ets",
        proj / "entry_prod" / "src" / "main" / "ets",
    ]
    for root in roots:
        if root.is_dir():
            for p in sorted(root.rglob("*.ets")):
                if p.is_file() and not p.is_symlink():
                    rel = p.relative_to(proj).as_posix()
                    if rel not in expected:
                        issue(issues, rel, "source_manifest_added")
    entry = proj / "core" / "Index.ets"
    if entry.is_file() and not entry.is_symlink():
        rel = entry.relative_to(proj).as_posix()
        if rel not in expected:
            issue(issues, rel, "source_manifest_added")
    # Native sources under core/src/main/cpp must all be manifest-pinned as well.
    cpp_root = proj / "core" / "src" / "main" / "cpp"
    if cpp_root.is_dir():
        for p in sorted(cpp_root.rglob("*")):
            if p.is_file() and not p.is_symlink() and (
                p.suffix in {".cpp", ".cc", ".c", ".h", ".hpp", ".ts", ".txt"} or p.name == "CMakeLists.txt"
            ):
                rel = p.relative_to(proj).as_posix()
                if rel not in expected:
                    issue(issues, rel, "source_manifest_added")


def manifest_har_check(har_members: dict[str, bytes], issues: list[dict]) -> None:
    """Compare the packaged HAR source against the manifest. har_members: name -> bytes."""
    manifest = load_reviewed_manifest()
    if manifest is None:
        issue(issues, "tools/reviewed_sources.json", "manifest_missing_or_invalid")
        return
    packaged = {}
    for name, data in har_members.items():
        norm = name[2:] if name.startswith("./") else name
        norm = norm[len("package/"):] if norm.startswith("package/") else norm
        if norm.startswith("src/main/ets/") and norm.endswith(".ets"):
            packaged["core/" + norm] = hashlib.sha256(data).hexdigest()
        elif norm == "Index.ets":
            packaged["core/Index.ets"] = hashlib.sha256(data).hexdigest()
    # Every packaged-type core source in the manifest must be in the HAR with the same content
    # (HAR/source mismatch is a block). Native C++ sources and build-profile.json5 are source-level
    # pins only: hvigor does not package them into the HAR (the built libraries are checked below).
    for rel, want in manifest.items():
        if not rel.startswith("core/"):
            continue
        if rel.startswith("core/src/main/cpp/") or rel == "core/build-profile.json5":
            continue
        got = packaged.get(rel)
        if got is None:
            issue(issues, "package/" + rel[len("core/"):], "har_manifest_missing")
        elif got != want:
            issue(issues, "package/" + rel[len("core/"):], "har_manifest_mismatch")
    # Every packaged core source must be in the manifest (an extra file is a block).
    manifest_keys = set(manifest.keys())
    for rel in packaged.keys():
        if rel not in manifest_keys:
            issue(issues, "package/" + rel[len("core/"):], "har_manifest_unreviewed")
    # Native backend: when native sources are manifest-pinned, the packaged HAR must carry the
    # native library for every supported ABI (presence by name; hashes are build evidence, not manifest pins).
    if any(k.startswith("core/src/main/cpp/") for k in manifest_keys):
        lib_names = set()
        for name in har_members.keys():
            norm = name[2:] if name.startswith("./") else name
            norm = norm[len("package/"):] if norm.startswith("package/") else norm
            lib_names.add(norm)
        for abi in ("x86_64", "arm64-v8a"):
            want = "libs/" + abi + "/libhscatalog.so"
            if want not in lib_names:
                issue(issues, "package/" + want, "har_native_lib_missing")


def enroll_exception(name: str, text: str) -> bool:
    label = name.replace("\\", "/")
    if label != ENROLL_PATH and not label.endswith("/" + ENROLL_PATH):
        return False
    if SEND_CALL.search(text):
        return False
    return len(SOURCE_RULES["tls_validation_disabled"].findall(text)) == 1


# D2-E FINAL: the only reviewed production authorization checkpoint. Every other checkpoint declaration — asynchronous,
# with arguments, or an unknown named type — is a laboratory seam and stays blocked (fail-closed). The exception is
# content-scoped per file: a lab checkpoint added next to an authorization checkpoint in a reviewed module is still blocked.
CHECKPOINT_ALLOWED = re.compile(
    r"\bcheckpoint\s*\??\s*:\s*(?:\(\s*\(\s*\)\s*=>\s*void\s*\)|\(\s*\)\s*=>\s*void|IdentityCheckpoint\b|checkpoint\s*(?:[,;}]|$))"
)


def checkpoint_exception(name: str, text: str) -> bool:
    occurrences = SOURCE_RULES["session_checkpoint"].findall(text)
    if not occurrences:
        return False
    return len(occurrences) == len(CHECKPOINT_ALLOWED.findall(text))


# D2-E FINAL: the one reviewed production value of ResponderConfig.labRun. productionBackupPorts binds enabled to the owner-approved
# PRODUCTION_BACKUP_ENABLED, and ProductionBackup.open copies it to labRun as this.deps.enabled. The exception is scoped to
# exactly that construction and exactly one occurrence; a second occurrence, a variable, a config-object field, or a
# conditional value (this.deps.enabled || true) is blocked.
PRODUCTION_BACKUP_PATH = "src/main/ets/outbound/ProductionBackup.ets"
LABRUN_REVIEWED = re.compile(r"\blabRun\s*:\s*this\.deps\.enabled\s*(?:[,}]|$)")


def labrun_exception(name: str, text: str) -> bool:
    label = name.replace("\\", "/")
    if label != PRODUCTION_BACKUP_PATH and not label.endswith("/" + PRODUCTION_BACKUP_PATH):
        return False
    occurrences = re.findall(r"\blabRun\s*:\s*", text)
    if len(occurrences) != 1:
        return False
    return len(LABRUN_REVIEWED.findall(text)) == 1


def strip_json5(text: str) -> str:
    """Strip // and /* */ comments and trailing commas for JSON5 config parsing."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str: str | None = None
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
        elif ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def load_json5(path: Path) -> dict:
    data = json.loads(strip_json5(path.read_text(encoding="utf-8")))
    if not isinstance(data, dict):
        raise ValueError("expected JSON object")
    return data


def path_reason(name: str) -> str | None:
    p = PurePosixPath(name)
    if not name or "\\" in name or p.is_absolute() or any(
        x in ("", ".", "..") for x in name.rstrip("/").split("/")
    ) or re.match(r"^[A-Za-z]:", name):
        return "unsafe_path"
    if p.suffix.lower() in KEY_SUFFIXES:
        return "identity_material"
    if LAB_NAME.search(name) or LAB_MODULE.search(name):
        return "lab_path"
    return None


def result(scope: str, issues: list[dict], **extra) -> dict:
    return {
        "scope": scope,
        "status": "BLOCK" if issues else "PASS_PREFLIGHT",
        "issues": sorted(issues, key=lambda x: (x["path"], x["rule"])),
        **extra,
    }


def issue(issues: list[dict], name: str, rule: str) -> None:
    item = {"path": name, "rule": rule}
    if item not in issues:
        issues.append(item)


def scan_bytes(name: str, data: bytes, issues: list[dict]) -> None:
    if PRIVATE_KEY.search(data):
        issue(issues, name, "private_key_marker")
    if LAB_BYTES.search(data):
        issue(issues, name, "lab_content_marker")


def scan_ets_text(
    name: str,
    text: str,
    issues: list[dict],
    check_lab_imports: bool = False,
    mod_dir: Path | None = None,
    file_path: Path | None = None,
    declared_deps: set[str] | None = None,
) -> None:
    for key, pattern in SOURCE_RULES.items():
        if pattern.search(text):
            if key == "tls_validation_disabled" and enroll_exception(name, text):
                continue
            if key == "session_checkpoint" and checkpoint_exception(name, text):
                continue
            if key == "responder_lab_run_enabled" and labrun_exception(name, text):
                continue
            issue(issues, name, key)
    check_construction_sites(name, text, issues)
    if check_lab_imports:
        mod_resolved = mod_dir.resolve() if mod_dir is not None else None
        for spec in IMPORT_SPEC_RE.findall(text):
            if spec.startswith("@kit.") or spec.startswith("@ohos."):
                continue
            if LAB_NAME.search(spec) or re.search(r"(?:Probe|Tests|Fixtures|MigrationLegacyDDL|LabMarker)$", spec, re.I):
                issue(issues, name, "lab_import")
            if spec.startswith("."):
                norm = PurePosixPath(spec).as_posix()
                if norm.startswith("../.."):
                    issue(issues, name, "unsafe_import_path")
                if mod_resolved is not None and file_path is not None:
                    raw_target = file_path.parent / spec
                    try:
                        resolved_target = raw_target.resolve()
                        resolved_target.relative_to(mod_resolved)
                    except (OSError, ValueError):
                        issue(issues, name, "unsafe_import_path")
                        continue
                    candidates = [
                        raw_target,
                        raw_target.with_suffix(".ets"),
                        raw_target / "Index.ets",
                    ]
                    if not any(c.is_file() and not c.is_symlink() for c in candidates):
                        issue(issues, name, "unresolved_local_import")
            elif declared_deps is not None and not (spec == "libhscatalog.so" and PurePosixPath(name).name == "CatalogStore.ets"):
                parts = spec.split("/")
                pkg_name = "/".join(parts[:2]) if spec.startswith("@") and len(parts) >= 2 else parts[0]
                if pkg_name not in declared_deps:
                    issue(issues, name, "undeclared_package_import")


def source_check(
    root: Path,
    check_lab_imports: bool = False,
    mod_dir: Path | None = None,
    declared_deps: set[str] | None = None,
) -> dict:
    issues: list[dict] = []
    files = 0
    total = 0
    if not root.is_dir() or root.is_symlink():
        issue(issues, ".", "invalid_source_root")
        return result("source", issues, files=0)
    # Scope is entry/src/main, not the SDK, full project or ignored history.
    required = ("module.json5", "ets/pages/Index.ets", "ets/entryability/EntryAbility.ets")
    for req in required:
        if not (root / req).is_file():
            issue(issues, req, "required_source_missing")
    for p in sorted(root.rglob("*")):
        name = p.relative_to(root).as_posix()
        if p.is_symlink():
            issue(issues, name, "symlink")
            continue
        if p.is_dir():
            continue
        if not p.is_file():
            issue(issues, name, "nonregular_source")
            continue
        files += 1
        if files > MAX_ENTRIES:
            issue(issues, ".", "entry_limit")
            break
        rule = path_reason(name)
        if rule:
            issue(issues, name, rule)
        if name.startswith("resources/rawfile/"):
            issue(issues, name, "raw_resource_unreviewed")
        if name.startswith("ets/"):
            allowed = name in PLATFORM or (
                name.startswith("ets/pages/") and p.parent == root / "ets/pages"
                and p.suffix == ".ets" and p.stem in CORE
            )
            if not allowed:
                issue(issues, name, "unreviewed_module")
        size = p.stat().st_size
        total += size
        if total > MAX_TOTAL:
            issue(issues, ".", "source_size_limit")
            break
        if size > MAX_FILE:
            issue(issues, name, "file_size_limit")
            continue
        # Do not read known credential files. Presence alone is a blocker.
        if rule == "identity_material":
            continue
        data = p.read_bytes()
        scan_bytes(name, data, issues)
        if p.suffix == ".ets":
            text = data.decode("utf-8", errors="replace")
            scan_ets_text(
                name,
                text,
                issues,
                check_lab_imports=check_lab_imports,
                mod_dir=mod_dir,
                file_path=p,
                declared_deps=declared_deps,
            )
            # D2-E / D1-19: the entry source must not construct the historical unguarded services directly.
            if UNGUARDED_SERVICE_CONSTRUCTION.search(text):
                issue(issues, name, "unguarded_service_construction")
    return result("source", issues, files=files)


def _declared_dep_names(pkg: dict) -> set[str]:
    deps = pkg.get("dependencies")
    if isinstance(deps, dict):
        return {k for k in deps.keys() if isinstance(k, str)}
    return set()


def _scan_har_source_dir(har_dir: Path, label_prefix: str, issues: list[dict]) -> int:
    """Scan a local HAR/HSP module directory including public entry files (e.g. Index.ets)."""
    files = 0
    total = 0
    pkg_path = har_dir / "oh-package.json5"
    declared_entry = "Index.ets"
    declared_deps: set[str] = set()
    if not pkg_path.is_file() or pkg_path.is_symlink():
        issue(issues, f"{label_prefix}/oh-package.json5", "missing_oh_package")
    else:
        try:
            pkg = load_json5(pkg_path)
            name_val = pkg.get("name")
            if not isinstance(name_val, str) or not name_val.strip():
                issue(issues, f"{label_prefix}/oh-package.json5", "invalid_oh_package")
            declared_deps = _declared_dep_names(pkg)
            main_field = pkg.get("main")
            if main_field is not None:
                if not isinstance(main_field, str) or not main_field.strip():
                    issue(issues, f"{label_prefix}/oh-package.json5", "invalid_oh_package")
                else:
                    declared_entry = main_field[2:] if main_field.startswith("./") else main_field
        except (OSError, ValueError):
            issue(issues, f"{label_prefix}/oh-package.json5", "invalid_oh_package")

    # Require declared entry file (default Index.ets) to exist with safe path inside HAR
    r = path_reason(declared_entry)
    if r:
        issue(issues, f"{label_prefix}/{declared_entry}", r)
    ep = har_dir / declared_entry
    if ep.is_symlink():
        issue(issues, f"{label_prefix}/{declared_entry}", "symlink")
    else:
        try:
            ep.resolve().relative_to(har_dir.resolve())
        except (OSError, ValueError):
            issue(issues, f"{label_prefix}/{declared_entry}", "unsafe_path")
        if not ep.is_file():
            issue(issues, f"{label_prefix}/{declared_entry}", "missing_har_entry")
        else:
            files += 1
            data = ep.read_bytes()
            scan_bytes(f"{label_prefix}/{declared_entry}", data, issues)
            if ep.suffix == ".ets":
                scan_ets_text(
                    f"{label_prefix}/{declared_entry}",
                    data.decode("utf-8", errors="replace"),
                    issues,
                    check_lab_imports=True,
                    mod_dir=har_dir,
                    file_path=ep,
                    declared_deps=declared_deps,
                )

    src_main = har_dir / "src/main"
    if not src_main.is_dir() or src_main.is_symlink():
        issue(issues, f"{label_prefix}/src/main", "invalid_source_root")
        return files
    if not (src_main / "module.json5").is_file():
        issue(issues, f"{label_prefix}/src/main/module.json5", "required_source_missing")

    for p in sorted(src_main.rglob("*")):
        rel = p.relative_to(src_main).as_posix()
        full_label = f"{label_prefix}/src/main/{rel}"
        if p.is_symlink():
            issue(issues, full_label, "symlink")
            continue
        if p.is_dir():
            continue
        if not p.is_file():
            issue(issues, full_label, "nonregular_source")
            continue
        files += 1
        if files > MAX_ENTRIES:
            issue(issues, label_prefix, "entry_limit")
            break
        rule = path_reason(rel)
        if rule:
            issue(issues, full_label, rule)
        if rel.startswith("resources/rawfile/"):
            issue(issues, full_label, "raw_resource_unreviewed")
        if rel.startswith("ets/"):
            allowed = (
                reviewed_har_source(rel[len("ets/"):])
            )
            if not allowed:
                issue(issues, full_label, "unreviewed_module")
        size = p.stat().st_size
        total += size
        if total > MAX_TOTAL:
            issue(issues, label_prefix, "source_size_limit")
            break
        if size > MAX_FILE:
            issue(issues, full_label, "file_size_limit")
            continue
        if rule == "identity_material":
            continue
        data = p.read_bytes()
        scan_bytes(full_label, data, issues)
        if p.suffix == ".ets":
            scan_ets_text(
                full_label,
                data.decode("utf-8", errors="replace"),
                issues,
                check_lab_imports=True,
                mod_dir=har_dir,
                file_path=p,
                declared_deps=declared_deps,
            )
    return files


def _resolve_deps_recursive(
    mod_dir: Path,
    mod_label: str,
    project_root: Path,
    visited_dirs: set[Path],
    issues: list[dict],
    checked_modules: list[str],
) -> int:
    """Recursively resolve and scan local HAR/HSP dependencies fail-closed."""
    files = 0
    pkg_path = mod_dir / "oh-package.json5"
    if not pkg_path.is_file() or pkg_path.is_symlink():
        issue(issues, f"{mod_label}/oh-package.json5", "missing_oh_package")
        return 0
    try:
        pkg = load_json5(pkg_path)
    except (OSError, ValueError):
        issue(issues, f"{mod_label}/oh-package.json5", "invalid_oh_package")
        return 0

    deps = pkg.get("dependencies")
    if deps is None:
        return 0
    if not isinstance(deps, dict):
        issue(issues, f"{mod_label}/oh-package.json5", "invalid_oh_package")
        return 0

    proj_resolved = project_root.resolve()
    for dep_name, dep_spec in sorted(deps.items()):
        if not isinstance(dep_name, str) or not isinstance(dep_spec, str):
            issue(issues, f"{mod_label}/oh-package.json5", "unresolved_or_external_dependency")
            continue
        if LAB_NAME.search(dep_name):
            issue(issues, f"{mod_label}/oh-package.json5:{dep_name}", "lab_dependency")
        if not dep_spec.startswith("file:"):
            issue(issues, f"{mod_label}/oh-package.json5:{dep_name}", "unresolved_or_external_dependency")
            continue
        rel_target = dep_spec[len("file:"):]
        if not rel_target or "\\" in rel_target or Path(rel_target).is_absolute():
            issue(issues, f"{mod_label}/oh-package.json5:{dep_name}", "unsafe_path")
            continue
        raw_target = mod_dir / rel_target
        if raw_target.is_symlink():
            issue(issues, f"{mod_label}/oh-package.json5:{dep_name}", "symlink")
            continue
        try:
            target_dir = raw_target.resolve()
        except OSError:
            issue(issues, f"{mod_label}/oh-package.json5:{dep_name}", "missing_dependency_module")
            continue
        try:
            rel_to_proj = target_dir.relative_to(proj_resolved)
        except ValueError:
            issue(issues, f"{mod_label}/oh-package.json5:{dep_name}", "unsafe_path")
            continue
        dep_label = rel_to_proj.as_posix() or "."
        if LAB_NAME.search(dep_label):
            issue(issues, dep_label, "lab_dependency")
        if not target_dir.is_dir():
            issue(issues, dep_label, "missing_dependency_module")
            continue
        mod_json5 = target_dir / "src/main/module.json5"
        if not mod_json5.is_file() or mod_json5.is_symlink():
            issue(issues, f"{dep_label}/src/main/module.json5", "missing_dependency_module")
            continue
        try:
            mdata = load_json5(mod_json5)
            mtype = mdata.get("module", {}).get("type")
            mname = mdata.get("module", {}).get("name", "")
        except (OSError, ValueError, AttributeError):
            issue(issues, f"{dep_label}/src/main/module.json5", "invalid_module_manifest")
            continue
        if mtype not in ("har", "hsp"):
            issue(issues, dep_label, "invalid_dependency_type")
            continue
        if isinstance(mname, str) and LAB_NAME.search(mname):
            issue(issues, dep_label, "lab_dependency")
        if target_dir in visited_dirs:
            continue
        visited_dirs.add(target_dir)
        checked_modules.append(dep_label)
        files += _scan_har_source_dir(target_dir, dep_label, issues)
        files += _resolve_deps_recursive(target_dir, dep_label, project_root, visited_dirs, issues, checked_modules)
    return files


def project_check(
    project_root: Path,
    product: str = "prod",
    expected_bundle: str = PROD_BUNDLE,
) -> dict:
    """Check project build-profile.json5, product mapping, entry sources, and transitive HAR/HSP graph."""
    issues: list[dict] = []
    checked_modules: list[str] = []
    total_files = 0
    if not project_root.is_dir() or project_root.is_symlink():
        issue(issues, ".", "invalid_project_root")
        return result("project", issues, product=product, files=0, modules=[])

    bp_path = project_root / "build-profile.json5"
    if not bp_path.is_file() or bp_path.is_symlink():
        issue(issues, "build-profile.json5", "missing_build_profile")
        return result("project", issues, product=product, files=0, modules=[])

    try:
        bp = load_json5(bp_path)
    except (OSError, ValueError):
        issue(issues, "build-profile.json5", "invalid_build_profile")
        return result("project", issues, product=product, files=0, modules=[])

    app_cfg = bp.get("app")
    if not isinstance(app_cfg, dict):
        issue(issues, "build-profile.json5", "invalid_build_profile")
        return result("project", issues, product=product, files=0, modules=[])

    products = app_cfg.get("products")
    if not isinstance(products, list):
        issue(issues, "build-profile.json5", "product_not_found")
        return result("project", issues, product=product, files=0, modules=[])

    prod_obj = next((p for p in products if isinstance(p, dict) and p.get("name") == product), None)
    if prod_obj is None:
        issue(issues, "build-profile.json5", "product_not_found")
        return result("project", issues, product=product, files=0, modules=[])

    # Determine effective bundleName: product override > AppScope/app.json5
    bundle = prod_obj.get("bundleName")
    if bundle is None:
        appscope = project_root / "AppScope/app.json5"
        if appscope.is_file() and not appscope.is_symlink():
            try:
                bundle = load_json5(appscope).get("app", {}).get("bundleName")
            except (OSError, ValueError, AttributeError):
                bundle = None
    if not isinstance(bundle, str) or bundle != expected_bundle:
        issue(issues, "build-profile.json5", "invalid_or_lab_bundle")

    # Root oh-package.json5 dependencies (if any) must also be fail-closed
    visited_dirs: set[Path] = set()
    root_pkg = project_root / "oh-package.json5"
    if root_pkg.is_file():
        total_files += _resolve_deps_recursive(project_root, ".", project_root, visited_dirs, issues, checked_modules)

    modules = bp.get("modules")
    if not isinstance(modules, list):
        issue(issues, "build-profile.json5", "invalid_build_profile")
        return result("project", issues, product=product, files=total_files, modules=checked_modules)

    proj_resolved = project_root.resolve()
    mapped_entry_count = 0
    for mod in modules:
        if not isinstance(mod, dict):
            continue
        mod_name = mod.get("name", "")
        src_path = mod.get("srcPath", "")
        targets = mod.get("targets")
        mapped_to_product = False
        if isinstance(targets, list):
            for t in targets:
                if isinstance(t, dict):
                    applies = t.get("applyToProducts", [])
                    if isinstance(applies, list) and product in applies:
                        mapped_to_product = True
                        break
        if not mapped_to_product:
            continue

        if not isinstance(src_path, str) or not src_path or "\\" in src_path or Path(src_path).is_absolute():
            issue(issues, f"build-profile.json5:{mod_name}", "unsafe_path")
            continue
        raw_mod_dir = project_root / src_path
        if raw_mod_dir.is_symlink():
            issue(issues, src_path, "symlink")
            continue
        try:
            mod_dir = raw_mod_dir.resolve()
            mod_label = mod_dir.relative_to(proj_resolved).as_posix() or "."
        except (OSError, ValueError):
            issue(issues, src_path, "unsafe_path")
            continue

        if (isinstance(mod_name, str) and LAB_NAME.search(mod_name)) or LAB_NAME.search(mod_label):
            issue(issues, mod_label, "lab_module_mapped_to_product")
        if not mod_dir.is_dir():
            issue(issues, mod_label, "missing_module_dir")
            continue

        mapped_entry_count += 1
        checked_modules.append(mod_label)
        mod_declared_deps: set[str] = set()
        mod_pkg = mod_dir / "oh-package.json5"
        if mod_pkg.is_file() and not mod_pkg.is_symlink():
            try:
                mod_declared_deps = _declared_dep_names(load_json5(mod_pkg))
            except (OSError, ValueError):
                pass
        src_rep = source_check(
            mod_dir / "src/main",
            check_lab_imports=True,
            mod_dir=mod_dir,
            declared_deps=mod_declared_deps,
        )
        total_files += src_rep.get("files", 0)
        for it in src_rep["issues"]:
            issue(issues, f"{mod_label}/src/main/{it['path']}", it["rule"])
        total_files += _resolve_deps_recursive(mod_dir, mod_label, project_root, visited_dirs, issues, checked_modules)

    if mapped_entry_count == 0:
        issue(issues, "build-profile.json5", "no_entry_module_for_product")

    # D2-E FINAL: the reviewed production source manifest (exact paths + SHA-256).
    manifest_source_check(project_root, issues)

    return result("project", issues, product=product, files=total_files, modules=checked_modules)


def har_check(path: Path, expected_bundle: str | None = None) -> dict:
    """Inspect a packaged .har (.tar.gz) archive for unsafe paths, manifests, rawfile, keys, and lab markers."""
    issues: list[dict] = []
    if not path.is_file() or path.is_symlink():
        issue(issues, ".", "invalid_har")
        return result("har", issues)
    if path.stat().st_size > MAX_TOTAL:
        issue(issues, ".", "archive_size_limit")
        return result("har", issues)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    files = 0
    total_unpacked = 0
    pkg_data: tuple[str, bytes] | None = None
    mod_data: tuple[str, bytes] | None = None
    har_members: dict[str, bytes] = {}
    try:
        with tarfile.open(path, "r:gz") as t:
            members = t.getmembers()
            if len(members) > MAX_ENTRIES:
                issue(issues, ".", "archive_size_limit")
                return result("har", issues, sha256=digest)
            seen: set[str] = set()
            for m in members:
                name = m.name[2:] if m.name.startswith("./") else m.name
                if not name:
                    continue
                files += 1
                if name in seen:
                    issue(issues, name, "duplicate_entry")
                seen.add(name)
                rule = path_reason(name)
                if rule:
                    issue(issues, name, rule)
                if m.issym() or m.islnk():
                    issue(issues, name, "symlink")
                    continue
                if m.isdir():
                    continue
                if not m.isreg():
                    issue(issues, name, "nonregular_member")
                    continue
                if "/resources/rawfile/" in f"/{name}" or name.startswith("resources/rawfile/"):
                    issue(issues, name, "raw_resource_unreviewed")
                # Enforce exact reviewed source paths, including explicit nested modules.
                norm_pkg_rel = name[len("package/"):] if name.startswith("package/") else name
                if norm_pkg_rel.startswith("src/main/ets/"):
                    ets_sub = norm_pkg_rel[len("src/main/ets/"):]
                    if not reviewed_har_source(ets_sub):
                        issue(issues, name, "unreviewed_module")
                if m.size > MAX_FILE:
                    issue(issues, name, "file_size_limit")
                    continue
                total_unpacked += m.size
                if total_unpacked > MAX_TOTAL:
                    issue(issues, ".", "archive_size_limit")
                    break
                if name.endswith((".hap", ".hsp", ".har", ".app", ".zip", ".tar", ".tgz")):
                    issue(issues, name, "nested_archive_unreviewed")
                if rule == "identity_material":
                    continue
                f = t.extractfile(m)
                if f is None:
                    issue(issues, name, "unreadable_archive")
                    continue
                data = f.read()
                har_members[name] = data
                if name in ("package/oh-package.json5", "oh-package.json5"):
                    pkg_data = (name, data)
                if name in ("package/src/main/module.json", "package/src/main/module.json5", "src/main/module.json", "src/main/module.json5"):
                    mod_data = (name, data)
                scan_bytes(name, data, issues)
                if name.endswith((".ets", ".ts")):
                    scan_ets_text(name, data.decode("utf-8", errors="replace"), issues, check_lab_imports=True)

            if pkg_data is None or mod_data is None:
                issue(issues, ".", "manifest_missing_or_invalid")
            else:
                pkg_name, pkg_bytes = pkg_data
                pkg_prefix = "package/" if pkg_name.startswith("package/") else ""
                declared_entry = "Index.ets"
                try:
                    pkg_obj = json.loads(strip_json5(pkg_bytes.decode("utf-8")))
                    if not isinstance(pkg_obj, dict) or not isinstance(pkg_obj.get("name"), str) or not pkg_obj["name"].strip():
                        issue(issues, pkg_name, "invalid_oh_package")
                    else:
                        if LAB_NAME.search(pkg_obj["name"]):
                            issue(issues, pkg_name, "lab_dependency")
                        deps = pkg_obj.get("dependencies")
                        if deps is not None:
                            if not isinstance(deps, dict):
                                issue(issues, pkg_name, "invalid_oh_package")
                            else:
                                for dname in deps.keys():
                                    if not isinstance(dname, str) or LAB_NAME.search(dname):
                                        issue(issues, pkg_name, "lab_dependency")
                        main_val = pkg_obj.get("main")
                        if main_val is not None:
                            if not isinstance(main_val, str) or not main_val.strip():
                                issue(issues, pkg_name, "invalid_oh_package")
                            else:
                                declared_entry = main_val[2:] if main_val.startswith("./") else main_val
                                if path_reason(declared_entry) is not None:
                                    issue(issues, f"{pkg_prefix}{declared_entry}", "unsafe_path")
                except (UnicodeDecodeError, ValueError):
                    issue(issues, pkg_name, "invalid_oh_package")

                if f"{pkg_prefix}{declared_entry}" not in seen:
                    issue(issues, f"{pkg_prefix}{declared_entry}", "missing_har_entry")

                mod_name, mod_bytes = mod_data
                try:
                    mod_obj = json.loads(strip_json5(mod_bytes.decode("utf-8")))
                    if not isinstance(mod_obj, dict) or not isinstance(mod_obj.get("module"), dict):
                        issue(issues, mod_name, "invalid_module_manifest")
                    else:
                        m = mod_obj["module"]
                        if m.get("type") not in ("har", "hsp") or not isinstance(m.get("name"), str) or not m["name"].strip():
                            issue(issues, mod_name, "invalid_module_manifest")
                        elif LAB_NAME.search(m["name"]):
                            issue(issues, mod_name, "lab_dependency")
                        app_obj = mod_obj.get("app")
                        if app_obj is not None:
                            if not isinstance(app_obj, dict):
                                issue(issues, mod_name, "invalid_module_manifest")
                            else:
                                bname = app_obj.get("bundleName")
                                if not isinstance(bname, str) or not bname or bname.endswith(".probe"):
                                    issue(issues, mod_name, "invalid_or_lab_bundle")
                                elif expected_bundle is not None and bname != expected_bundle:
                                    issue(issues, mod_name, "invalid_or_lab_bundle")
                except (UnicodeDecodeError, ValueError):
                    issue(issues, mod_name, "invalid_module_manifest")
    except (OSError, ValueError, RuntimeError, tarfile.TarError, EOFError):
        issue(issues, ".", "unreadable_archive")
    # D2-E FINAL: the packaged HAR source must match the reviewed manifest (path + SHA-256).
    manifest_har_check(har_members, issues)
    return result("har", issues, files=files, sha256=digest)


def hap_check(path: Path, expected_bundle: str | None = None) -> dict:
    issues: list[dict] = []
    if not path.is_file() or path.is_symlink():
        issue(issues, ".", "invalid_hap")
        return result("hap", issues)
    if path.stat().st_size > MAX_TOTAL:
        issue(issues, ".", "archive_size_limit")
        return result("hap", issues)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    files = 0
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES or sum(x.file_size for x in infos) > MAX_TOTAL:
                issue(issues, ".", "archive_size_limit")
                return result("hap", issues, sha256=digest)
            seen = set()
            manifest = None
            for entry in infos:
                name = entry.filename
                files += 1
                if name in seen:
                    issue(issues, name, "duplicate_entry")
                seen.add(name)
                rule = path_reason(name)
                if rule:
                    issue(issues, name, rule)
                if name.startswith("resources/rawfile/") and not entry.is_dir():
                    issue(issues, name, "raw_resource_unreviewed")
                if stat.S_ISLNK(entry.external_attr >> 16):
                    issue(issues, name, "symlink")
                    continue
                if entry.flag_bits & 1:
                    issue(issues, name, "encrypted_entry")
                    continue
                if entry.file_size > MAX_FILE:
                    issue(issues, name, "file_size_limit")
                    continue
                if entry.is_dir() or rule == "identity_material":
                    continue
                if name.endswith((".hap", ".hsp", ".app", ".zip")):
                    issue(issues, name, "nested_archive_unreviewed")
                data = z.read(entry)
                scan_bytes(name, data, issues)
                if name == "module.json":
                    manifest = json.loads(data)
            if "ets/modules.abc" not in seen:
                issue(issues, "ets/modules.abc", "bytecode_missing")
            if not isinstance(manifest, dict) or not isinstance(manifest.get("app"), dict):
                issue(issues, "module.json", "manifest_missing_or_invalid")
            else:
                app = manifest["app"]
                bundle = app.get("bundleName")
                if not isinstance(bundle, str) or not bundle or bundle.endswith(".probe"):
                    issue(issues, "module.json", "invalid_or_lab_bundle")
                elif expected_bundle is not None and bundle != expected_bundle:
                    issue(issues, "module.json", "invalid_or_lab_bundle")
                if app.get("debug") is not False:
                    issue(issues, "module.json", "debug_not_explicitly_false")
                if not isinstance(manifest.get("module"), dict):
                    issue(issues, "module.json", "module_missing")
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
        issue(issues, ".", "unreadable_archive")
    return result("hap", issues, files=files, sha256=digest)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="entry/src/main directory")
    parser.add_argument("--project", type=Path, help="project root containing build-profile.json5")
    parser.add_argument("--product", default="prod", help="product name in build-profile.json5 (default: prod)")
    parser.add_argument("--expected-bundle", default=None, help="explicit expected bundleName for --hap")
    parser.add_argument("--har", type=Path, help="candidate HAR (.tar.gz)")
    parser.add_argument("--hap", type=Path, help="candidate HAP")
    args = parser.parse_args()
    if args.source is None and args.project is None and args.har is None and args.hap is None:
        parser.error("specify --source, --project, --har, and/or --hap")
    expected_bundle = args.expected_bundle or (PROD_BUNDLE if args.project is not None else None)
    reports = []
    checks = [
        (args.source, source_check),
        (args.project, lambda p: project_check(p, product=args.product, expected_bundle=expected_bundle or PROD_BUNDLE)),
        (args.har, lambda p: har_check(p, expected_bundle=expected_bundle)),
        (args.hap, lambda p: hap_check(p, expected_bundle=expected_bundle)),
    ]
    for path, check in checks:
        if path is not None:
            try:
                reports.append(check(path))
            except (OSError, ValueError, RuntimeError):
                reports.append(result("input", [{"path": ".", "rule": "unreadable_input"}]))
    blocked = any(r["status"] == "BLOCK" for r in reports)
    print(json.dumps({"status": "BLOCK" if blocked else "PASS_PREFLIGHT",
                      "release_approved": False, "reports": reports},
                     ensure_ascii=True, indent=2))
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
