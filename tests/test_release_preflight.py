"""Synthetic source/HAP gate checks; no device access or real key material."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import warnings
import zipfile

spec = importlib.util.spec_from_file_location("release_preflight", Path(__file__).resolve().parents[1] / "tools/release_preflight.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.src = self.root / "source"
        for name in ("module.json5", "ets/pages/Index.ets", "ets/entryability/EntryAbility.ets"):
            self.write(name, "{}")
        # The manifest is a candidate for the real production source; the synthetic tests generate their own
        # manifest so the manifest check is exercised against their fixtures (never against the real 76-file manifest).
        self._manifest_path = self.root / "reviewed_sources.json"
        gate.REVIEWED_MANIFEST_PATH = self._manifest_path
    def write(self, name, content):
        p = self.src / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    def _manifest_for_project(self, proj):
        sources = {}
        for root in (proj / "core" / "src" / "main" / "ets", proj / "entry_prod" / "src" / "main" / "ets"):
            if root.is_dir():
                for p in sorted(root.rglob("*.ets")):
                    if p.is_file() and not p.is_symlink():
                        sources[p.relative_to(proj).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
        entry = proj / "core" / "Index.ets"
        if entry.is_file() and not entry.is_symlink():
            sources[entry.relative_to(proj).as_posix()] = hashlib.sha256(entry.read_bytes()).hexdigest()
        self._manifest_path.write_text(json.dumps({"sources": sources}))
        return sources
    def _manifest_for_har(self, entries):
        sources = {}
        for name, body in entries:
            data = body.encode("utf-8") if isinstance(body, str) else body
            norm = name[len("package/"):] if name.startswith("package/") else name
            if norm.startswith("src/main/ets/") and norm.endswith(".ets"):
                sources["core/" + norm] = hashlib.sha256(data).hexdigest()
            elif norm == "Index.ets":
                sources["core/Index.ets"] = hashlib.sha256(data).hexdigest()
        self._manifest_path.write_text(json.dumps({"sources": sources}))
        return sources
    def hap(self, extra=(), bundle="org.example.product", debug=False, manifest=True, abc=True):
        p = self.root / "candidate.hap"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(p, "w") as z:
                if manifest:
                    z.writestr("module.json", json.dumps({"app": {"bundleName": bundle, "debug": debug}, "module": {"name": "entry"}}))
                if abc:
                    z.writestr("ets/modules.abc", b"synthetic bytecode placeholder")
                for name, body in extra:
                    z.writestr(name, body)
        return p
    def rules(self, report):
        return {x["rule"] for x in report["issues"]}
    def test_clean_source(self):
        self.write("ets/pages/BepCodec.ets", "export class Stream {}")
        self.assertEqual(gate.source_check(self.src)["status"], "PASS_PREFLIGHT")
    def test_source_unknown_and_probe(self):
        self.write("ets/pages/Unreviewed.ets", "")
        self.write("ets/pages/IndexA1Probe.ets", "")
        self.assertTrue({"unreviewed_module", "lab_path"} <= self.rules(gate.source_check(self.src)))
    def test_source_key_and_disguised_key(self):
        self.write("resources/rawfile/client.key", "synthetic")
        self.write("resources/rawfile/image.txt", "-----BEGIN PRIVATE KEY-----\nSYNTHETIC")
        self.assertTrue({"identity_material", "private_key_marker"} <= self.rules(gate.source_check(self.src)))
    def test_source_sql_hooks_and_tls(self):
        self.write("ets/pages/LiveCatalog.ets", "async inspect(sql:string) {} async scalar(sql:string) {}")
        self.write("ets/pages/CatalogStore.ets", "async begin():Promise<relationalStore.Transaction> {}")
        self.write("ets/pages/SyncSession.ets", "ackHook; checkpoint?:(stage:string,intent:CatalogIntent)=>Promise<void>; skipRemoteValidation:true")
        self.assertTrue({"raw_sql_inspect", "raw_sql_scalar", "raw_transaction_begin", "fault_injection_hook", "session_checkpoint", "tls_validation_disabled"} <= self.rules(gate.source_check(self.src)))
    def test_unreviewed_raw_resources(self):
        self.write("resources/rawfile/generic.bin", "synthetic")
        self.assertIn("raw_resource_unreviewed", self.rules(gate.source_check(self.src)))
        self.assertIn("raw_resource_unreviewed", self.rules(gate.hap_check(self.hap([("resources/rawfile/generic.bin", "synthetic")]))))
    def test_source_missing_entry(self):
        (self.src / "ets/pages/Index.ets").unlink()
        self.assertIn("required_source_missing", self.rules(gate.source_check(self.src)))
    def test_source_symlink(self):
        (self.src / "link").symlink_to(self.root)
        self.assertIn("symlink", self.rules(gate.source_check(self.src)))
    def test_missing_source(self):
        self.assertIn("invalid_source_root", self.rules(gate.source_check(self.root / "missing")))
    def test_hap_clean_placeholder(self):
        self.assertEqual(gate.hap_check(self.hap())["status"], "PASS_PREFLIGHT")
    def test_hap_lab_bundle_debug(self):
        self.assertTrue({"invalid_or_lab_bundle", "debug_not_explicitly_false"} <= self.rules(gate.hap_check(self.hap(bundle="org.harmonysync.probe", debug=True))))
    def test_hap_keys_and_markers(self):
        p = self.hap([("resources/rawfile/client.pem", "synthetic"), ("resources/a.png", "-----BEGIN PRIVATE KEY-----"), ("resources/b.bin", "h008-test")])
        self.assertTrue({"identity_material", "private_key_marker", "lab_content_marker"} <= self.rules(gate.hap_check(p)))
    def test_hap_traversal_duplicate_nested(self):
        p = self.hap([("../outside", ""), ("resources/a", "a"), ("resources/a", "b"), ("x.zip", "synthetic")])
        self.assertTrue({"unsafe_path", "duplicate_entry", "nested_archive_unreviewed"} <= self.rules(gate.hap_check(p)))
    def test_hap_required_content(self):
        self.assertTrue({"manifest_missing_or_invalid", "bytecode_missing"} <= self.rules(gate.hap_check(self.hap(manifest=False, abc=False))))
    def test_hap_malformed(self):
        p = self.root / "bad.hap"
        p.write_bytes(b"not a zip")
        self.assertIn("unreadable_archive", self.rules(gate.hap_check(p)))
    def test_hap_invalid_manifest(self):
        p = self.hap([("module.json", b"[]")], manifest=False)
        self.assertIn("manifest_missing_or_invalid", self.rules(gate.hap_check(p)))
    def test_hap_debug_flag_missing(self):
        p = self.hap([("module.json", '{"app":{"bundleName":"org.example.product"},"module":{}}')], manifest=False)
        self.assertIn("debug_not_explicitly_false", self.rules(gate.hap_check(p)))
    def test_hap_symlink(self):
        p = self.root / "bad.hap"
        with zipfile.ZipFile(p, "w") as z:
            i = zipfile.ZipInfo("resources/link")
            i.create_system = 3
            i.external_attr = 0o120777 << 16
            z.writestr(i, "/outside")
        self.assertIn("symlink", self.rules(gate.hap_check(p)))

    def _make_project(self, prod_bundle="org.harmonysync.app", map_lab_to_prod=False, name="proj"):
        proj = self.root / name
        (proj / "AppScope").mkdir(parents=True)
        (proj / "AppScope/app.json5").write_text(json.dumps({"app": {"bundleName": "org.harmonysync.probe"}}))
        (proj / "oh-package.json5").write_text(json.dumps({"name": "proj", "dependencies": {}}))

        # core HAR
        core = proj / "core"
        (core / "src/main/ets").mkdir(parents=True)
        (core / "oh-package.json5").write_text(json.dumps({"name": "@harmonysync/core", "main": "Index.ets", "dependencies": {}}))
        (core / "src/main/module.json5").write_text(json.dumps({"module": {"name": "core", "type": "har"}}))
        (core / "Index.ets").write_text("export { sharedFn } from './src/main/ets/CoreBridge';\n")
        (core / "src/main/ets/CoreBridge.ets").write_text("export function sharedFn(): string { return 'ok'; }\n")

        # entry_prod HAP
        prod = proj / "entry_prod"
        (prod / "src/main/ets/entryability").mkdir(parents=True)
        (prod / "src/main/ets/pages").mkdir(parents=True)
        (prod / "oh-package.json5").write_text(json.dumps({"name": "entry_prod", "dependencies": {"@harmonysync/core": "file:../core"}}))
        (prod / "src/main/module.json5").write_text(json.dumps({"module": {"name": "entry_prod", "type": "entry"}}))
        (prod / "src/main/ets/entryability/EntryAbility.ets").write_text("import { sharedFn } from '@harmonysync/core';\n")
        (prod / "src/main/ets/pages/Index.ets").write_text("import { sharedFn } from '@harmonysync/core';\n")

        # entry_lab HAP
        lab = proj / "entry_lab"
        (lab / "src/main/ets/entryability").mkdir(parents=True)
        (lab / "src/main/ets/pages").mkdir(parents=True)
        (lab / "src/main/resources/rawfile").mkdir(parents=True)
        (lab / "oh-package.json5").write_text(json.dumps({"name": "entry_lab", "dependencies": {"@harmonysync/core": "file:../core"}}))
        (lab / "src/main/module.json5").write_text(json.dumps({"module": {"name": "entry_lab", "type": "entry"}}))
        (lab / "src/main/ets/entryability/EntryAbility.ets").write_text("export default class EntryAbility {}\n")
        (lab / "src/main/ets/pages/Index.ets").write_text("import { F2_B1_0_LAB_MARKER } from './LabMarker';\n")
        (lab / "src/main/ets/pages/LabMarker.ets").write_text("export const F2_B1_0_LAB_MARKER = 'F2_B1_0_LAB_MARKER_PRESENT';\n")
        (lab / "src/main/resources/rawfile/lab-marker.txt").write_text("F2_B1_0_LAB_MARKER_RAWFILE\n")

        lab_products = ["default", "prod"] if map_lab_to_prod else ["default"]
        bp = {
            "app": {
                "products": [
                    {"name": "default", "bundleName": "org.harmonysync.probe"},
                    {"name": "prod", "bundleName": prod_bundle},
                ]
            },
            "modules": [
                {"name": "core", "srcPath": "./core"},
                {"name": "entry_lab", "srcPath": "./entry_lab", "targets": [{"name": "default", "applyToProducts": lab_products}]},
                {"name": "entry_prod", "srcPath": "./entry_prod", "targets": [{"name": "default", "applyToProducts": ["prod"]}]},
            ],
        }
        (proj / "build-profile.json5").write_text(json.dumps(bp))
        self._manifest_for_project(proj)
        return proj

    def _make_har(self, entries, corrupt=False):
        p = self.root / "candidate.har"
        if corrupt:
            p.write_bytes(b"not a tar.gz har")
            return p
        self._manifest_for_har(entries)
        with tarfile.open(p, "w:gz") as t:
            for name, body in entries:
                if isinstance(body, str):
                    data = body.encode("utf-8")
                else:
                    data = body
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        return p

    def test_explicit_outbound_module_allowed_in_source_and_har(self):
        proj = self._make_project()
        nested = proj / "core/src/main/ets/outbound/ManifestBuilder.ets"
        nested.parent.mkdir()
        nested.write_text("export class ManifestBuilder {}")
        self._manifest_for_project(proj)
        self.assertEqual(gate.project_check(proj, product="prod")["status"], "PASS_PREFLIGHT")
        archive = self._make_har([("package/src/main/ets/outbound/ManifestBuilder.ets", nested.read_text())])
        self.assertNotIn("unreviewed_module", self.rules(gate.har_check(archive)))

    def test_explicit_outbound_reading_modules_allowed_in_source_and_har(self):
        proj = self._make_project()
        names = ("SourceScanner", "ContentReader", "BlockHasher", "GenerationGuard", "OutboundGeneration",
                 "SandboxAuthorization", "VerifiedStaging", "OutboundDDL", "SendCatalog",
                 "FrameRules", "Lz4", "Wire", "PeerLink")
        for name in names:
            nested = proj / "core/src/main/ets/outbound" / (name + ".ets")
            nested.parent.mkdir(exist_ok=True)
            nested.write_text("export class " + name + " {}")
        self._manifest_for_project(proj)
        self.assertEqual(gate.project_check(proj, product="prod")["status"], "PASS_PREFLIGHT")
        for name in names:
            archive = self._make_har([("package/src/main/ets/outbound/" + name + ".ets", "export class " + name + " {}")])
            self.assertNotIn("unreviewed_module", self.rules(gate.har_check(archive)))

    def test_outbound_reading_allowlist_is_exact(self):
        self.assertEqual(gate.HAR_NESTED, frozenset({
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
            "outbound/ProcessBoot.ets",  # H013.2 P1, approved with P1.1
            "outbound/VersionAnchor.ets",  # H013.2 P2, approved with P2
            "outbound/BackupStatus.ets",  # H013.2 P3, approved with P3
            "outbound/BackupCoordinator.ets",  # H013.2 P4, approved at the P4 acceptance
            "outbound/BackupRecordFile.ets",  # H013.2 P4, approved at the P4 acceptance
            "outbound/FolderGrant.ets",  # H013.2 P5, approved (laboratory scope) at the P5 acceptance; P5.1 changes under review
            "outbound/FolderGeneration.ets",  # H013.2 P5, approved (laboratory scope); P5.1 changes under review
            "outbound/NativeFolderGrant.ets",  # H013.2 P5, approved (laboratory scope); P5.1 CONDITIONAL PASS; P6 under review
            "outbound/ProductionBackup.ets",  # H013.2 P6, production ports behind the switch; under review
            "outbound/NativeBackupPorts.ets",  # H013.2 P6, their native construction; under review
        }))

    def test_outbound_reading_allowlist_does_not_widen(self):
        proj = self._make_project()
        for relative in ("outbound/SourceScannerExtra.ets", "outbound/nested/BlockHasher.ets",
                         "outbound/ContentReader.ets.ets", "outbound/SandboxAuthorizationExtra.ets",
                         "outbound/SendCatalogExtra.ets", "outbound/OutboundDDLExtra.ets"):
            nested = proj / "core/src/main/ets" / relative
            nested.parent.mkdir(parents=True, exist_ok=True)
            nested.write_text("export class Widened {}")
        self.assertIn("unreviewed_module", self.rules(gate.project_check(proj, product="prod")))
        for relative in ("outbound/SourceScannerExtra.ets", "outbound/nested/BlockHasher.ets"):
            archive = self._make_har([("package/src/main/ets/" + relative, "export class Widened {}")])
            self.assertIn("unreviewed_module", self.rules(gate.har_check(archive)))

    def test_nested_allowlist_does_not_allow_other_modules(self):
        proj = self._make_project()
        for name in ("Other.ets", "ManifestBuilderProbe.ets"):
            nested = proj / "core/src/main/ets/outbound" / name
            nested.parent.mkdir(exist_ok=True)
            nested.write_text("export class Other {}")
        self.assertIn("unreviewed_module", self.rules(gate.project_check(proj, product="prod")))
        archive = self._make_har([("package/src/main/ets/outbound/Other.ets", "")])
        self.assertIn("unreviewed_module", self.rules(gate.har_check(archive)))

    def test_project_clean_prod_passes_and_lab_blocks(self):
        proj = self._make_project()
        rep_prod = gate.project_check(proj, product="prod")
        self.assertEqual(rep_prod["status"], "PASS_PREFLIGHT")
        self.assertEqual(gate.project_check(proj, product="default")["status"], "BLOCK")

    def test_negative_1_direct_lab_import(self):
        proj = self._make_project()
        (proj / "entry_prod/src/main/ets/pages/Index.ets").write_text("import { x } from './LabMarker';\n")
        self.assertIn("lab_import", self.rules(gate.project_check(proj, product="prod")))

    def test_negative_2_transitive_lab_dependency(self):
        proj = self._make_project()
        helper = proj / "helper_lab"
        (helper / "src/main/ets").mkdir(parents=True)
        (helper / "oh-package.json5").write_text(json.dumps({"name": "@harmonysync/helper_lab", "dependencies": {}}))
        (helper / "src/main/module.json5").write_text(json.dumps({"module": {"name": "helper_lab", "type": "har"}}))
        (helper / "Index.ets").write_text("export const H = 1;\n")
        (proj / "core/oh-package.json5").write_text(json.dumps({"name": "@harmonysync/core", "dependencies": {"@harmonysync/helper_lab": "file:../helper_lab"}}))
        self.assertIn("lab_dependency", self.rules(gate.project_check(proj, product="prod")))

    def test_negative_3_lab_marker_inside_har(self):
        proj = self._make_project()
        (proj / "core/Index.ets").write_text("export const X = 'F2_B1_0_LAB_MARKER_PRESENT';\n")
        self.assertIn("lab_content_marker", self.rules(gate.project_check(proj, product="prod")))
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export const X = 'F2_B1_0_LAB_MARKER_PRESENT';"),
        ])
        self.assertIn("lab_content_marker", self.rules(gate.har_check(har)))

    def test_negative_4_disallowed_rawfile_inside_har(self):
        proj = self._make_project()
        (proj / "core/src/main/resources/rawfile").mkdir(parents=True)
        (proj / "core/src/main/resources/rawfile/secret.bin").write_text("lab")
        self.assertIn("raw_resource_unreviewed", self.rules(gate.project_check(proj, product="prod")))
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/src/main/resources/rawfile/secret.bin", "lab"),
        ])
        self.assertIn("raw_resource_unreviewed", self.rules(gate.har_check(har)))

    def test_negative_5_wrong_product_mapping(self):
        proj = self._make_project(map_lab_to_prod=True)
        self.assertIn("lab_module_mapped_to_product", self.rules(gate.project_check(proj, product="prod")))
        self.assertIn("product_not_found", self.rules(gate.project_check(proj, product="nonexistent")))

    def test_negative_6_wrong_bundle_name(self):
        proj = self._make_project(prod_bundle="com.example.wrong")
        self.assertIn("invalid_or_lab_bundle", self.rules(gate.project_check(proj, product="prod")))
        hap = self.hap(bundle="com.example.wrong", debug=False)
        self.assertIn("invalid_or_lab_bundle", self.rules(gate.hap_check(hap, expected_bundle="org.harmonysync.app")))

    def test_negative_7_missing_or_unresolved_dependency(self):
        proj = self._make_project()
        (proj / "entry_prod/oh-package.json5").write_text(json.dumps({
            "name": "entry_prod",
            "dependencies": {"@harmonysync/missing": "file:../missing_har", "remote-pkg": "^1.0.0"},
        }))
        rules = self.rules(gate.project_check(proj, product="prod"))
        self.assertTrue({"missing_dependency_module", "unresolved_or_external_dependency"} <= rules)

    def test_negative_8_unsafe_path_and_corrupt_archive(self):
        proj = self._make_project()
        (proj / "entry_prod/oh-package.json5").write_text(json.dumps({
            "name": "entry_prod",
            "dependencies": {"@evil/escape": "file:../../outside"},
        }))
        self.assertIn("unsafe_path", self.rules(gate.project_check(proj, product="prod")))

        har_path = self.root / "traversal.har"
        with tarfile.open(har_path, "w:gz") as t:
            info = tarfile.TarInfo(name="../outside.txt")
            info.size = 3
            t.addfile(info, io.BytesIO(b"bad"))
            sym = tarfile.TarInfo(name="package/link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            t.addfile(sym)
        self.assertTrue({"unsafe_path", "symlink"} <= self.rules(gate.har_check(har_path)))
        self.assertIn("unreadable_archive", self.rules(gate.har_check(self._make_har([], corrupt=True))))

    def test_har_clean_archive_passes(self):
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export { sharedFn } from './src/main/ets/CoreBridge';"),
            ("package/src/main/ets/CoreBridge.ets", "export function sharedFn(): string { return 'ok'; }"),
        ])
        self.assertEqual(gate.har_check(har, expected_bundle="org.harmonysync.app")["status"], "PASS_PREFLIGHT")

    def test_gap_1_missing_or_unsafe_har_entry(self):
        proj = self._make_project()
        (proj / "core/Index.ets").unlink()
        self.assertIn("missing_har_entry", self.rules(gate.project_check(proj, product="prod")))

        (proj / "core/oh-package.json5").write_text(json.dumps({"name": "@harmonysync/core", "main": "../escape.ets", "dependencies": {}}))
        rules = self.rules(gate.project_check(proj, product="prod"))
        self.assertTrue({"unsafe_path", "missing_har_entry"} <= rules)

        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core","main":"./MissingEntry.ets"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
        ])
        self.assertIn("missing_har_entry", self.rules(gate.har_check(har)))

    def test_gap_2_unreviewed_module_inside_har(self):
        proj = self._make_project()
        (proj / "core/src/main/ets/SneakyHelper.ets").write_text("export const s = 1;\n")
        self.assertIn("unreviewed_module", self.rules(gate.project_check(proj, product="prod")))

        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export const ok = 1;"),
            ("package/src/main/ets/SneakyHelper.ets", "export const s = 1;"),
        ])
        self.assertIn("unreviewed_module", self.rules(gate.har_check(har)))

    def test_beta_rejects_unreviewed_native_imports(self):
        proj = self._make_project()
        (proj / "entry_prod/src/main/ets/pages/Index.ets").write_text("import other from 'libother.so';\n")
        self.assertIn("undeclared_package_import", self.rules(gate.project_check(proj, product="prod")))

    def test_gap_3_unresolved_source_import(self):
        proj = self._make_project()
        (proj / "entry_prod/src/main/ets/pages/Index.ets").write_text(
            "import { x } from './DoesNotExist';\nimport { y } from '@harmonysync/undeclared';\n"
        )
        rules = self.rules(gate.project_check(proj, product="prod"))
        self.assertTrue({"unresolved_local_import", "undeclared_package_import"} <= rules)

        proj2 = self._make_project(name="proj2")
        (proj2 / "core/Index.ets").write_text("export { x } from './src/main/ets/MissingFile';\n")
        self.assertIn("unresolved_local_import", self.rules(gate.project_check(proj2, product="prod")))

    def test_gap_4_invalid_har_manifest_contents(self):
        har_bad_pkg = self._make_har([
            ("package/oh-package.json5", "{not valid json"),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export const ok = 1;"),
        ])
        self.assertIn("invalid_oh_package", self.rules(gate.har_check(har_bad_pkg)))

        har_bad_mod = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"com.evil.other"},"module":{"name":"core","type":"entry"}}'),
            ("package/Index.ets", "export const ok = 1;"),
        ])
        rules = self.rules(gate.har_check(har_bad_mod, expected_bundle="org.harmonysync.app"))
        self.assertTrue({"invalid_module_manifest", "invalid_or_lab_bundle"} <= rules)

    # F2-B4: production artifacts must not log through the console and must not
    # install the laboratory logging sink of the core.
    def test_source_console_logging_and_lab_sink(self):
        self.write("ets/pages/LiveCatalog.ets", "export class LiveCatalog { m(): void { console.info('H0115_FILE name size sha256'); } }")
        self.write("ets/pages/Index.ets", "import { CoreLog } from '@harmonysync/core';\nCoreLog.install((level, line) => {});\n")
        rules = self.rules(gate.source_check(self.src))
        self.assertTrue({"raw_console_logging", "lab_log_sink_installed"} <= rules)

    def test_har_console_logging_and_lab_sink(self):
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export const ok = 1; console.warn('detail'); CoreLog.install(sink);"),
        ])
        rules = self.rules(gate.har_check(har, expected_bundle="org.harmonysync.app"))
        self.assertTrue({"raw_console_logging", "lab_log_sink_installed"} <= rules)

    # H013.2 E-D: a production artifact never switches the laboratory Responder on.
    def test_source_responder_lab_run(self):
        self.write("ets/pages/Index.ets", "const c = { labRun: true, address: 'x' };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_har_responder_lab_run(self):
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export const cfg = { labRun : true };"),
        ])
        self.assertIn("responder_lab_run_enabled", self.rules(gate.har_check(har, expected_bundle="org.harmonysync.app")))

    def test_responder_flag_text_of_the_core_is_not_an_enabling(self):
        text = (Path(__file__).resolve().parents[1] / "app/core/src/main/ets/outbound/Responder.ets").read_text()
        self.assertNotRegex(text, gate.SOURCE_RULES["responder_lab_run_enabled"])

    def test_core_log_module_is_reviewed(self):
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export { CoreLog } from './src/main/ets/CoreLog';"),
            ("package/src/main/ets/CoreLog.ets", "export class CoreLog { static info(line: string): void {} }\n"),
        ])
        rep = gate.har_check(har, expected_bundle="org.harmonysync.app")
        self.assertEqual(rep["status"], "PASS_PREFLIGHT", rep["issues"])

    def test_core_log_module_not_reviewed_is_blocked(self):
        har = self._make_har([
            ("package/oh-package.json5", '{"name":"@harmonysync/core"}'),
            ("package/src/main/module.json", '{"app":{"bundleName":"org.harmonysync.app"},"module":{"name":"core","type":"har"}}'),
            ("package/Index.ets", "export const ok = 1;"),
            ("package/src/main/ets/LogSink.ets", "export class LogSink {}\n"),
        ])
        self.assertIn("unreviewed_module", self.rules(gate.har_check(har, expected_bundle="org.harmonysync.app")))

    # ---- D2-E: session_checkpoint distinguishes the laboratory (stage, intent) seam from the production authorization callback ----
    def test_session_checkpoint_production_authorization_not_flagged(self):
        self.write("ets/pages/SendCatalog.ets", "async stage(g:string, checkpoint?:()=>void):Promise<void> {}\n")
        self.assertNotIn("session_checkpoint", self.rules(gate.source_check(self.src)))

    def test_session_checkpoint_lab_seam_flagged(self):
        self.write("ets/pages/SyncSession.ets", "checkpoint?:(stage:string,intent:CatalogIntent)=>Promise<void>\n")
        self.assertIn("session_checkpoint", self.rules(gate.source_check(self.src)))

    def test_session_checkpoint_lab_seam_in_non_allowed_module_flagged(self):
        self.write("ets/pages/UnknownSeam.ets", "checkpoint?:(stage:string,intent:CatalogIntent)=>Promise<void>\n")
        rules = self.rules(gate.source_check(self.src))
        self.assertTrue({"session_checkpoint", "unreviewed_module"} <= rules)

    def test_fault_injection_still_blocked(self):
        self.write("ets/pages/LiveCatalog.ets", "ackHook: ()=>{}\n")
        self.assertIn("fault_injection_hook", self.rules(gate.source_check(self.src)))

    def test_disallowed_test_source_still_blocked(self):
        self.write("ets/pages/IndexA1Probe.ets", "")
        self.assertTrue({"unreviewed_module", "lab_path"} <= self.rules(gate.source_check(self.src)))

    # ---- D2-E: D1-19, the production entry must use the factories, never the unguarded constructors ----
    def test_unguarded_identity_store_construction_blocked(self):
        proj = self._make_project()
        (proj / "entry_prod/src/main/ets/pages/Index.ets").write_text(
            "import { IdentityStore } from '@harmonysync/core';\nconst s = new IdentityStore(f, d, c, g);\n")
        self.assertIn("unguarded_service_construction", self.rules(gate.project_check(proj, product="prod")))

    def test_unguarded_production_ports_construction_blocked(self):
        proj = self._make_project()
        (proj / "entry_prod/src/main/ets/pages/Index.ets").write_text(
            "import { ProductionBackupPorts } from '@harmonysync/core';\nconst p = new ProductionBackupPorts({ enabled: true });\n")
        self.assertIn("unguarded_service_construction", self.rules(gate.project_check(proj, product="prod")))

    def test_unguarded_responder_construction_blocked(self):
        proj = self._make_project()
        (proj / "entry_prod/src/main/ets/pages/Index.ets").write_text(
            "import { Responder } from '@harmonysync/core';\nconst r = new Responder({ labRun: true }, i, t);\n")
        rules = self.rules(gate.project_check(proj, product="prod"))
        self.assertTrue({"unguarded_service_construction", "responder_lab_run_enabled"} <= rules)

    # ---- D2-E FINAL: labRun may not be activated indirectly (fail-closed: only the reviewed value in the reviewed construction) ----
    def _prod_backup_core(self, labrun_line):
        proj = self._make_project()
        (proj / "core/src/main/ets/outbound").mkdir(parents=True, exist_ok=True)
        (proj / "core/src/main/ets/outbound/ProductionBackup.ets").write_text(
            "export class ProductionBackupPorts { open(): void { const c = { " + labrun_line + " }; } }\n")
        return proj

    def test_responder_lab_run_reviewed_pattern_not_flagged(self):
        proj = self._prod_backup_core("labRun: this.deps.enabled, address: 'x'")
        self.assertNotIn("responder_lab_run_enabled", self.rules(gate.project_check(proj, product="prod")))

    def test_responder_lab_run_reviewed_pattern_elsewhere_flagged(self):
        # the exception for this.deps.enabled is scoped to ProductionBackup.ets, never global
        self.write("ets/pages/Index.ets", "const c = { labRun: this.deps.enabled };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_variable_flagged(self):
        self.write("ets/pages/Index.ets", "const flag = true;\nconst c = { labRun: flag };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_config_object_flagged(self):
        self.write("ets/pages/Index.ets", "const c = { labRun: cfg.enabled };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_type_not_flagged(self):
        # a type declaration (labRun: boolean) is not a value and is not flagged
        self.write("ets/pages/Index.ets", "interface ResponderConfig { labRun: boolean; }\n")
        self.assertNotIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_false_value_flagged(self):
        # a value other than the reviewed one is blocked (fail-closed), even the literal false
        self.write("ets/pages/Index.ets", "const c = { labRun: false };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_false_or_true_flagged(self):
        self.write("ets/pages/Index.ets", "const c = { labRun: false || true };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_deps_or_true_flagged(self):
        self.write("ets/pages/Index.ets", "const c = { labRun: this.deps.enabled || true };\n")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.source_check(self.src)))

    def test_responder_lab_run_deps_or_true_in_reviewed_file_flagged(self):
        proj = self._prod_backup_core("labRun: this.deps.enabled || true, address: 'x'")
        self.assertIn("responder_lab_run_enabled", self.rules(gate.project_check(proj, product="prod")))

    # ---- D2-E: the reviewed modules are listed and an unknown one still blocks ----
    def test_new_reviewed_modules_are_listed(self):
        for m in ("AbilityLifecycle", "OperationEnvelope", "ProcessOwner"):
            self.assertIn(m, gate.CORE)
        self.assertIn("ets/model/WindowServices.ets", gate.PLATFORM)
        self.assertNotIn("SomethingNew", gate.CORE)

    def test_unknown_module_still_blocks_in_real_shape(self):
        proj = self._make_project()
        (proj / "core/src/main/ets/NewThing.ets").write_text("export class NewThing {}\n")
        self.assertIn("unreviewed_module", self.rules(gate.project_check(proj, product="prod")))

    # ---- D2-E FINAL: D1-19 construction-site contracts (the factories must pass the guard/envelope/ownership) ----
    def _construction_core(self, native_identity=None, native_backup=None, adapter=None):
        proj = self._make_project()
        if native_identity is not None:
            (proj / "core/src/main/ets/NativeIdentity.ets").write_text(native_identity + "\n")
        if native_backup is not None:
            (proj / "core/src/main/ets/outbound").mkdir(parents=True, exist_ok=True)
            (proj / "core/src/main/ets/outbound/NativeBackupPorts.ets").write_text(native_backup + "\n")
        if adapter is not None:
            (proj / "core/src/main/ets/TrustedSyncAdapter.ets").write_text(adapter + "\n")
        return proj

    IDENTITY = ("export const a = new IdentityStore(file, nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity, guard);\n"
                "export const p = new PeerStore(file, nativeCertDigest, guard);")
    BACKUP = ("export const b = new FolderGrantKeeper(platform, rec, nativeId, async () => lease, envelope, ctx.filesDir);\n"
              "export const cfg = { enabled: PRODUCTION_BACKUP_ENABLED };")
    ADAPTER = "export const c = new TrustedSyncAdapter(new NativeAdapterPlatform(ctx), d, cfg, src, backup, ownership, history);"

    def test_construction_contracts_hold(self):
        proj = self._construction_core(native_identity=self.IDENTITY, native_backup=self.BACKUP, adapter=self.ADAPTER)
        self.assertNotIn("construction_contract_broken", self.rules(gate.project_check(proj, product="prod")))

    def test_construction_contract_guard_dropped_blocks(self):
        # createNativeIdentityStore without the guard is a blocked bypass
        proj = self._construction_core(
            native_identity="export const a = new IdentityStore(file, nativeCertDigest, nativeCheckIdentity, nativeGenerateIdentity);\n"
                            "export const p = new PeerStore(file, nativeCertDigest, guard);",
        )
        self.assertIn("construction_contract_broken", self.rules(gate.project_check(proj, product="prod")))

    def test_construction_contract_envelope_dropped_blocks(self):
        # nativeFolderKeeper without the envelope is a blocked bypass
        proj = self._construction_core(
            native_backup="export const b = new FolderGrantKeeper(platform, rec, nativeId, async () => lease, ctx.filesDir);\n"
                          "export const cfg = { enabled: PRODUCTION_BACKUP_ENABLED };",
        )
        self.assertIn("construction_contract_broken", self.rules(gate.project_check(proj, product="prod")))

    def test_construction_contract_enabled_true_blocks(self):
        # productionBackupPorts must bind enabled to the off switch, never a literal true
        proj = self._construction_core(
            native_backup="export const b = new FolderGrantKeeper(platform, rec, nativeId, async () => lease, envelope, ctx.filesDir);\n"
                          "export const cfg = { enabled: true };",
        )
        self.assertIn("construction_contract_broken", self.rules(gate.project_check(proj, product="prod")))

    def test_construction_contract_ownership_dropped_blocks(self):
        # forAbility without the ownership is a blocked bypass
        proj = self._construction_core(
            adapter="export const c = new TrustedSyncAdapter(new NativeAdapterPlatform(ctx), d, cfg, src, backup, history);",
        )
        self.assertIn("construction_contract_broken", self.rules(gate.project_check(proj, product="prod")))

    # ---- D2-E FINAL: the reviewed source manifest catches any unreviewed change ----
    def test_manifest_content_change_blocks(self):
        proj = self._make_project()
        (proj / "core/src/main/ets/CoreBridge.ets").write_text("export function sharedFn(): string { return 'changed'; }\n")
        self.assertIn("source_manifest_changed", self.rules(gate.project_check(proj, product="prod")))

    def test_manifest_addition_blocks(self):
        proj = self._make_project()
        (proj / "core/src/main/ets/NewThing.ets").write_text("export class NewThing {}\n")
        rules = self.rules(gate.project_check(proj, product="prod"))
        self.assertTrue({"source_manifest_added", "unreviewed_module"} <= rules)

    def test_manifest_removal_blocks(self):
        proj = self._make_project()
        (proj / "core/src/main/ets/CoreBridge.ets").unlink()
        self.assertIn("source_manifest_removed", self.rules(gate.project_check(proj, product="prod")))

    def test_manifest_move_blocks(self):
        proj = self._make_project()
        (proj / "core/src/main/ets/Moved.ets").write_text("export function sharedFn(): string { return 'ok'; }\n")
        (proj / "core/src/main/ets/CoreBridge.ets").unlink()
        rules = self.rules(gate.project_check(proj, product="prod"))
        self.assertTrue({"source_manifest_added", "source_manifest_removed"} <= rules)

    def test_manifest_har_mismatch_blocks(self):
        archive = self._make_har([("package/src/main/ets/CoreBridge.ets", "export function f(): string { return 'tampered'; }")])
        # the reviewed manifest now expects different content, so the packaged HAR no longer matches it
        self._manifest_for_har([("package/src/main/ets/CoreBridge.ets", "export function f(): string { return 'ok'; }")])
        self.assertIn("har_manifest_mismatch", self.rules(gate.har_check(archive)))

    def test_manifest_native_addition_blocks(self):
        proj = self._make_project()
        (proj / "core/src/main/cpp").mkdir(parents=True, exist_ok=True)
        (proj / "core/src/main/cpp/NewNative.cpp").write_text("// unreviewed native source\n")
        self.assertIn("source_manifest_added", self.rules(gate.project_check(proj, product="prod")))

    def test_manifest_har_native_lib_missing_blocks(self):
        # manifest pins a native source, so the HAR must carry both ABI libraries
        entries = [("package/src/main/ets/CoreBridge.ets", "export function f(): string { return 'ok'; }"),
                   ("package/src/main/cpp/hs_catalog.cpp", "// native\n")]
        har = self._make_har(entries)
        sources = json.loads(self._manifest_path.read_text())["sources"]
        sources["core/src/main/cpp/hs_catalog.cpp"] = hashlib.sha256(b"// native\n").hexdigest()
        self._manifest_path.write_text(json.dumps({"sources": sources}))
        self.assertIn("har_native_lib_missing", self.rules(gate.har_check(har)))

    def _mentor_change(self, content):
        """Change the one reviewed core file in the synthetic project; the manifest blocks it by hash."""
        proj = self._make_project()
        (proj / "core/src/main/ets/CoreBridge.ets").write_text(content + "\n")
        return self.rules(gate.project_check(proj, product="prod"))

    def test_mentor_checkpoint_or_injected_hook_blocked_by_manifest(self):
        rules = self._mentor_change("const x = { checkpoint: checkpoint || injectedHook };")
        self.assertIn("source_manifest_changed", rules)

    def test_mentor_new_checkpoint_blocked_by_manifest(self):
        rules = self._mentor_change("export function f(checkpoint?: () => void): void {}")
        self.assertIn("source_manifest_changed", rules)

    def test_mentor_second_labrun_blocked_by_manifest(self):
        rules = self._mentor_change("export const a = { labRun: this.deps.enabled }; export const b = { labRun: this.deps.enabled };")
        self.assertIn("source_manifest_changed", rules)

    def test_mentor_enabled_or_true_blocked_by_manifest(self):
        rules = self._mentor_change("export const cfg = { enabled: PRODUCTION_BACKUP_ENABLED || true };")
        self.assertIn("source_manifest_changed", rules)

    def test_real_production_source_passes(self):
        app = Path(__file__).resolve().parents[1] / "app"
        gate.REVIEWED_MANIFEST_PATH = Path(__file__).resolve().parents[1] / "tools" / "reviewed_sources.json"
        rep = gate.project_check(app, product="prod")
        self.assertEqual(rep["status"], "PASS_PREFLIGHT", rep["issues"])

    def test_closed_beta_switch_is_enabled(self):
        text = (Path(__file__).resolve().parents[1] / "app/core/src/main/ets/outbound/ProductionBackup.ets").read_text()
        self.assertIn("export const PRODUCTION_BACKUP_ENABLED: boolean = true;", text)

class EnrollExceptionTests(unittest.TestCase):
    """The single exception for skipRemoteValidation:true (H017 first contact) and the fact that nothing else gets it."""
    ENROLL = "async function f(){ await tls.connect({skipRemoteValidation: true, timeout: 5000}); }"

    def issues(self, name, text):
        found = []
        gate.scan_ets_text(name, text, found)
        return {x["rule"] for x in found}

    def test_the_enroll_module_is_exempt(self):
        for name in ("core/src/main/ets/NativeEnroll.ets", "src/main/ets/NativeEnroll.ets", "package/src/main/ets/NativeEnroll.ets"):
            self.assertNotIn("tls_validation_disabled", self.issues(name, self.ENROLL), name)

    def test_the_real_module_passes(self):
        path = Path(__file__).resolve().parents[1] / "app/core/src/main/ets/NativeEnroll.ets"
        self.assertNotIn("tls_validation_disabled", self.issues("core/src/main/ets/NativeEnroll.ets", path.read_text()))
        self.assertNotRegex(path.read_text(), r"\.send\s*\(")

    def test_any_other_file_still_blocks(self):
        for name in ("core/src/main/ets/SyncSession.ets", "core/src/main/ets/OtherEnroll.ets", "ets/pages/NativeEnroll.ets",
                     "core/src/main/ets/NativeEnroll.ets.bak", "core/src/main/ets/xNativeEnroll.ets", "NativeEnroll.ets"):
            self.assertIn("tls_validation_disabled", self.issues(name, self.ENROLL), name)

    def test_the_exempt_file_blocks_when_it_sends(self):
        for body in (self.ENROLL + " tls.send(data);", self.ENROLL + " sock .send (x);"):
            self.assertIn("tls_validation_disabled", self.issues("core/src/main/ets/NativeEnroll.ets", body))

    def test_the_exempt_file_blocks_on_a_second_occurrence(self):
        self.assertIn("tls_validation_disabled", self.issues("core/src/main/ets/NativeEnroll.ets", self.ENROLL + self.ENROLL))

    def test_the_new_modules_are_listed_and_unreviewed_ones_still_block(self):
        for m in ("CertDer", "CertTime", "ConfigProvider", "DeviceId", "IdentityStore", "NativeEnroll", "NativeIdentity", "PeerStore", "SerialQueue", "X509Builder"):
            self.assertIn(m, gate.CORE)
        self.assertNotIn("SomethingNew", gate.CORE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
