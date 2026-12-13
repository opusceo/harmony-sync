"""D21 contract checks: the diagnostic summary, the adapter and the production marker allowlist.

Sources and the audit module are read as text or exercised on synthetic bytes; there is no device
access, no build and no artifact. A run against a patched source directory is a RED run.
"""
import importlib.util
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CORE = Path(os.environ.get("H013_CORE_SOURCE_DIR", REPO / "app/core/src/main/ets"))
ENTRY = Path(os.environ.get("H013_ENTRY_SOURCE_DIR", REPO / "app/entry_prod/src/main/ets"))

spec = importlib.util.spec_from_file_location(
    "audit_artifact_lab_markers", REPO / "experiments/H013-1B/audit_artifact_lab_markers.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def block_of(text, name):
    start = text.find("export interface " + name + " {")
    if start < 0:
        raise AssertionError("interface " + name + " not found")
    end = text.find("\n}", start)
    if end < 0:
        raise AssertionError("interface " + name + " is not closed")
    return text[start:end]


class CatalogSummaryContract(unittest.TestCase):
    def test_summary_carries_both_versions(self):
        block = block_of((CORE / "SyncDiagnostics.ets").read_text(), "CatalogSummary")
        self.assertIn("inboundSchemaVersion: string", block)
        self.assertIn("outboundSchemaVersion: string", block)
        self.assertNotIn("readonly schemaVersion", block)

    def test_catalog_handle_exposes_the_version_it_reads(self):
        adapter = (CORE / "TrustedSyncAdapter.ets").read_text()
        self.assertIn("schemaVersion(checkpoint?: () => void): Promise<string>;", adapter)
        self.assertIn("async schemaVersion(checkpoint?:()=>void):Promise<string>{", (CORE / "LiveCatalog.ets").read_text())

    def test_adapter_never_invents_a_version(self):
        adapter = (CORE / "TrustedSyncAdapter.ets").read_text()
        self.assertIn("await this.catalog.schemaVersion(checkpoint)", adapter)
        self.assertNotIn("schemaVersion: '1'", adapter)
        self.assertIn("outboundSchemaVersion: ''", adapter)

    def test_view_model_shows_both_versions(self):
        view = (ENTRY / "model/AppViewModel.ets").read_text()
        self.assertIn("snap.catalog.inboundSchemaVersion", view)
        self.assertIn("snap.catalog.outboundSchemaVersion", view)
        self.assertNotIn("snap.catalog.schemaVersion", view)


class MarkerAllowlist(unittest.TestCase):
    def test_every_production_marker_is_allowlisted(self):
        found = set()
        for path in sorted(CORE.rglob("*.ets")):
            for marker in audit.LAB_MARKER.findall(path.read_bytes()):
                found.add(marker)
        self.assertTrue(found, "no production marker was found at all")
        self.assertEqual(sorted(m.decode() for m in found - set(audit.EXPECTED_PRODUCTION)), [])

    def artifact(self, payload):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "candidate.hap"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("ets/modules.abc", payload)
        return path

    def test_an_unknown_marker_is_reported(self):
        report = audit.scan(self.artifact(b"H0131D_STEP ok"))
        hits = report["forbidden_hits"].get("marker outside the production allowlist", [])
        self.assertEqual([item["needle"] for item in hits], ["H0131D_STEP"])

    def test_an_allowlisted_marker_is_not_reported(self):
        payload = b" ".join(audit.EXPECTED_PRODUCTION)
        report = audit.scan(self.artifact(payload))
        self.assertEqual(report["forbidden_hits"], {})
        self.assertEqual(sorted(report["production_log_markers"]),
                         sorted(needle.decode() for needle in audit.EXPECTED_PRODUCTION))


class IssueCodeCoverage(unittest.TestCase):
    """Every stable issue code is summarised, mapped in the view model and present in both string catalogs.

    A code added to the union without the other three places would reach the user as an unknown value, which for a failure
    the user must act on (damaged identity, refused folder setup) is a defect.
    """

    def codes(self):
        text = (CORE / "SyncDiagnostics.ets").read_text()
        block = text[text.index("export type DiagnosticIssueCode"):]
        block = block[:block.index(";")]
        return re.findall(r"'([A-Z_]+)'", block)

    def test_the_union_is_read(self):
        codes = self.codes()
        self.assertGreaterEqual(len(codes), 18)
        for code in ("CONFIG_INVALID", "CLUSTER_REFUSED", "CONFIG_MISSING", "TLS_REJECTED"):
            self.assertIn(code, codes)

    def test_each_code_is_summarised_in_the_core(self):
        text = (CORE / "SyncDiagnostics.ets").read_text()
        body = text[text.index("export function safeSummaryForCode"):]
        for code in self.codes():
            if code != "NONE":
                self.assertIn("case '%s':" % code, body, code)

    def test_each_code_is_mapped_by_the_view_model(self):
        text = (ENTRY / "model/AppViewModel.ets").read_text()
        for code in self.codes():
            if code == "NONE":
                continue
            self.assertGreaterEqual(text.count("case '%s':" % code), 2, code)   # label key and summary key

    def test_each_code_has_strings_in_both_catalogs(self):
        import json
        for lang in ("base", "cs_CZ"):
            names = {x["name"] for x in json.loads((ENTRY.parent / "resources" / lang / "element" / "string.json").read_text())["string"]}
            for code in self.codes():
                self.assertIn("issue_" + code.lower(), names, (lang, code))
                if code != "NONE":
                    self.assertIn("summary_" + code.lower(), names, (lang, code))

    def test_catalogs_have_the_same_keys(self):
        import json
        base, cs = [{x["name"] for x in json.loads((ENTRY.parent / "resources" / lang / "element" / "string.json").read_text())["string"]}
                    for lang in ("base", "cs_CZ")]
        self.assertEqual(base ^ cs, set())

    def test_cluster_refusal_is_classified_and_tls_rejection_is_typed(self):
        # F3 (H013.2 P4): TLS_REJECTED comes only from the typed PeerTlsRejectedError, checked before any message text
        text = (CORE / "TrustedSyncAdapter.ets").read_text()
        self.assertIn("return 'CLUSTER_REFUSED';", text)
        classify = text[text.index("private classifyError("):text.index("private isUncertainCode(")]
        self.assertLess(classify.index("err instanceof PeerTlsRejectedError"), classify.index("String(err.message)"))
        for word in ("'certificate'", "'tls'", "'pin'"):
            self.assertNotIn(word, classify)


class UiKeyCoverage(unittest.TestCase):
    """Every stable key the view model can return has a literal $r case, and every pairing code has a text.

    Resource names must be literals, so the mapping is a switch: a key without a case is shown as an unknown value.
    """

    def test_every_view_model_key_has_a_resource_case(self):
        vm = (ENTRY / "model/AppViewModel.ets").read_text()
        text = (ENTRY / "pages/DiagnosticText.ets").read_text()
        keys = set(re.findall(r"return '((?:issue|summary|state|operation)_[a-z_]+)';", vm))
        self.assertGreater(len(keys), 30)
        for key in sorted(keys):
            self.assertIn("case '%s':" % key, text, key)

    def test_every_pair_code_has_a_text_and_a_case(self):
        import json
        core = (CORE / "ConfigProvider.ets").read_text()
        block = core[core.index("export type PairCode"):]
        block = block[:block.index(";")]
        codes = [c for c in re.findall(r"'([A-Z_]+)'", block)]
        self.assertGreaterEqual(len(codes), 15)
        text = (ENTRY / "pages/DiagnosticText.ets").read_text()
        fn = text[text.index("export function pairErrorResource"):]
        for lang in ("base", "cs_CZ"):
            names = {x["name"] for x in json.loads((ENTRY.parent / "resources" / lang / "element" / "string.json").read_text())["string"]}
            for code in codes:
                self.assertIn("pair_err_" + code.lower(), names, (lang, code))
        for code in codes:
            self.assertIn("case '%s':" % code, fn, code)
            self.assertIn("$r('app.string.pair_err_%s')" % code.lower(), fn, code)

    def test_the_screen_is_display_only(self):
        screen = (ENTRY / "pages/DevicesScreen.ets").read_text()
        for forbidden in ("@harmonysync/core", "fileIo", "IdentityStore", "PeerStore", "fetchPeerCertificatePem", "socket"):
            self.assertNotIn(forbidden, screen, forbidden)


class ConfigSourceContract(unittest.TestCase):
    """The adapter resolves its configuration per scan, and not at the cost of a second scan slipping in."""

    def setUp(self):
        self.text = (CORE / "TrustedSyncAdapter.ets").read_text()

    def test_busy_while_the_configuration_is_resolved(self):
        self.assertIn("this.resolvingConfig = true;", self.text)
        busy = self.text[self.text.index("private isBusy()"):]
        self.assertIn("this.resolvingConfig", busy[:busy.index("}")])
        # H013.2 P4: a running backup is the same single owner
        self.assertIn("this.backupRunning", busy[:busy.index("}")])

    def test_invalid_records_are_not_reported_as_missing(self):
        self.assertIn("'CONFIG_INVALID' : 'CONFIG_MISSING'", self.text)
        for code in ("IDENTITY_CORRUPT", "PEER_CORRUPT", "SELF_PAIRING"):
            self.assertIn("'%s'" % code, self.text)

    def test_shutdown_during_resolution_ends_the_scan(self):
        resolve = self.text[self.text.index("this.resolvingConfig = true;"):]
        self.assertLess(resolve.index("await this.configSource!()"), resolve.index("this.isClosingOrClosed()"))
        helper = self.text[self.text.index("private isClosingOrClosed()"):]
        self.assertIn("this.shutdownRequested", helper[:helper.index("}")])


if __name__ == "__main__":
    unittest.main()
