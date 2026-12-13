"""Contract of the refusal of unsupported encrypted Index entries (AC-ENC, H013.1b A02).

An Index/IndexUpdate entry that carries FileInfo.encrypted (field 19) or
FileInfo.encryption_trailer_size (field 1003) must be identified, counted and never transferable. The
decision is one production predicate (IndexCodec.transferable); the places that can start a transfer
need a TLS socket or @kit.CoreFileKit and cannot run on the host, so this is a source contract: it
asserts that every such place asks that predicate before it plans or opens a source.
"""
import os
import unittest
from pathlib import Path

# H013_CORE_SOURCE_DIR lets a mutation check run this contract against a temporary copy of the
# production sources; without it the contract reads the working tree.
CORE = Path(os.environ.get("H013_CORE_SOURCE_DIR",
                          Path(__file__).resolve().parents[1] / "app/core/src/main/ets"))


class AcEncContract(unittest.TestCase):
    def setUp(self):
        self.codec = (CORE / "IndexCodec.ets").read_text()
        self.session = (CORE / "SyncSession.ets").read_text()
        self.batch = (CORE / "BatchPlan.ets").read_text()
        self.assembly = (CORE / "IndexAssembly.ets").read_text()

    def test_fileinfo_carries_the_encryption_fields(self):
        self.assertIn("encrypted:Uint8Array;", self.codec)
        self.assertIn("encryptionTrailerSize:number;", self.codec)

    def test_reader_reads_both_tags_instead_of_skipping_them(self):
        # A repeated field must never clear a marker: the entry on the wire does carry one, so the decoder
        # keeps the strongest occurrence instead of the last one.
        self.assertIn("case 154:{const b=r.bytes();if(b.length>f.encrypted.length){f.encrypted=b;}break;}",
                      self.codec)
        self.assertIn("case 8024:{const n=r.uint();if(n>f.encryptionTrailerSize){f.encryptionTrailerSize=n;}break;}",
                      self.codec)

    def test_encoder_writes_both_fields_back(self):
        self.assertIn("w.bytes(19,f.encrypted);", self.codec)
        self.assertIn("w.number(1003,f.encryptionTrailerSize);", self.codec)

    def test_one_transferable_predicate(self):
        self.assertIn("export function transferable(f:FileInfo):boolean", self.codec)
        # F9: the predicate is total and fail-closed. An entry whose markers cannot be read is not
        # transferable and never throws into the caller (a TypeError would be classified as unknown state).
        self.assertIn("const encrypted:Uint8Array|undefined=f.encrypted;", self.codec)
        self.assertIn("const trailer:number|undefined=f.encryptionTrailerSize;", self.codec)
        self.assertIn("return encrypted instanceof Uint8Array && encrypted.length===0 && trailer===0;",
                      self.codec)

    def test_scan_index_is_built_on_the_single_decoder(self):
        self.assertIn("export function scanIndex(", self.codec)
        body = self.codec.split("export function scanIndex(")[1].split("\n}\n")[0]
        self.assertIn("decodeIndex(", body)
        self.assertNotIn("new Reader(", body)

    def test_session_refuses_before_it_plans_or_opens_a_source(self):
        refusal = "if(!transferable(f)){throw new Error('unsupported encrypted entry');}"
        self.assertIn(refusal, self.session)
        at = self.session.index(refusal)
        self.assertLess(at, self.session.index("catalog.plan("))
        self.assertLess(at, self.session.index("SandboxAssembly.create("))

    def test_batch_plan_never_plans_an_encrypted_entry(self):
        self.assertIn("unsupported:number", self.batch)
        self.assertIn("if(!transferable(f)){out.unsupported++;continue;}", self.batch)
        self.assertIn("if(transferable(f)){entries.set(f.name,f);}", self.batch)

    def test_report_counts_unsupported_entries_and_the_view(self):
        self.assertIn("unsupportedEntries:number", self.assembly)
        self.assertIn("sequenceComplete:boolean", self.assembly)
        # AC-ENC: completeness treats a non-zero count as an incomplete view, not as a success.
        self.assertIn("complete:this.done&&unsupported===0", self.assembly)
        self.assertIn("transferable(f)", self.assembly)

    def test_session_result_reports_unsupported_entries(self):
        self.assertIn("unsupportedEntries:number;viewComplete:boolean;", self.session)
        self.assertIn("unsupportedEntries:unsupported,viewComplete:viewComplete", self.session)

    def test_every_acenc_site_imports_the_single_predicate(self):
        import re
        # F2: the inbound catalog is an AC-ENC site as well; its local availability check no longer
        # carries the name of the canonical predicate.
        for name in ("IndexAssembly.ets", "BatchPlan.ets", "SyncSession.ets", "LiveCatalog.ets",
                     "outbound/SendCatalog.ets"):
            source = (CORE / name).read_text()
            self.assertRegex(source, r"import \{[^}]*\btransferable\b[^}]*\} from '(\.\./|\./)?IndexCodec';")
        live = (CORE / "LiveCatalog.ets").read_text()
        self.assertNotRegex(live, r"function transferable\(")

    def test_live_catalog_guards_every_serving_path(self):
        live = (CORE / "LiveCatalog.ets").read_text()
        self.assertIn("function requireUnencrypted(f:FileInfo):void{"
                      "if(!transferable(f)){throw new Error('unsupported encrypted entry');}}", live)
        self.assertIn("function requireServable(f:FileInfo):void{", live)
        self.assertIn("return transferable(f);", live)
        # Planning: the entry of the caller and the stored receipt are refused before any I/O and before
        # any row is written.
        plan = live.split("  async plan(")[1].split("\n  private async requireIntent(")[0]
        self.assertIn("requireUnencrypted(expected);", plan)
        self.assertLess(plan.index("requireUnencrypted(expected);"), plan.index("io.list("))
        self.assertIn("requireUnencrypted(s.file);", plan)
        # Transfer, reuse, resume, publication, local verification and recovery all read the stored entry
        # through one place, and that place refuses an encrypted manifest with a row-local error.
        snapshot = live.split("  private async transferSnapshot(")[1].split("\n  async reuseSource(")[0]
        self.assertIn("recordRequire(transferable(file),'transfer manifest not transferable');", snapshot)
        # The accepted index stays evidence: an encrypted entry is never dropped from what was recorded.
        record = live.split("  async recordIndex(")[1].split("\n  private async receiptFile(")[0]
        self.assertNotIn("transferable(", record)

    def test_live_catalog_guards_reuse_and_recovery(self):
        live = (CORE / "LiveCatalog.ets").read_text()
        # Reuse: a committed local source is served from its stored entry, so that entry is refused too.
        reuse = live.split("  async reuseSource(")[1].split("\n  async invalidateReuseSource(")[0]
        self.assertIn("requireUnencrypted(s.file);", reuse)
        # Recovery: a stored manifest that is not transferable isolates only its own row, so no lease or
        # recovery invariant changes and the recorded evidence stays untouched.
        recovery = live.split("  private async loadRecoveryRow(")[1].split("\n  // 0 preserved")[0]
        self.assertIn("recordRequire(storedTransferable(s.file),'recovery manifest not transferable');",
                      recovery)
        # The recovery verdict is the canonical predicate behind the availability check, never a second one.
        self.assertIn("try{requireServable(f);return transferable(f);}catch(e){return false;}", live)


if __name__ == "__main__":
    unittest.main()
