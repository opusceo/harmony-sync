"""Source contract of H013.2 E-D (Responder, D9a deadlines, readGrantedBlock).

The behaviour is tested on the host (experiments/H013-1D/test_responder.mjs, experiments/H013-1B/test_d9a_deadlines.mjs, with mutants);
this file guards the boundaries a behavioural test cannot see: the production flag is off and nothing in the product calls the
Responder, the session has one budget and one Index, bytes come only from readGrantedBlock, no deadline is decided by Date.now() or by
a bare timer, and no Worker or taskpool owns or times the transport (D9c).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "app/core/src/main/ets/outbound"
RESPONDER = OUT / "Responder.ets"


def code_of(path: Path) -> str:
    return re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S))


def sources(*parts):
    for base in parts:
        for path in (ROOT / base).rglob("*.ets"):
            if "/build/" in str(path) or "/oh_modules/" in str(path):
                continue
            yield path


class ResponderContract(unittest.TestCase):
    def setUp(self):
        self.code = code_of(RESPONDER)

    def test_no_product_caller_and_no_enabling(self):
        for path in sources("app/entry_prod", "app/entry"):
            text = path.read_text()
            self.assertNotIn("Responder", text, str(path))
            self.assertNotRegex(text, r"\blabRun\b", str(path))

    def test_the_flag_is_checked_before_anything_else(self):
        body = self.code[self.code.index("private async session()"):]
        flag = body.index("this.config.labRun !== true")
        self.assertLess(flag, body.index("this.preconditions()"))
        self.assertLess(flag, body.index("this.transport.open("))
        self.assertIn("'PUBLICATION_DISABLED'", body[:body.index("this.preconditions()")])

    def test_one_budget_per_session(self):
        self.assertEqual(self.code.count("requestBudget("), 1)
        self.assertNotIn("new RequestBudget(", self.code)
        pre = self.code[self.code.index("private async preconditions()"):self.code.index("private async verifyAll(")]
        self.assertIn("requestBudget(", pre)
        # the budget exists before the Index is written: preconditions() run before the network
        session = self.code[self.code.index("private async session()"):self.code.index("private decideFromLink(")]
        self.assertLess(session.index("this.preconditions()"), session.index("link.send(MSG_INDEX,"))

    def test_one_index_never_an_update(self):
        self.assertEqual(self.code.count("link.send(MSG_INDEX,"), 1)
        self.assertNotIn("link.send(MSG_INDEX_UPDATE", self.code)
        self.assertIn("transferable(", self.code)
        self.assertIn("INDEX_MAX", self.code)

    def test_bytes_only_from_the_verified_staging_copy(self):
        self.assertEqual(self.code.count("readGrantedBlock("), 1)
        for forbidden in ("ContentReader", "fileIo", "@kit.CoreFileKit", ".readAt(", "reader.open(", "sourceUri, ", "location)"):
            self.assertNotIn(forbidden, self.code, forbidden)

    def test_verify_state_before_publication_and_before_every_block(self):
        step = self.code[self.code.index("private async serveStep("):self.code.index("private async bounded(")]
        self.assertLess(step.index("authorizeBlock("), step.index("verifyState("))
        self.assertLess(step.index("verifyState("), step.index("readGrantedBlock("))
        pre = self.code[self.code.index("private async preconditions()"):self.code.index("private async verifyAll(")]
        self.assertIn("this.verifyAll('publish')", pre)

    def test_no_wall_clock_and_no_bare_timer_in_deadline_code(self):
        for name in ("PeerLink.ets", "PinnedTlsTransport.ets", "Responder.ets", "Deadline.ets", "MonoTime.ets"):
            code = code_of(OUT / name)
            self.assertNotIn("Date.now(", code, name)
            if name != "Deadline.ets":
                self.assertNotIn("setTimeout(", code, name)
        mono = code_of(OUT / "MonoTime.ets")
        self.assertIn("getUptime(systemDateTime.TimeType.STARTUP, true)", mono)

    def test_no_worker_and_no_taskpool_in_outbound(self):
        # D9c: taskpool.executeDelayed is not used for deadlines and no Worker owns or times the transport.
        for path in OUT.rglob("*.ets"):
            code = code_of(path)
            for forbidden in ("taskpool", "@ohos.worker", "worker.ThreadWorker", "executeDelayed"):
                self.assertNotIn(forbidden, code, str(path) + " " + forbidden)

    def test_the_log_lines_carry_no_paths_addresses_or_names(self):
        for line in re.findall(r"CoreLog\.\w+\(([^;]*)\);", self.code):
            for forbidden in ("Path", "address", "sourceUri", "location", "name", "message"):
                self.assertNotIn(forbidden, line, line)


if __name__ == "__main__":
    unittest.main()
