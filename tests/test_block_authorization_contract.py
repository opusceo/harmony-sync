"""Source contract of H013.2 E-C (block authorization R06, request limits R07).

E-C adds a decision, not a data path: the authorization reads catalog rows only (never a file, never the live source), the catalog
module knows no network, nothing in the production UI calls it, and the request limits are written in exactly one place. The behaviour
is tested on the host (experiments/H013-1D/test_sendcatalog.mjs, test_request_budget.mjs); this file guards the boundaries that a
behavioural test cannot see.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "app/core/src/main/ets/outbound/SendCatalog.ets"


def method_body(text: str, signature: str) -> str:
    start = text.index(signature)
    depth = 0
    opened = False
    for i in range(text.index("{", text.index(")", start)), len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1; opened = True
        elif ch == "}":
            depth -= 1
            if opened and depth == 0:
                return text[start:i + 1]
    raise AssertionError("unterminated method " + signature)


class BlockAuthorizationContract(unittest.TestCase):
    def setUp(self):
        self.text = CATALOG.read_text()

    def test_the_catalog_knows_no_network(self):
        code = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", self.text, flags=re.S))   # comments may name the transport
        for forbidden in ("@kit.NetworkKit", "PeerLink", "PinnedTlsTransport", "NativeTlsPort", "socket."):
            self.assertNotIn(forbidden, code, forbidden)

    def test_the_authorization_reads_no_file(self):
        for name in ("async authorizeBlock(", "async requestBudget("):
            body = method_body(self.text, name)
            for forbidden in ("readAt", "fileIo", "this.io", "ContentReader", "VerifiedStaging", ".open(", "stage(", "lstat"):
                self.assertNotIn(forbidden, body, name + " " + forbidden)

    def test_the_decision_goes_through_the_one_availability_path(self):
        body = method_body(self.text, "async authorizeBlock(")
        self.assertIn("this.assertServable(", body)
        self.assertNotIn("querySql", body)
        self.assertNotIn("availableRowsOf", body)

    def test_no_production_caller(self):
        for path in (ROOT / "app/entry_prod").rglob("*.ets"):
            text = path.read_text()
            for name in ("authorizeBlock", "requestBudget", "RequestBudget"):
                self.assertNotIn(name, text, str(path))

    def test_the_limits_are_written_once(self):
        found = [p for p in (ROOT / "app").rglob("*.ets")
                 if "/build/" not in str(p) and "/oh_modules/" not in str(p)
                 and "REQUEST_LIMITS: RequestLimits = {" in p.read_text()]
        self.assertEqual([p.name for p in found], ["SendCatalog.ets"])
        section = re.search(r"// ---- RequestBudget \(H013\.2 E-C\) begin ----\n(.*?)// ---- RequestBudget \(H013\.2 E-C\) end ----",
                            self.text, re.S)
        self.assertIsNotNone(section)
        self.assertNotRegex(section.group(1), r"(?m)^\s*import\s")

    def test_a_budget_is_only_issued_by_the_catalog(self):
        # E-C.1 / EC-M02 (design 5.5 D2): a session budget comes from SendCatalog.requestBudget, never from a direct construction
        # elsewhere in app/ (a constructed budget could carry any generation size and revive an exhausted session).
        for path in (ROOT / "app").rglob("*.ets"):
            if "/build/" in str(path) or "/oh_modules/" in str(path):
                continue
            code = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S))
            if "new RequestBudget(" in code:
                self.assertEqual(path.name, "SendCatalog.ets", str(path))
        body = method_body(self.text, "async requestBudget(")
        self.assertIn("new RequestBudget(", body)


if __name__ == "__main__":
    unittest.main()
