"""Contract of the native event handlers of the inbound session (H017 X5).

A TLS error event was observed without a numeric code. The handler read e.code.toString(), which threw inside
the native callback and ended the whole process (jscrash, SyncSession.ets:225, three of about twelve device
runs against a peer whose certificate had changed; evidence in experiments/H017-1/evidence/x5-*). A handler
that is called by native code must not dereference a field of the event without a guard.

This is a source contract: the handler needs a TLS socket and cannot run on the host.
"""
import re
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[1] / "app/core/src/main/ets"


class NativeEventContract(unittest.TestCase):
    def setUp(self):
        self.source = (CORE / "SyncSession.ets").read_text()

    def test_error_handler_does_not_dereference_the_code(self):
        self.assertNotIn("e.code.toString()", self.source)
        self.assertIn("String(e.code)", self.source)

    def test_no_core_file_stringifies_an_event_code_with_a_method_call(self):
        for path in CORE.rglob("*.ets"):
            text = path.read_text()
            for m in re.finditer(r"\.on\('error'[^\n]*", text):
                self.assertNotRegex(m.group(0), r"\.code\.toString\(\)", str(path))


class NativeCryptoContract(unittest.TestCase):
    """H017 X7: an object from the certificate kit must not be handed to the crypto framework.

    x509.getPublicKey() passed to Verify.init aborted the whole process (SIGABRT in a CFI check inside libcert, not
    catchable). The key crosses between the kits as SPKI bytes (CertDer + convertKey). Source contract: the abort
    needs the device runtime to reproduce.
    """

    def test_certificate_public_key_object_is_never_used(self):
        for path in CORE.rglob("*.ets"):
            self.assertNotIn(".getPublicKey()", path.read_text(), str(path))

    def test_key_match_uses_bytes(self):
        text = (CORE / "NativeIdentity.ets").read_text()
        self.assertIn("subjectPublicKeyInfo(", text)
        self.assertIn("convertKey(", text)


class EnrollBoundsContract(unittest.TestCase):
    """First contact is bounded in time and size and never writes to the unvalidated connection (H017)."""

    def setUp(self):
        self.text = (CORE / "NativeEnroll.ets").read_text()

    def test_a_monotonic_deadline_bounds_the_whole_operation(self):
        self.assertIn("new Deadline(monotonicClock(), TOTAL_TIMEOUT_MS)", self.text)
        self.assertIn("new DeadlineTimer(", self.text)
        self.assertIn("Promise.race", self.text)
        self.assertIn("timer!.cancel()", self.text)
        self.assertNotIn("setTimeout(", self.text)
        self.assertNotIn("clearTimeout(", self.text)

    def test_the_certificate_size_is_capped_before_it_becomes_text(self):
        self.assertRegex(self.text, r"der\.length > DER_MAX")
        self.assertLess(self.text.index("der.length > DER_MAX"), self.text.index("return pem("))

    def test_nothing_is_sent(self):
        self.assertNotRegex(self.text, r"\.send\s*\(")


if __name__ == "__main__":
    unittest.main()
