"""Contract of the inbound session after the H013.1b closing gate (§9.1 bod 3, I7).

The inbound session must not send an unconditional empty Index any more. On the wire such a frame makes
the peer drop every record of our device (I7), and the peer does not need it: the live record of
2026-12-01 (experiments/R018-interop/evidence/20261201T234227) shows both Syncthing versions sending
ClusterConfig, their own Index and a hash-verified Response to a client that never sent an Index
(experiments/R018-interop/live/run_lab.py, observe()).

This is a source contract: the session itself needs a TLS socket and cannot run on the host.
"""
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "app/core/src/main/ets/SyncSession.ets"


class SyncSessionIndexContract(unittest.TestCase):
    def setUp(self):
        self.source = SOURCE.read_text()

    def test_no_unconditional_empty_index(self):
        self.assertNotIn("encodeIndex(empty)", self.source)
        self.assertNotIn("const empty:FileIndex", self.source)

    def test_cluster_config_is_still_sent(self):
        self.assertIn("await this.send(0,clusterBody(", self.source)


if __name__ == "__main__":
    unittest.main()
