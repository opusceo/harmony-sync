"""Isolation contract of H013.2 E-E (laboratory transfers to Syncthing).

The lab executor (experiments/H013-2-EE/EeLab.ets) and the probe (EEProbe.ets) enable publication (labRun: true). They may exist only
in experiments/ and in the SCRATCH copy that run_ee.py builds outside the repository; nothing under app/ may contain, export or import
them, and the production core keeps no lab executor. run_ee.py writes the export into the scratch Index.ets only.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EE = ROOT / "experiments/H013-2-EE"
LAB_NAMES = ("EeLab", "EeExecutor", "EEProbe", "HoldingPort", "VersionLedger", "ee-outbound.db")


def code_of(path: Path) -> str:
    return re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S))


def app_sources():
    for path in (ROOT / "app").rglob("*"):
        if not path.is_file() or "/build/" in str(path) or "/oh_modules/" in str(path) or "/.hvigor/" in str(path):
            continue
        if path.suffix in (".ets", ".ts", ".json5", ".json", ".txt"):
            yield path


class EeLabIsolation(unittest.TestCase):
    def test_nothing_under_app_names_the_lab_executor(self):
        for path in app_sources():
            text = path.read_text(errors="replace")
            for name in LAB_NAMES:
                self.assertNotIn(name, text, "%s mentions %s" % (path, name))

    def test_no_lab_directory_in_the_production_core(self):
        self.assertFalse((ROOT / "app/core/src/main/ets/lab").exists())

    def test_the_runner_adds_the_export_only_to_the_scratch_project(self):
        runner = (EE / "run_ee.py").read_text()
        writes = re.findall(r"open\(([^)]*)Index\.ets'\s*,\s*'a'\)", runner)
        self.assertEqual(writes, ["p / 'core/"], "the export must be appended to the scratch project p (proj-ee), nothing else")
        self.assertIn("def proj(ver):\n    return work(ver) / 'proj-ee'", runner)
        self.assertNotIn("REPO / 'app/core/Index.ets'", runner)

    def test_the_probe_sets_the_lab_flag_only_through_the_executor(self):
        lab = code_of(EE / "EeLab.ets")
        self.assertEqual(len(re.findall(r"\blabRun:\s*true\b", lab)), 1, "exactly one place enables publication: the session config")
        self.assertNotRegex(code_of(EE / "EEProbe.ets"), r"\blabRun\b")


if __name__ == "__main__":
    unittest.main()
