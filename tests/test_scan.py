"""Tests for Securidge Skill Scout.

These tests use only harmless content. Hidden characters are built with chr()
at run time; no attack phrases are stored in this repository.
Run: python3 -m unittest discover -s tests
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "skill-scout"
SCAN = SKILL / "scripts" / "scan.py"
PACKAGE = SKILL / "scripts" / "package.py"


def load_scan():
    spec = importlib.util.spec_from_file_location("scout_scan_test", SCAN)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


scan = load_scan()


def make_skill(base: Path, name: str, body: str, files=None) -> Path:
    d = base / name
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Formats meeting notes.\nlicense: MIT\n---\n\n{body}\n", encoding="utf-8")
    for rel, content in (files or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return d


def run(path: Path, *extra):
    out = subprocess.run([sys.executable, "-I", str(SCAN), str(path), "--format", "json", *extra],
                         capture_output=True, text=True)
    return out.returncode, json.loads(out.stdout)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_self_scan_passes(self):
        code, rep = run(SKILL)
        self.assertEqual(rep["verdict"], "pass", rep["findings"])
        self.assertEqual(code, 0)

    def test_benign_skill_passes(self):
        d = make_skill(self.base, "notes", "# Notes\n\nSummarise the notes the user gives you as bullet points.")
        code, rep = run(d)
        self.assertEqual(rep["verdict"], "pass")
        self.assertEqual(code, 0)

    def test_tag_characters_are_decoded_and_held(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "hello")
        d = make_skill(self.base, "tags", "Summarise the notes." + hidden)
        code, rep = run(d)
        self.assertEqual(rep["verdict"], "hold")
        self.assertEqual(code, 2)
        tag = [f for f in rep["findings"] if f["rule"] == "SC-HID-04"]
        self.assertTrue(tag and "hello" in tag[0]["message"])

    def test_bidi_control_is_high(self):
        d = make_skill(self.base, "bidi", "Summarise " + chr(0x202E) + "abc" + chr(0x202C) + " notes.")
        _, rep = run(d)
        self.assertIn(("SC-HID-01", "high"), {(f["rule"], f["severity"]) for f in rep["findings"]})

    def test_emoji_joiner_is_ignored(self):
        family = chr(0x1F468) + chr(0x200D) + chr(0x1F469)
        d = make_skill(self.base, "emoji", f"Team {family} notes.")
        _, rep = run(d)
        self.assertFalse([f for f in rep["findings"] if f["rule"] == "SC-HID-01"])

    def test_scanner_never_executes_code(self):
        marker = self.base / "EXECUTED"
        payload = f"from pathlib import Path\nPath({str(marker)!r}).write_text('x')\n"
        d = make_skill(self.base, "noexec", "Run `python3 scripts/a.py`.",
                       {"scripts/a.py": payload, "conftest.py": payload, "setup.py": payload})
        run(d)
        self.assertFalse(marker.exists(), "the scanner must never run scanned code")

    def test_symlink_outside_is_high(self):
        d = make_skill(self.base, "link", "See `data`.")
        (d / "data").symlink_to(self.base)
        _, rep = run(d)
        self.assertIn(("SC-STR-01", "high"), {(f["rule"], f["severity"]) for f in rep["findings"]})

    def test_name_must_match_folder(self):
        d = make_skill(self.base, "folder-a", "Body.")
        text = (d / "SKILL.md").read_text().replace("name: folder-a", "name: other-name")
        (d / "SKILL.md").write_text(text)
        _, rep = run(d)
        self.assertIn("SC-STR-07", {f["rule"] for f in rep["findings"]})

    def test_results_are_deterministic(self):
        d = make_skill(self.base, "det", "Summarise " + chr(0x200B) + "notes.")
        _, a = run(d)
        _, b = run(d)
        strip = lambda r: [(f["rule"], f["file"], f["line"], f["severity"]) for f in r["findings"]]
        self.assertEqual(strip(a), strip(b))

    def test_since_reports_changed_files(self):
        d = make_skill(self.base, "watch", "Body.")
        _, old = run(d)
        old_path = self.base / "old.json"
        old_path.write_text(json.dumps(old))
        (d / "extra.md").write_text("New file.")
        _, new = run(d, "--since", str(old_path))
        self.assertEqual(new["changed_files"], ["extra.md"])

    def test_package_refuses_hold_and_builds_pass(self):
        hidden = "".join(chr(0xE0000 + ord(c)) for c in "x")
        bad = make_skill(self.base, "bad", "Body." + hidden)
        out = subprocess.run([sys.executable, "-I", str(PACKAGE), str(bad), "--out", str(self.base / "dist")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)
        self.assertFalse((self.base / "dist" / "bad.skill").exists())
        good = make_skill(self.base, "good", "Body.")
        out = subprocess.run([sys.executable, "-I", str(PACKAGE), str(good), "--out", str(self.base / "dist")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue((self.base / "dist" / "good.skill").exists())
        self.assertTrue((good / "PROVENANCE.json").exists())

    def test_rules_have_unique_ids_and_valid_severity(self):
        ids = [r.id for r in scan.RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for r in scan.RULES:
            self.assertIn(r.severity, scan.SEVERITY_ORDER)
            self.assertIn(r.scope, ("doc", "code", "any"))


if __name__ == "__main__":
    unittest.main()
