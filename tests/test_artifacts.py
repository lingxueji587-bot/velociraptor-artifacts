import json
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / "artifacts"
TARGETS = ROOT / "targets"
IOCS = json.loads((ROOT / "iocs" / "iocs.json").read_text(encoding="utf-8"))
VQL_REGEX_RE = re.compile(r'=~\s*"((?:[^"\\]|\\.)*)"')


def load_artifacts():
    out = {}
    for p in sorted(ARTIFACTS.glob("*.yaml")):
        out[p.name] = yaml.safe_load(p.read_text(encoding="utf-8"))
    return out


class TestArtifacts(unittest.TestCase):
    def setUp(self):
        self.artifacts = load_artifacts()

    def test_two_artifacts(self):
        self.assertEqual(
            sorted(self.artifacts),
            ["SilverFox.Host.Triage.yaml", "SilverFox.Truesight.Driver.yaml"],
        )

    def test_required_fields(self):
        for fname, art in self.artifacts.items():
            with self.subTest(fname=fname):
                for key in ("name", "description", "author", "type", "sources"):
                    self.assertIn(key, art)
                self.assertEqual(art["type"], "CLIENT")
                self.assertTrue(art["name"].startswith("SilverFox."))
                self.assertTrue(art["description"].strip())
                self.assertTrue(art["author"].strip())

    def test_parameters(self):
        for fname, art in self.artifacts.items():
            with self.subTest(fname=fname):
                params = art.get("parameters") or []
                self.assertTrue(params)
                names = set()
                for p in params:
                    self.assertIn("name", p)
                    self.assertIn("default", p)
                    self.assertNotIn(p["name"], names)
                    names.add(p["name"])
                queries = "\n".join(s["query"] for s in art["sources"])
                self.assertTrue(any(n in queries for n in names), "no parameter is used")

    def test_sources_and_queries(self):
        for fname, art in self.artifacts.items():
            for src in art["sources"]:
                with self.subTest(fname=fname, source=src.get("name")):
                    self.assertTrue(src.get("name"))
                    q = src.get("query", "")
                    self.assertIn("SELECT", q)
                    self.assertEqual(q.count("("), q.count(")"), "unbalanced parens")
                    self.assertEqual(q.count("{"), q.count("}"), "unbalanced braces")
                    for m in VQL_REGEX_RE.finditer(q):
                        re.compile(m.group(1))

    def test_source_names_unique(self):
        for fname, art in self.artifacts.items():
            with self.subTest(fname=fname):
                names = [s["name"] for s in art["sources"]]
                self.assertEqual(len(names), len(set(names)))


class TestIocConsistency(unittest.TestCase):
    def setUp(self):
        self.triage = (ARTIFACTS / "SilverFox.Host.Triage.yaml").read_text(encoding="utf-8")
        self.driver = (ARTIFACTS / "SilverFox.Truesight.Driver.yaml").read_text(encoding="utf-8")

    def test_hashes_embedded(self):
        self.assertEqual(len(IOCS["hashes"]), 6)
        for h in IOCS["hashes"]:
            self.assertEqual(len(h), 64)
            self.assertIn(h.upper(), self.triage.upper())

    def test_truesight_hash_embedded(self):
        self.assertIn(IOCS["truesight_hash"].upper(), self.driver.upper())

    def test_strings_embedded(self):
        for s in (
            IOCS["service"],
            IOCS["task_regex"],
            IOCS["c2_ip"],
        ):
            self.assertIn(s, self.triage)
        self.assertIn(IOCS["registry_key"].replace("\\", "\\\\"), self.triage)
        for p in IOCS["known_paths"]:
            self.assertIn(p.replace("\\", "\\\\"), self.triage)
        for p in IOCS["run_key_prefixes"]:
            self.assertIn("SecurityHealth", p)
        for d in IOCS["dns_domains"]:
            self.assertIn(".aliyuncs.com", d)


class TestKapeTargets(unittest.TestCase):
    def test_targets_parse(self):
        files = sorted(TARGETS.glob("*.tkape"))
        self.assertEqual(len(files), 2)
        for path in files:
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("Description =", text)
                self.assertIn("Targets =", text)
                self.assertEqual(text.count("{"), text.count("}"))
                names = re.findall(r"^\s*Name = ", text, re.M)
                masks = re.findall(r"^\s*FileMask = ", text, re.M)
                rec = re.findall(r"^\s*Recursive = ", text, re.M)
                self.assertGreaterEqual(len(names), 3)
                self.assertEqual(len(names), len(masks))
                self.assertEqual(len(names), len(rec))
                for m in re.finditer(r"^\s*Path = (.+)$", text, re.M):
                    self.assertTrue(m.group(1).startswith("C:\\"), m.group(1))


if __name__ == "__main__":
    unittest.main()
