"""Tests build their fixtures at runtime so no fake-but-realistic secrets are committed."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import secscan  # noqa: E402

# assembled at runtime so secret scanners (incl. GitHub push protection) do not flag this file
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def run_cli(*args, cwd=None):
    p = subprocess.run([sys.executable, str(ROOT / "secscan.py"), *args], cwd=cwd,
                       capture_output=True, text=True, encoding="utf-8")
    return p.returncode, p.stdout + p.stderr


def make_repo(files, git=False):
    d = Path(tempfile.mkdtemp())
    for name, body in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, "utf-8")
    if git:
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
    return d


def scan_json(d, *extra):
    code, out = run_cli("scan", str(d), "-f", "json", "--fail-on", "none", *extra)
    return json.loads(out)


def ids(data):
    return {f["id"] for f in data["findings"]}


class Detection(unittest.TestCase):
    def test_secrets_are_found_and_masked(self):
        d = make_repo({"a.py": f'KEY = "{AWS}"\nTOKEN = "{GH}"\n'})
        data = scan_json(d)
        self.assertTrue({"SEC-001", "SEC-002"} <= ids(data))
        blob = json.dumps(data)
        self.assertNotIn(AWS, blob)
        self.assertNotIn(GH, blob)

    def test_code_rules(self):
        d = make_repo({
            "app.py": 'import os, yaml, requests\nos.system(cmd)\nyaml.load(x)\n'
                      'requests.get(u, verify=False)\ncur.execute(f"SELECT * FROM t WHERE id={i}")\n',
            "web.js": 'el.innerHTML = userInput;\nconst t = Math.random().toString(); // session token\n',
        })
        got = ids(scan_json(d))
        for rid in ("COD-002", "COD-003", "COD-004", "COD-007", "COD-009", "COD-012"):
            self.assertIn(rid, got, rid)

    def test_config_rules(self):
        d = make_repo({
            "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
                                  "    ports:\n      - \"5432:5432\"\n    privileged: true\n",
            "Dockerfile": "FROM python:latest\nRUN curl https://x.sh | sh\nCMD [\"python\"]\n",
            ".github/workflows/ci.yml": "on: pull_request_target\npermissions: write-all\njobs:\n  a:\n    steps:\n      - uses: foo/bar@main\n",
        })
        got = ids(scan_json(d))
        for rid in ("CFG-001", "CFG-002", "CFG-003", "CFG-004", "CFG-005", "CFG-006", "CFG-010", "COD-023", "FIL-004"):
            self.assertIn(rid, got, rid)

    def test_clean_repo_has_no_security_findings(self):
        d = make_repo({"ok.py": "import os\nkey = os.environ['KEY']\n", ".gitignore": ".env\n"}, git=True)
        data = scan_json(d)
        self.assertEqual([f for f in data["findings"] if f["kind"] != "rsa"], [])

    def test_placeholders_are_not_flagged(self):
        d = make_repo({"cfg.py": 'password = "your-password-here"\nurl = "postgres://u:${PASSWORD}@db/x"\n'})
        self.assertFalse(ids(scan_json(d)) & {"SEC-011", "SEC-013"})

    def test_inline_ignore_and_ignorefile(self):
        d = make_repo({"a.py": f'K = "{AWS}"  # secscan:ignore\n', "b.py": f'K = "{AWS}"\n', ".secscanignore": "b.py\n"})
        self.assertNotIn("SEC-001", ids(scan_json(d)))

    def test_rsa_inventory(self):
        d = make_repo({"auth.py": 'jwt.encode(p, k, algorithm="RS256")\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n'})
        got = ids(scan_json(d))
        self.assertTrue({"RSA-001", "RSA-002"} <= got)
        self.assertNotIn("RSA-001", ids(scan_json(d, "--no-rsa")))

    def test_example_files_downgraded(self):
        d = make_repo({"tests/fixture.py": f'K = "{AWS}"\n'})
        sev = [f["severity"] for f in scan_json(d)["findings"] if f["id"] == "SEC-001"]
        self.assertEqual(sev, ["high"])


class GitAware(unittest.TestCase):
    def test_tracked_env_flagged_ignored_env_not(self):
        d = make_repo({".env": "A=1\n", "x.py": "pass\n"}, git=True)
        self.assertIn("FIL-001", ids(scan_json(d)))
        d2 = make_repo({".env": "A=1\n", ".gitignore": ".env\n"}, git=True)
        self.assertNotIn("FIL-001", ids(scan_json(d2)))

    def test_history_finds_deleted_secret(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'}, git=True)
        env = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run(["git", *env, "commit", "-qm", "add"], cwd=d, check=True)
        (d / "a.py").write_text("K = None\n")
        subprocess.run(["git", *env, "commit", "-qam", "rm"], cwd=d, check=True)
        self.assertNotIn("SEC-001", ids(scan_json(d)))
        data = scan_json(d, "--history")
        hist = [f for f in data["findings"] if f["id"] == "SEC-001"]
        self.assertTrue(hist and hist[0]["commit"])

    def test_staged_only(self):
        d = make_repo({"old.py": f'K = "{AWS}"\n'}, git=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"], cwd=d, check=True)
        (d / "new.py").write_text("x = 1\n")
        subprocess.run(["git", "add", "new.py"], cwd=d, check=True)
        self.assertEqual(ids(scan_json(d, "--staged")) & {"SEC-001"}, set())


class Cli(unittest.TestCase):
    def test_exit_codes(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        self.assertEqual(run_cli("scan", str(d))[0], 1)
        self.assertEqual(run_cli("scan", str(d), "--fail-on", "none")[0], 0)
        self.assertEqual(run_cli("scan", str(make_repo({"a.py": "x=1\n"})))[0], 0)

    def test_outputs(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        for ext in ("md", "json", "sarif"):
            out = d / f"r.{ext}"
            run_cli("scan", str(d), "-o", str(out), "--fail-on", "none", "-q")
            self.assertTrue(out.exists() and out.stat().st_size > 50, ext)
        self.assertEqual(json.loads((d / "r.sarif").read_text())["version"], "2.1.0")

    def test_install_commands(self):
        d = make_repo({"a.py": "x=1\n"}, git=True)
        self.assertEqual(run_cli("hook", str(d))[0], 0)
        self.assertEqual(run_cli("hook", str(d))[0], 2)  # refuses to overwrite
        self.assertEqual(run_cli("ci", str(d))[0], 0)
        self.assertEqual(run_cli("prompt", str(d), "--lang", "en")[0], 0)
        self.assertEqual(run_cli("skill", str(d), "--agent", "both")[0], 0)
        self.assertTrue((d / ".claude/skills/security-audit/SKILL.md").exists())
        self.assertTrue((d / ".agents/skills/rsa-watch/SKILL.md").exists())

    def test_hook_blocks_commit(self):
        d = make_repo({"a.py": "x=1\n"}, git=True)
        run_cli("hook", str(d))
        (d / "leak.py").write_text(f'K = "{AWS}"\n')
        subprocess.run(["git", "add", "leak.py"], cwd=d, check=True)
        p = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"],
                           cwd=d, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)


class DisableRules(unittest.TestCase):
    def ids(self, d, *extra):
        return {f["rule"] if "rule" in f else f["id"] for f in scan_json(d, *extra)["findings"]}

    def test_disable_hides_rule_and_accepts_lists_and_case(self):
        d = make_repo({"cfg.py": f'TOKEN = "{GH}"\nimport requests\nrequests.get(u, verify=False)\n'})
        before = self.ids(d)
        self.assertIn("SEC-002", before)
        self.assertIn("COD-007", before)
        after = self.ids(d, "--disable", "sec-002, COD-007")
        self.assertNotIn("SEC-002", after)
        self.assertNotIn("COD-007", after)
        after = self.ids(d, "--disable", "SEC-002", "--disable", "COD-007")
        self.assertFalse({"SEC-002", "COD-007"} & after)

    def test_unknown_rule_is_usage_error(self):
        d = make_repo({"a.py": "x = 1\n"})
        code, out = run_cli("scan", str(d), "--disable", "NOPE-999")
        self.assertEqual(code, 2)
        self.assertIn("NOPE-999", out)

    def test_rules_json(self):
        code, out = run_cli("rules", "--json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertIn("SEC-002", {r["id"] for r in data})
        self.assertEqual(set(data[0]), {"id", "severity", "kind", "title", "checklist"})


class Baseline(unittest.TestCase):
    ENV = ["-c", "user.name=t", "-c", "user.email=t@example.com"]

    def new_ids(self, d, *extra):
        code, out = run_cli("scan", str(d), "-f", "json", *extra)
        return code, json.loads(out)

    def test_write_then_apply_hides_known_and_exits_zero(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        code, out = run_cli("scan", str(d), "--write-baseline", str(d / "base.json"))
        self.assertEqual(code, 0, out)
        base = (d / "base.json").read_text("utf-8")
        data = json.loads(base)
        self.assertEqual(data["findings"][0]["rule"], "SEC-001")
        self.assertEqual(data["findings"][0]["file"], "a.py")
        self.assertNotIn(AWS, base)
        self.assertNotIn(AWS[4:12], base)
        self.assertNotIn("\"line\"", base)
        code, data = self.new_ids(d, "--baseline", str(d / "base.json"))
        self.assertEqual(code, 0)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["meta"]["baseline"]["suppressed"], 1)
        self.assertEqual(data["meta"]["baseline"]["new"], 0)
        self.assertEqual(run_cli("scan", str(d))[0], 1)  # without baseline it still fails

    def test_only_new_findings_fail_and_are_reported(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        run_cli("scan", str(d), "--write-baseline", str(d / "base.json"))
        (d / "b.py").write_text(f'T = "{GH}"\n', "utf-8")
        code, data = self.new_ids(d, "--baseline", str(d / "base.json"))
        self.assertEqual(code, 1)
        self.assertEqual({f["file"] for f in data["findings"]}, {"b.py"})
        self.assertEqual((data["meta"]["baseline"]["suppressed"], data["meta"]["baseline"]["new"]), (1, 1))
        code, out = run_cli("scan", str(d), "--baseline", str(d / "base.json"))
        self.assertIn("1 known finding(s) suppressed, 1 new", out)

    def test_line_shift_and_whitespace_do_not_break_fingerprint(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        run_cli("scan", str(d), "--write-baseline", str(d / "base.json"))
        (d / "a.py").write_text(f'# new header\nimport os\n\n\nK  =  "{AWS}"\n', "utf-8")
        code, data = self.new_ids(d, "--baseline", str(d / "base.json"))
        self.assertEqual((code, data["findings"]), (0, []))

    def test_extra_copy_of_known_line_and_other_file_are_new(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        run_cli("scan", str(d), "--write-baseline", str(d / "base.json"))
        (d / "a.py").write_text(f'K = "{AWS}"\nK = "{AWS}"\n', "utf-8")
        code, data = self.new_ids(d, "--baseline", str(d / "base.json"))
        self.assertEqual((code, len(data["findings"])), (1, 1))
        (d / "a.py").write_text(f'K = "{AWS}"\n', "utf-8")
        (d / "c.py").write_text(f'K = "{AWS}"\n', "utf-8")
        code, data = self.new_ids(d, "--baseline", str(d / "base.json"))
        self.assertEqual((code, [f["file"] for f in data["findings"]]), (1, ["c.py"]))

    def test_fixed_finding_stays_gone_and_bad_baseline_is_error(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'})
        run_cli("scan", str(d), "--write-baseline", str(d / "base.json"))
        (d / "a.py").write_text("K = None\n", "utf-8")
        self.assertEqual(self.new_ids(d, "--baseline", str(d / "base.json"))[0], 0)
        (d / "bad.json").write_text("not json", "utf-8")
        self.assertEqual(run_cli("scan", str(d), "--baseline", str(d / "bad.json"))[0], 2)
        self.assertEqual(run_cli("scan", str(d), "--baseline", str(d / "missing.json"))[0], 2)

    def test_baseline_with_history(self):
        d = make_repo({"a.py": f'K = "{AWS}"\n'}, git=True)
        subprocess.run(["git", *self.ENV, "commit", "-qm", "add"], cwd=d, check=True)
        (d / "a.py").write_text("K = None\n", "utf-8")
        subprocess.run(["git", *self.ENV, "commit", "-qam", "rm"], cwd=d, check=True)
        code, out = run_cli("scan", str(d), "--history", "--write-baseline", str(d / "base.json"))
        self.assertEqual(code, 0, out)
        self.assertIn("SEC-001", [e["rule"] for e in json.loads((d / "base.json").read_text("utf-8"))["findings"]])
        code, data = self.new_ids(d, "--history", "--baseline", str(d / "base.json"))
        self.assertEqual((code, data["findings"]), (0, []))
        self.assertEqual(self.new_ids(d, "--history")[0], 1)
        # a different leaked secret appearing later in history is new
        (d / "z.py").write_text(f'T = "{GH}"\n', "utf-8")
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
        subprocess.run(["git", *self.ENV, "commit", "-qm", "z"], cwd=d, check=True)
        (d / "z.py").unlink()
        subprocess.run(["git", *self.ENV, "commit", "-qam", "rm z"], cwd=d, check=True)
        code, data = self.new_ids(d, "--history", "--baseline", str(d / "base.json"))
        self.assertEqual((code, [f["file"] for f in data["findings"]]), (1, ["z.py"]))

    def test_baseline_with_staged(self):
        d = make_repo({"old.py": "x = 1\n"}, git=True)
        subprocess.run(["git", *self.ENV, "commit", "-qm", "x"], cwd=d, check=True)
        (d / "leak.py").write_text(f'K = "{AWS}"\n', "utf-8")
        subprocess.run(["git", "add", "leak.py"], cwd=d, check=True)
        self.assertEqual(self.new_ids(d, "--staged")[0], 1)
        base = d.parent / (d.name + "-base.json")
        self.assertEqual(run_cli("scan", str(d), "--staged", "--write-baseline", str(base))[0], 0)
        code, data = self.new_ids(d, "--staged", "--baseline", str(base))
        self.assertEqual((code, data["findings"]), (0, []))
        (d / "leak2.py").write_text(f'T = "{GH}"\n', "utf-8")
        subprocess.run(["git", "add", "leak2.py"], cwd=d, check=True)
        code, data = self.new_ids(d, "--staged", "--baseline", str(base))
        self.assertEqual((code, [f["file"] for f in data["findings"]]), (1, ["leak2.py"]))


if __name__ == "__main__":
    unittest.main()
