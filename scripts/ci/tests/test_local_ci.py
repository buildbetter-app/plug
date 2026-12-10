"""Exercise the public CLI against real Git worktrees and deterministic tool/API fixtures."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CI = Path(__file__).resolve().parents[1] / "plug-ci"
BOT = "nikhil-s-buildbetter-remote-dev[bot]"
CONTEXT = "plug/local-ci"


FAKE_TOOL = r'''
import json, os, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
if args == ["--version"]:
    print(name + " fixture")
    sys.exit(0)
root = Path.cwd() if name == "cargo" else Path.cwd().parents[1]
if name == "cargo":
    assert os.environ["RUSTFLAGS"] == "-D warnings"
    if args[0] == "test":
        clean = (root / "input").read_text() == "committed" and not (root / "untracked").exists()
        print("test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out")
        print("test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out" if clean else
              "test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out")
        sys.exit(0 if clean and not os.getenv("FAIL_CARGO") else 101)
    assert args == ["build", "--release", "--locked", "-p", "plugd", "-p", "plug-cli"]
    release = Path(os.environ["CARGO_TARGET_DIR"]) / "release"
    release.mkdir(parents=True)
    for binary in ("plug", "plugd"):
        (release / binary).write_bytes(binary.encode())
elif name == "npm" and args[0] == "test":
    assert args[:3] == ["test", "--", "--run"]
    Path(args[-1].split("=", 1)[1]).write_text(json.dumps(
        dict(numPassedTests=7, numFailedTests=0, numPendingTests=2, numTodoTests=1)))
elif name == "npm" and args == ["run", "build"]:
    Path("dist").mkdir(exist_ok=True)
    Path("dist/index.html").write_text("bundle")
else:
    assert name == "npm" and args[0] == "ci"
'''

FAKE_GH = r'''
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[:2] == ["api", "--method"]
method, path = args[2:4]
path = path.removeprefix("repos/buildbetter-app/plug/")
body = json.loads(Path(args[args.index("--input") + 1]).read_text()) if "--input" in args else None
with open(os.environ["CALLS"], "a") as f:
    print(json.dumps([method, path, body]), file=f)
sha, tree = os.environ["SHA"], os.environ["TREE"]
actor = "nikhil-s-buildbetter-remote-dev[bot]"
check = dict(id=42, head_sha=sha, name="plug/local-ci", html_url="https://example.org/check",
             app={"id": 2838989}, status="completed", conclusion="success")
if path == "check-runs" and os.getenv("DENY_CHECK"):
    print("gh: Resource not accessible by integration (HTTP 403)")
    sys.exit(1)
if path == "git/commits/" + sha:
    value = {"sha": sha, "tree": {"sha": tree}}
elif path == "pulls/5":
    value = {"head": {"sha": sha}}
elif path == "check-runs":
    value = check
elif path.startswith("statuses/"):
    value = {"creator": {"login": actor}}
elif path.startswith("commits/") and "/check-runs?" in path:
    value = {"check_runs": [check]}
elif path.startswith("commits/") and "/statuses?" in path:
    value = [{"id": 9, "url": "https://example.org/status", "state": os.getenv("STATE", "success"),
              "context": "plug/local-ci", "description": "tests", "creator": {"login": os.getenv("ACTOR", actor)}}]
elif method == "GET" and path.startswith("issues/5/comments?"):
    value = [{"id": 3, "body": "<!-- plug-local-ci-verification -->\nold", "user": {"login": actor}}]
elif method == "PATCH" and path in ("check-runs/42", "issues/comments/3"):
    value = {}
else:
    sys.exit("unexpected fixture request")
print(json.dumps(value))
'''


class LocalCI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        self.receipts = self.base / "receipts"
        self.bin = self.base / "bin"
        self.bin.mkdir()
        for tool in ("rustc", "cargo", "node", "npm", "gh-fixture"):
            exe = self.bin / tool
            exe.write_text("#!" + sys.executable + "\n" + (FAKE_GH if tool == "gh-fixture" else FAKE_TOOL))
            exe.chmod(0o700)
        self.env = dict(os.environ, PATH=str(self.bin) + ":" + os.environ["PATH"],
                        PLUG_CI_GH=str(self.bin / "gh-fixture"), PLUG_CI_RECEIPT_DIR=str(self.receipts),
                        CALLS=str(self.base / "calls"), GIT_CONFIG_GLOBAL=os.devnull)
        for setting in ("PLUG_CI_RUST_BIN", "PLUG_CI_CARGO_BIN", "PLUG_CI_NODE_BIN"):
            self.env[setting] = str(self.bin)
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@localhost")
        self.git("config", "user.name", "fixture")
        self.git("remote", "add", "origin", "https://github.com/buildbetter-app/plug.git")
        (self.root / "input").write_text("committed")
        shell = self.root / "web/plug-shell"
        shell.mkdir(parents=True)
        (shell / "package.json").write_text("{}")
        self.git("add", ".")
        self.git("-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture")
        self.sha = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.env.update(SHA=self.sha, TREE=self.tree)

    def command(self, args):
        return subprocess.run(["timeout", "-k", "10", "30", *args], cwd=self.root, env=self.env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True)

    def git(self, *args):
        r = self.command(["git", *args])
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def cli(self, *args, expected=0):
        r = self.command([str(CI), *args])
        self.assertEqual(r.returncode, expected, r.stdout + r.stderr)
        return r.stdout

    def receipt(self, directory=None):
        return json.loads(((directory or self.receipts) / (self.sha + ".json")).read_text())

    def calls(self):
        return [json.loads(line) for line in Path(self.env["CALLS"]).read_text().splitlines()]

    def test_dirty_isolation_counts_and_export(self):
        (self.root / "input").write_text("dirty")
        (self.root / "untracked").touch()
        export = self.base / "release"
        self.cli("--sha", self.sha, "--export-artifacts", str(export))
        r = self.receipt()
        self.assertEqual((r["commit_sha"], r["tree_sha"], r["status"]), (self.sha, self.tree, "passed"))
        self.assertEqual([r["suites"]["rust"][k] for k in ("passed", "failed", "ignored")], [5, 0, 1])
        self.assertEqual([r["suites"]["shell"][k] for k in ("passed", "failed", "ignored")], [7, 0, 3])
        self.assertEqual(r["toolchains"]["cargo"], "cargo fixture")
        self.assertEqual(json.loads((export / "sha256.json").read_text()), r["artifacts"])
        import hashlib
        for path, digest in r["artifacts"].items():
            self.assertEqual(hashlib.sha256((export / path).read_bytes()).hexdigest(), digest)
        self.cli("--working-tree", "--rust", expected=1)
        self.assertEqual(self.receipt(self.receipts / "working-tree")["suites"]["rust"]["failed"], 1)
        self.assertEqual(self.receipt(), r)
        self.assertEqual(self.git("worktree", "list", "--porcelain").count("worktree "), 1)

    def test_rejects_dirty_certification_and_partial_gate(self):
        self.cli("--working-tree", "--certify", expected=2)
        self.cli("--build", "--certify", expected=2)
        self.cli("--rust")
        self.cli("certify", self.sha, expected=1)
        self.assertFalse(Path(self.env["CALLS"]).exists())

    def test_publication_modes_and_comment_update(self):
        self.cli("--no-release")
        for method in ("check-run", "status", "auto"):
            with self.subTest(method=method):
                Path(self.env["CALLS"]).write_text("")
                self.cli("certify", self.sha, "--pr", "5", "--method", method)
                calls = self.calls()
                checks = [(verb, body) for verb, path, body in calls if path.startswith("check-runs")]
                statuses = [body for _, path, body in calls if path == "statuses/" + self.sha]
                self.assertEqual(bool(checks), method != "status")
                self.assertEqual(bool(statuses), method != "check-run")
                if checks:
                    self.assertEqual(checks[0][1]["head_sha"], self.sha)
                    self.assertEqual(checks[1][1]["conclusion"], "success")
                    self.assertIn("not_run", checks[1][1]["output"]["summary"])
                if statuses:
                    self.assertEqual([s["state"] for s in statuses], ["pending", "success"])
                    self.assertTrue(all(s["context"] == CONTEXT for s in statuses))
                self.assertEqual(calls[-1][:2], ["PATCH", "issues/comments/3"])
                self.assertIn(self.sha, calls[-1][2]["body"])

    def test_failed_run_supersedes_pass_and_cannot_be_replayed(self):
        self.cli("--no-release")
        self.env["FAIL_CARGO"] = "1"
        self.cli("--no-release", "--certify", expected=1)
        r = self.receipt()
        self.assertEqual(r["suites"]["rust"]["exit_code"], 101)
        self.assertEqual(r["status"], "failed")
        calls = self.calls()
        self.assertEqual([b["state"] for _, p, b in calls if p.startswith("statuses/")], ["pending", "failure"])
        self.assertEqual([b["conclusion"] for m, p, b in calls if p.startswith("check-runs/")], ["failure"])
        self.cli("certify", self.sha, expected=1)
        self.assertEqual(calls, self.calls())
        self.assertEqual(self.git("worktree", "list", "--porcelain").count("worktree "), 1)

    def test_auto_fallback_and_fail_closed_verify(self):
        self.env["DENY_CHECK"] = "1"
        self.cli("--no-release", "--certify")
        self.assertEqual(self.calls()[-1][2]["state"], "success")
        self.cli("certify", self.sha, "--method", "check-run", expected=1)
        self.assertTrue(json.loads(self.cli("verify", self.sha))["passed"])
        self.env["STATE"] = "pending"
        self.assertFalse(json.loads(self.cli("verify", self.sha, expected=1))["passed"])
        self.env.update(STATE="success", ACTOR="other-user")
        self.cli("verify", self.sha, expected=1)

    def test_mismatched_or_inconsistent_receipt_never_posts(self):
        self.cli("--no-release")
        path = self.receipts / (self.sha + ".json")
        original = path.read_text()
        for key, value in (("commit_sha", "0" * 40), ("tree_sha", "0" * 40), ("mode", "working-tree")):
            r = json.loads(original)
            r[key] = value
            path.write_text(json.dumps(r))
            self.cli("certify", self.sha, expected=1)
        r = json.loads(original)
        r["suites"]["shell"]["exit_code"] = 7
        path.write_text(json.dumps(r))
        self.cli("certify", self.sha, expected=1)
        self.assertFalse(Path(self.env["CALLS"]).exists())


if __name__ == "__main__":
    unittest.main()
