"""Local execution and receipt format for plug-ci (Python standard library)."""
import contextlib
import datetime
import fcntl
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid


REPO = "buildbetter-app/plug"
SUITES = ("rust", "shell", "build")
COUNTS = ("passed", "failed", "ignored")


class Error(RuntimeError):
    pass


def tool_env():
    env = os.environ.copy()
    # Git hooks can export GIT_INDEX_FILE, GIT_WORK_TREE, etc. Resolve each
    # checkout using only the explicit cwd. Do not allow replacement objects.
    for key in list(env):
        if key.startswith("GIT_") and key not in {"GIT_SSL_CAINFO", "GIT_SSH_COMMAND"}:
            del env[key]
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    for setting, exe, pattern in (
        ("PLUG_CI_RUST_BIN", "rustc", "/nix/store/*-rustc-1.95.0/bin"),
        ("PLUG_CI_CARGO_BIN", "cargo", "/nix/store/*-cargo-1.95.0/bin"),
        ("PLUG_CI_NODE_BIN", "node", "~/.local/share/paseo/node-v24*-linux-*/bin"),
    ):
        path = env.get(setting)
        if not path and not shutil.which(exe, path=env["PATH"]):
            paths = sorted(glob.glob(os.path.expanduser(pattern)))
            path = paths[-1] if paths else None
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
    bundles = sorted(glob.glob("/nix/store/*-nss-cacert-3.123/etc/ssl/certs/ca-bundle.crt"))
    ca = env.get("SSL_CERT_FILE") or (bundles[0] if bundles else None)
    if ca:
        for key in ("SSL_CERT_FILE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "CARGO_HTTP_CAINFO"):
            env.setdefault(key, ca)
    return env


def execute(args, cwd, env, *, seconds=60, output=subprocess.PIPE):
    return subprocess.run(["timeout", "-k", "10", str(seconds), *args], cwd=cwd, env=env,
                          stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                          text=True, errors="replace", check=False)


def git(cwd, env, *args):
    result = execute(["git", *args], cwd, env)
    if result.returncode:
        raise Error(f"git {args[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


def identity(root, env, ref):
    sha = git(root, env, "rev-parse", "--verify", "--end-of-options", ref)
    if git(root, env, "cat-file", "-t", sha) != "commit":
        raise Error("revision must name a commit")
    return sha, git(root, env, "rev-parse", sha + "^{tree}")


def check_origin(root, env):
    url = git(root, env, "remote", "get-url", "origin")
    if url.removesuffix(".git") not in {
        f"https://github.com/{REPO}", f"git@github.com:{REPO}", f"ssh://git@github.com/{REPO}"
    }:
        raise Error(f"certification requires origin to point to github.com/{REPO}")


@contextlib.contextmanager
def checkout(root, env, sha, working, scratch):
    if working:
        yield root
        return
    path = scratch / "checkout"
    git(root, env, "-c", "core.hooksPath=/dev/null", "worktree", "add", "--detach", str(path), sha)
    try:
        if git(path, env, "rev-parse", "HEAD") != sha or git(path, env, "status", "--porcelain"):
            raise Error("detached checkout did not match the requested clean commit")
        yield path
        if git(path, env, "diff", "--name-only", "HEAD", "--") or git(path, env, "rev-parse", "HEAD") != sha:
            raise Error("committed inputs changed during the run")
    finally:
        git(root, env, "worktree", "remove", "--force", str(path))


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o022:
        raise Error(f"receipt directory must be owned by you and protected against other writers: {path}")
    return path


@contextlib.contextmanager
def receipt_lock(directory, sha):
    with (directory / (sha + ".lock")).open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Error("another local run or publication holds this SHA's receipt lock") from None
        yield


def save(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        json.dump(data, tmp, sort_keys=True, indent=2, allow_nan=False)
        tmp.write("\n")
    os.replace(tmp.name, path)


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def ms(start):
    return (time.monotonic_ns() - start) // 1_000_000


def empty_suite():
    return dict(status="not_run", exit_code=None, duration_ms=0, passed=0, failed=0, ignored=0)


def toolchains(root, env):
    versions = {}
    for exe in ("rustc", "cargo", "node", "npm"):
        result = execute([exe, "--version"], root, env)
        versions[exe] = result.stdout.strip() if result.returncode == 0 else None
    return versions


def new_receipt(sha, tree, suites, working, env):
    return dict(schema_version=1, repo=REPO, commit_sha=sha, tree_sha=tree, run_id=uuid.uuid4().hex,
                mode="working-tree" if working else "commit", status="running", started_at=now(),
                finished_at=None, duration_ms=0, host=socket.gethostname(), toolchains={},
                postgres_configured=bool(env.get("PLUG_TEST_POSTGRES_URL")), selected=suites,
                suites={s: empty_suite() for s in SUITES}, artifacts={})


RUST_RESULT = re.compile(r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;")


def rust_counts(log):
    counts = [0, 0, 0]
    with log.open(errors="replace") as lines:
        for line in lines:
            match = RUST_RESULT.match(line)
            if match:
                counts = [a + int(b) for a, b in zip(counts, match.groups())]
    return dict(zip(COUNTS, counts))


def shell_counts(report):
    data = json.loads(report.read_text())
    return dict(passed=data["numPassedTests"], failed=data["numFailedTests"],
                ignored=data["numPendingTests"] + data.get("numTodoTests", 0))


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def release_files(target, shell):
    files = {name: target / "release" / name for name in ("plugd", "plug")}
    dist = shell / "dist"
    if not (dist / "index.html").is_file():
        raise Error("shell build did not produce dist/index.html")
    for path in sorted(dist.rglob("*")):
        if path.is_symlink():
            raise Error("unexpected symlink in release bundle")
        if path.is_file():
            files["plug-shell/dist/" + path.relative_to(dist).as_posix()] = path
    return files


def export_release(files, manifest, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Same filesystem so consumers see the entire verified release at once.
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        stage = Path(temp) / "release"
        for name, src in files.items():
            out = stage / name
            out.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, out)
            if digest(out) != manifest[name]:
                raise Error("artifact changed during export")
        save(stage / "sha256.json", manifest)
        stage.rename(dest)  # refuses to replace an existing nonempty directory


class Suites:
    def __init__(self, root, env, scratch, logs, receipt, export):
        self.root, self.shell, self.logs = root, root / "web/plug-shell", logs
        self.target, self.report = scratch / "target", logs / "vitest.json"
        self.receipt, self.export = receipt, export
        self.env = dict(env, RUSTFLAGS="-D warnings", CI="1", CARGO_TERM_COLOR="never",
                        CARGO_TARGET_DIR=str(self.target), CARGO_INCREMENTAL="0")
        for key in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                    "NODE_PATH", "GITHUB_TOKEN", "GH_TOKEN"):
            self.env.pop(key, None)
        self.installed = False
        self.shell_built = False

    def step(self, name, args, cwd):
        with (self.logs / (name + ".log")).open("w") as log:
            return execute(args, cwd, self.env, seconds=int(self.env.get("PLUG_CI_TIMEOUT", "3600")),
                           output=log).returncode

    def install(self):
        if self.installed:
            return 0
        rc = self.step("npm-ci", ["npm", "ci", "--no-audit", "--no-fund"], self.shell)
        self.installed = rc == 0
        return rc

    def shell_build(self):
        rc = self.step("shell-build", ["npm", "run", "build"], self.shell)
        self.shell_built = rc == 0
        return rc

    def rust(self, result):
        rc = self.step("rust", ["cargo", "test", "--workspace", "--locked"], self.root)
        result.update(rust_counts(self.logs / "rust.log"))
        return rc

    def shell_tests(self, result):
        rc = self.install()
        if rc:
            return rc
        rc = self.step("shell-tests", ["npm", "test", "--", "--run", "--reporter=json",
                                      "--outputFile=" + str(self.report)], self.shell)
        if self.report.exists():
            result.update(shell_counts(self.report))
        return rc or self.shell_build()

    def build(self):
        rc = self.step("release", ["cargo", "build", "--release", "--locked", "-p", "plugd",
                                   "-p", "plug-cli"], self.root)
        if not rc and not self.shell_built:
            rc = self.install() or self.shell_build()
        if not rc:
            files = release_files(self.target, self.shell)
            manifest = {name: digest(path) for name, path in files.items()}
            if self.export:
                export_release(files, manifest, self.export)
            self.receipt["artifacts"] = manifest
        return rc

    def run(self, name):
        result = self.receipt["suites"][name]
        start = time.monotonic_ns()
        print(f"Running {name} (logs in {self.logs})", flush=True)
        rc = 1
        try:
            if name == "rust":
                rc = self.rust(result)
            elif name == "shell":
                rc = self.shell_tests(result)
            else:
                rc = self.build()
            if not rc and name != "build" and (result["failed"] or not result["passed"]):
                raise Error(f"{name} did not produce a passing test summary")
        except (Error, OSError, ValueError, KeyError) as e:
            rc = 1
            print(f"{name}: {e}", file=sys.stderr)
        finally:
            result.update(status="passed" if rc == 0 else "failed", exit_code=rc, duration_ms=ms(start))
        print(f"{name}: {result['status']} (exit {rc})", flush=True)
