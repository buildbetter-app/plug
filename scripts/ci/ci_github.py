"""GitHub publication and fail-closed verification for the Plug installation."""
import json
from pathlib import Path
import re
import shutil
import tempfile

from ci_local import COUNTS, Error, REPO, SUITES, execute

CONTEXT = "plug/local-ci"
MARKER = "<!-- plug-local-ci-verification -->"
APP_ID = 2838989
BOT = "nikhil-s-buildbetter-remote-dev[bot]"


def totals(r):
    return {key: sum(s[key] for s in r["suites"].values()) for key in COUNTS}


def description(r):
    counts = totals(r)
    return (f"{', '.join(r['selected'])}: {counts['passed']} passed, {counts['failed']} failed, "
            f"{counts['ignored']} ignored in {r['duration_ms'] / 1000:.1f}s")


def summary(r):
    rows = [f"Commit \x60{r['commit_sha']}\x60 · tree \x60{r['tree_sha']}\x60",
            "", "| Suite | Result | Passed | Failed | Ignored | Time |",
            "|---|---|---:|---:|---:|---:|"]
    for name in SUITES:
        s = r["suites"][name]
        rows.append(f"| {name} | {s['status']} | {s['passed']} | {s['failed']} | "
                    f"{s['ignored']} | {s['duration_ms'] / 1000:.1f}s |")
    rows.extend(["", f"Total {r['duration_ms'] / 1000:.1f}s · PostgreSQL tests configured: "
                 f"{r['postgres_configured']} · receipt ID \x60{r['run_id']}\x60"])
    if r["artifacts"]:
        rows.extend(["", "#### SHA-256", "", "\x60\x60\x60text"])
        rows.extend(f"{v}  {k}" for k, v in sorted(r["artifacts"].items()))
        rows.append("\x60\x60\x60")
    return "\n".join(rows)


class Denied(Error):
    """The identity lacks permission for this particular API."""


class GitHub:
    def __init__(self, root, env):
        self.root, self.env = root, env
        skill = Path("~/.agents/skills/remote-dev-github-bot/scripts/gh-remote").expanduser()
        candidates = ["/tmp/plug-swarm/bin/gh-app", str(skill), "gh"]
        self.exe = env.get("PLUG_CI_GH") or next((p for p in candidates if shutil.which(p)), "gh")
        self.app_id = int(env.get("PLUG_CI_APP_ID", APP_ID))
        self.actor = env.get("PLUG_CI_STATUS_ACTOR", BOT)

    def api(self, method, path, payload=None):
        args = [self.exe, "api", "--method", method, f"repos/{REPO}/{path}", "--hostname", "github.com"]
        with tempfile.TemporaryDirectory() as directory:
            if payload is not None:
                body = Path(directory) / "request.json"
                body.write_text(json.dumps(payload))
                args += ["--input", str(body)]
            result = execute(args, self.root, self.env)
        if result.returncode:
            msg = result.stdout.lower()
            if any(reason in msg for reason in ("resource not accessible by",
                                                 "must authenticate via a github app",
                                                 "must authenticate as a github app",
                                                 "requires a github app")):
                raise Denied(f"{method} {path} denied for this GitHub identity")
            status = re.search(r"HTTP (\d{3})", result.stdout)
            raise Error(f"{method} {path} failed ({status[0] if status else 'gh exit ' + str(result.returncode)})")
        return json.loads(result.stdout)

    def remote_commit(self, sha, tree):
        try:
            remote = self.api("GET", f"git/commits/{sha}")
        except Error as e:
            raise Error(f"Cannot confirm {sha} on {REPO}. Push the commit to origin and check access. {e}") from e
        if remote["sha"] != sha or remote["tree"]["sha"] != tree:
            raise Error("GitHub's commit and tree do not match this checkout")

    def pr_head(self, pr, sha):
        if self.api("GET", f"pulls/{pr}")["head"]["sha"] != sha:
            raise Error(f"PR #{pr} no longer has the requested head")

    def pages(self, path):
        for page in range(1, 10001):
            rows = self.api("GET", f"{path}?per_page=100&page={page}")
            yield from rows
            if len(rows) < 100:
                return
        raise Error("GitHub pagination exceeded limit")

    def comment(self, pr, receipt, links):
        sha = receipt["commit_sha"]
        self.pr_head(pr, sha)
        methods = " · ".join(f"[{name}]({url})" for name, url in links.items())
        body = (f"{MARKER}\n**Local CI {receipt['status']}** on \x60{sha}\x60\n\n"
                f"{description(receipt)} · {methods}\n\nReceipt \x60{receipt['run_id']}\x60")
        path = f"issues/{pr}/comments"
        for row in self.pages(path):
            if row["user"]["login"] == self.actor and row["body"].startswith(MARKER + "\n"):
                self.api("PATCH", f"issues/comments/{row['id']}", {"body": body})
                return
        self.api("POST", path, {"body": body})

    def verify(self, sha, method):
        details = {}
        if method in ("auto", "check-run"):
            path = (f"commits/{sha}/check-runs?check_name=plug%2Flocal-ci&app_id={self.app_id}"
                    "&filter=latest&per_page=100")
            checks = self.api("GET", path)["check_runs"]
            matches = [c for c in checks if c["name"] == CONTEXT and c["head_sha"] == sha
                       and c["app"]["id"] == self.app_id]
            if matches:
                c = max(matches, key=lambda check: check["id"])
                details["check-run"] = dict(state=c["conclusion"] if c["status"] == "completed" else c["status"],
                                            id=c["id"], url=c["html_url"], app_id=c["app"]["id"],
                                            title=(c.get("output") or {}).get("title"))
        if method in ("auto", "status"):
            for s in self.pages(f"commits/{sha}/statuses"):
                if s["context"] == CONTEXT:
                    trusted = s["creator"]["login"] == self.actor
                    details["status"] = dict(state=s["state"] if trusted else "unexpected publisher",
                                             id=s["id"], url=s["url"], creator=s["creator"]["login"],
                                             description=s["description"])
                    break
        passed = bool(details) and all(d["state"] == "success" for d in details.values())
        return dict(repo=REPO, commit_sha=sha, context=CONTEXT, passed=passed, methods=details)


class Publication:
    def __init__(self, gh, sha, method):
        self.gh, self.sha, self.method = gh, sha, method
        self.check_id = None
        self.links = {}

    def status(self, state, desc):
        path = f"statuses/{self.sha}"
        payload = dict(context=CONTEXT, state=state, description=desc[:140])
        if "check-run" in self.links:
            payload["target_url"] = self.links["check-run"]
        return self.gh.api("POST", path, payload)

    def begin(self, run_id):
        for method in ("check-run", "status"):
            if self.method not in ("auto", method):
                continue
            try:
                if method == "check-run":
                    check = self.gh.api("POST", "check-runs",
                                        dict(name=CONTEXT, head_sha=self.sha, external_id=run_id,
                                             status="in_progress"))
                    self.check_id = check["id"]
                    self.links[method] = check["html_url"]
                    if check["app"]["id"] != self.gh.app_id:
                        raise Error("unexpected App ID on created check")
                else:
                    status = self.status("pending", "Local verification in progress")
                    self.links[method] = f"https://github.com/{REPO}/commit/{self.sha}/checks"
                    if status["creator"]["login"] != self.gh.actor:
                        raise Error("unexpected status publisher (check PLUG_CI_STATUS_ACTOR)")
            except Denied:
                if self.method != "auto":
                    raise
        if not self.links:
            raise Error("GitHub identity cannot write checks or statuses")

    def finish(self, receipt, success):
        state = "success" if success else "failure"
        failures = []
        for method in self.links:
            try:
                if method == "check-run":
                    self.gh.api("PATCH", f"check-runs/{self.check_id}", dict(status="completed", conclusion=state,
                                output=dict(title=description(receipt), summary=summary(receipt))))
                else:
                    self.status(state, description(receipt))
            except Error as e:
                failures.append(str(e))
        if failures:
            raise Error("Incomplete publication: " + ", ".join(failures))
