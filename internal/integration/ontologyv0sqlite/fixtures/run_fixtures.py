#!/usr/bin/env python3
"""Capture V0 on isolated child processes. Population requests live in population.json."""

import base64
import contextlib
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import traceback
import zipfile
from urllib.parse import urlsplit


ROOT, BINARY, PLUG, REHEARSAL, CATALOG = map(Path, sys.argv[1:])
PACKAGE = Path(__file__).parent
PRIVATE_ROOT = Path(os.environ["HOME"])
POPULATION = PACKAGE / "population.json"
MINIMAL_DOCUMENT = PACKAGE / "minimal-document.json"
DISCRIMINATOR = PACKAGE / "marked_discriminator.json"
RUN = Path(tempfile.mkdtemp(prefix="capture-", dir=ROOT))
COMMANDS = RUN / "commands.jsonl"
PROJECT = "v0-fixture"
SOURCE_ID = "ontology/v0-fixture"
SCOPE = {"type": "collection", "id": "v0-scope"}
F1 = "V0-F1-UNMARKED"
F2 = "V0-F2-MARKED"
F2R = "V0-F2R-MARKED-VIA-R"
F3 = "V0-F3-R"
F4 = "V0-F4-FRESH-PREG"
FULL_DUMP = "V0-X.F1.full-dump-after-restore"
C4_WIRE = "V0-X.C4.wire-shapes"
PRESENCE = {"mode": "presence_check", "challenge": "v0-fixture-presence", "proof": "disposable archive fixture"}


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, obj):
    path.write_bytes(canonical(obj) + b"\n")


def append(path, obj):
    with path.open("ab") as stream:
        stream.write(canonical(obj) + b"\n")


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def clean_env(home, **options):
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "TMPDIR": str(home),
        "V0_FIXTURE_ROOT": str(RUN),
        **{"V0_FIXTURE_" + key: str(val) for key, val in options.items()},
    }


def safe_command_options(options):
    return {key: ("<redacted>" if key == "DB" else str(value)) for key, value in options.items()}


def redacted(raw, options):
    for key in ("DB",):
        if key in options:
            raw = raw.replace(os.fsencode(options[key]), b"<redacted>")
    raw = re.sub(rb"""(?:file:)?/[^\s"'<>]*?(?:\.sqlite(?:-wal|-shm)?|\.db)(?=[?\s"'<>:,;)]|$)""", b"<redacted>", raw)
    raw = re.sub(rb"(?i)(?:postgres(?:ql)?|sqlite)://[^\s]+", b"<redacted>", raw)
    return re.sub(rb"plg_k_[0-9a-f]{32}_[A-Za-z0-9_-]{43}", b"<redacted>", raw)


def write_process_log(path, raw, options):
    clean = redacted(raw, options)
    path.write_bytes(clean)
    if clean != raw:
        append(RUN / "redactions.jsonl", {"path": str(path.relative_to(RUN)), "originalSha256": sha(raw)})
    return clean


def exec_logged(args, cwd, label, options=None, limit=45, allow_failure=False):
    args = [str(arg) for arg in args]
    options = options or {}
    begin = utc()
    wrapped = ["timeout", "-k", "10", str(limit), "bash", "-c", 'exec "$@"', "_", *args]
    with tempfile.TemporaryDirectory(prefix="child-", dir=PRIVATE_ROOT) as home:
        result = subprocess.run(wrapped, cwd=cwd, env=clean_env(home, **options), stdin=subprocess.DEVNULL, capture_output=True)
    out = write_process_log(cwd / (label + ".stdout"), result.stdout, options)
    err = write_process_log(cwd / (label + ".stderr"), result.stderr, options)
    logged = [Path(v).name if i and wrapped[i-1] == "-sqlite-backup" else v for i, v in enumerate(wrapped)]
    append(COMMANDS, dict(start=begin, end=utc(), exit=result.returncode, argv=logged, cwd=str(cwd), options=safe_command_options(options)))
    if not allow_failure:
        require(result.returncode == 0, f"{label}: exit {result.returncode}; {out.decode(errors='replace')}; {err.decode(errors='replace')}")
    return result.returncode


def tool(cwd, label, mode, **options):
    return exec_logged([BINARY, "-test.run=^TestFixtures$"], cwd, label, {"MODE": mode, **options})


class Peer:
    def __init__(self, cwd, label, hello, profile, bearer):
        self.cwd = cwd
        self.label = label
        self.endpoint = hello["endpoint"]
        self.bearer = bearer
        self.profile = profile
        self.seq = 0
        endpoint = urlsplit(self.endpoint)
        require(endpoint.scheme == "http" and endpoint.hostname == "127.0.0.1" and endpoint.port not in (None, 7788, 55433), self.endpoint)
        self.port = endpoint.port

    def call(self, method, params=None, errors=(), step=None, authenticated=True, request_id=None):
        self.seq += 1
        request_id = self.seq if request_id is None else request_id
        request = canonical({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        headers = {"Plug-RPC": "1", "Content-Type": "application/json", "Accept": "application/json"}
        if authenticated and self.bearer:
            headers["Authorization"] = "Bearer " + self.bearer
        begin = utc()
        try:
            conn.request("POST", "/rpc/v1", request, headers)
            reply = conn.getresponse()
            raw = reply.read()
        finally:
            conn.close()
        require(redacted(raw, {}) == raw and (not self.bearer or self.bearer.encode() not in raw),
                "fixture response contained redacted data")
        exchange = dict(
            start=begin, end=utc(), http=reply.status, step=step, authenticated=bool(authenticated and self.bearer),
            request=request.decode(), response=raw.decode(),
        )
        self.last_exchange = exchange
        append(self.cwd / (self.label + ".wire.jsonl"), exchange)
        response = json.loads(raw)
        if errors == "*":
            return response
        if errors:
            require(response.get("error", {}).get("data", {}).get("code") in errors, response)
            return response["error"]
        require(reply.status == 200 and response.get("id") == request_id and "result" in response, response)
        return response["result"]

    def dump(self, label, history="full"):
        path = self.cwd / (label + ".tar")
        tool(self.cwd, label, "cli", PROFILE=self.profile, URL=self.endpoint, ARCHIVE=path, HISTORY=history)
        return path


@contextlib.contextmanager
def host(cwd, label, db, profile, expected_id=None):
    options = {"MODE": "serve", "DB": str(db), "PROFILE": profile}
    command = [str(BINARY), "-test.run=^TestFixtures$"]
    started = utc()
    with tempfile.TemporaryDirectory(prefix="host-", dir=PRIVATE_ROOT) as home, tempfile.TemporaryFile(dir=home) as stderr:
        process = subprocess.Popen(command, cwd=cwd, env=clean_env(home, **options), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr)
        raw = b""
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                require(selector.select(35), "fixture listener did not become ready within 35 seconds")
            raw = process.stdout.readline()
            try:
                binding = json.loads(raw)
            except json.JSONDecodeError:
                raise RuntimeError(f"{label} did not publish its listener binding") from None
            require(binding.get("fixtureFile") == db.name and binding.get("storeId") and binding.get("incarnation"),
                    "disposable store identity not bound")
            require(expected_id is None or binding["storeId"] == expected_id, "cold reopen changed the store ID")
            bearer = None
            if profile == "scoped":
                handoff = Path(home) / ".fixture-bearer"
                require(stat.S_IMODE(handoff.stat().st_mode) == 0o600, "invalid fixture bearer permissions")
                bearer = handoff.read_text()
                handoff.unlink()
                require(bool(bearer), "fixture bearer was empty")
            peer = Peer(cwd, label, binding, profile, bearer)
            recorded_fields = ("endpoint", "storeId", "incarnation", "head", "sqlite", "go", "fixtureFile")
            save(cwd / (label + ".binding.json"), {**{key: binding[key] for key in recorded_fields}, "dsn": "<redacted>"})
            hello = peer.call("server.hello")
            require(hello["incarnation"] == binding["incarnation"], "wire hello did not match disposable store")
            yield peer
        finally:
            process.stdin.close()
            try:
                code = process.wait(15)
            except subprocess.TimeoutExpired:
                process.kill()
                code = process.wait()
                raise
            finally:
                stderr.seek(0)
                write_process_log(cwd / (label + ".stdout"), raw + process.stdout.read(), options)
                write_process_log(cwd / (label + ".stderr"), stderr.read(), options)
                append(COMMANDS, dict(start=started, end=utc(), exit=process.returncode, argv=command, cwd=str(cwd), options=safe_command_options(options)))
            require(code == 0 or "binding" not in locals(), f"{label} did not stop cleanly (exit {code})")


def ndjson(tar, name):
    return [json.loads(raw) for raw in tar.extractfile(name).read().splitlines() if raw]


def decode_json(data):
    if data is None:
        return None
    try:
        return json.loads(data)
    except (ValueError, TypeError, UnicodeError):
        return "hex:" + (data.encode() if isinstance(data, str) else data).hex()


def opened_sqlite(db):
    return contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True))


def diagnostics(db):
    with opened_sqlite(db) as conn:
        conn.execute("BEGIN")
        meta_columns = ("store_id", "incarnation", "schema_version", "head", "history_floor")
        meta = dict(zip(meta_columns, conn.execute("SELECT " + ", ".join(meta_columns) + " FROM meta").fetchone()))
        receipt_rows = conn.execute("SELECT * FROM replays ORDER BY scope").fetchall()
        receipt_bytes = sha(canonical([[v.hex() if isinstance(v, bytes) else v for v in row] for row in receipt_rows]))
        receipts = []
        for scope, rev, request, response, entry, post, finalized, pending in conn.execute(
            "SELECT scope, rev, request_hash, response, changeset, post, finalized, pending FROM replays ORDER BY scope"
        ):
            receipts.append(dict(scope=scope, revision=rev, requestHash=request, response=decode_json(response),
                                 changeset=decode_json(entry), post=decode_json(post), finalized=finalized, pending=pending))
        checkpoints = [dict(key=key, generation=generation, payload=decode_json(payload))
                       for key, generation, payload in conn.execute("SELECT key,generation,payload FROM checkpoints ORDER BY key")]
        counts = {table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                  for table in ("records", "versions", "changesets", "replays", "checkpoints", "core_sessions")}
        versions = [json.loads(row[0]) for row in conn.execute("SELECT data FROM versions ORDER BY key,rev")]
        history = [json.loads(row[0]) for row in conn.execute("SELECT data FROM changesets ORDER BY rev")]
        retained_rows = [conn.execute("SELECT data FROM " + table + " ORDER BY " + order).fetchall() for table, order in (("records", "key"), ("versions", "key,rev"), ("changesets", "rev"))]
        history_bytes = sha(canonical([[row[0].hex() if isinstance(row[0], bytes) else row[0] for row in table] for table in retained_rows]))
        coverage = {name: [[decode_json(v) if isinstance(v, bytes) else v for v in row] for row in conn.execute(f"SELECT * FROM {name} ORDER BY 1 LIMIT 30")]
                    for (name,) in conn.execute("SELECT name FROM sqlite_schema WHERE name IN ('scope_ready_epochs','edge_property_epochs')")}
    return {"meta": meta, "receipts": receipts, "receiptBytesSha256": receipt_bytes,
            "checkpoints": checkpoints, "counts": counts, "coverage": coverage, "versions": versions, "history": history, "historyBytesSha256": history_bytes}


def logical(path, db, write=True):
    with tarfile.open(path) as archive:
        manifest = json.load(archive.extractfile("manifest.json"))
        records = ndjson(archive, "records/native.ndjson")
        versions = ndjson(archive, "versions.ndjson")
        history = ndjson(archive, "changesets.ndjson")
        archive_versions, archive_history = len(versions), len(history)
        names = set(archive.getnames())
        extras = {name: json.load(archive.extractfile(name)) for name in names
                  if name.endswith(".json") and name not in ("manifest.json", "config/sources.json")}
    diag = diagnostics(db)
    if manifest["history"] == "head":
        versions, history = diag["versions"], diag["history"]
    title_ids = {}
    links = []
    source_row = None
    for record in records:
        body = record["body"]
        ident = record["ref"]["id"]
        if record["kind"] == "bead":
            name = body.get("name") or body.get("fields", {}).get("title")
            if name:
                title_ids[ident] = name
            links.extend({"from": ident, **link} for link in body.get("links", []))
            if "parent" in body and body["parent"]:
                links.append({"from": ident, "to": body["parent"], "kind": "parent"})
        if record["kind"] == "ontology":
            source_row = record
    for record in records:
        if record["kind"] != "edge":
            continue
        body = record["body"]
        links.append(body)
        source_id, target_id = body["source"]["id"], body["target"]["id"]
        title_ids[record["ref"]["id"]] = (
            "edge/" + body["relation"] + "/" + title_ids.get(source_id, source_id) + "/" + title_ids.get(target_id, target_id)
        )
    revision_keys = {"sourcerevision", "revision", "fromrevision", "torevision", "head", "ontologyrevision",
                     "coveragerevision", "migrationrevision", "firstrevision", "lastrevision",
                     "createdrevision", "updatedrevision", "baserevision"}
    store_values = {manifest["native_store_id"]: "$store", manifest["native_incarnation"]: "$incarnation"}
    h = int(manifest["native_head"])
    for version in versions:
        for key in ("Body", "Patch"):
            if version.get(key):
                version[key] = decode_json(base64.b64decode(version[key]))
    commitment_hash_fields = {
        "bodydigest", "configdigest", "edgesdigest", "mappingdigest", "plandigest",
        "sourcedigest", "coverage", "identity",
    }
    def norm(value, field=""):
        key = field.replace("_", "").lower()
        if key == "attemptid":
            return "$attempt"
        if key in revision_keys and str(value).isdigit():
            return f"r{int(value):d}"
        if isinstance(value, dict):
            projected = {title_ids.get(k, k): norm(v, k) for k, v in value.items()
                         if k not in ("requestHash", "bodyHash", "nativeDigest", "archiveDigest")}
            if value.get("kind") == "migration" and "changes" in projected:
                projected["changes"].sort(key=canonical)
                projected["chain"] = [re.sub(r"[0-9a-f]{64}$", "$chain-hash", part) for part in projected.get("chain", [])]
            return projected
        if isinstance(value, list):
            items = [norm(v, field) for v in value]
            if field == "history" and all(isinstance(row, dict) and {"id", "revision"} <= row.keys() for row in items):
                items.sort(key=canonical)
            return items
        if isinstance(value, str):
            if key in commitment_hash_fields and re.fullmatch(r"[0-9a-f]{64}", value):
                return f"${key}"
            if value in store_values:
                return store_values[value]
            if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", value):
                return "$time"
            return title_ids.get(value, value)
        return value
    def sorted_rows(rows):
        return sorted((norm(row) for row in rows), key=canonical)
    state = {"head": f"r{h}", "records": sorted_rows(records), "versions": sorted_rows(versions),
             "history": [norm(row) for row in history], "receipts": sorted_rows(diag["receipts"]),
             "links": sorted_rows(links), "checkpoints": sorted_rows(diag["checkpoints"])}
    encoded = canonical(state)
    if write:
        path.with_suffix(".logical.json").write_bytes(encoded)
        save(path.with_suffix(".diagnostic.json"), diag)
        if source_row:
            save(path.with_suffix(".ontology-source.json"), source_row)
    return dict(head=h, sqliteCounts=diag["counts"], records=len(records), versions=len(versions),
                history=len(history), receipts=len(diag["receipts"]), links=len(links),
                archiveHistoryMode=manifest["history"], archiveVersions=archive_versions, archiveHistory=archive_history,
                sha256=sha(encoded), dumpSha256=sha(path.read_bytes()),
                storeId=manifest["native_store_id"], incarnation=manifest["native_incarnation"],
                sourceSha256=sha(canonical(source_row["body"])) if source_row else None,
                receiptBytesSha256=diag["receiptBytesSha256"],
                sourceMarker=source_row["body"].get("migrationRevision") if source_row else None,
                retainedHistoryBytesSha256=diag["historyBytesSha256"], coverageSha256=sha(canonical(diag["coverage"])),
                nativeMembers=sorted(extras))


def physical(db):
    result = dict(dbSha256=sha(db.read_bytes()), bytes=db.stat().st_size,
                  wal={suffix: Path(str(db) + suffix).stat().st_size if Path(str(db) + suffix).exists() else None
                       for suffix in ("-wal", "-shm")})
    require(result["wal"]["-wal"] in (None, 0), result)
    return result


def same_snapshot(initial, reopened):
    require(initial == reopened, {"pre_close": initial, "cold": reopened})


def status(cell, state, proof, **detail):
    receipt = {"cell": cell, "status": state, "proof": proof, **detail}
    save(RUN / cell / "cell.json", receipt)
    print(cell, state, flush=True)


def ontology(peer, scope=None):
    params = {"_meta": {"scope": scope}} if scope else {"project": PROJECT}
    return {
        "get": peer.call("ontology.get", params),
        "describe": peer.call("ontology.describe", {**params, "type": "issue"}),
        "schema": peer.call("ontology.schema", {**params, "type": "issue"}),
        "check": peer.call("ontology.check", params),
    }


def populate(peer):
    corpus = json.loads(POPULATION.read_bytes())
    require(corpus["project"] == PROJECT, "corpus project changed")
    refs = {}
    def resolve(value):
        if isinstance(value, dict):
            if list(value) == ["$ref"]:
                return refs[value["$ref"]]
            return {k: resolve(v) for k, v in value.items()}
        if isinstance(value, list):
            return [resolve(v) for v in value]
        return value
    for step in corpus["steps"]:
        reply = peer.call(step["method"], resolve(step["params"]), step=step["step"])
        if step["method"] == "bead.create":
            refs[step["step"]] = reply["results"][0]["ref"]
    save(peer.cwd / "population-refs.json", refs)


def item_name(item):
    return item.get("name") or item.get("title") or item.get("fields", {}).get("title")


def unmarked_read(peer):
    onto = ontology(peer)
    require(onto["check"].get("ok"), onto["check"])
    plan = peer.call("ontology.plan", {"document": onto["get"]["document"], "project": ""})
    changes = plan["changes"]
    marker = changes["document"].get("migrationRevision", changes["migration"].get("migrationRevision"))
    require(marker is None, {"expectedMarker": None, "plan": changes})
    page = peer.call("bead.ready", {"limit": 50})
    items = page["items"]
    order = [item_name(item) for item in items]
    age_case = [name for name in order if name in {"Recent P4", "Old P3 first", "Old P0 second"}]
    require(age_case == ["Recent P4", "Old P3 first", "Old P0 second"], {"order": order, "ageCase": age_case})
    require("Closed P1" not in order and "Claimed P2" not in order and "Blocked P0" not in order, order)
    return {"ontology": onto, "ready_order": order, "age_case": age_case, "marker": marker}



def restore_public(peer, seed):
    raw = seed.read_bytes()
    with tarfile.open(seed) as archive:
        manifest_data = archive.extractfile("manifest.json").read()
    def request(step, payload, key):
        return peer.call("admin.restore." + step,
                         {**payload, "humanPresence": PRESENCE,
                          "_meta": {"idempotencyKey": f"{key:032x}", "agent": "v0-fixture-bootstrap"}})
    result = request("begin", {"manifest": json.loads(manifest_data), "history": "head"}, 0x201)
    identity = result["restoreId"]
    request("chunk", {"restoreId": identity, "page": 0, "data": base64.b64encode(raw).decode(), "sha256": sha(raw)}, 0x202)
    finish = request("finish", {"restoreId": identity, "manifestSha256": sha(manifest_data.rstrip(b"\n"))}, 0x203)
    require(finish["state"] == "complete", finish)

def probe_full_dump(peer, db):
    folder = RUN / FULL_DUMP
    require(folder.is_dir(), "full dump receipt directory is unavailable")
    with opened_sqlite(db) as conn:
        floor = int(conn.execute("SELECT history_floor FROM meta").fetchone()[0])
    require(floor == 1, "full dump probe requires the floor-1 restore")
    response = peer.call("admin.dump", {
        "history": "full", "humanPresence": PRESENCE,
        "_meta": {"project": PROJECT, "agent": "v0-fixture-archive"},
    }, errors="*", step=FULL_DUMP)
    save(folder / "wire.json", peer.last_exchange)
    code = response.get("error", {}).get("data", {}).get("code")
    known = code == "internal_error"
    status(FULL_DUMP, "RED", "public-wire", historyFloor=floor, observedCode=code, baselineMatch=known,
           expected="A typed truncated-history error from full admin.dump after the floor-1 restore.",
           observed="Full-history dump returned internal_error rather than a typed truncated-history error." if known else "Full-history dump differed from the pinned adverse observation.",
           wire="wire.json", wireSha256=sha((folder / "wire.json").read_bytes()))
    return known


def f1(cwd):
    db = cwd / "fixture.sqlite"
    with host(cwd, "bootstrap", db, "stock") as peer:
        template = peer.dump("empty-template", "head")
        seed = cwd / "seed.tar"
        tool(cwd, "author-restore-input", "seed", TEMPLATE=template, ARCHIVE=seed)
        restore_public(peer, seed)
    with host(cwd, "warm", db, "stored") as peer:
        populate(peer)
        warm_read = unmarked_read(peer)
        require(probe_full_dump(peer, db), "full dump adverse baseline changed")
        warm = logical(peer.dump("warm.dump", "head"), db)
        require(warm["sourceMarker"] is None and warm["records"] == 10, warm)
    first_physical = physical(db)
    with host(cwd, "cold", db, "stored", warm["storeId"]) as peer:
        cold_read = unmarked_read(peer)
        edition2 = json.loads(MINIMAL_DOCUMENT.read_bytes())
        peer.call("ontology.plan", {"document": edition2}, errors=("invalid_params", "unsupported"),
                  step="edition-2-on-installed-source")
        cold = logical(peer.dump("cold.dump", "head"), db)
    same_snapshot(warm, cold)
    require(warm_read == cold_read, "cold reopen changed public ontology/ready contents")
    status(F1, "PASS", "public-wire", warm=warm, cold=cold, afterWarm=first_physical, afterCold=physical(db),
           readyOrder=warm_read["ready_order"], ageCase=warm_read["age_case"], migrationRevision=None)
    return db


def f2(cwd, source):
    require(source is not None, "F1 prerequisite was not established")
    db = cwd / "fixture.sqlite"
    with opened_sqlite(source) as conn, contextlib.closing(sqlite3.connect(db)) as target:
        conn.backup(target)
    with host(cwd, "probe", db, "stored") as peer:
        before = logical(peer.dump("before.dump", "head"), db)
        current = peer.call("ontology.get", {"project": ""})
        expect = [{"ref": {"id": SOURCE_ID, "branch": 0}, "revision": current["revision"]}]
        doc = current["document"]
        key = "10000000000000000000000000000001"
        inject = peer.call("ontology.plan", {"document": {**doc, "migrationRevision": before["head"] + 1}, "expect": expect},
                           errors=("invalid_params",), step="marker-is-not-an-ontology-document-member")
        doc["workflows"]["issue"]["ready_order"] = [
            {"field": "fields.priority", "direction": "asc"}, {"field": "createdAt", "direction": "asc"}, {"field": "id", "direction": "asc"},
        ]
        candidate = peer.call("ontology.plan", {"document": doc, "expect": expect}, errors="*", step="ordinary-declared-ready-order")
        if "result" in candidate:
            plan = candidate["result"]
            require(plan["changes"]["document"].get("migrationRevision") is None, plan)
            if plan["changes"]["ready"]:
                digest = plan["planDigest"]
                applied = peer.call("ontology.apply", {
                    "planDigest": digest, "expect": expect,
                    "humanPresence": {"mode": "presence_check", "challenge": digest, "proof": digest}, "_meta": {"idempotencyKey": key},
                }, errors="*", step="apply-declared-order-with-plan-digest")
                save(cwd / "apply-response.json", applied)
        doc["workflows"]["issue"].pop("ready_order", None)
        doc["types"]["issue"]["fields"]["reviewed"] = {"type": "boolean", "default": False}
        ordinary = peer.call("ontology.plan", {"document": doc, "expect": expect}, errors="*", step="ordinary-field-plan")
        if "result" in ordinary and ordinary["result"]["changes"]["ready"]:
            digest = ordinary["result"]["planDigest"]
            peer.call("ontology.apply", {
                "planDigest": digest, "expect": expect,
                "humanPresence": {"mode": "presence_check", "challenge": digest, "proof": digest}, "_meta": {"idempotencyKey": key},
            }, errors="*", step="ordinary-field-apply")
        after = logical(peer.dump("after.dump", "head"), db)
        require(after["sourceMarker"] is None, after)
    r = json.loads((RUN / F3 / "cell.json").read_bytes())
    marked = {"cell": F3, "receipt": "../" + F3 + "/cell.json", "status": r["status"]}
    if r["status"] == "PASS":
        marked.update(sourceMarker=r["warm"]["sourceMarker"], declaredReadyOrder=r["publicRead"]["readyOrder"])
    status(F2, "NOT_RUN", "public-wire",
           reason="The scope migration route is the marker writer at this head. ontology.plan/apply has no marker member.",
           markerWriter={"sets": "internal/integration/scoperehearsal/prepare.go:88-89",
                         "checks": "internal/core/scopemigration/plan.go:27"},
           existingControl="//internal/integration/scoperehearsal:scoperehearsal_test",
           markedExplicitInsideR=marked, markerFieldRefusal=inject, ordinaryPlan=candidate, before=before, after=after)


def f3(cwd, source):
    require(source is not None, "F1 prerequisite was not established")
    f1_dir = source.parent
    row = json.loads((f1_dir / "warm.dump.ontology-source.json").read_bytes())
    doc = row["body"]["base"]
    doc["workflows"]["issue"]["ready_order"] = [
        {"field": "fields.priority", "direction": "asc"}, {"field": "createdAt", "direction": "asc"}, {"field": "id", "direction": "asc"},
    ]
    for transition in doc["workflows"]["issue"].get("transitions", []):
        for i, guard in enumerate(transition.get("guards", [])):
            if guard.get("kind") == "not_template":
                transition["guards"][i] = {"kind": "field_equals", "field": "fields.template", "value": False}
    primary = json.loads(DISCRIMINATOR.read_bytes())["expected"]["marked"]["field"]
    doc["types"]["issue"]["fields"]["reviewed"] = primary
    doc["types"]["collection"] = {**doc["types"]["issue"], "name": "Collection", "ready_eligible": False}
    doc["scope_types"] = {"collection": {"node_type": "collection", "active": {"status_categories": ["unstarted"]}}}
    doc["edge_kinds"] = {"assignment": {}}
    doc["scope_relations"] = {"ownership": {
        "source_types": ["issue"], "target_scope_types": ["collection"], "edge_kind": "assignment", "directed": True,
        "indexes": [{"name": "current-members", "key": ["target_ref"], "include": ["source_ref"], "predicate": {"active": True}}],
        "membership": {"active": {"min": 1, "max": 1}, "overlay": {"mode": "all_agree"}}
    }}
    specification = cwd / "migration-spec.json"
    save(specification, {"ontologyId": SOURCE_ID, "candidate": {"base": doc}, "membership": {
        "time": utc(), "principal": {"kind": "system", "id": "rehearsal"},
        "relation": "ownership", "edgeKind": "assignment", "targetType": "collection", "sourceTypes": ["issue"],
        "targets": {PROJECT: {"id": SCOPE["id"]}},
    }})
    trial = cwd / "rehearsal"
    exec_logged([REHEARSAL, "-sqlite-backup", source, "-spec", specification, "-out", trial], cwd, "rehearsal", limit=80)
    rehearsal = json.loads((trial / "report.json").read_bytes())
    plan = json.loads((trial / "plan.json").read_bytes())
    with tarfile.open(f1_dir / "warm.dump.tar") as archive:
        members = {record["ref"]["id"]: item_name(record["body"]) for record in ndjson(archive, "records/native.ndjson") if record["kind"] == "bead"}
    member_names = sorted(members[edge["source"]["id"]] for edge in plan["edges"])
    require(member_names == sorted(members.values()), {"memberNames": member_names})
    membership = {"scope": PROJECT, "type": SCOPE["type"], "members": member_names}
    (cwd / "scope-members.logical.json").write_bytes(canonical(membership))
    db = trial / "shadow.sqlite"
    before_open = physical(db)
    local = cwd / "local-open"
    (local / ".plug").mkdir(parents=True)
    config = local / ".plug" / "config.yaml"
    config.write_text(f"driver: sqlite\npath: ../rehearsal/{db.name}\n")
    (local / "config.redacted.yaml").write_text(f"driver: sqlite\npath: <redacted>\n# fixture file: {db.name}\n")
    try:
        exit_code = exec_logged([PLUG, "--json", "ready"], local, "unmarked-local", allow_failure=True)
    finally:
        config.unlink()
    refusal = (local / "unmarked-local.stderr").read_text()
    require(exit_code == 1 and refusal.rstrip() == "use --server to access this migrated ledger with its configured authorization policy", refusal)
    tool(local, "unmarked-local-typed", "local-typed", DB=db)
    typed = json.loads((local / "unmarked-local-typed.stdout").read_bytes().splitlines()[0])
    require(typed["message"] == refusal.rstrip() and typed["code"] == "unsupported", typed)
    reads, snapshots, state = [], [], []
    for label in ("warm", "cold"):
        expected_id = snapshots[0]["storeId"] if snapshots else None
        with host(cwd, label + "-auth", db, "scoped", expected_id) as peer:
            who = peer.call("auth.whoami", errors=("method_not_found",))
            caps = peer.call("node.capabilities")
            ready = peer.call("bead.ready", {"limit": 50, "_meta": {"scope": SCOPE}})
            unsigned = peer.call("bead.ready", {"limit": 50, "_meta": {"scope": SCOPE}}, errors=("unauthenticated", "forbidden", "not_found"), authenticated=False)
            scope_ontology = ontology(peer, SCOPE)
            require(caps.get("typedScopeSelectors") and caps.get("defaultScope") == SCOPE, caps)
            order = [item_name(item) for item in ready["items"]]
            require([name for name in order if name in {"Recent P4", "Old P3 first", "Old P0 second"}] ==
                    ["Old P0 second", "Old P3 first", "Recent P4"], order)
            reads.append(dict(whoamiCode=who["data"]["code"], capabilities=caps, readyOrder=order, unsignedCode=unsigned["data"]["code"], ontology=scope_ontology))
        with host(cwd, label + "-archive", db, "scoped-archive", expected_id) as peer:
            snap = logical(peer.dump(label + ".dump", "head"), db)
            snapshots.append(snap)
        generation = diagnostics(db)["coverage"]["scope_ready_epochs"]
        require(any(int(row[1]) == rehearsal["commitment"]["revision"] and row[2] == SOURCE_ID for row in generation),
                {"coverage": generation, "revision": rehearsal["commitment"]["revision"]})
        state.append(physical(db))
    same_snapshot(*snapshots)
    require(reads[0] == reads[1], "cold reopen changed the authenticated scope record")
    require(snapshots[0]["sourceMarker"] == rehearsal["commitment"]["revision"] == 13 and rehearsal["memberships"] == 9, {"archive": snapshots[0], "report": rehearsal})
    status(F3, "PASS", "public-wire/CLI", warm=snapshots[0], cold=snapshots[1], beforeOpen=before_open, stopped=state,
           rehearsal=rehearsal, publicRead=reads[0], refusal=typed, membersSha256=sha(canonical(membership)))
    return db


def copy_pinned(source, target, pin):
    observed = physical(source)
    require(observed["dbSha256"] == pin, "source fixture diverged from its pin")
    shutil.copyfile(source, target)
    require(physical(target)["dbSha256"] == physical(source)["dbSha256"] == pin, "discriminator copy digest differs")
    return pin


def read_discriminator(peer, selector, names):
    meta = {"scope": selector} if selector else {"project": PROJECT}
    onto = ontology(peer, selector)
    plan = peer.call("ontology.plan", {"document": onto["get"]["document"], "_meta": meta}, errors="*")
    source_history = peer.call("ontology.history", {"after": 1, "_meta": meta})
    source_revision = onto["get"]["revision"]
    require(onto["describe"]["revision"] == source_revision, "ontology reads disagreed on the source revision")
    require("result" in plan, plan)
    marker = plan["result"]["changes"]["document"].get("migrationRevision")
    if marker is not None:
        require(any(row["revision"] == source_revision == marker and row["kind"] == "migration" for row in source_history["revisions"]),
                {"marker": marker, "sourceRevision": source_revision, "history": source_history})
    ready = peer.call("bead.ready", {"limit": 50, "_meta": meta})
    items = {item_name(item): item for item in ready["items"]}
    reviewed = onto["schema"]["properties"]["fields"]["properties"].get("reviewed")
    if reviewed is not None:
        reviewed = {key: reviewed[key] for key in ("type", "default")}
    return {"order": [name for name in items if name in names], "marker": marker, "field": reviewed}, items


def exact_commit(exchange):
    raw = exchange["response"]
    prefix = re.match(r'^\{"jsonrpc":"2\.0","id":\d+,"result":', raw)
    require(prefix is not None, "write did not return a commit payload")
    _, size = json.JSONDecoder().raw_decode(raw[prefix.end():])
    return raw[prefix.end():prefix.end() + size].encode()


def f2r(cwd, unmarked, marked):
    require(unmarked is not None and marked is not None, "F1/F3 prerequisite was not established")
    expected = json.loads(DISCRIMINATOR.read_bytes())
    (cwd / "expected.json").write_bytes(DISCRIMINATOR.read_bytes())
    f1 = json.loads((RUN / F1 / "cell.json").read_bytes())
    f3 = json.loads((RUN / F3 / "cell.json").read_bytes())
    pins = {"unmarked": f1["afterCold"]["dbSha256"], "marked": f3["stopped"][-1]["dbSha256"]}
    proven = {}
    cases = (
        ("unmarked", unmarked, "stored", None),
        ("marked", marked, "scoped-archive", SCOPE),
    )
    for label, source, profile, selector in cases:
        lane = cwd / label
        lane.mkdir()
        db = lane / "fixture.sqlite"
        preopen = copy_pinned(source, db, pins[label])
        want = expected["expected"][label]
        with host(lane, "warm", db, profile) as peer:
            observed, items = read_discriminator(peer, selector, set(want["order"]))
            target_id = items[expected["target"]]["id"]
            request = {"id": {"id": target_id}, "fields": expected["fields"],
                       "_meta": {"agent": "v0-discriminator", "idempotencyKey": expected["idempotencyKey"]}}
            request["_meta"].update({"scope": selector} if selector else {"project": PROJECT})
            point = {"id": request["id"]}
            prior_doc = peer.call("bead.get", point, step="discriminator-before")
            before_fields = prior_doc["bead"]["fields"]
            if want["field"] is None:
                require("reviewed" not in before_fields, "unmarked field unexpectedly present")
            else:
                require(before_fields.get("reviewed") is want["field"]["default"], "marked default differed")
            before = logical(peer.dump("before.dump", "head"), db)
            original = peer.call("bead.update", request, errors="*", step="discriminator-update", request_id=501)
            original_exchange = peer.last_exchange
            observed["write"] = "accepted" if "result" in original else original["error"]["data"]["code"]
            require(observed == want, {"observed": observed, "expected": want})
            after_doc = peer.call("bead.get", point, step="discriminator-after")
            if label == "marked":
                require(after_doc["bead"]["fields"].get("reviewed") is expected["fields"]["reviewed"], after_doc)
                (lane / "accepted.result.json").write_bytes(exact_commit(original_exchange))
            else:
                require(after_doc == prior_doc, "unmarked field refusal modified the node")
            after = logical(peer.dump("after.dump", "head"), db)
            delta = int(label == "marked")
            require(after["head"] == before["head"] + delta and after["receipts"] == before["receipts"] + delta,
                    "discriminator write head or receipt delta differs")
            if not delta:
                same_snapshot(before, after)
        with host(lane, "cold", db, profile, after["storeId"]) as peer:
            readback, _ = read_discriminator(peer, selector, set(want["order"]))
            require(readback == {key: val for key, val in want.items() if key != "write"}, readback)
            cold_before = logical(peer.dump("before-replay.dump", "head"), db)
            replay = peer.call("bead.update", request, errors="*", step="discriminator-cold-replay", request_id=501)
            replay_exchange = peer.last_exchange
            require(replay_exchange["request"] == original_exchange["request"], "cold replay request bytes changed")
            if label == "marked":
                replayed = exact_commit(replay_exchange)
                require(replay.get("_meta", {}).get("replayed") is True and replayed == exact_commit(original_exchange),
                        "cold replay commit bytes differed")
                (lane / "replay.result.json").write_bytes(replayed)
            else:
                require(replay.get("error", {}).get("data", {}).get("code") == want["write"], replay)
            cold_doc = peer.call("bead.get", point, step="discriminator-readback")
            require(cold_doc == after_doc, "cold replay altered readback")
            cold_after = logical(peer.dump("after-replay.dump", "head"), db)
        same_snapshot(after, cold_before)
        same_snapshot(cold_before, cold_after)
        proven[label] = {"initialDbSha256": preopen, "physicalAfterCold": physical(db),
                         "observed": observed, "fieldBefore": before_fields.get("reviewed"),
                         "fieldAfter": after_doc["bead"]["fields"].get("reviewed"), "acceptedPayloadSha256": sha(exact_commit(original_exchange)) if delta else None,
                         "replayPayloadSha256": sha(replayed) if delta else None, "replayHeadDelta": 0, "replayReceiptDelta": 0,
                         "afterWrite": after, "afterReplay": cold_after}
    require(proven["marked"]["observed"] != proven["unmarked"]["observed"], "marked and unmarked discriminator agreed")
    status(F2R, "PASS", "public-wire", profiles=proven, expectedSha256=sha(DISCRIMINATOR.read_bytes()),
           provenance={"corpusSha256": sha(POPULATION.read_bytes()), "unmarkedCell": F1, "rehearsalCell": F3,
                       "rehearsalPlanDigest": f3["rehearsal"]["commitment"]["planDigest"], "copyBeforeOpen": pins})


def f4(cwd):
    db = cwd / "fixture.sqlite"
    exact_document = MINIMAL_DOCUMENT
    document = json.loads(exact_document.read_bytes())
    require(document["format"] == "plug.ontology/2", document)
    expected_names = sorted(json.loads(CATALOG.read_bytes()))
    save(cwd / "catalog-methods.json", expected_names)
    (cwd / "minimal-document.json").write_bytes(exact_document.read_bytes())
    with host(cwd, "stock-target", db, "stock") as peer:
        peer.call("rpc.methods")
        for method in ("node.capabilities", "ontology.get", "ontology.describe", "ontology.schema", "ontology.check", "ontology.plan"):
            peer.call(method, {"document": document} if method == "ontology.plan" else {}, errors=("method_not_found",))
        stock = logical(peer.dump("stock.dump"), db)
    with host(cwd, "warm-target", db, "genesis", stock["storeId"]) as peer:
        baseline = logical(peer.dump("before.dump"), db)
        same_snapshot(stock, baseline)
        require(baseline["head"] == 0 and baseline["receipts"] == 0 and baseline["records"] == 0, baseline)
        discovery = peer.call("rpc.methods")
        discovered = peer.call("rpc.discover")
        names = sorted(discovery["methods"])
        require(names == sorted(row["name"] for row in discovered["methods"]), "registry method lists differ")
        hello = peer.call("server.hello")
        require(hello["methodsHash"] == discovery["methodsHash"] == discovered["methodsHash"], "registry method hash differs")
        comparison = {"mounted": names, "catalog": expected_names, "catalogOnly": sorted(set(expected_names) - set(names)),
                      "mountedOnly": sorted(set(names) - set(expected_names)), "methodsHash": discovery["methodsHash"]}
        save(cwd / "registry-comparison.json", comparison)
        results = {}
        methods = [
            ("node.capabilities", {}),
            ("ontology.get", {"project": PROJECT}),
            ("ontology.describe", {"project": PROJECT, "type": "issue"}),
            ("ontology.schema", {"project": PROJECT, "type": "issue"}),
            ("ontology.check", {"project": PROJECT}),
            ("ontology.plan", {"document": document}),
            ("principal.get", {}), ("attestation.submit", {}), ("identity.enroll", {}),
        ]
        for method, params in methods:
            results[method] = peer.call(method, params, errors="*")
        reads = ("ontology.get", "ontology.describe", "ontology.schema", "ontology.check")
        require(all(method in names for method in reads + ("ontology.plan",)), comparison)
        require(all(results[method].get("error", {}).get("data", {}).get("code") == "not_found" for method in reads), results)
        require(results["ontology.plan"].get("error", {}).get("data", {}).get("code") == "not_found" and results["ontology.plan"]["error"]["data"].get("hint") == "protected ontology source is absent", results["ontology.plan"])
        negatives = ("node.capabilities", "principal.get", "attestation.submit", "identity.enroll")
        require(all(results[method].get("error", {}).get("data", {}).get("code") in ("method_not_found", "unsupported") for method in negatives), results)
        after = logical(peer.dump("after.dump"), db)
        same_snapshot(baseline, after)
    first_physical = physical(db)
    with host(cwd, "cold-target", db, "genesis", baseline["storeId"]) as peer:
        cold = logical(peer.dump("cold.dump"), db)
        same_snapshot(baseline, cold)
    status(F4, "PASS", "public-wire", before=baseline, after=after, cold=cold, afterWarm=first_physical, afterCold=physical(db),
           responseCodes={method: response["error"]["data"]["code"] for method, response in results.items()},
           methodsHash=discovery["methodsHash"], mounted=len(names), catalog=len(expected_names))


def member_shape(obj, key):
    if not isinstance(obj, dict) or key not in obj:
        return "omitted"
    value = obj[key]
    if value is None:
        return "null"
    if value == []:
        return "[]"
    return "present:" + canonical(value).decode()


def c4_wire(cwd, source):
    """Read-only C4 observation on a pinned copy of the retained F1 fixture.

    It records two public wire shapes that the logical exports leave open:
    the version Ref.branch shape returned by history.get, and the r1 restore
    changeset as returned by ontology.history, the public route that returns
    changesets for the protected source. It writes nothing; the head is checked
    from two independent process bindings.
    """
    require(source is not None, "F1 prerequisite was not established")
    f1 = json.loads((RUN / F1 / "cell.json").read_bytes())
    db = cwd / "fixture.sqlite"
    pin = copy_pinned(source, db, f1["afterCold"]["dbSha256"])
    meta = {"project": PROJECT}
    with host(cwd, "observe", db, "stored") as peer:
        before = json.loads((cwd / "observe.binding.json").read_bytes())["head"]
        ready = peer.call("bead.ready", {"limit": 50, "_meta": meta}, step="locate-record")
        items = {item_name(item): item for item in ready["items"]}
        require("Recent P4" in items, "Recent P4 is not visible on the public ready page")
        ref = {"id": items["Recent P4"]["id"]}
        # The stock composition does not mount history.versions; record that
        # fact and take the as-of revision from the public point read instead.
        versions_probe = peer.call("history.versions", {"ref": ref, "_meta": meta}, errors="*", step="history-versions-probe")
        versions_mounted = "result" in versions_probe
        point = peer.call("bead.get", {"id": ref, "_meta": meta}, step="record-revision")
        as_of = int(point["bead"]["revision"])
        version_reply = peer.call("history.get", {"ref": ref, "asOf": {"revision": as_of}, "_meta": meta}, errors="*", step="history-get")
        version_exchange = peer.last_exchange
        version = version_reply.get("result")
        history_reply = peer.call("ontology.history", {"after": 0, "_meta": meta}, errors="*", step="ontology-history")
        history_exchange = peer.last_exchange
        source_history = history_reply.get("result")
        floor_reply, floor_exchange = None, None
        refusal = history_reply.get("error", {}).get("data", {})
        if refusal.get("code") == "cursor_expired" and isinstance(refusal.get("details", {}).get("floor"), int):
            # A restored store keeps history from its floor. Read the route at
            # the floor to record what it can still return.
            floor_reply = peer.call("ontology.history", {"after": refusal["details"]["floor"], "_meta": meta}, errors="*",
                                    step="ontology-history-at-floor")
            floor_exchange = peer.last_exchange
    with host(cwd, "verify", db, "stored") as peer:
        after = json.loads((cwd / "verify.binding.json").read_bytes())["head"]
    require(str(before) == str(after), {"headBefore": before, "headAfter": after})
    require(version is not None, {"historyGet": version_reply})
    r1 = [row for row in source_history["revisions"] if str(row.get("revision")) == "1"] if source_history is not None else []
    if source_history is None:
        require(floor_reply is not None and "result" in floor_reply, {"ontologyHistory": history_reply, "atFloor": floor_reply})
        restore = {"returned": False,
                   "refusal": {"after": 0, "code": refusal.get("code"), "details": refusal.get("details")},
                   "atFloor": {"after": refusal["details"]["floor"],
                               "revisionsReturned": [row.get("revision") for row in floor_reply["result"]["revisions"]],
                               "responseSha256": sha(floor_exchange["response"].encode())},
                   "note": "r1 is not publicly returned by ontology.history on this fixture: the native restore retains history "
                           "from floor 1, so after=0 refuses cursor_expired and after>=1 excludes r1. No inference about other routes."}
    elif r1:
        entry = r1[0]
        restore = {
            "returned": True,
            "kind": entry.get("kind"),
            "chainShape": member_shape(entry, "chain"),
            "eventsShape": member_shape(entry, "events"),
            "changeRefs": [change.get("ref") for change in entry.get("changes") or []],
            "projection": "ontology.history keeps only changes to the protected source ref and drops events "
                          "(internal/core/ontologyops/reads.go:319-345); a nil chain is rewritten to [] "
                          "(reads.go:352-354). This is a projected changeset, not the raw history row.",
        }
    else:
        restore = {"returned": False, "revisionsReturned": [row.get("revision") for row in source_history["revisions"]],
                   "note": "r1 not returned by ontology.history on this fixture; no inference about other routes"}
    status(C4_WIRE, "PASS", "public-wire", fixtureCopyOf=F1, pinnedDbSha256=pin,
           headBefore=before, headAfter=after,
           historyVersionsProbe={"route": "history.versions", "mounted": versions_mounted,
                                 "error": None if versions_mounted else versions_probe.get("error", {}).get("data", {}).get("code")},
           historyGet={"route": "history.get", "ref": "Recent P4", "asOfRevision": as_of, "versionRevision": version.get("revision"),
                       "refShape": member_shape(version.get("ref"), "branch"),
                       "ref": version.get("ref"), "responseSha256": sha(version_exchange["response"].encode())},
           ontologyHistory={"route": "ontology.history", "params": {"after": 0, "_meta": meta},
                            "responseSha256": sha(history_exchange["response"].encode()), "r1": restore},
           statusMeaning="PASS means the read-only observation executed with an unchanged head; the recorded shapes are facts, not a parity verdict")


def run(cell, action, *args):
    cwd = RUN / cell
    cwd.mkdir()
    try:
        return action(cwd, *args)
    except Exception as exc:
        (cwd / "failure.txt").write_bytes(redacted(traceback.format_exc().encode(), {}))
        refused_prerequisite = cell in (F2, F2R, F3) and any(arg is None for arg in args)
        status(cell, "NOT_RUN" if refused_prerequisite else "RED", "public-wire/CLI", reason=redacted(str(exc).encode(), {}).decode(errors="replace"))
        return None


if __name__ == "__main__":
    inputs = {"runner": Path(__file__), "population": POPULATION, "minimalDocument": MINIMAL_DOCUMENT,
              "catalogMethods": CATALOG, "discriminator": DISCRIMINATOR, "host": BINARY, "plug": PLUG, "scopeRehearsal": REHEARSAL}
    save(RUN / "inputs.json", {name + "Sha256": sha(path.read_bytes()) for name, path in inputs.items()})
    (RUN / POPULATION.name).write_bytes(POPULATION.read_bytes())
    print(f"V0_FIXTURE_CAPTURE={RUN.name}", flush=True)
    (RUN / FULL_DUMP).mkdir()
    initial = run(F1, f1)
    marked = run(F3, f3, initial)
    run(F2, f2, initial)
    run(F2R, f2r, initial, marked)
    run(F4, f4)
    run(C4_WIRE, c4_wire, initial)
    if not (RUN / FULL_DUMP / "cell.json").exists():
        status(FULL_DUMP, "NOT_RUN", "public-wire", reason="F1 did not reach the full dump probe")
    results = [json.loads((RUN / cell / "cell.json").read_bytes()) for cell in (F1, F2, F2R, F3, F4, C4_WIRE, FULL_DUMP)]
    save(RUN / "results.json", results)
    if os.environ.get("V0_FIXTURE_BUNDLE") == "1":
        with zipfile.ZipFile(ROOT / "outputs.zip", "x", compression=zipfile.ZIP_DEFLATED) as bundle:
            for path in sorted(RUN.rglob("*")):
                if path.is_file():
                    bundle.write(path, path.relative_to(ROOT))
    sys.exit(any(row["status"] == "RED" for row in results[:-1]) or not results[-1].get("baselineMatch"))
