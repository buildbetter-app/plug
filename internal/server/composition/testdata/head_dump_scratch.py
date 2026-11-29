"""Prepare a disposable ledger or fingerprint its application tables without printing their contents."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

ROOT = Path("/tmp/plug-swarm/reports/pan-head-dump-controls")


def checksum(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def prepare(seed, expected):
    seed = seed.resolve(strict=True)
    if not seed.is_relative_to("/tmp/plug-swarm/control/deployed") or checksum(seed) != expected:
        raise ValueError("staged database path or SHA-256 mismatch")
    if any(Path(str(seed) + suffix).exists() for suffix in ("-journal", "-wal")):
        raise ValueError("staged database must be a closed SQLite backup")
    ROOT.mkdir(mode=0o700, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=ROOT))
    db = work / "ledger.db"
    original = (seed.parent / ".plug/config.yaml").read_text()
    cfg, n = re.subn(r"(?m)^dsn:[^\n]*$", lambda _: "dsn: " + str(db), original)
    cfg, m = re.subn(r"(?m)^listen:[^\n]*$", "listen: 127.0.0.1:0", cfg)
    if n != 1 or m != 1:
        raise ValueError("expected one DSN and one listener")
    (work / ".plug").mkdir()
    config = work / ".plug/config.yaml"
    config.write_text(cfg)
    src = sqlite3.connect(seed.as_uri() + "?mode=ro&immutable=1", uri=True)
    dst = sqlite3.connect(db)
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()
    if checksum(seed) != expected:
        raise ValueError("staged source changed during backup")
    receipt = {"source": str(seed), "source_sha256": expected, "backup_sha256": checksum(db),
               "config_sha256": checksum(config)}
    (work / "backup.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(work)


def state(db):
    db = db.resolve(strict=True)
    if db.parent.parent != ROOT or db.name != "ledger.db":
        raise ValueError("expected a prepared scratch database")
    con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    con.execute("BEGIN")
    h = hashlib.sha256()
    def frame(data):
        h.update(len(data).to_bytes(8, "big"))
        h.update(data)
    try:
        tables = con.execute("SELECT name,sql FROM sqlite_schema WHERE type='table' "
                             "AND name NOT LIKE 'sqlite_%' AND name!='active_lease' ORDER BY name")
        for name, ddl in tables:
            name_sql = '"' + name.replace('"', '""') + '"'
            frame(name.encode())
            frame(ddl.encode())
            columns = list(con.execute("PRAGMA table_info(" + name_sql + ")"))
            keys = [c[1] for c in sorted(columns, key=lambda c: c[5]) if c[5]]
            quoted = ['"' + k.replace('"', '""') + '"' for k in keys]
            for row in con.execute("SELECT * FROM " + name_sql + " ORDER BY " + (",".join(quoted) or "rowid")):
                frame(b"row")
                for value in row:
                    frame(type(value).__name__.encode())
                    if value is not None:
                        frame(value if isinstance(value, bytes) else str(value).encode())
    finally:
        con.close()
    print(h.hexdigest())


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 4 and sys.argv[1] == "prepare":
        prepare(Path(sys.argv[2]), sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == "state":
        state(Path(sys.argv[2]))
    else:
        raise SystemExit("prepare STAGED_DB SHA256 | state SCRATCH_DB")
