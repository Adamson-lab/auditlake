"""The 'lake': SQLite for zero-dependency demos (swap for Athena/BigQuery/Synapse in prod).
Every ingest batch is hash-chained so tampering with history is detectable (NIST 800-53 AU-9)."""
import hashlib
import json
import sqlite3
from datetime import datetime, timezone

from .normalize import FIELDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY, ts TEXT, cloud TEXT, actor TEXT, actor_type TEXT,
  source_ip TEXT, action TEXT, service TEXT, resource TEXT, region TEXT, outcome TEXT,
  row_hash TEXT, batch_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_actor ON events(actor);
CREATE TABLE IF NOT EXISTS batches (
  batch_id INTEGER PRIMARY KEY AUTOINCREMENT, ingested_at TEXT, source TEXT,
  n_events INTEGER, content_sha256 TEXT, prev_sha256 TEXT, chain_sha256 TEXT);
"""
GENESIS = "0" * 64


def connect(path=":memory:"):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def row_hash(ev):
    return hashlib.sha256(json.dumps([ev[f] for f in FIELDS]).encode()).hexdigest()


def _content_hash(hashes):
    return hashlib.sha256("".join(sorted(hashes)).encode()).hexdigest()


def ingest(conn, events, source="unknown"):
    """Insert new events (dedupe on event_id) and append one chained batch record."""
    fresh, seen = [], set()
    for ev in events:
        if ev["event_id"] in seen or conn.execute("SELECT 1 FROM events WHERE event_id=?", (ev["event_id"],)).fetchone():
            continue
        seen.add(ev["event_id"])
        fresh.append((ev, row_hash(ev)))
    if not fresh:
        return 0
    last = conn.execute("SELECT chain_sha256 FROM batches ORDER BY batch_id DESC LIMIT 1").fetchone()
    prev = last["chain_sha256"] if last else GENESIS
    content = _content_hash([h for _, h in fresh])
    chain = hashlib.sha256((prev + content).encode()).hexdigest()
    cur = conn.execute(
        "INSERT INTO batches(ingested_at,source,n_events,content_sha256,prev_sha256,chain_sha256) VALUES (?,?,?,?,?,?)",
        (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), source, len(fresh), content, prev, chain))
    bid = cur.lastrowid
    conn.executemany(
        "INSERT INTO events(%s,row_hash,batch_id) VALUES (%s)" % (",".join(FIELDS), ",".join("?" * (len(FIELDS) + 2))),
        [tuple(ev[f] for f in FIELDS) + (h, bid) for ev, h in fresh])
    conn.commit()
    return len(fresh)


def verify(conn):
    """Recompute every row hash, batch content hash and the chain. Returns (ok, problems)."""
    problems, prev = [], GENESIS
    for b in conn.execute("SELECT * FROM batches ORDER BY batch_id").fetchall():
        rows = conn.execute("SELECT * FROM events WHERE batch_id=?", (b["batch_id"],)).fetchall()
        hashes = []
        for r in rows:
            if row_hash(dict(r)) != r["row_hash"]:
                problems.append("batch %d: event %s modified" % (b["batch_id"], r["event_id"]))
            hashes.append(r["row_hash"])
        if len(rows) != b["n_events"]:
            problems.append("batch %d: expected %d events, found %d (deleted or added)" % (b["batch_id"], b["n_events"], len(rows)))
        if _content_hash(hashes) != b["content_sha256"]:
            problems.append("batch %d: content hash mismatch" % b["batch_id"])
        if b["prev_sha256"] != prev or hashlib.sha256((prev + b["content_sha256"]).encode()).hexdigest() != b["chain_sha256"]:
            problems.append("batch %d: chain broken" % b["batch_id"])
        prev = b["chain_sha256"]
    return (not problems), problems
