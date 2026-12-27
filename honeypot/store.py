"""The evidence locker: one SQLite file, data/honeypot.db.

sessions  one row per break-in
logins    every password tried
events    every command, what we answered, who answered, and its labels
api_calls every Opus request and what it cost
"""
import json
import sqlite3
import time
import uuid
from .settings import ROOT

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, started REAL, ended REAL, city TEXT, password TEXT, report TEXT);
CREATE TABLE IF NOT EXISTS logins(at REAL, username TEXT, password TEXT, worked INTEGER);
CREATE TABLE IF NOT EXISTS events(session_id TEXT, n INTEGER, seconds REAL, cwd TEXT, command TEXT,
                                  output TEXT, answered_by TEXT, labels TEXT);
CREATE TABLE IF NOT EXISTS api_calls(at REAL, purpose TEXT, tokens_in INTEGER, tokens_out INTEGER, cost REAL);
"""


class Store:
    def __init__(self, path=None):
        path = path or ROOT / "data" / "honeypot.db"
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # The ? marks matter: they keep attacker text as plain data, so it can't
    # change our SQL. Gluing strings together here would be SQL injection.
    def _do(self, sql, *values):
        with self.db:
            return self.db.execute(sql, values)

    def login(self, username, password, worked):
        self._do("INSERT INTO logins VALUES(?,?,?,?)", time.time(), username, password, int(worked))

    def start(self, city, password):
        sid = uuid.uuid4().hex[:12]
        self._do("INSERT INTO sessions VALUES(?,?,NULL,?,?,NULL)", sid, time.time(), city, password)
        return sid

    def event(self, sid, cwd, command, output, answered_by, labels):
        started = self._do("SELECT started FROM sessions WHERE id=?", sid).fetchone()[0]
        n = self._do("SELECT COUNT(*) FROM events WHERE session_id=?", sid).fetchone()[0] + 1
        self._do("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)", sid, n, round(time.time() - started, 1),
                 cwd, command, output, answered_by, json.dumps(labels))

    def end(self, sid, report=None):
        self._do("UPDATE sessions SET ended=COALESCE(ended,?), report=COALESCE(?,report) WHERE id=?",
                 time.time(), report, sid)

    def session(self, sid):
        row = self._do("SELECT * FROM sessions WHERE id=?", sid).fetchone()
        if not row:
            return None
        events = [dict(e) for e in self._do("SELECT * FROM events WHERE session_id=? ORDER BY n", sid)]
        for e in events:
            e["labels"] = json.loads(e["labels"])
        return {**dict(row), "events": events}

    def sessions(self, limit=50):
        ids = [r[0] for r in self._do("SELECT id FROM sessions ORDER BY started DESC LIMIT ?", limit)]
        return [self.session(i) for i in ids]

    def spend(self, purpose, tokens_in, tokens_out, cost):
        self._do("INSERT INTO api_calls VALUES(?,?,?,?,?)", time.time(), purpose, tokens_in, tokens_out, cost)

    def spent(self):
        return self._do("SELECT COALESCE(SUM(cost),0) FROM api_calls").fetchone()[0]
