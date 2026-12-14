# SPDX-License-Identifier: GPL-3.0-or-later
"""Packet log, audit trail and past rulesets, in SQLite."""
import contextlib
import json
import os
import sqlite3
import threading
import time

from .common import STATE, warn
from .model import Invalid
from .query import in_net

KEEP_REVS, KEEP_AUDIT, SEARCH_SECONDS, DAY = 50, 2000, 4, 86400
UNTAGGED = ("NULL", [], {})


class Store:
    """Packet log, audit trail and past rulesets. A failure here never stops the firewall."""

    def __init__(self, settings):
        self.settings = settings
        self.lock, self.read_lock = threading.Lock(), threading.Lock()
        path = os.path.join(STATE, "log.db")
        try:
            self._open(path)
        except sqlite3.DatabaseError as e:
            warn("log database unreadable, starting a new one:", e)
            os.replace(path, path + ".bad")
            for ext in ("-wal", "-shm"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path + ext)
            self._open(path)

    def _open(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")     # kind to SD cards; a power cut loses the last seconds of log
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS ev(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, rule TEXT, action TEXT,
                hook TEXT, iif TEXT, oif TEXT, fam INT, src TEXT, dst TEXT, proto TEXT, sport INT, dport INT);
            CREATE INDEX IF NOT EXISTS ev_ts ON ev(ts);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, who TEXT, what TEXT, detail TEXT);
            CREATE TABLE IF NOT EXISTS rev(rev INTEGER PRIMARY KEY, ts REAL, who TEXT, ruleset TEXT);""")
        # searches have their own connection, so a slow one never delays the firewall
        self.reader = sqlite3.connect(path, check_same_thread=False)
        self.reader.execute("PRAGMA query_only=1")
        self.reader.create_function("in_net", 2, in_net, deterministic=True)
        self.reader.set_progress_handler(lambda: time.monotonic() > self.deadline, 1000)
        self.deadline = float("inf")

    def run(self, sql, args=()):
        with self.lock:
            rows = self.db.execute(sql, args).fetchall()
            self.db.commit()
        return rows

    def read(self, sql, args=()):
        with self.read_lock:
            self.deadline = time.monotonic() + SEARCH_SECONDS
            try:
                return self.reader.execute(sql, args).fetchall()
            except sqlite3.OperationalError as e:
                if "interrupt" in str(e):
                    raise Invalid("The search takes too long. Narrow it, for example with age < 1h.") from None
                raise

    def event(self, e):
        self.run("INSERT INTO ev VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?)", (
            time.time(), e["rule"], e["action"], e["hook"], e["iif"], e["oif"], e["fam"], e["src"], e["dst"],
            e["proto"], e["sport"], e["dport"]))

    def audit(self, who, what, detail=""):
        warn(f"audit: {who}: {what} {detail}".rstrip())
        try:
            self.run("INSERT INTO audit VALUES(NULL,?,?,?,?)", (time.time(), who, what, detail[:1000]))
        except sqlite3.Error as e:
            warn("audit not stored:", e)

    def revision(self, rev, who, ruleset):
        try:
            self.run("INSERT OR REPLACE INTO rev VALUES(?,?,?,?)", (rev, time.time(), who, json.dumps(ruleset)))
        except sqlite3.Error as e:
            warn("revision not stored:", e)

    def prune(self):
        self.run("DELETE FROM ev WHERE ts < ? OR id <= (SELECT MAX(id) FROM ev) - ?", (time.time() - self.settings.keep_days * DAY, self.settings.keep_events))
        self.run("DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - ?", (KEEP_AUDIT,))
        self.run("DELETE FROM rev WHERE rev NOT IN (SELECT rev FROM rev ORDER BY rev DESC LIMIT ?)", (KEEP_REVS,))

    COLS = ("id", "ts", "rule", "action", "hook", "iif", "oif", "fam", "src", "dst", "proto", "sport", "dport", "tag")

    @staticmethod
    def _tagged(tags):
        return f"(SELECT ev.*, ({tags[0]}) AS tag FROM ev)", tags[1]

    def _rows(self, where, args, limit, tags=UNTAGGED):
        table, first = self._tagged(tags)
        rows = self.read(f"SELECT {','.join(self.COLS)} FROM {table} WHERE {where} ORDER BY id DESC LIMIT ?", (*first, *args, limit))
        return [dict(zip(self.COLS, r)) for r in rows]

    def after(self, last, limit=20):
        return self._rows("id > ?", (last,), limit)[::-1]

    def search(self, q, before, limit=100, tags=UNTAGGED, stats=True):
        out = {"hosts": q.hosts, "events": self._rows(f"({q.sql}) AND id < ?", (*q.args, before or 2 ** 62), limit, tags)}
        if stats and not before:
            where, args = q.sql, list(q.args)
            table, first = self._tagged(tags)
            if not q.timed:
                where, args = f"({where}) AND ts > ?", args + [time.time() - DAY]
            args = first + args
            # one pass over the log, then the totals: the filters and tags are evaluated once for each packet
            rows = self.read(f"SELECT src, dst, proto||COALESCE(' '||dport,''), rule, tag, COUNT(*), MAX(ts) FROM {table} WHERE {where} GROUP BY 1, 2, 3, 4, 5", args)

            def top(col, n=12):
                sums = {}
                for r in rows:
                    c, last = sums.get(r[col], (0, 0))
                    sums[r[col]] = c + r[5], max(last, r[6])
                return sorted(([k, c, last] for k, (c, last) in sums.items()), key=lambda x: (-x[1], str(x[0])))[:n]
            out["stats"] = {"total": sum(r[5] for r in rows), "day": not q.timed,
                            "sources": top(0), "targets": top(1), "ports": top(2), "rules": top(3), "tags": top(4, 50)}
        return out

    def labels(self, tags):
        """For every rule, the tags of the packets it logged in the last day: [tag, packets, last]."""
        table, first = self._tagged(tags)
        out = {}
        for rule, tag, n, last in self.read(f"SELECT rule, tag, COUNT(*) c, MAX(ts) FROM {table} WHERE ts > ? GROUP BY 1, 2 ORDER BY c DESC, 2", (*first, time.time() - DAY)):
            out.setdefault(rule, []).append([tag, n, last])
        return out

    def clear(self):
        """Forget the packets. The audit trail and the versions stay; ids keep growing."""
        with self.lock:
            n = self.db.execute("DELETE FROM ev").rowcount
            self.db.commit()
        return n

    def ruleset(self, rev):
        row = self.read("SELECT ruleset FROM rev WHERE rev=?", (rev,))
        if not row:
            raise Invalid("That version is no longer stored.")
        return json.loads(row[0][0])

    def history(self):
        return {"audit": [dict(zip(("ts", "who", "what", "detail"), r)) for r in self.read("SELECT ts,who,what,detail FROM audit ORDER BY id DESC LIMIT 200")],
                "revisions": [dict(zip(("rev", "ts", "who"), r)) for r in self.read("SELECT rev,ts,who FROM rev ORDER BY rev DESC")]}
