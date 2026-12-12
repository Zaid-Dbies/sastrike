"""Research Center store: topics to watch and suggestions surfaced about them, persisted in the same
sqlite file as `kb/store.py`'s GlobalKB (`cfg.kb_path() / "global.sqlite"`), in separate tables
(`research_topics`, `research_suggestions`) so the two stores never collide.

Nothing is adopted here: `set_status` only records the user's approve/reject
call for later phases, and `is_rejected` is the memory that keeps a rejected suggestion from being
re-suggested."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from sastrike.kb.sqlite_private import connect_private
from sastrike.research.schemas import Suggestion, Topic

_SCHEMA = """
CREATE TABLE IF NOT EXISTS research_topics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, kind TEXT NOT NULL, ecosystem TEXT, version TEXT,
    source TEXT NOT NULL DEFAULT 'user',
    UNIQUE(name, ecosystem)
);
CREATE TABLE IF NOT EXISTS research_suggestions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, content TEXT NOT NULL,
    reason TEXT NOT NULL, sources_json TEXT NOT NULL, stack TEXT, category TEXT,
    content_hash TEXT NOT NULL, validated INTEGER, status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_research_suggestions_status ON research_suggestions(status);
CREATE INDEX IF NOT EXISTS idx_research_suggestions_content_hash ON research_suggestions(content_hash);
"""


def content_hash(kind: str, content: str) -> str:
    """sha256 of `kind + "\\n" + normalised content` -- whitespace-insensitive so a suggestion that is
    re-worded with only different spacing/newlines still matches a previously rejected one."""
    normalised = " ".join(content.split())
    return hashlib.sha256(f"{kind}\n{normalised}".encode("utf-8")).hexdigest()


def _topic(row: sqlite3.Row) -> Topic:
    return Topic(
        id=row["id"], name=row["name"], kind=row["kind"], ecosystem=row["ecosystem"],
        version=row["version"], source=row["source"],
    )


def _suggestion(row: sqlite3.Row) -> Suggestion:
    return Suggestion(
        id=row["id"], kind=row["kind"], title=row["title"], content=row["content"], reason=row["reason"],
        sources=json.loads(row["sources_json"]), stack=row["stack"], category=row["category"],
        content_hash=row["content_hash"],
        validated=None if row["validated"] is None else bool(row["validated"]),
        status=row["status"],
    )


class ResearchStore:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    @classmethod
    def open(cls, path: Path) -> ResearchStore:
        return cls(connect_private(path, _SCHEMA))

    def close(self) -> None:
        self.conn.close()

    def add_topic(self, t: Topic) -> int:
        """Idempotent on (name, ecosystem): re-adding the same pair updates the row in place and returns
        its id rather than erroring or duplicating. Two protections: a `suggested` topic never overwrites a
        row the user added themselves (`source='user'`), and a known version is never replaced by None."""
        existing = self.conn.execute(
            "SELECT id, version, source FROM research_topics WHERE name = ? AND ecosystem IS ?",
            (t.name, t.ecosystem),
        ).fetchone()
        with self.conn:
            if existing is not None:
                if existing["source"] == "user" and t.source != "user":
                    return int(existing["id"])
                version = t.version if t.version is not None else existing["version"]
                self.conn.execute(
                    "UPDATE research_topics SET kind = ?, version = ?, source = ? WHERE id = ?",
                    (t.kind, version, t.source, existing["id"]),
                )
                return int(existing["id"])
            cur = self.conn.execute(
                "INSERT INTO research_topics (name, kind, ecosystem, version, source) VALUES (?,?,?,?,?)",
                (t.name, t.kind, t.ecosystem, t.version, t.source),
            )
            return int(cur.lastrowid)

    def remove_topic(self, name: str) -> int:
        with self.conn:
            return self.conn.execute("DELETE FROM research_topics WHERE name = ?", (name,)).rowcount

    def topics(self) -> list[Topic]:
        rows = self.conn.execute("SELECT * FROM research_topics ORDER BY name ASC").fetchall()
        return [_topic(r) for r in rows]

    def save_suggestions(self, run_id: str, items: list[Suggestion]) -> None:
        now = datetime.now(UTC).isoformat()
        with self.conn:
            for s in items:
                self.conn.execute(
                    "INSERT INTO research_suggestions (id, run_id, kind, title, content, reason, sources_json, "
                    "stack, category, content_hash, validated, status, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (s.id, run_id, s.kind, s.title, s.content, s.reason, json.dumps(s.sources), s.stack,
                     s.category, s.content_hash, None if s.validated is None else int(s.validated),
                     s.status, now),
                )

    def suggestions(self, status: str | None = None) -> list[Suggestion]:
        if status is None:
            rows = self.conn.execute(
                "SELECT * FROM research_suggestions ORDER BY created_at ASC, id ASC"
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM research_suggestions WHERE status = ? ORDER BY created_at ASC, id ASC",
                (status,),
            ).fetchall()
        return [_suggestion(r) for r in rows]

    def set_status(self, suggestion_id: str, status: str) -> bool:
        with self.conn:
            rowcount = self.conn.execute(
                "UPDATE research_suggestions SET status = ? WHERE id = ?", (status, suggestion_id)
            ).rowcount
        return rowcount > 0

    def has_hash(self, hash_: str) -> bool:
        """True when ANY stored suggestion (new, approved or rejected) has this content hash -- the same
        content is never suggested twice."""
        return self.conn.execute(
            "SELECT 1 FROM research_suggestions WHERE content_hash = ? LIMIT 1", (hash_,),
        ).fetchone() is not None

    def is_rejected(self, hash_: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM research_suggestions WHERE content_hash = ? AND status = 'rejected' LIMIT 1",
            (hash_,),
        ).fetchone() is not None
