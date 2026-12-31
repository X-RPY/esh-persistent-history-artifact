"""Local admission of logical SQLite exports for one trusted PSS roster policy.

The caller binds authenticated recipients to stable IDs, supplies canonical
session/epoch metadata and reconciles any holdings outside this gate. Only the
selected logical rows leave the gate. The ledger stores identifiers, not data.
"""
from __future__ import annotations

import io
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile


@dataclass(frozen=True)
class Inventory:
    keys: frozenset[int] = frozenset()
    records: frozenset[int] = frozenset()

    def union(self, other: Inventory) -> Inventory:
        return Inventory(self.keys | other.keys, self.records | other.records)

    @property
    def matched(self) -> frozenset[int]:
        return self.keys & self.records


@dataclass(frozen=True)
class Decision:
    prior: Inventory
    external: Inventory
    requested: Inventory
    retained: Inventory
    archive: bytes | None


def _validate_nodes(group, nodes):
    if any(type(i) is not int or not 1 <= i <= nodes for i in group):
        raise ValueError("node outside policy roster")


def initialize_ledger(path: Path, *, nodes: int, t: int,
                      envelopes: dict[tuple[str, int], frozenset[int]] | None = None) -> None:
    """Provision once. Reopening for normal admissions never creates a ledger."""
    if type(nodes) is not int or type(t) is not int or not 0 <= t < nodes:
        raise ValueError("invalid roster or exposure limit")
    rules = []
    for (session, epoch), members in (envelopes or {}).items():
        if not isinstance(session, str) or not session or session.strip() != session:
            raise ValueError("invalid envelope session")
        if type(epoch) is not int or epoch < 0 or len(members) > t:
            raise ValueError("invalid epoch or oversized envelope")
        _validate_nodes(members, nodes)
        rules.append((session, epoch, json.dumps(sorted(members))))
    path.touch(exist_ok=False)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE policy (nodes INTEGER, exposure_limit INTEGER, fixed INTEGER)")
        db.execute("INSERT INTO policy VALUES (?, ?, ?)", (nodes, t, envelopes is not None))
        db.execute("""
            CREATE TABLE envelopes (
                session TEXT, epoch INTEGER, members TEXT, PRIMARY KEY (session, epoch)
            ) WITHOUT ROWID
        """)
        db.executemany("INSERT INTO envelopes VALUES (?, ?, ?)", rules)
        db.execute("""
            CREATE TABLE holdings (
                recipient TEXT, session TEXT, epoch INTEGER,
                kind TEXT CHECK (kind IN ('key', 'record')), node INTEGER,
                PRIMARY KEY (recipient, session, epoch, kind, node)
            ) WITHOUT ROWID
        """)


def _read_rows(sources: tuple[Path, ...], session: str, epoch: int):
    """Capture each source once. Count and re-encode exactly this row image."""
    keys, records = {}, {}
    for source in sources:
        uri = source.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("BEGIN")
            if db.execute("SELECT session, epoch FROM export_scope").fetchall() != [(session, epoch)]:
                raise ValueError("catalog scope mismatch")
            for query, rows in (("SELECT i,k FROM vault", keys), ("SELECT i,c FROM shares", records)):
                for node, value in db.execute(query):
                    if type(node) is not int or not isinstance(value, bytes) or not value:
                        raise ValueError("invalid catalog row")
                    if rows.setdefault(node, value) != value:
                        raise ValueError("conflicting rows for one node and epoch")
    return keys, records


def _archive(session: str, epoch: int, keys: dict, records: dict) -> bytes:
    """Materialize only approved rows, excluding source files and their old pages."""
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
            CREATE TABLE export_scope (session TEXT, epoch INTEGER);
            CREATE TABLE vault (i INTEGER PRIMARY KEY, k BLOB);
            CREATE TABLE shares (i INTEGER PRIMARY KEY, c BLOB);
        """)
        db.execute("INSERT INTO export_scope VALUES (?,?)", (session, epoch))
        db.executemany("INSERT INTO vault VALUES (?,?)", keys.items())
        db.executemany("INSERT INTO shares VALUES (?,?)", records.items())
        db.commit()
        image = db.serialize()
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as output:
        output.writestr("catalog.db", image)
    return buffer.getvalue()


def export_catalog(ledger: Path, recipient: str, session: str, epoch: int,
                   sources: tuple[Path, ...], *, external: Inventory = Inventory()) -> Decision:
    """Reserve all approved IDs before returning a ZIP. Refusals carry no bytes.

    A new external observation describes access that has already happened.
    Retain it even when the proposed export would exceed the policy limit.
    """
    for identity in (recipient, session):
        if not isinstance(identity, str) or not identity or identity.strip() != identity:
            raise ValueError("expected canonical recipient and session IDs")
    if type(epoch) is not int or epoch < 0 or not sources:
        raise ValueError("expected one epoch and a nonempty catalog")
    scope = (recipient, session, epoch)
    keys, records = _read_rows(sources, session, epoch)
    requested = Inventory(frozenset(keys), frozenset(records))
    external = Inventory(frozenset(external.keys), frozenset(external.records))
    uri = ledger.resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=15)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        [(nodes, limit, fixed)] = db.execute("SELECT nodes, exposure_limit, fixed FROM policy").fetchall()
        rows = db.execute("""
            SELECT kind, node FROM holdings WHERE recipient=? AND session=? AND epoch=?
        """, scope).fetchall()
        prior = Inventory(frozenset(i for kind, i in rows if kind == "key"),
                          frozenset(i for kind, i in rows if kind == "record"))
        for group in (external.keys, external.records, requested.keys, requested.records):
            _validate_nodes(group, nodes)
        known = prior.union(external)
        candidate = known.union(requested)
        allowed = len(candidate.matched) <= limit
        if fixed:
            rule = db.execute("SELECT members FROM envelopes WHERE session=? AND epoch=?",
                              (session, epoch)).fetchone()
            allowed = allowed and rule is not None and candidate.keys <= set(json.loads(rule[0]))
        retained = candidate if allowed else known
        for kind, added in (("key", retained.keys - prior.keys),
                            ("record", retained.records - prior.records)):
            db.executemany("INSERT INTO holdings VALUES (?,?,?,?,?)",
                           ((*scope, kind, i) for i in added))

    # Commit precedes delivery. A crash or encoding failure can overcount but
    # cannot leave a returned archive uncharged. A retry deduplicates by ID.
    archive = _archive(session, epoch, keys, records) if allowed else None
    return Decision(prior, external, requested, retained, archive)
