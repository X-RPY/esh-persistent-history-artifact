"""Enumerate logical backup-generation scopes for one fixed 3-of-5 epoch.

The fixture keeps the five ciphertexts fixed in a post-retirement catalog and
varies only which pre-retirement key records are admitted.  It is a local
logical-catalog experiment.  It does not model a cloud provider or a physical
storage device.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidTag

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artifact" / "code" / "config"))
sys.path.insert(0, str(ROOT / "artifact" / "code"))

from core.aead import decrypt, encrypt  # noqa: E402
from core.shamir import (  # noqa: E402
    evaluate_polynomial,
    interpolate_at_zero,
    sample_polynomial,
    scalar_to_bytes,
)


def _recover(catalog: set[int], keys: dict[int, bytes], records: dict[int, bytes], aad: bytes,
             threshold: int, expected: int) -> tuple[int, bool, list[int]]:
    points: list[tuple[int, int]] = []
    auth_failures: list[int] = []
    for node in sorted(catalog):
        key = keys.get(node)
        if key is None:
            continue
        try:
            share = decrypt(key, records[node], aad + bytes([node]))
        except (InvalidTag, ValueError):
            auth_failures.append(node)
            continue
        points.append((node, int.from_bytes(share, "big")))
    recovered = len(points) >= threshold + 1
    if recovered:
        recovered = interpolate_at_zero(points[: threshold + 1], threshold) == expected
    return len(points), recovered, auth_failures


def _backup(source: sqlite3.Connection, destination: Path) -> None:
    with closing(sqlite3.connect(destination)) as copy:
        source.backup(copy)


def _read_database(path: Path) -> tuple[dict[int, bytes], dict[int, bytes]]:
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        keys = dict(db.execute("SELECT i,k FROM vault"))
        records = dict(db.execute("SELECT i,c FROM shares"))
        return keys, records


def run() -> dict:
    threshold = 2
    node_count = 5
    session = b"backup-generation-matrix"
    with TemporaryDirectory(prefix="esh-backup-generation-") as temp:
        root = Path(temp)
        expected = int.from_bytes(os.urandom(31), "big")
        polynomial = sample_polynomial(expected, threshold)
        keys = {node: os.urandom(32) for node in range(1, node_count + 1)}
        records = {
            node: encrypt(
                keys[node],
                scalar_to_bytes(evaluate_polynomial(polynomial, node)),
                session + bytes([node]),
            )
            for node in range(1, node_count + 1)
        }
        with closing(sqlite3.connect(root / "live.db")) as live:
            live.executescript(
                "CREATE TABLE shares(i INTEGER PRIMARY KEY,c BLOB);"
                "CREATE TABLE vault(i INTEGER PRIMARY KEY,k BLOB);"
            )
            live.executemany("INSERT INTO shares VALUES (?,?)", records.items())
            live.executemany("INSERT INTO vault VALUES (?,?)", keys.items())
            live.commit()
            _backup(live, root / "before.db")
            live.execute("DELETE FROM vault")
            live.commit()
            _backup(live, root / "after.db")

        key_snapshots = {}
        for node in range(1, node_count + 1):
            snapshot = root / f"before-node-{node}.db"
            with closing(sqlite3.connect(root / "before.db")) as before:
                _backup(before, snapshot)
            with closing(sqlite3.connect(snapshot)) as db:
                db.execute("DELETE FROM vault WHERE i<>?", (node,))
                db.commit()
            key_snapshots[node] = snapshot

        _, after_records = _read_database(root / "after.db")
        assert after_records == records

        rows = []
        for size in range(node_count + 1):
            for subset in itertools.combinations(range(1, node_count + 1), size):
                selected = set(subset)
                selected_keys = {}
                for node in selected:
                    key_rows, snapshot_records = _read_database(key_snapshots[node])
                    assert set(key_rows) == {node}
                    assert snapshot_records == records
                    selected_keys.update(key_rows)
                readable, recovered, auth_failures = _recover(
                    selected, selected_keys, after_records, session, threshold, expected
                )
                export_allowed = readable < threshold + 1
                assert recovered == (size >= threshold + 1)
                assert not auth_failures
                assert export_allowed == (not recovered)
                rows.append({
                    "key_generations": list(subset),
                    "readable_nodes": readable,
                    "recovered": recovered,
                    "export_allowed": export_allowed,
                    "authentication_failures": auth_failures,
                })

        # A wrong key and a modified ciphertext must not become share points.
        wrong_keys = dict(keys)
        wrong_keys[1] = os.urandom(32)
        tampered = dict(records)
        tampered[2] = tampered[2][:-1] + bytes([tampered[2][-1] ^ 1])
        readable, recovered, auth_failures = _recover(
            {1, 2, 3}, wrong_keys, tampered, session, threshold, expected
        )
        assert readable == 1 and not recovered
        assert sorted(auth_failures) == [1, 2]

    by_size = {
        str(size): {
            "catalogs": sum(len(row["key_generations"]) == size for row in rows),
            "recovered": sum(
                len(row["key_generations"]) == size and row["recovered"] for row in rows
            ),
            "export_allowed": sum(
                len(row["key_generations"]) == size and row["export_allowed"] for row in rows
            ),
        }
        for size in range(node_count + 1)
    }
    return {
        "experiment": "logical_backup_generation_matrix",
        "threshold": threshold,
        "node_count": node_count,
        "ciphertext_catalog": "fixed_post_retirement_records",
        "key_catalog": "subset_of_five_per_node_pre_retirement_snapshots",
        "catalogs_checked": len(rows),
        "recovered_catalogs": sum(row["recovered"] for row in rows),
        "export_allowed_catalogs": sum(row["export_allowed"] for row in rows),
        "by_key_generation_count": by_size,
        "tamper_control": {
            "wrong_key_and_modified_ciphertext_readable_nodes": 1,
            "recovered": False,
            "authentication_failures": [1, 2],
        },
        "evidence_boundary": [
            "All ciphertexts and keys are generated locally for one epoch.",
            "The matrix models logical catalog admission, not cloud backup governance.",
            "The matrix says nothing about physical erasure or independent hardware domains.",
        ],
        "rows_sha256": hashlib.sha256(
            json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "rows": rows,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_backup_generation_matrix.py OUTPUT.json")
    output = Path(sys.argv[1])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(run(), indent=2), encoding="utf-8")
    print("Checked 32 logical backup-generation catalogs and tamper controls.")
