"""Exercise cross-request admission through real logical SQLite exports."""
import io
import itertools
import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch
from zipfile import ZipFile

from check_backup_scope import backup, paired_job, export_catalog as stateless_export
from core.backup_ledger import Inventory, export_catalog, initialize_ledger

NODES = frozenset(range(1, 6))
PAIR = frozenset({1, 2})
THIRD = frozenset({3})


def fixture(root, session, epoch, subsets):
    """Project one generated SQLite backup into catalogs with fixed records."""
    folder = root / f"{session}-{epoch}"
    folder.mkdir()
    paired_job(folder, f"{session}-{epoch}")
    paths = {}
    with closing(sqlite3.connect(folder / "before.db")) as source:
        for index, members in enumerate(subsets):
            path = folder / f"catalog-{index}.db"
            backup(source, path)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE export_scope (session TEXT, epoch INTEGER)")
                db.execute("INSERT INTO export_scope VALUES (?,?)", (session, epoch))
                db.executemany("DELETE FROM vault WHERE i=?", [(i,) for i in NODES - members])
            paths[members] = path
    return paths


def inspect_archive(archive, source):
    with ZipFile(io.BytesIO(archive)) as bundle:
        assert bundle.namelist() == ["catalog.db"] and bundle.testzip() is None
        image = bundle.read("catalog.db")
    with closing(sqlite3.connect(":memory:")) as restored, closing(sqlite3.connect(source)) as expected:
        restored.deserialize(image)
        assert restored.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        for query in ("SELECT session,epoch FROM export_scope",
                      "SELECT i,k FROM vault ORDER BY i", "SELECT i,c FROM shares ORDER BY i"):
            assert restored.execute(query).fetchall() == expected.execute(query).fetchall()


def ordered_pairs(ledger, catalogs):
    """Each schedule gets a distinct recipient. The oracle uses the subset labels."""
    counts = dict(both_admitted=0, second_blocked=0, first_blocked=0, both_blocked=0)
    additional = 0
    for index, (left, right) in enumerate(itertools.product(catalogs, repeat=2)):
        recipient = f"pair-{index}"
        first = export_catalog(ledger, recipient, "S", 7, (catalogs[left],))
        second = export_catalog(ledger, recipient, "S", 7, (catalogs[right],))
        admit_first = len(left) <= 2
        previous = left if admit_first else frozenset()
        admit_second = len(previous | right) <= 2
        assert first.prior == Inventory() and first.retained == second.prior
        assert second.prior.matched == previous
        assert (first.archive is not None) == admit_first
        assert (second.archive is not None) == admit_second
        assert second.retained.matched == (previous | right if admit_second else previous)
        if admit_first and not admit_second and len(right) <= 2:
            additional += 1
        if admit_first:
            counts["both_admitted" if admit_second else "second_blocked"] += 1
        else:
            counts["first_blocked" if admit_second else "both_blocked"] += 1
    # For a fixed union of size k, each node is in the first, second or both.
    assert counts["both_admitted"] == 1 + 5 * 3 + 10 * 3**2
    assert additional == 16**2 - counts["both_admitted"]
    assert sum(counts.values()) == 32**2
    return dict(schedules=sum(counts.values()), individually_admissible_pairs=16**2,
                additional_second_refusals=additional, **counts)


def trace(decision):
    return dict(prior=sorted(decision.prior.matched), external_keys=sorted(decision.external.keys),
                requested_keys=sorted(decision.requested.keys),
                admitted=decision.archive is not None, retained=sorted(decision.retained.matched))


def child(ledger, catalog, mode):
    recipient = mode
    if mode == "exit":
        # Terminate after SQLite commit, at entry to ZIP construction.
        with patch("core.backup_ledger._archive", side_effect=lambda *_: os._exit(73)):
            export_catalog(ledger, recipient, "S", 7, (catalog,))
        raise AssertionError("injected exit did not run")
    decision = export_catalog(ledger, recipient, "S", 7, (catalog,))
    assert decision.archive is not None
    inspect_archive(decision.archive, catalog)
    print(json.dumps(trace(decision)))


def restart(ledger, pair, third, mode):
    worker = subprocess.run([sys.executable, "-B", __file__, mode, str(ledger), str(pair)],
                            capture_output=True, text=True, timeout=30)
    assert worker.returncode == (73 if mode == "exit" else 0), worker.stderr
    refused = export_catalog(ledger, mode, "S", 7, (third,))
    assert refused.archive is None and refused.prior == refused.retained == Inventory(PAIR, NODES)
    retry = export_catalog(ledger, mode, "S", 7, (pair, pair))
    assert retry.retained == retry.prior == refused.retained
    inspect_archive(retry.archive, pair)
    return dict(worker_exit=worker.returncode, initial=json.loads(worker.stdout) if mode == "clean" else None,
                after_restart=trace(refused), duplicate_retry=trace(retry))


def split_inputs(root, ledger, catalogs):
    key_only = root / "keys.db"
    with closing(sqlite3.connect(catalogs[PAIR | THIRD])) as src:
        backup(src, key_only)
    with closing(sqlite3.connect(key_only)) as db, db:
        db.execute("DELETE FROM shares")
    records_only = catalogs[frozenset()]
    for name, sources in (("keys-first", (key_only, records_only)),
                          ("records-first", (records_only, key_only))):
        first = export_catalog(ledger, name, "S", 7, (sources[0],))
        inspect_archive(first.archive, sources[0])
        second = export_catalog(ledger, name, "S", 7, (sources[1],))
        assert not first.retained.matched and second.prior == first.retained
        assert second.archive is None and second.retained == first.retained
    return {"keys_first": "allow,deny", "records_first": "allow,deny"}


def fixed_policy(root, ledger, catalogs, unlisted):
    """Provision before use and compare against the standalone cardinality rule."""
    standalone = 0
    accepted = 0
    stricter = 0
    for index, (ids, path) in enumerate(catalogs.items()):
        target = root / f"standalone-{index}.zip"
        permitted = stateless_export(path.parent, (path.stem,), target, threshold=3)
        assert permitted == target.exists() == (len(ids) <= 2)
        standalone += int(permitted)
        result = export_catalog(ledger, f"fixed-{index}", "S", 7, (path,))
        assert (result.archive is not None) == ids.issubset(PAIR)
        if result.archive is not None:
            inspect_archive(result.archive, path)
            accepted += 1
        elif permitted:
            stricter += 1
    assert (standalone, accepted, stricter) == (16, 4, 12)
    only_keys = root / "outside-key.db"
    with closing(sqlite3.connect(catalogs[THIRD])) as db:
        backup(db, only_keys)
    with closing(sqlite3.connect(only_keys)) as db, db:
        db.execute("DELETE FROM shares")
    denied = export_catalog(ledger, "guard", "S", 7, (only_keys,))
    assert denied.archive is None and not denied.requested.matched
    assert export_catalog(ledger, "guard", "S", 8, (unlisted,)).archive is None
    external = Inventory(THIRD, frozenset())
    blocked = export_catalog(ledger, "report", "S", 7, (catalogs[PAIR],), external=external)
    assert blocked.archive is None and blocked.retained == external
    assert export_catalog(ledger, "report", "S", 7, (catalogs[PAIR],)).archive is None
    return dict(envelope=sorted(PAIR), catalogs=len(catalogs), admitted=accepted,
                standalone_admitted=standalone,
                additional_refusals=stricter, key_only_outside_blocked=True,
                unlisted_epoch_blocked=True, external_outside_persists=True)


def concurrent(ledger, pair, third):
    with ThreadPoolExecutor(max_workers=2) as pool:
        for index in range(20):
            recipient = f"race-{index}"
            barrier = Barrier(2)

            def submit(source):
                barrier.wait(timeout=10)
                return export_catalog(ledger, recipient, "S", 7, (source,))

            results = list(pool.map(submit, (pair, third)))
            [accepted] = [r for r in results if r.archive is not None]
            [denied] = [r for r in results if r.archive is None]
            assert accepted.prior == Inventory()
            assert accepted.retained == denied.prior == denied.retained
            assert len(denied.prior.union(denied.requested).matched) == 3
    return dict(rounds=20, independent_connections_per_round=2, exactly_one_approved=20)


def run(root):
    ledger = root / "ledger.db"
    initialize_ledger(ledger, nodes=5, t=2)
    fixed = root / "fixed.db"
    initialize_ledger(fixed, nodes=5, t=2, envelopes={("S", 7): PAIR})
    subsets = [frozenset(s) for n in range(6) for s in itertools.combinations(sorted(NODES), n)]
    catalogs = fixture(root, "S", 7, subsets)
    pair, third = catalogs[PAIR], catalogs[THIRD]
    clean = restart(ledger, pair, third, "clean")
    crash = restart(ledger, pair, third, "exit")

    # Already-held external material is charged even on a denied request.
    with_external = export_catalog(ledger, "outside", "S", 7, (pair,),
                                   external=Inventory(THIRD, NODES))
    repeated = export_catalog(ledger, "outside", "S", 7, (pair,))
    assert with_external.archive is repeated.archive is None
    assert repeated.prior == repeated.retained == Inventory(THIRD, NODES)
    assert export_catalog(ledger, "outside", "S", 7, (third,)).archive is not None

    # A previously completed external release is an observation, even when it
    # already exceeds the limit and the new request contains no keys.
    excess = Inventory(PAIR | THIRD, NODES)
    no_keys = (catalogs[frozenset()],)
    exceeded = export_catalog(ledger, "over-limit", "S", 7, no_keys, external=excess)
    omitted = export_catalog(ledger, "over-limit", "S", 7, no_keys)
    assert exceeded.archive is omitted.archive is None
    assert exceeded.retained == omitted.prior == omitted.retained == excess

    # The recipient with a prior charge is free to receive a separate sharing.
    next_epoch = fixture(root, "S", 8, [THIRD])[THIRD]
    other_session = fixture(root, "T", 7, [THIRD])[THIRD]
    for session, epoch, other in (("S", 8, next_epoch), ("T", 7, other_session)):
        decision = export_catalog(ledger, "clean", session, epoch, (other,))
        assert decision.prior == Inventory()
        inspect_archive(decision.archive, other)
        try:
            export_catalog(ledger, "clean", "S", 7, (pair, other))
        except ValueError as exc:
            assert "scope mismatch" in str(exc)
        else:
            raise AssertionError("mixed catalog accepted")
    assert export_catalog(ledger, "second", "S", 7, (third,)).archive is not None
    assert export_catalog(ledger, "clean", "S", 7, (third,)).archive is None
    try:
        initialize_ledger(ledger, nodes=5, t=3)
    except FileExistsError:
        pass
    else:
        raise AssertionError("reprovisioned an active ledger")
    missing = root / "missing.db"
    try:
        export_catalog(missing, "clean", "S", 7, (third,))
    except sqlite3.OperationalError:
        assert not missing.exists()
    else:
        raise AssertionError("absent ledger accepted")
    return dict(scope="one local SQLite ledger, trusted logical catalog IDs", n=5, t=2,
                clean_restart=clean, exit_before_delivery=crash,
                external_then_omitted=[trace(with_external), trace(repeated)],
                external_over_limit=[trace(exceeded), trace(omitted)],
                isolated_scopes=["recipient", "session", "epoch"],
                refused=["mixed_scope", "reinitialization", "missing_ledger"],
                split=split_inputs(root, ledger, catalogs), concurrent=concurrent(ledger, pair, third),
                fixed_policy=fixed_policy(root, fixed, catalogs, next_epoch),
                ordered_pairs=ordered_pairs(ledger, catalogs))


if __name__ == "__main__":
    if len(sys.argv) == 4:
        child(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[1])
    else:
        with TemporaryDirectory() as temp:
            result = run(Path(temp).resolve())
        Path(sys.argv[1]).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2))
