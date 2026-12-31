"""Profile-S end-to-end run on the real history path.

The prototype used to keep each epoch key beside the records it protects, so a
snapshot of the data volume carried the keys too.  This experiment runs the
real ``EncryptedHistory`` / ``HistoryStore`` code against two key layouts:

``colocated``
    the vault directory sits inside the data directory (the old behaviour);

``separated``
    the vault directory is a sibling of the data directory, so a snapshot of
    the data directory does not contain it.

A third layout, ``separated-shared-volume``, keeps the vault outside the data
directory but inside a parent that the facility snapshots as one unit; it is
the case the paper must not claim to have solved.

The fixture takes one directory copy per epoch from genesis through the
configured takeover epoch. Each copy includes all records visible in that
layout. Across the epoch sharings the fixture uses one generated secret
and fresh degree-at-most-t polynomials. Restore operates only on the copies.
It compares interpolation results with the secret kept by the test harness.
The scope is logical file access under the three copy policies.
"""

from __future__ import annotations

import argparse
import json
import secrets
from tempfile import TemporaryDirectory
from itertools import combinations
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

for _candidate in (
    Path(__file__).resolve().parents[1],
    Path(__file__).resolve().parents[1] / "libraries",
    Path(__file__).resolve().parents[1] / "config",
    Path(__file__).resolve().parent,
):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from core.aead import EncryptedHistory, EncryptedRecord, HistoryContext, HistoryStore  # noqa: E402
from core.keyvault import VaultedKeyManager  # noqa: E402
from core.shamir import interpolate_at_zero, sample_polynomial, scalar_to_bytes, evaluate_polynomial  # noqa: E402

LAYOUTS = ("colocated", "separated", "separated-shared-volume")


@dataclass
class Node:
    node_id: str
    data_directory: Path
    vault: VaultedKeyManager
    history: EncryptedHistory
    store: HistoryStore


def _build_node(root: Path, node_id: str, layout: str) -> Node:
    data_directory = root / "data" / node_id
    data_directory.mkdir(parents=True, exist_ok=True)
    if layout == "colocated":
        vault_directory = data_directory / "keys"
    else:
        vault_directory = root / "vault" / node_id
    vault = VaultedKeyManager(vault_directory, node_id=node_id)
    return Node(
        node_id=node_id,
        data_directory=data_directory,
        vault=vault,
        history=EncryptedHistory(vault),
        store=HistoryStore(data_directory),
    )


def _take_snapshot(root: Path, snapshot: Path, layout: str) -> None:
    snapshot.mkdir(parents=True, exist_ok=False)
    shutil.copytree(root / "data", snapshot / "data")
    if layout == "separated-shared-volume":
        # The facility snapshots the whole parent volume, vault included.
        shutil.copytree(root / "vault", snapshot / "vault")


def _decrypt_snapshots(snapshots: list[Path], threshold: int, expected_secret: int) -> dict[str, Any]:
    """Union over a series of snapshots, one per epoch up to takeover.

    A deployment that can be snapshotted repeatedly is the realistic threat:
    each snapshot is cheap, so an adversary that keeps them all holds every key
    that was ever live on a colocated volume.
    """
    from cryptography.exceptions import InvalidTag
    from core.aead import decrypt as aead_decrypt

    by_epoch: dict[int, dict[int, bytes]] = {}
    records_seen = 0
    for snapshot in snapshots:
        for node_id, epoch, path in _snapshot_records(snapshot):
            records_seen += 1
            key = _snapshot_key(snapshot, node_id, epoch)
            if key is None:
                continue
            try:
                record = EncryptedRecord.from_bytes(path.read_bytes())
                plaintext = aead_decrypt(key, record.ciphertext, record.context.associated_data())
            except (InvalidTag, ValueError):
                continue
            if record.context != HistoryContext("profile-s", int(node_id.removeprefix("node")), epoch, record_type="share"):
                raise AssertionError("unexpected share context in snapshot")
            by_epoch.setdefault(epoch, {})[record.context.node_id] = plaintext

    reconstructed: list[int] = []
    checked_subsets = 0
    for epoch, shares in sorted(by_epoch.items()):
        points = [(node + 1, int.from_bytes(share, "big")) for node, share in sorted(shares.items())]
        if len(points) < threshold + 1:
            continue
        # The published 3-of-5 fixture checks all ten quorums. Larger parameter
        # choices perform one bounded reference interpolation per epoch.
        quorums = (combinations(points, threshold + 1) if len(points) <= 8
                   else [points[:threshold + 1]])
        for quorum in quorums:
            if interpolate_at_zero(quorum, threshold) != expected_secret:
                raise AssertionError("reconstructed secret differs from the harness input")
            checked_subsets += 1
        reconstructed.append(epoch)

    return {
        "known_answer_subsets": checked_subsets,
        "snapshots": len(snapshots),
        "records_seen": records_seen,
        "epochs_with_any_decryptable_share": sorted(by_epoch),
        "epochs_reconstructed": reconstructed,
        "decryptable_shares": sum(len(v) for v in by_epoch.values()),
    }


def _snapshot_records(snapshot: Path) -> list[tuple[str, int, Path]]:
    found: list[tuple[str, int, Path]] = []
    for path in sorted((snapshot / "data").rglob("epoch-*.json")):
        node_id = path.parent.name
        epoch = int(path.stem.split("-")[1])
        found.append((node_id, epoch, path))
    return found


def _snapshot_key(snapshot: Path, node_id: str, epoch: int) -> bytes | None:
    candidates = [
        snapshot / "data" / node_id / "keys" / f"{node_id}-epoch-{epoch:08d}.key",
        snapshot / "vault" / node_id / f"{node_id}-epoch-{epoch:08d}.key",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate.read_bytes()
    return None


def run(layout: str, epochs: int, node_count: int, threshold: int, takeover_epoch: int, root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=False)
    nodes = [_build_node(root, f"node{i}", layout) for i in range(node_count)]
    snapshots: list[Path] = []

    started = time.perf_counter()
    expected_secret = secrets.randbits(248)
    for epoch in range(epochs):
        coefficients = sample_polynomial(constant=expected_secret, degree=threshold)
        for index, node in enumerate(nodes):
            share = evaluate_polynomial(coefficients, index + 1)
            context = HistoryContext("profile-s", index, epoch, record_type="share")
            record = node.history.append(context, scalar_to_bytes(share))
            node.store.write(record, durable=True)
        if epoch <= takeover_epoch:
            snapshot = root / f"snapshot-{epoch:03d}"
            _take_snapshot(root, snapshot, layout)
            snapshots.append(snapshot)
        for node in nodes:
            node.vault.rotate(0.0)

    elapsed = time.perf_counter() - started
    result: dict[str, Any] = {
        "layout": layout,
        "epochs": epochs,
        "node_count": node_count,
        "threshold": threshold,
        "takeover_epoch": takeover_epoch,
        "snapshots_taken": len(snapshots),
        "elapsed_s": round(elapsed, 3),
        "separated": nodes[0].vault.separated_from(nodes[0].data_directory),
        "vault_entries_after_run": [len(n.vault.vault_entries()) for n in nodes],
    }
    result["snapshot"] = _decrypt_snapshots(snapshots, threshold, expected_secret)
    result["snapshot"]["epochs_available_at_takeover"] = takeover_epoch + 1
    result["claims"] = {
        "separated_bytes_absent_from_snapshot": layout == "separated",
        "physical_erasure": False,
        "independent_physical_device": False,
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Profile-S prototype run")
    parser.add_argument("--output", required=True)
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--nodes", type=int, default=5)
    parser.add_argument("--threshold", type=int, default=2)
    parser.add_argument("--takeover-epoch", type=int, default=3)
    parser.add_argument("--temp", default=None)
    args = parser.parse_args()

    if not (0 <= args.threshold < args.nodes and 0 <= args.takeover_epoch < args.epochs):
        parser.error("require 0 <= threshold < nodes and 0 <= takeover-epoch < epochs")
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    result_path = output / "profile-s-prototype.json"
    if result_path.exists():
        parser.error("use a fresh output file")
    # Only the directory freshly allocated by TemporaryDirectory is cleaned up.
    parent = Path(args.temp).resolve() if args.temp else None
    if parent is not None:
        parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="esh-layout-", dir=parent) as temp:
        base = Path(temp)
        results = [run(layout, args.epochs, args.nodes, args.threshold,
                       args.takeover_epoch, base / layout) for layout in LAYOUTS]

    by_layout = {entry["layout"]: entry for entry in results}
    colocated = by_layout["colocated"]["snapshot"]
    separated = by_layout["separated"]["snapshot"]
    shared = by_layout["separated-shared-volume"]["snapshot"]
    summary = {
        "colocated_reconstructed": len(colocated["epochs_reconstructed"]),
        "separated_reconstructed": len(separated["epochs_reconstructed"]),
        "shared_volume_reconstructed": len(shared["epochs_reconstructed"]),
        "epochs_available_at_takeover": colocated["epochs_available_at_takeover"],
        "takeover_inclusive": True,
    }

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "python": sys.version.split()[0],
        "summary": summary,
        "layouts": results,
        "limitations": [
            "The restore reads the directory copies for epochs zero through takeover inclusive.",
            "Key deletion is a filesystem unlink; the run says nothing about flash remanence, journal retention, or copy-on-write snapshots.",
            "A separated vault is a second directory on the same host, not a second physical device or a KMS/HSM.",
            "No audit payload confidentiality is claimed; records carry a fixed field set.",
        ],
    }
    result_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    print(f"written: {output / 'profile-s-prototype.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
