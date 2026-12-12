"""Verify source identity and every row of the archived security matrix."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

SOURCE_SHA256 = "0efa40bf4691592460f9c90a3355d555d5d20b33efde5bc0597361089eea8c65"
CONFIG_SHA256 = "e46b88649c5db8a67d907dd5ed1857bc5a2f24a1d2ad9cf091d4db413b03ddcf"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: python check-security-model.py security.csv security_meta.json", file=sys.stderr)
        return 2
    root = Path(__file__).resolve().parent
    if sha256(root / "code/experiments/security_model.py") != SOURCE_SHA256:
        raise SystemExit("security_model.py source hash mismatch")
    if sha256(root / "code/config/config.py") != CONFIG_SHA256:
        raise SystemExit("config.py source hash mismatch")
    reference = root / "security-model/reference/full-exposure-security-20261020.csv"
    actual_rows = read_rows(Path(sys.argv[1]))
    reference_rows = read_rows(reference)
    if len(reference_rows) != 40 or actual_rows != reference_rows:
        raise SystemExit("regenerated rows differ from the 40-row archived matrix")
    metadata = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    if metadata.get("base_seed") != 20260819 or metadata.get("trials_per_configuration") != 10000:
        raise SystemExit("seed or trial count differs from the recorded run")
    if metadata.get("engine") != "numpy-batched" or metadata.get("schema_version") != 2:
        raise SystemExit("engine or schema differs from the recorded run")
    print("PASS: source/config hashes, metadata, and all 40 CSV rows match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
