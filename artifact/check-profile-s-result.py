"""Check the invariant outcomes of the profile-S software replay."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python check-profile-s-result.py RESULT.json", file=sys.stderr)
        return 2
    result_path = Path(sys.argv[1])
    data = json.loads(result_path.read_text(encoding="utf-8"))
    expected = {
        "colocated": [0, 1, 2, 3],
        "separated": [],
        "separated-shared-volume": [0, 1, 2, 3],
    }
    if data["summary"] != {
        "colocated_reconstructed": 4,
        "separated_reconstructed": 0,
        "shared_volume_reconstructed": 4,
        "epochs_available_at_takeover": 4,
        "takeover_inclusive": True,
    }:
        raise SystemExit("summary differs from the expected structural outcomes")
    assert sorted(v["layout"] for v in data["layouts"]) == sorted(expected)
    for layout in data["layouts"]:
        name = layout["layout"]
        assert layout["takeover_epoch"] == 3
        assert layout["snapshots_taken"] == layout["snapshot"]["snapshots"] == 4
        assert layout["snapshot"]["known_answer_subsets"] == 10 * len(expected[name])
        assert layout["snapshot"]["decryptable_shares"] == 5 * len(expected[name])
        assert layout["epochs"] == 8
        assert layout["node_count"] == 5
        assert layout["threshold"] == 2
        assert layout["snapshot"]["epochs_reconstructed"] == expected[name]
        assert layout["claims"]["physical_erasure"] is False
        assert layout["claims"]["independent_physical_device"] is False
    assert len(data["layouts"]) == 3
    print("PASS: three copy policies, four copies each, and all 80 available quorum answers match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
