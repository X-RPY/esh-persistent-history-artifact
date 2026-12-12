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
        "separation_is_the_whole_difference": True,
    }:
        raise SystemExit("summary differs from the expected structural outcomes")
    for layout in data["layouts"]:
        name = layout["layout"]
        assert layout["epochs"] == 8
        assert layout["node_count"] == 5
        assert layout["threshold"] == 2
        assert layout["snapshot"]["epochs_reconstructed"] == expected[name]
        assert layout["claims"]["physical_erasure"] is False
        assert layout["claims"]["independent_physical_device"] is False
    assert len(data["layouts"]) == 3
    print("PASS: all three layout outcomes and scope flags match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
