"""Check the declared-copy retirement contract, including its negative case."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artifact/code"))

from core.deployment_contracts import DeclaredKeyInventory
from core.interface_harness import InterfaceError


def main(output: str) -> None:
    key = bytes(range(32))
    inventory = DeclaredKeyInventory()
    for scope in ("node-volume", "snapshot-2026-01", "recovery-export"):
        inventory.register_copy("node-0:epoch-0", scope, key)
    inventory.retire("node-0:epoch-0")

    try:
        inventory.assert_closed("node-0:epoch-0")
    except InterfaceError:
        residual_detected = True
    else:
        residual_detected = False
    assert residual_detected

    for scope in ("node-volume", "snapshot-2026-01", "recovery-export"):
        inventory.mark_removed("node-0:epoch-0", scope)
    inventory.assert_closed("node-0:epoch-0")

    try:
        inventory.mark_removed("node-0:epoch-0", "undeclared-copy")
    except InterfaceError:
        undeclared_scope_rejected = True
    else:
        undeclared_scope_rejected = False
    assert undeclared_scope_rejected

    result = {
        "declared_scopes": [item.scope for item in inventory.snapshot()],
        "retirement_closed_after_all_declared_copies_removed": True,
        "residual_copy_negative_control": True,
        "undeclared_scope_rejected": True,
        "scope": "declared inventory only; no cloud, provider, or physical discovery",
    }
    Path(output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_declared_key_inventory.py OUTPUT.json")
    main(sys.argv[1])
