"""Check that every deployment premise has a local control and an external plan.

This checker validates evidence bookkeeping. It does not turn local fixtures
into cloud, hardware, network, or physical-erasure measurements.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "evidence" / "deployment-contract-matrix.json"
PLAN = ROOT / "evidence" / "deployment-validation-protocol.md"
STATUS = ROOT / "evidence" / "external-validation-status.md"

REQUIRED_TERMS = {
    "active-PSS": ("active-PSS", "joint view"),
    "Pedersen": ("Pedersen", "broadcast"),
    "BAPSS": ("BAPSS", "append-only"),
    "retirement": ("retirement", "residual"),
    "cloud": ("cloud", "backup"),
    "KMS/HSM": ("KMS/HSM", "deletion"),
    "physical": ("physical", "fault"),
    "network": ("network", "packet"),
    "mirror": ("mirror", "SHA-256"),
    "literature": ("related work", "bounded"),
}


def main(output: str) -> None:
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    rows = matrix.get("rows")
    assert isinstance(rows, list) and rows, "deployment matrix has no rows"
    required_fields = {"claim", "local_check", "local_status",
                       "external_evidence_needed", "deployment_status"}
    checked_rows = []
    for row in rows:
        assert required_fields <= row.keys(), f"incomplete matrix row: {row}"
        local_check = row["local_check"]
        paths = [ROOT / part.strip() for part in re.split(r"\s+and\s+|,\s*", local_check)]
        existing = [str(path.relative_to(ROOT)) for path in paths if path.exists()]
        assert row["external_evidence_needed"].strip(), row["claim"]
        checked_rows.append({"claim": row["claim"], "local_paths_found": existing,
                             "deployment_status": row["deployment_status"]})

    plan = PLAN.read_text(encoding="utf-8")
    status = STATUS.read_text(encoding="utf-8")
    term_checks = {name: all(term.lower() in (plan + "\n" + status).lower()
                             for term in terms)
                   for name, terms in REQUIRED_TERMS.items()}
    assert all(term_checks.values()), term_checks
    result = {
        "matrix_rows": len(rows),
        "all_rows_have_external_acceptance_criteria": True,
        "protocol_sections_cover": term_checks,
        "scope": "bookkeeping and validation-plan check; no external deployment claim",
    }
    Path(output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_external_contracts.py OUTPUT.json")
    main(sys.argv[1])
