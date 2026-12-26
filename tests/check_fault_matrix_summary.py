"""Check the sanitized fault-matrix summary's arithmetic and scope labels."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    summary = json.loads(
        (ROOT / "evidence/fault-matrix/r6-summary.json").read_text(encoding="utf-8")
    )
    matrix = summary["matrix"]
    exception = summary["exception"]
    scope = summary["evidence_scope"]
    assert matrix["fault_scenarios"] * matrix["target_slots_per_scenario"] == matrix["target_slots"]
    assert matrix["formal_run_check_pass_slots"] + matrix["formally_failed_target_slots"] == matrix["target_slots"]
    assert exception["formal_attempts"] == 5
    assert exception["supplemental_is_protocol_execution"] is False
    assert exception["supplemental_rewrites_formal_attempts"] is False
    assert scope["per_run_raw_bundles_in_this_artifact"] is False
    assert scope["host_addresses_and_local_paths_included"] is False
    with (ROOT / "evidence/fault-matrix/r6-attempts.csv").open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 115
    assert len({(r["scenario"], r["repetition"]) for r in rows}) == matrix["target_slots"]
    assert set(Counter((r["scenario"], r["repetition"]) for r in rows).values()) == {1, 6}
    executed = [r for r in rows if r["category"] == "formal_execution"]
    assert sum(r["exit_code"] == "0" and r["state"] == "passed" for r in executed) == matrix["formal_exit_zero_slots"]
    failed = [r for r in executed if r["exit_code"] == "1" and r["state"] == "failed"]
    assert {(r["scenario"], r["repetition"], r["attempt"]) for r in failed} == {("baseline", "2", str(i)) for i in range(1, 6)}
    reviews = [(r["category"], r["scenario"], r["repetition"], r["state"])
               for r in rows if r not in executed]
    assert sorted(reviews) == [
        ("retrospective_independent_reaudit", "baseline", "1", "passed"),
        ("supplemental_independent_reevaluation", "baseline", "2", "passed"),
    ]
    retrospective_passes = [review for review in reviews
                            if review[0] == "retrospective_independent_reaudit"
                            and review[3] == "passed"]
    assert matrix["formal_run_check_pass_slots"] == (
        matrix["formal_exit_zero_slots"] + len(retrospective_passes)
    )
    failed_slots = {(r["scenario"], r["repetition"]) for r in failed}
    assert failed_slots == {("baseline", "2")}
    supplemental = [review for review in reviews
                    if review[0] == "supplemental_independent_reevaluation"]
    assert len(supplemental) == 1
    assert (supplemental[0][1], supplemental[0][2]) == next(iter(failed_slots))
    assert exception["supplemental_final_state_reevaluation"] == "accepted"
    assert exception["supplemental_is_protocol_execution"] is False
    assert exception["supplemental_rewrites_formal_attempts"] is False
    partition = [r for r in executed if r["scenario"] == "partition_failure"]
    assert len(partition) == 10 and all(r["successful_epochs"] == "0" for r in partition)
    print("PASS: 108 exit-zero slots, one retrospective pass, one formal failure, and separate supplemental review")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
