"""Executable checks for the distributed Pedersen handoff instance."""
from __future__ import annotations

import itertools
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artifact/code"))
from core.pedersen_handoff import Group, deal, genesis, handoff, weights


P = 23
Q = 11
GROUP = Group(P, Q, 2, 3)
N = 7
T = 2


def build_rows(header, shares, seed):
    rng = random.Random(seed)
    return tuple(deal(GROUP, opening, N, T, draw=rng.randrange)
                 for opening in shares)


def verify_header(header, points):
    return all(GROUP.commit(*point) == GROUP.evaluate_header(header, x)
               for x, point in enumerate(points, 1) if point is not None)


def reconstruct(points):
    total = 0
    for index, (x_i, share) in enumerate(points):
        numerator = denominator = 1
        for other, (x_j, _) in enumerate(points):
            if other != index:
                numerator = numerator * (-x_j) % Q
                denominator = denominator * (x_i - x_j) % Q
        total = (total + share * numerator * pow(denominator, -1, Q)) % Q
    return total


def main(output):
    header, shares = genesis(GROUP, 7, N, T, draw=random.Random(1).randrange)
    rows = build_rows(header, shares, 2)
    result = handoff(GROUP, header, rows, T)
    assert result is not None
    next_header, next_points = result
    assert verify_header(next_header, next_points)
    assert all(point is not None for point in next_points)
    honest_count = 0
    for subset in itertools.combinations(enumerate(next_points, 1), T + 1):
        assert all(point is not None for _, point in subset)
        assert reconstruct(tuple((x, point[0]) for x, point in subset)) == 7
        honest_count += 1

    tampered = list(rows)
    # Modify one private opening at an honest receiver while keeping the public
    # board unchanged. The receiver check must cause a common abort.
    old_header, old_messages = tampered[0]
    message = list(old_messages[3])
    message[0] = (message[0] + 1) % Q
    tampered[0] = (old_header, old_messages[:3] + (tuple(message),) + old_messages[4:])
    assert handoff(GROUP, header, tuple(tampered), T) is None
    assert handoff(GROUP, header, rows, T, complain=(3,)) is None
    missing_sender = rows[:2] + (None,) + rows[3:]
    assert handoff(GROUP, header, missing_sender, T) is None
    wrong_anchor = list(rows)
    bad_header, bad_messages = wrong_anchor[0]
    wrong_anchor[0] = ((GROUP.commit(1, 0),) + bad_header[1:], bad_messages)
    assert handoff(GROUP, header, tuple(wrong_anchor), T) is None

    tolerated_omission_receivers = 0
    for receiver in range(1, N + 1):
        omitted_rows = []
        for dealer_header, messages in rows:
            changed_messages = list(messages)
            changed_messages[receiver - 1] = None
            omitted_rows.append((dealer_header, tuple(changed_messages)))
        omitted_result = handoff(
            GROUP, header, tuple(omitted_rows), T,
            corrupt_receivers=(receiver,))
        assert omitted_result is not None
        _, omitted_points = omitted_result
        assert omitted_points[receiver - 1] is None
        assert reconstruct(tuple((x, point[0])
                                 for x, point in enumerate(omitted_points, 1)
                                 if point is not None)[:T + 1]) == 7
        tolerated_omission_receivers += 1

    # Negative control: this tiny group has the known relation h=g^8. The
    # malicious dealer shifts every opening by (8,-1), which preserves each
    # commitment but changes the row's constant. Acceptance here illustrates
    # why the real theorem needs discrete-log binding and is not a toy test.
    alpha = next(a for a in range(Q) if pow(GROUP.g, a, P) == GROUP.h)
    weak_rows = list(rows)
    dealer_header, dealer_messages = weak_rows[0]
    shifted_messages = tuple(((pair[0] + alpha) % Q, (pair[1] - 1) % Q)
                             for pair in dealer_messages)
    assert all(GROUP.commit(*old) == GROUP.commit(*new)
               for old, new in zip(dealer_messages, shifted_messages, strict=True))
    weak_rows[0] = (dealer_header, shifted_messages)
    weak_result = handoff(GROUP, header, tuple(weak_rows), T)
    assert weak_result is not None
    assert any(point is not None for point in weak_result[1])
    assert reconstruct(tuple((x, point[0]) for x, point in enumerate(weak_result[1], 1)
                             if point is not None)[:T+1]) != 7
    assert len(weights(range(1, N + 1), Q)) == N
    record = {
        "protocol": "distributed Pedersen handoff with unanimous READY/abort",
        "parameters": {"p": P, "q": Q, "n": N, "t": T},
        "all_honest_commit_and_opening_checks": True,
        "threshold_subsets_counted": honest_count,
        "tampered_private_opening_aborts": True,
        "explicit_complaint_aborts": True,
        "missing_sender_aborts": True,
        "wrong_anchor_aborts": True,
        "corrupt_receiver_omission_cases": tolerated_omission_receivers,
        "known_discrete_log_negative_control_changes_constant": True,
        "scope": "functional commitment and abort controls; not a proof of broadcast, channels, erasure, or Byzantine liveness",
    }
    Path(output).write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(json.dumps(record, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_pedersen_handoff.py OUTPUT.json")
    main(sys.argv[1])
