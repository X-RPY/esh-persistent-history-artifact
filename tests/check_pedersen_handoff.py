"""Executable checks for the distributed Pedersen handoff instance."""
from __future__ import annotations

import hashlib
import itertools
import json
import random
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artifact/code"))
from core.active_pss_wrapper import ActivePSSView, _aad, simulate_esh_wrapper
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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


def retry_and_seal(header, shares):
    parent = hashlib.sha256(json.dumps(header).encode()).hexdigest()
    transcript = []
    old_roster = tuple(f'O{x}' for x in range(1, N+1))
    new_roster = tuple(f'N{x}' for x in range(1, N+1))
    for attempt in (1, 2):
        rows = build_rows(header, shares, seed=attempt + 20)
        complaint = (2,) if attempt == 1 else ()
        outcome = handoff(GROUP, header, rows, T, complain=complaint)
        entry = dict(session='retry-fixture', parent_epoch=0, parent_digest=parent,
                     epoch=1, attempt=attempt, dealers=old_roster, receivers=new_roster,
                     headers=[row[0] for row in rows],
                     ready=[i not in complaint for i in range(1, N+1)])
        transcript.append(entry)
        if attempt == 1:
            assert outcome is None
            continue
        assert outcome is not None
        _, points = outcome
        lambdas = weights(range(1, N+1), Q)
        private_port = { (1,y-1): bytes([sum(l * row[1][y-1][0]
                         for l, row in zip(lambdas,rows,strict=True)) % Q])
                         for y in (1,2) }
        assert all(private_port[1,y-1] == bytes([points[y-1][0]]) for y in (1,2))
        def digest(board):
            return hashlib.sha256(json.dumps(board, sort_keys=True,
                                  separators=(',',':')).encode()).hexdigest()
        cert = dict(epoch=1, sender_set=tuple(range(N)), digest=digest(entry))
        verify = lambda c: all(entry['ready']) and c == cert
        assert not verify(dict(cert, digest=digest(transcript[0])))
        view = ActivePSSView('retry-fixture', N, (1,), tuple(transcript),
                             (cert,), private_port, {})
        # Inspect all synthetic payloads in this fixture. The wrapper only
        # publishes key replies for the two designated receiver slots.
        fixture_keys = []

        def draw_key(size):
            key = secrets.token_bytes(size)
            fixture_keys.append(key)
            return key

        wrapped = simulate_esh_wrapper(view, {1: {0, 1}}, verify, threshold=T,
                                       record_length=1, key_source=draw_key)
        assert wrapped['lower_transcript'] == tuple(transcript)
        assert len(wrapped['receipts']) == 1 and len(wrapped['records']) == N
        assert set(wrapped['permitted_key_replies']) == set(private_port)
        opened_shares = 0
        dummy_payloads = 0
        for i, (key, record) in enumerate(zip(fixture_keys, wrapped['records'], strict=True)):
            assert (record['node'], record['epoch']) == (i, 1)
            sealed = record['ciphertext']
            opened = AESGCM(key).decrypt(sealed[:12], sealed[12:],
                                         _aad('retry-fixture', i, 1, cert['digest']))
            if (1, i) in private_port:
                assert key == wrapped['permitted_key_replies'][1, i]
                assert opened == private_port[1, i]
                opened_shares += 1
            else:
                assert opened == bytes(1)
                dummy_payloads += 1
        assert (opened_shares, dummy_payloads) == (2, 5)
        return dict(old_envelope=['O1','O2'],new_envelope=['N1','N2'],
                    attempts=[dict(id=1,ready=False,board_digest=digest(transcript[0])),
                              dict(id=2,ready=True,board_digest=cert['digest'])],
                    sealed_successor_records=len(wrapped['records']),
                    checked_share_payloads=opened_shares, checked_zero_payloads=dummy_payloads,
                    accepted_receipts=len(wrapped['receipts']),private_port_matches_opening=True,
                    scope='in-memory board and sample-view wrapper; generated fixture')
    raise AssertionError('expected a committed retry')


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
        "retry_sealing_trace": retry_and_seal(header, shares),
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
