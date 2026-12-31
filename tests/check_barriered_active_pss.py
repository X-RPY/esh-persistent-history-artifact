"""End-to-end controls for the barriered active-channel PSS instance.

The exact small-field enumeration validates the algebraic distribution claim.
The protocol runs exercise real Ed25519 and AES-GCM operations and active
network tampering.  Neither run is a cryptographic security proof.
"""
from __future__ import annotations

import itertools
import json
import random
import sys
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "artifact/code"), str(ROOT / "artifact/code/config")]

from core.barriered_active_pss import ProtocolError, _evaluate, execute_refresh, initialize_committee
from core.persistent_pss import PersistentPSSNode


FIELD = 65_521
NODE_COUNT = 5
THRESHOLD = 2
SESSION = "bapss-replay-test"


class DeterministicBytes:
    def __init__(self):
        self.counter = 0

    def __call__(self, size):
        self.counter += 1
        return bytes([self.counter % 251 + 1]) * size


def initialize(seed=17):
    coefficient_rng = random.Random(seed)
    authority_rng = random.Random(seed + 1000)
    return initialize_committee(
        1234, FIELD, THRESHOLD, NODE_COUNT, SESSION,
        randbelow=coefficient_rng.randrange,
        authority_randbelow=authority_rng.randrange,
        token_bytes=DeterministicBytes(),
    )


def interpolate_at_zero(points):
    result = 0
    for index, (x_i, y_i) in enumerate(points):
        numerator = 1
        denominator = 1
        for other, (x_j, _) in enumerate(points):
            if other == index:
                continue
            numerator = numerator * (-x_j) % FIELD
            denominator = denominator * (x_i - x_j) % FIELD
        result = (result + y_i * numerator * pow(denominator, -1, FIELD)) % FIELD
    return result


def assert_all_threshold_subsets(nodes, secret):
    for subset in itertools.combinations(nodes, THRESHOLD + 1):
        points = tuple((node.node_id + 1, node.share) for node in subset)
        assert interpolate_at_zero(points) == secret


def exact_adaptive_distribution_check():
    q = 7
    combinations = tuple(itertools.combinations(range(1, 6), 2))
    baseline = None
    assignment_count = 0
    for secret in range(q):
        view_counts = Counter()
        for a in range(q):
            for b in range(q):
                f0 = (secret, a, b)
                first = tuple(_evaluate(f0, x, q) for x in (1, 2))
                # The second epoch's read set is selected adaptively from the
                # actual first-epoch leaked values.
                selected = combinations[(first[0] + 2 * first[1]) % len(combinations)]
                for u in range(q):
                    for v in range(q):
                        f1 = (secret, (a + u) % q, (b + v) % q)
                        second = tuple(_evaluate(f1, x, q) for x in selected)
                        view_counts[(first, selected, second)] += 1
                        assignment_count += 1
        if baseline is None:
            baseline = view_counts
        else:
            assert view_counts == baseline
    return dict(field=q, adaptive_sets=len(combinations),
                assignments_per_secret=q ** 4, secret_values=q,
                view_distribution_equal=True,
                enumerated_assignments=assignment_count)


def active_network_controls():
    cases = {}

    authority, nodes, _ = initialize(21)
    previous = []
    accepted = execute_refresh(nodes, authority, SESSION,
                               mutate_message=lambda messages: previous.extend(messages) or messages)
    assert accepted["accepted"] and all(node.epoch == 1 for node in nodes)
    cases["valid_refresh"] = True

    def assert_abort(mutator, name):
        auth, committee, _ = initialize(33)
        before = tuple((node.epoch, node.share) for node in committee)
        result = execute_refresh(committee, auth, SESSION, mutate_message=mutator)
        assert not result["accepted"]
        assert tuple((node.epoch, node.share) for node in committee) == before
        assert all(node._candidate is None for node in committee)
        assert (SESSION, 1) not in auth.commit_log
        cases[name] = True

    # Reordering is valid and must not cause a protocol abort.
    auth, committee, _ = initialize(34)
    result = execute_refresh(committee, auth, SESSION,
                             mutate_message=lambda messages: tuple(reversed(messages)))
    assert result["accepted"] and all(node.epoch == 1 for node in committee)
    cases["reordering_accepted"] = True

    assert_abort(lambda messages: (replace(messages[0],
                                             ciphertext=bytes([messages[0].ciphertext[0] ^ 1]) + messages[0].ciphertext[1:]),
                                    *messages[1:]), "ciphertext_tamper_rejected")
    assert_abort(lambda messages: (replace(messages[0],
                                             signature=bytes([messages[0].signature[0] ^ 1]) + messages[0].signature[1:]),
                                    *messages[1:]), "signature_tamper_rejected")
    assert_abort(lambda messages: (replace(messages[0], node=NODE_COUNT + 1),
                                    *messages[1:]), "misroute_rejected")
    assert_abort(lambda messages: (messages[0], messages[0], *messages[2:]),
                 "duplicate_update_rejected")

    auth, committee, _ = initialize(44)
    captured = []
    first = execute_refresh(committee, auth, SESSION,
                            mutate_message=lambda messages: captured.extend(messages) or messages)
    assert first["accepted"]
    before = tuple((node.epoch, node.share) for node in committee)
    replay = execute_refresh(committee, auth, SESSION,
                             mutate_message=lambda messages: (captured[0], *messages[1:]))
    assert not replay["accepted"]
    assert tuple((node.epoch, node.share) for node in committee) == before
    cases["stale_epoch_replay_rejected"] = True

    auth, committee, _ = initialize(55)
    before = tuple((node.epoch, node.share) for node in committee)
    dropped = execute_refresh(committee, auth, SESSION, drop_node=4)
    assert not dropped["accepted"]
    assert tuple((node.epoch, node.share) for node in committee) == before
    assert all(node._candidate is None for node in committee)
    cases["partial_prepare_then_drop_aborts_all"] = True
    return cases


def protocol_and_esh_integration():
    authority, nodes, genesis = initialize(70)
    assert authority.verify_certificate(genesis, 0, SESSION)
    epoch_results = []
    with tempfile.TemporaryDirectory(prefix="bapss-esh-") as temp:
        stores = [PersistentPSSNode.initialize(
            Path(temp) / f"node-{node.node_id}", f"node-{node.node_id}",
            SESSION, node.share.to_bytes(32, "big"), genesis,
            lambda cert, epoch, session=SESSION:
                authority.verify_certificate(cert, epoch, session))
            for node in nodes]
        try:
            assert_all_threshold_subsets(nodes, 1234)
            for expected_epoch in range(1, 9):
                result = execute_refresh(
                    nodes, authority, SESSION,
                    mutate_message=(lambda messages: tuple(reversed(messages))
                                    if expected_epoch % 2 == 0 else messages))
                assert result["accepted"] and result["epoch"] == expected_epoch
                certificate_bytes = result["certificate"].to_bytes()
                for node, store in zip(nodes, stores):
                    store.commit(expected_epoch, node.share.to_bytes(32, "big"),
                                 certificate_bytes)
                    stored_share, stored_cert = store.read_current()
                    assert stored_share == node.share.to_bytes(32, "big")
                    assert stored_cert == certificate_bytes
                    assert store.epoch == node.epoch == expected_epoch
                    assert not store.key_path(expected_epoch - 1).exists()
                assert_all_threshold_subsets(nodes, 1234)
                epoch_results.append({"epoch": expected_epoch,
                                      "all_10_threshold_subsets_reconstruct": True,
                                      "all_nodes_and_local_manifests_agree": True,
                                      "previous_local_epoch_keys_absent": True})
        finally:
            for store in stores:
                store.close()
    return epoch_results


def check_separate_keys():
    authority, nodes, _ = initialize(83)
    envelopes, keys = authority.make_updates(SESSION, 0)
    assert all(key.encryption != key.acknowledgment for key in keys)
    swapped = replace(keys[0], encryption=keys[0].acknowledgment)
    try:
        nodes[0].prepare(envelopes[0], swapped, SESSION)
    except ProtocolError as exc:
        assert str(exc) == "private-channel authentication failed"
    else:
        raise AssertionError("encryption accepted an acknowledgment key")
    incorrect = replace(keys[0], acknowledgment=keys[0].encryption)
    acks = tuple(node.prepare(packet, incorrect if i == 0 else keys[i], SESSION)
                 for i, (node, packet) in enumerate(zip(nodes, envelopes)))
    try:
        authority.finalize(SESSION, 0, envelopes, keys, acks)
    except ProtocolError as exc:
        assert str(exc) == "participant readiness acknowledgment rejected"
    else:
        raise AssertionError("authority accepted READY under the encryption key")
    assert not authority.commit_log and all(node.epoch == 0 for node in nodes)
    return {"wrong_encryption_key_rejected": True, "wrong_ready_key_rejected": True}


def within_epoch_view(read):
    first = read(1)
    transcript = [(1, first)]
    if first == 0:
        return (*transcript, ('stop',))
    second_node = 2 + first % 4
    second = read(second_node)
    transcript.extend([(second_node, second), ('retry',), (1, read(1))])
    return tuple(transcript)


def check_within_epoch_prefixes():
    field = 7
    simulated = Counter()
    for first, second in itertools.product(range(field), repeat=2):
        simulated[within_epoch_view(lambda x: first if x == 1 else second)] += 1
    for secret in range(field):
        observed = Counter()
        for a, b in itertools.product(range(field), repeat=2):
            def read(x):
                return (secret + a*x + b*x*x) % field
            observed[within_epoch_view(read)] += 1
        if observed != simulated:
            raise AssertionError('within-epoch transcript frequencies differ')
    return dict(field=field, threshold=2, secrets=field,
                real_assignments=field**3, ideal_assignments=field**2,
                distinct_transcripts=len(simulated),
                stopped_assignments_per_secret=sum(c for t,c in simulated.items()
                                                   if t[-1] == ('stop',)))


def main(output):
    exact = exact_adaptive_distribution_check()
    network = active_network_controls()
    epochs = protocol_and_esh_integration()
    result = {
        "key_roles": check_separate_keys(),
        "within_epoch_prefixes": check_within_epoch_prefixes(),
        "protocol": "Barriered authenticated-channel Shamir PSS (BAPSS)",
        "model": "trusted refresh authority; private authenticated channels; active network; epoch-boundary read-only mobile corruption",
        "cryptography_executed": ["AES-256-GCM", "Ed25519", "HMAC-SHA-256"],
        "network_controls": network,
        "protocol_epochs": len(epochs),
        "protocol_epoch_details": epochs,
        "threshold_subsets_per_epoch": 10,
        "exact_adaptive_share_distribution": exact,
        "scope": "protocol/component test evidence; no security claim inferred from tests, and no Byzantine-party tolerance or distributed agreement claim",
    }
    Path(output).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"protocol_epochs": len(epochs),
                      "network_controls": list(network),
                      "exact_assignments": exact["enumerated_assignments"],
                      "result": "PASS"}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_barriered_active_pss.py OUTPUT.json")
    main(sys.argv[1])
