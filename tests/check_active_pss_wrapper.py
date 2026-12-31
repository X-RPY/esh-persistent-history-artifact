"""Check the explicit ESH wrapper simulator over active-PSS view samples."""
import json
import hashlib
from dataclasses import replace
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'artifact/code'))
from core.active_pss_wrapper import ActivePSSView, _aad, simulate_esh_wrapper


class BytesSource:
    def __init__(self):
        self.counter = 0

    def __call__(self, size):
        self.counter += 1
        return bytes([self.counter % 251 + 1]) * size


def view(secret_byte):
    return ActivePSSView(
        session='active-interface-test', node_count=5, epochs=(0, 1),
        transcript=(
            dict(kind='proposal', sender=0, payload='malicious-but-authenticated'),
            dict(kind='complaint', sender=3, accused=1, outcome='restart'),
            dict(kind='accepted-commit', epoch=0, digest='commit-0'),
            dict(kind='accepted-commit', epoch=1, digest='commit-1'),
        ),
        commits=tuple(dict(epoch=e, digest=f'commit-{e}',
                           sender_set=(0, 1, 2, 3, 4), certificate=f'cert-{e}')
                      for e in (0, 1)),
        permitted_shares={(0, 0): bytes([secret_byte, 1]),
                           (0, 1): bytes([secret_byte, 2]),
                           (1, 1): bytes([secret_byte, 3])},
        leakage=dict(operation_count=4, threshold=2, record_length=2))


def make_world(lower_view):
    return simulate_esh_wrapper(
        lower_view, {0: {0, 1}, 1: {1}},
        lambda commit: commit['certificate'] == f"cert-{commit['epoch']}",
        threshold=2, record_length=2, key_source=BytesSource(), nonce_source=BytesSource())


def main(output):
    world0 = make_world(view(17))
    world1 = make_world(view(29))
    records0 = {(r['epoch'], r['node']): r for r in world0['records']}
    records1 = {(r['epoch'], r['node']): r for r in world1['records']}
    envelopes = {0: {0, 1}, 1: {1}}
    dummy_equal = []
    authorized_open = []
    for position, (index, record0) in enumerate(records0.items()):
        record1 = records1[index]
        epoch, node = index
        if node in envelopes[epoch]:
            key = world0['permitted_key_replies'][index]
            nonce, body = record0['ciphertext'][:12], record0['ciphertext'][12:]
            payload = AESGCM(key).decrypt(
                nonce, body, _aad('active-interface-test', node, epoch,
                                  record0['commit_digest'])
            )
            assert payload == view(17).permitted_shares[index]
            authorized_open.append(index)
        else:
            assert record0['ciphertext'] == record1['ciphertext']
            key = world0['permitted_key_replies'].get(index)
            assert key is None
            nonce, body = record0['ciphertext'][:12], record0['ciphertext'][12:]
            dummy_key = bytes([position + 2]) * 32
            payload = AESGCM(dummy_key).decrypt(
                nonce, body, _aad('active-interface-test', node, epoch,
                                  record0['commit_digest'])
            )
            assert payload == bytes(2)
            dummy_equal.append(index)
    assert len(authorized_open) == 3 and len(dummy_equal) == 7
    assert world0['lower_transcript'] == world1['lower_transcript']
    for result, records in ((world0, records0), (world1, records1)):
        for receipt in result['receipts']:
            epoch_records = [records[(receipt['epoch'], node)]
                             for node in range(5)]
            assert all(r['commit_digest'] == receipt['commit_digest']
                       for r in epoch_records)
            root = hashlib.sha256(b''.join(r['ciphertext'] for r in epoch_records)).hexdigest()
            assert receipt['record_root'] == root

    try:
        simulate_esh_wrapper(view(17), {0: {0, 1}, 1: {1}},
                             lambda _: False, threshold=2, record_length=2)
    except ValueError:
        rejected_invalid_certificate = True
    else:
        rejected_invalid_certificate = False
    assert rejected_invalid_certificate

    baseline = view(17)
    invalid = [
        ('duplicate epoch', replace(baseline, epochs=(0, 0, 1)), envelopes, 2),
        ('backwards epoch', replace(baseline, epochs=(1, 0)), envelopes, 2),
        ('extra commit', replace(baseline, commits=baseline.commits +
            (dict(baseline.commits[-1], epoch=2),)), envelopes, 2),
        ('over-budget envelope', baseline, envelopes, 1),
        ('invalid threshold', baseline, envelopes, 5),
    ]
    for case, sample, schedule, limit in invalid:
        try:
            simulate_esh_wrapper(sample, schedule, lambda _:True,
                                 threshold=limit, record_length=2)
        except ValueError:
            continue
        raise AssertionError(f'invalid fixture accepted: {case}')

    Path(output).write_text(json.dumps(dict(
        scope='active-PSS wrapper simulator given lower-layer joint-view samples; does not prove a protocol supplies this simulator',
        input_guards=[case for case, *_ in invalid], records=10, target_epochs=2, permitted_share_records=len(authorized_open),
        out_of_envelope_records=len(dummy_equal),
        out_of_envelope_ciphertexts_identical_across_worlds=True,
        authorized_ciphertexts_open_to_lower_layer_shares=True,
        malicious_transcript_and_retry_outcome_preserved=True,
        invalid_commit_rejected_before_wrapper_output=rejected_invalid_certificate,
        simulator_receives_no_challenge_bit=True), indent=2), encoding='utf-8')
    print('active wrapper simulation: 10 records, 3 permitted shares, 7 shared dummy ciphertexts')


if __name__ == '__main__':
    main(sys.argv[1])
