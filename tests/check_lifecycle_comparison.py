"""Compare ESH exposure accounting with key-only under identical lifecycle traces."""
import hashlib
import json
import os
import random
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CODE = ROOT/'artifact/code'
sys.path[:0] = [str(CODE), str(CODE/'config')]
from core.persistent_pss import PersistentPSSNode
from core.shamir import share_secret, interpolate_at_zero
from config import FIELD_ORDER
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def verifier(certificate, epoch):
    return certificate == f'cert:{epoch}'.encode()


def aad(node, epoch, digest):
    return json.dumps(dict(session='lifecycle', node=node, epoch=epoch,
                           certificate_digest=digest, record_type='pss-share'),
                      sort_keys=True, separators=(',', ':')).encode()


def run_shared_trace(root, shares_by_epoch, expected_secret, nodes=5, threshold=2, epochs=8):
    directories = [root/f'node-{node}' for node in range(nodes)]
    snapshots = {}
    commit_receipts = []
    for epoch in range(epochs):
        shares = shares_by_epoch[epoch]
        certificate = f'cert:{epoch}'.encode()
        for node in range(nodes):
            directory = directories[node]
            if epoch == 0:
                service = PersistentPSSNode.initialize(
                    directory, f'n{node}', 'lifecycle',
                    json.dumps(shares[node]).encode(), certificate, verifier
                )
            else:
                service = PersistentPSSNode(directory, f'n{node}', 'lifecycle', verifier)
                service.commit(epoch, json.dumps(shares[node]).encode(), certificate)
            slot = service.slot
            key = service.key_path(epoch).read_bytes()
            encrypted_record = service.record_path(epoch).read_bytes()
            receipt = service.receipt()
            assert receipt['epoch'] == epoch
            commit_receipts.append(receipt)
            if epoch in (0, 2, 4, 6):
                snapshots[(epoch, node)] = (key, encrypted_record, slot['certificate_digest'])
            service.close()

    key_only_reconstruction = {}
    esh_ledger = {}
    for epoch in (0, 2, 4, 6):
        available_nodes = (0, 2, 4) if epoch in (0, 4) else (1, 2)
        recovered = {}
        for node in available_nodes:
            snapshot = snapshots[(epoch, node)]
            key, blob, certificate_digest = snapshot
            plaintext = AESGCM(key).decrypt(blob[:12], blob[12:], aad(f'n{node}', epoch, certificate_digest))
            share_bytes = bytes.fromhex(json.loads(plaintext)['share'])
            recovered[node] = tuple(json.loads(share_bytes))
        assert all(point[0] == node + 1 for node, point in recovered.items())
        key_only_reconstruction[epoch] = False
        if len(recovered) >= threshold + 1:
            recovered_secret = interpolate_at_zero(tuple(recovered.values()), threshold)
            if recovered_secret != expected_secret:
                raise AssertionError('shared-trace reconstruction differs from the fixture input')
            key_only_reconstruction[epoch] = True
        esh_ledger[epoch] = sorted(recovered)

    expected = {
        epoch: ([0, 2, 4] if epoch in (0, 4) else [1, 2])
        for epoch in (0, 2, 4, 6)
    }
    assert esh_ledger == expected
    exposure_crossing = {
        epoch: len(nodes_seen) >= threshold + 1
        for epoch, nodes_seen in esh_ledger.items()
    }
    assert key_only_reconstruction == exposure_crossing
    common = dict(
        n=nodes, threshold=threshold, epochs=epochs,
        snapshots=20,
        snapshot_key_ciphertext_pairs=len(snapshots),
        persistent_bytes=sum(
            path.stat().st_size for directory in directories for path in directory.glob('*')
            if path.is_file() and not path.name.endswith('.lock')
        ),
        commit_receipts=len(commit_receipts),
        all_receipts_epoch_bound=True,
        known_answer_reconstructions=sum(key_only_reconstruction.values()),
        decryptable_node_sets={str(e): v for e, v in esh_ledger.items()},
        reconstructed_epochs=[e for e, hit in key_only_reconstruction.items() if hit],
        threshold_crossed_epochs=[e for e, hit in exposure_crossing.items() if hit],
        ciphertext_aead='AES-256-GCM',
        deterministic_trace=True)
    return common, snapshots, shares_by_epoch


def main(output):
    with tempfile.TemporaryDirectory(prefix='esh-lifecycle-compare-') as temp:
        root = Path(temp)
        shares_by_epoch = [
            share_secret(424242, 5, 2, random.Random(20261210 + epoch))
            for epoch in range(8)
        ]
        common, snapshots, shares = run_shared_trace(root, shares_by_epoch, expected_secret=424242)
        # Both labels consume the same byte-for-byte snapshots, keys, AEAD
        # records and commit receipts. They differ only in whether the
        # epoch-indexed exposure ledger is materialized.
        baseline = dict(common, policy='key-only', ledger_materialized=False,
                        reconstructed_epochs=common['reconstructed_epochs'])
        esh = dict(common, policy='esh-accounted', ledger_materialized=True,
                   threshold_crossed_epochs=common['threshold_crossed_epochs'])
        assert baseline['decryptable_node_sets'] == esh['decryptable_node_sets']
        assert baseline['reconstructed_epochs'] == esh['threshold_crossed_epochs']
        assert baseline['persistent_bytes'] == esh['persistent_bytes']
        assert baseline['snapshot_key_ciphertext_pairs'] == esh['snapshot_key_ciphertext_pairs']
        result = dict(
            scope='one shared local commit/recovery run and byte-identical keys, ciphertexts, certificates, snapshots and key-availability trace, analyzed under two accounting labels; not independent implementations or deployment evidence',
            baseline=baseline, esh=esh,
            paired_equalities=['persistent bytes', 'snapshot/key pairs',
                                'decryptable node sets', 'threshold-crossing epochs'],
            shared_trace_sha256=hashlib.sha256(b''.join(
                key + blob + digest.encode()
                for _, (key, blob, digest) in sorted(snapshots.items())
            )).hexdigest(),
            conclusion='This control finds no confidentiality separation under equal key access. ESH contributes explicit epoch-indexed exposure classification, not stronger encryption.',
            source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('8 epochs x 5 nodes: identical lifecycle traces and threshold outcomes')


if __name__ == '__main__':
    main(sys.argv[1])
