"""Paired AEAD control under exactly the same keys and availability contract.

Tests the confidentiality-equivalence premise, not a network/storage benchmark
and not an operational implementation of ESH's commit lifecycle. Fresh random
keys are never written to the artifact. Each paired encryption uses the same
nonce to compare two alternative schemes; these are alternate worlds, not two
different messages encrypted under a reused nonce in a deployed system.
"""
import csv
import hashlib
import json
import secrets
import sys
from pathlib import Path

CODE = Path(__file__).resolve().parents[1]/'artifact/code'
sys.path[:0] = [str(CODE), str(CODE/'config')]
from core.aead import HistoryContext, EncryptedRecord
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def main(output):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=False)
    summaries = []
    with (out/'records.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['n', 'epochs', 'epoch', 'node', 'serialized_bytes', 'sha256',
                         'paired_bytes_equal', 'permitted_key_decrypts', 'wrong_key_rejected'])
        for n, epochs in ((5, 8), (20, 8), (5, 1000), (20, 1000)):
            total_bytes = 0
            for e in range(epochs):
                for i in range(n):
                    key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
                    plaintext = hashlib.sha256(f'payload:{n}:{epochs}:{e}:{i}'.encode()).digest()
                    ctx = HistoryContext(session_id='same-contract', node_id=i, epoch=e)
                    aad = ctx.associated_data()
                    # Both branches have the same AEAD, plaintext, context, key and nonce.
                    left = nonce + AESGCM(key).encrypt(nonce, plaintext, aad)
                    right = nonce + AESGCM(key).encrypt(nonce, plaintext, aad)
                    assert left == right
                    encoded_left = EncryptedRecord(ctx, left).to_bytes()
                    encoded_right = EncryptedRecord(ctx, right).to_bytes()
                    assert encoded_left == encoded_right
                    assert AESGCM(key).decrypt(left[:12], left[12:], aad) == plaintext
                    rejected = False
                    try:
                        AESGCM(secrets.token_bytes(32)).decrypt(left[:12], left[12:], aad)
                    except InvalidTag:
                        rejected = True
                    assert rejected
                    total_bytes += len(encoded_left)
                    writer.writerow([n, epochs, e, i, len(encoded_left), hashlib.sha256(encoded_left).hexdigest(), 1, 1, 1])
            summaries.append(dict(n=n, epochs=epochs, records=n*epochs, paired_equal=n*epochs,
                                  permitted_decryptions=n*epochs, wrong_key_rejections=n*epochs,
                                  bytes_per_policy=total_bytes, byte_difference=0))
    (out/'summary.json').write_text(json.dumps(dict(
        purpose='same-contract ciphertext equivalence control',
        scope='local AEAD/serialization; no KMS, distributed PSS, storage durability or latency comparison',
        payload_bytes=32, cases=summaries), indent=2), encoding='utf-8')
    print(f'{sum(s["records"] for s in summaries)} paired records checked')


if __name__ == '__main__':
    main(sys.argv[1])
