"""Construct the delayed-key transcript that breaks naive ciphertext replacement."""
import hashlib
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main(output):
    key = bytes(range(32))
    nonce = bytes(range(12))
    messages = (b'candidate-share-world-0', b'candidate-share-world-1')
    challenge_bit = 1
    plaintext = messages[challenge_bit]
    aad = b'session=node0=epoch7=share'

    # The real transcript releases ciphertext first and the legally requested
    # key later. The distinguisher tests consistency only after both arrive.
    real_ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    real_transcript = (real_ciphertext, key)
    assert AESGCM(real_transcript[1]).decrypt(nonce, real_transcript[0], aad) == plaintext

    # A naive selective hybrid replaces at creation and then answers the later
    # legal key request with the real key. It opens to neither chosen candidate.
    replacement_ciphertext = AESGCM(key).encrypt(nonce, bytes(len(plaintext)), aad)
    replacement_transcript = (replacement_ciphertext, key)
    replacement_plaintext = AESGCM(replacement_transcript[1]).decrypt(
        nonce, replacement_transcript[0], aad
    )
    assert replacement_plaintext not in messages
    result = dict(
        scope='deterministic cryptographic consistency counterexample to naive creation-time replacement when a legal key arrives later; not an impossibility result for every adaptive construction',
        ciphertext_first_then_key=True,
        real_pair_opens=True,
        real_plaintext_matches_challenge=plaintext == messages[challenge_bit],
        replacement_plaintext_matches_either_candidate=replacement_plaintext in messages,
        distinguisher='choose two equal-length candidate payloads, then decrypt using the later disclosed key and compare with both candidates',
        plaintext_length=len(plaintext), nonce_bytes=len(nonce),
        real_ciphertext_sha256=hashlib.sha256(real_ciphertext).hexdigest(),
        replacement_ciphertext_sha256=hashlib.sha256(replacement_ciphertext).hexdigest(),
        conclusion='The creation-time replacement hybrid fails when it replaces a ciphertext before learning that its key will later be legally disclosed. This does not rule out other adaptive proofs or systems that forbid the later key release.')
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('delayed-key AEAD consistency counterexample passed')


if __name__ == '__main__':
    main(sys.argv[1])
