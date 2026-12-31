"""Explicit ESH wrapper simulator for a selective active-PSS view interface."""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class ActivePSSView:
    """A lower-layer view plus only the shares authorized by its envelope."""
    session: str
    node_count: int
    epochs: tuple[int, ...]
    transcript: tuple[dict, ...]
    commits: tuple[dict, ...]
    permitted_shares: dict[tuple[int, int], bytes]
    leakage: dict


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _aad(session, node, epoch, commit_digest):
    return _canonical(dict(session=session, node=node, epoch=epoch,
                           record_type='pss-share', commit_digest=commit_digest))


def simulate_esh_wrapper(lower_view: ActivePSSView, envelopes: dict[int, set[int]],
                         certificate_verifier, *, threshold, record_length=32,
                         key_source=secrets.token_bytes,
                         nonce_source=secrets.token_bytes):
    """Simulate ESH given a challenge-independent active-PSS view.

    This implements only the wrapper simulator used by the conditional
    composition theorem. It does not simulate a PSS transcript, verify a real
    certificate scheme, enforce physical key retirement or model an adaptive
    envelope.
    """
    if not callable(certificate_verifier):
        raise TypeError('certificate_verifier must be callable')
    if type(record_length) is not int or record_length <= 0:
        raise ValueError('record_length must be a positive integer')
    if type(lower_view.node_count) is not int or lower_view.node_count < 1:
        raise ValueError('node_count must be a positive integer')
    if type(threshold) is not int or not 0 <= threshold < lower_view.node_count:
        raise ValueError('invalid corruption threshold')
    epochs = lower_view.epochs
    if any(type(epoch) is not int or epoch < 0 for epoch in epochs):
        raise ValueError('invalid epoch identifier')
    if any(later <= earlier for earlier, later in zip(epochs, epochs[1:])):
        raise ValueError('target epochs must be strictly increasing')
    if any(len(nodes) > threshold for nodes in envelopes.values()):
        raise ValueError('envelope exceeds the corruption threshold')
    if set(envelopes) != set(lower_view.epochs):
        raise ValueError('one predeclared envelope is required per target epoch')
    if any(type(node) is not int or not 0 <= node < lower_view.node_count
           for nodes in envelopes.values() for node in nodes):
        raise ValueError('envelope contains an invalid node')
    required = {(epoch, node) for epoch, nodes in envelopes.items() for node in nodes}
    if set(lower_view.permitted_shares) != required:
        raise ValueError('lower-layer view must supply exactly the envelope shares')
    if any(len(value) != record_length for value in lower_view.permitted_shares.values()):
        raise ValueError('share record length mismatch')

    commits = {commit['epoch']: commit for commit in lower_view.commits}
    if len(commits) != len(lower_view.commits):
        raise ValueError('duplicate commit epoch')
    if set(commits) != set(epochs):
        raise ValueError('commit set must match the declared target epochs')
    records = []
    key_replies = {}
    receipts = []
    for epoch in lower_view.epochs:
        commit = commits.get(epoch)
        if commit is None or not certificate_verifier(commit):
            raise ValueError('missing or invalid certified commit')
        sender_set = tuple(sorted(commit['sender_set']))
        if len(sender_set) != len(set(sender_set)) or any(
                not 0 <= node < lower_view.node_count for node in sender_set):
            raise ValueError('invalid common sender set')
        commit_digest = commit['digest']
        epoch_records = []
        for node in range(lower_view.node_count):
            key = key_source(32)
            nonce = nonce_source(12)
            if len(key) != 32 or len(nonce) != 12:
                raise ValueError('invalid AEAD key or nonce size')
            payload = (lower_view.permitted_shares[(epoch, node)]
                       if node in envelopes[epoch] else bytes(record_length))
            ciphertext = nonce + AESGCM(key).encrypt(
                nonce, payload, _aad(lower_view.session, node, epoch, commit_digest)
            )
            record = dict(epoch=epoch, node=node, commit_digest=commit_digest,
                          ciphertext=ciphertext)
            epoch_records.append(record)
            if node in envelopes[epoch]:
                key_replies[(epoch, node)] = key
        record_root = _digest(b''.join(
            record['ciphertext'] for record in epoch_records
        ))
        receipts.append(dict(epoch=epoch, sender_set=sender_set,
                             commit_digest=commit_digest, record_root=record_root))
        records.extend(epoch_records)

    return dict(session=lower_view.session,
                lower_transcript=lower_view.transcript,
                leakage=lower_view.leakage,
                records=tuple(records), permitted_key_replies=key_replies,
                receipts=tuple(receipts),
                stopped=False)
