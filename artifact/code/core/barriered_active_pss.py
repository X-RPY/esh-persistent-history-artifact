"""A service-assisted, barriered active-network PSS reference protocol.

This is an executable model of the restricted protocol in
``manuscript/barriered-active-pss.tex``.  It is not a distributed Byzantine
PSS implementation.  Refresh randomness is held by a trusted authority,
updates travel over ephemeral authenticated private channels, and a trusted
append-only commit log gives all nodes one epoch decision.  The test suite
models active network manipulation and mobile share reads only at epoch
boundaries.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True, repr=False)
class ChannelKeys:
    encryption: bytes
    acknowledgment: bytes


class ProtocolError(ValueError):
    """Raised when an update, acknowledgment, or certificate is invalid."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _verify_signature(public_key: Ed25519PublicKey, signature: bytes,
                      message: bytes) -> bool:
    try:
        public_key.verify(signature, message)
    except Exception:
        return False
    return True


def _sample_polynomial(threshold: int, modulus: int, randbelow) -> tuple[int, ...]:
    # The constant is zero.  The t nonconstant coefficients are independent.
    return (0, *(randbelow(modulus) for _ in range(threshold)))


def _evaluate(coefficients: tuple[int, ...], x: int, modulus: int) -> int:
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * x + coefficient) % modulus
    return value


def _aad(session: str, epoch: int, node: int) -> bytes:
    return _canonical({"protocol": "BAPSS-v1", "session": session,
                       "from_epoch": epoch, "to_epoch": epoch + 1,
                       "node": node, "kind": "refresh-delta"})


@dataclass(frozen=True)
class UpdateEnvelope:
    session: str
    from_epoch: int
    to_epoch: int
    node: int
    nonce: bytes
    ciphertext: bytes
    signature: bytes

    def signed_body(self) -> bytes:
        return _canonical({
            "protocol": "BAPSS-v1", "session": self.session,
            "from_epoch": self.from_epoch, "to_epoch": self.to_epoch,
            "node": self.node, "nonce": self.nonce.hex(),
            "ciphertext": self.ciphertext.hex(),
        })

    def public_view(self) -> dict:
        return {"body": self.signed_body().decode(),
                "signature": self.signature.hex()}


@dataclass(frozen=True)
class CommitCertificate:
    session: str
    from_epoch: int
    to_epoch: int
    participant_ids: tuple[int, ...]
    update_digests: tuple[str, ...]
    signature: bytes

    def signed_body(self) -> bytes:
        return _canonical({
            "protocol": "BAPSS-v1", "kind": "commit",
            "session": self.session, "from_epoch": self.from_epoch,
            "to_epoch": self.to_epoch,
            "participant_ids": list(self.participant_ids),
            "update_digests": list(self.update_digests),
        })

    def to_bytes(self) -> bytes:
        return _canonical({"body": self.signed_body().decode(),
                           "signature": self.signature.hex()})


class BarrieredPSSNode:
    """One honest node in the active-network reference protocol."""

    def __init__(self, node_id: int, share: int, epoch: int,
                 modulus: int, authority_public_key: Ed25519PublicKey):
        self.node_id = node_id
        self.share = share % modulus
        self.epoch = epoch
        self.modulus = modulus
        self.authority_public_key = authority_public_key
        self._candidate: int | None = None
        self._candidate_epoch: int | None = None
        self._candidate_digest: str | None = None

    def prepare(self, envelope: UpdateEnvelope, channel_key: ChannelKeys,
                session: str) -> bytes:
        if self._candidate is not None:
            raise ProtocolError("an update is already prepared")
        if (envelope.session != session or envelope.node != self.node_id
                or envelope.from_epoch != self.epoch
                or envelope.to_epoch != self.epoch + 1):
            raise ProtocolError("stale or misaddressed update")
        if not _verify_signature(self.authority_public_key,
                                 envelope.signature, envelope.signed_body()):
            raise ProtocolError("update signature rejected")
        if len(channel_key.encryption) != 32 or len(channel_key.acknowledgment) != 32 or len(envelope.nonce) != 12:
            raise ProtocolError("invalid private-channel parameters")
        try:
            plaintext = AESGCM(channel_key.encryption).decrypt(
                envelope.nonce, envelope.ciphertext,
                _aad(session, self.epoch, self.node_id))
        except InvalidTag as exc:
            raise ProtocolError("private-channel authentication failed") from exc
        if len(plaintext) != 32:
            raise ProtocolError("invalid refresh scalar encoding")
        delta = int.from_bytes(plaintext, "big")
        if delta >= self.modulus:
            raise ProtocolError("refresh scalar is out of range")
        self._candidate = (self.share + delta) % self.modulus
        self._candidate_epoch = envelope.to_epoch
        self._candidate_digest = _digest(envelope.signed_body() + envelope.signature)
        # This acknowledgment travels privately to the trusted authority.
        return hmac.digest(channel_key.acknowledgment, _canonical({
            "kind": "ready", "session": session,
            "epoch": envelope.to_epoch, "node": self.node_id,
            "update_digest": self._candidate_digest,
        }), "sha256")

    def activate(self, certificate: CommitCertificate, expected_session: str,
                 expected_update_digest: str) -> None:
        candidate = self.validate_activation(
            certificate, expected_session, expected_update_digest)
        self.share = candidate
        self.epoch = certificate.to_epoch
        self._clear_candidate()

    def validate_activation(self, certificate: CommitCertificate,
                            expected_session: str,
                            expected_update_digest: str) -> int:
        if (certificate.session != expected_session
                or certificate.from_epoch != self.epoch
                or certificate.to_epoch != self.epoch + 1
                or self.node_id not in certificate.participant_ids):
            raise ProtocolError("commit certificate context rejected")
        if not _verify_signature(self.authority_public_key,
                                 certificate.signature,
                                 certificate.signed_body()):
            raise ProtocolError("commit certificate signature rejected")
        if (self._candidate is None
                or self._candidate_epoch != certificate.to_epoch
                or self._candidate_digest != expected_update_digest):
            raise ProtocolError("no matching prepared update")
        index = certificate.participant_ids.index(self.node_id)
        if certificate.update_digests[index] != expected_update_digest:
            raise ProtocolError("certificate does not bind the prepared update")
        return self._candidate

    def abort(self) -> None:
        self._clear_candidate()

    def _clear_candidate(self) -> None:
        self._candidate = None
        self._candidate_epoch = None
        self._candidate_digest = None


class BarrieredRefreshAuthority:
    """Trusted refresh authority with an append-only common commit register."""

    def __init__(self, modulus: int, threshold: int, node_count: int,
                 *, randbelow=secrets.randbelow, token_bytes=secrets.token_bytes):
        if modulus <= node_count or not 0 <= threshold < node_count:
            raise ValueError("require a field larger than n and 0 <= t < n")
        self.modulus = modulus
        self.threshold = threshold
        self.node_count = node_count
        self._randbelow = randbelow
        self._token_bytes = token_bytes
        self._signing_key = Ed25519PrivateKey.generate()
        self.public_key = self._signing_key.public_key()
        self.commit_log: dict[tuple[str, int], CommitCertificate] = {}

    def genesis_certificate(self, session: str) -> bytes:
        body = _canonical({"protocol": "BAPSS-v1", "kind": "genesis",
                           "session": session, "epoch": 0,
                           "participant_ids": list(range(self.node_count))})
        signature = self._signing_key.sign(body)
        return _canonical({"body": body.decode(), "signature": signature.hex()})

    def verify_certificate(self, encoded: bytes, epoch: int,
                           session: str) -> bool:
        try:
            obj = json.loads(encoded)
            body = obj["body"].encode()
            signature = bytes.fromhex(obj["signature"])
            body_obj = json.loads(body)
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            return False
        if body_obj.get("session") != session:
            return False
        if body_obj.get("kind") == "genesis":
            if (epoch != 0 or body_obj.get("epoch") != 0
                    or body_obj.get("participant_ids") != list(range(self.node_count))):
                return False
        elif body_obj.get("kind") == "commit":
            if (body_obj.get("from_epoch") != epoch - 1
                    or body_obj.get("to_epoch") != epoch
                    or body_obj.get("participant_ids") != list(range(self.node_count))
                    or len(body_obj.get("update_digests", [])) != self.node_count
                    or any(not isinstance(d, str) or len(d) != 64
                           for d in body_obj.get("update_digests", []))):
                return False
        else:
            return False
        return _verify_signature(self.public_key, signature, body)

    def make_updates(self, session: str, from_epoch: int):
        if (session, from_epoch + 1) in self.commit_log:
            raise ProtocolError("epoch already committed")
        polynomial = _sample_polynomial(self.threshold, self.modulus,
                                        self._randbelow)
        envelopes = []
        channel_keys = []
        for node in range(self.node_count):
            key = ChannelKeys(self._token_bytes(32), self._token_bytes(32))
            nonce = self._token_bytes(12)
            delta = _evaluate(polynomial, node + 1, self.modulus)
            ciphertext = AESGCM(key.encryption).encrypt(
                nonce, delta.to_bytes(32, "big"), _aad(session, from_epoch, node))
            unsigned = UpdateEnvelope(session, from_epoch, from_epoch + 1,
                                      node, nonce, ciphertext, b"")
            envelope = UpdateEnvelope(
                session, from_epoch, from_epoch + 1, node, nonce, ciphertext,
                self._signing_key.sign(unsigned.signed_body()))
            envelopes.append(envelope)
            channel_keys.append(key)
        # The coefficient vector and channel keys are never placed in the public view.
        return tuple(envelopes), tuple(channel_keys)

    def finalize(self, session: str, from_epoch: int,
                 envelopes: tuple[UpdateEnvelope, ...],
                 channel_keys: tuple[ChannelKeys, ...],
                 acknowledgments: tuple[bytes, ...]) -> CommitCertificate:
        if not (len(envelopes) == len(channel_keys) == len(acknowledgments)
                == self.node_count):
            raise ProtocolError("commit requires all n prepared participants")
        digests = []
        for node, (envelope, key, ack) in enumerate(
                zip(envelopes, channel_keys, acknowledgments)):
            if (envelope.node != node or envelope.session != session
                    or envelope.from_epoch != from_epoch
                    or envelope.to_epoch != from_epoch + 1):
                raise ProtocolError("update set is not the canonical participant set")
            expected_digest = _digest(envelope.signed_body() + envelope.signature)
            expected_ack = hmac.digest(key.acknowledgment, _canonical({
                "kind": "ready", "session": session,
                "epoch": from_epoch + 1, "node": node,
                "update_digest": expected_digest,
            }), "sha256")
            if not hmac.compare_digest(ack, expected_ack):
                raise ProtocolError("participant readiness acknowledgment rejected")
            digests.append(expected_digest)
        body = _canonical({
            "protocol": "BAPSS-v1", "kind": "commit",
            "session": session, "from_epoch": from_epoch,
            "to_epoch": from_epoch + 1,
            "participant_ids": list(range(self.node_count)),
            "update_digests": digests,
        })
        certificate = CommitCertificate(
            session, from_epoch, from_epoch + 1,
            tuple(range(self.node_count)), tuple(digests),
            self._signing_key.sign(body))
        # Trusted append-only register: one atomic final decision for all readers.
        self.commit_log[(session, from_epoch + 1)] = certificate
        return certificate


def initialize_committee(secret: int, modulus: int, threshold: int,
                         node_count: int, session: str, *, randbelow=secrets.randbelow,
                         authority_randbelow=secrets.randbelow,
                         token_bytes=secrets.token_bytes):
    """Create a fresh Shamir sharing and its trusted genesis certificate.

    The returned authority is part of the trusted setup in the theorem.  This
    helper is primarily for reproducible protocol and failure tests.
    """
    if modulus <= node_count or not 0 <= threshold < node_count:
        raise ValueError("require a field larger than n and 0 <= t < n")
    if type(secret) is not int or not 0 <= secret < modulus:
        raise ValueError("secret must be a canonical field element")
    coefficients = (secret, *(randbelow(modulus) for _ in range(threshold)))
    authority = BarrieredRefreshAuthority(
        modulus, threshold, node_count, randbelow=authority_randbelow,
        token_bytes=token_bytes)
    certificate = authority.genesis_certificate(session)
    nodes = tuple(BarrieredPSSNode(
        node, _evaluate(coefficients, node + 1, modulus), 0, modulus,
        authority.public_key) for node in range(node_count))
    return authority, nodes, certificate


def execute_refresh(nodes: tuple[BarrieredPSSNode, ...], authority: BarrieredRefreshAuthority,
                    session: str, *, mutate_message=None, drop_node: int | None = None):
    """Execute one barriered refresh, aborting without state change on failure.

    ``mutate_message`` is a test hook for an active network adversary.  A
    dropped/tampered/replayed update causes fail-closed abort.  The returned
    public transcript contains ciphertexts and the final signed certificate,
    never deltas or channel keys.
    """
    if not nodes or tuple(node.node_id for node in nodes) != tuple(range(len(nodes))):
        raise ProtocolError("participants must be the complete ordered committee")
    epochs = {node.epoch for node in nodes}
    if len(epochs) != 1 or len(nodes) != authority.node_count:
        raise ProtocolError("committee state or size mismatch")
    from_epoch = next(iter(epochs))
    envelopes, channel_keys = authority.make_updates(session, from_epoch)
    wire = list(envelopes)
    acknowledgments = [None] * len(nodes)
    update_digests = [None] * len(nodes)
    try:
        if mutate_message is not None:
            wire = list(mutate_message(tuple(wire)))
        routed = {}
        for envelope in wire:
            if envelope.node in routed:
                raise ProtocolError("duplicate recipient update")
            if not 0 <= envelope.node < len(nodes):
                raise ProtocolError("update recipient out of range")
            routed[envelope.node] = envelope
        if set(routed) != set(range(len(nodes))):
            raise ProtocolError("update set omits a committee member")
        canonical_wire = []
        for node_id, node in enumerate(nodes):
            if node_id == drop_node:
                raise ProtocolError("active network adversary dropped an update")
            envelope = routed[node_id]
            ack = node.prepare(envelope, channel_keys[node_id], session)
            acknowledgments[node_id] = ack
            update_digests[node_id] = _digest(envelope.signed_body() + envelope.signature)
            canonical_wire.append(envelope)
        certificate = authority.finalize(
            session, from_epoch, tuple(canonical_wire), channel_keys,
            tuple(acknowledgments))
        # Validate every participant before mutating any active state.
        for node, digest in zip(nodes, update_digests):
            node.validate_activation(certificate, session, digest)
        for node, digest in zip(nodes, update_digests):
            node.activate(certificate, session, digest)
    except Exception:
        for node in nodes:
            node.abort()
        return {"accepted": False, "epoch": from_epoch,
                "public_updates": tuple(message.public_view() for message in envelopes),
                "certificate": None}
    return {"accepted": True, "epoch": from_epoch + 1,
            "public_updates": tuple(message.public_view() for message in envelopes),
            "certificate": certificate}

