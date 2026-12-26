"""Concrete local harnesses for the interfaces used by the restricted proofs.

These components provide executable local checks for authenticated point-to-point
delivery, an append-only commit register, and managed-key retirement. They are
deliberately small. They do not model a network, a hardware root of trust, or
copies outside the managed scope.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class InterfaceError(ValueError):
    """Raised when an interface invariant is violated."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True)
class PrivatePacket:
    sequence: int
    nonce: bytes
    ciphertext: bytes


class AuthenticatedPrivateChannel:
    """One local authenticated, ordered point-to-point channel.

    AES-GCM authenticates the payload and context. The receiver enforces the
    next sequence number, so a captured packet cannot be replayed. The class is
    a local interface fixture, not a network transport or a channel refinement
    proof.
    """

    def __init__(self, key: bytes, *, token_bytes=secrets.token_bytes):
        if type(key) is not bytes or len(key) != 32:
            raise ValueError("channel key must be 32 bytes")
        self._aead = AESGCM(key)
        self._token_bytes = token_bytes
        self._send_sequence = 0
        self._receive_sequence = 0
        self._sent_nonces: set[bytes] = set()

    def send(self, context: dict, payload: bytes) -> PrivatePacket:
        if type(payload) is not bytes:
            raise TypeError("payload must be bytes")
        sequence = self._send_sequence
        nonce = self._token_bytes(12)
        if type(nonce) is not bytes or len(nonce) != 12:
            raise InterfaceError("private-channel nonce must be 96 bits")
        if nonce in self._sent_nonces:
            raise InterfaceError("private-channel nonce reuse rejected")
        self._sent_nonces.add(nonce)
        self._send_sequence += 1
        aad = _canonical({"context": context, "sequence": sequence})
        return PrivatePacket(sequence, nonce, self._aead.encrypt(nonce, payload, aad))

    def receive(self, context: dict, packet: PrivatePacket) -> bytes:
        if packet.sequence != self._receive_sequence:
            raise InterfaceError("private-channel sequence rejected")
        aad = _canonical({"context": context, "sequence": packet.sequence})
        try:
            payload = self._aead.decrypt(packet.nonce, packet.ciphertext, aad)
        except InvalidTag as exc:
            raise InterfaceError("private-channel authentication rejected") from exc
        self._receive_sequence += 1
        return payload


@dataclass(frozen=True)
class RegisterEntry:
    session: str
    epoch: int
    parent_digest: str
    digest: str
    attempt: int


class AppendOnlyCommitRegister:
    """Monotonic local commit register for one session."""

    def __init__(self, session: str):
        self.session = session
        self._entries: list[RegisterEntry] = []

    @staticmethod
    def digest(payload: object) -> str:
        return hashlib.sha256(_canonical(payload)).hexdigest()

    def append(self, entry: RegisterEntry) -> None:
        if entry.session != self.session or entry.epoch < 0 or entry.attempt < 1:
            raise InterfaceError("register entry context rejected")
        if len(self._entries) == 0:
            if entry.epoch != 0 or entry.parent_digest != "GENESIS":
                raise InterfaceError("register genesis rejected")
        else:
            previous = self._entries[-1]
            if entry.epoch != previous.epoch + 1:
                raise InterfaceError("register epoch is not monotonic")
            if entry.parent_digest != previous.digest:
                raise InterfaceError("register parent digest rejected")
        if any(existing.epoch == entry.epoch for existing in self._entries):
            raise InterfaceError("register duplicate epoch")
        self._entries.append(entry)

    def latest(self) -> RegisterEntry | None:
        return self._entries[-1] if self._entries else None

    def snapshot(self) -> tuple[RegisterEntry, ...]:
        return tuple(self._entries)

    def verify_chain(self) -> bool:
        for index, entry in enumerate(self._entries):
            if entry.session != self.session:
                return False
            if index == 0:
                if entry.epoch != 0 or entry.parent_digest != "GENESIS":
                    return False
            else:
                previous = self._entries[index - 1]
                if entry.epoch != previous.epoch + 1 or entry.parent_digest != previous.digest:
                    return False
        return True


class ManagedRetirementMonitor:
    """Checks retirement only for copies explicitly registered with the harness."""

    def __init__(self):
        self._keys: dict[str, bytes] = {}
        self.events: list[dict] = []

    def register(self, key_id: str, key: bytes) -> None:
        if key_id in self._keys or type(key) is not bytes:
            raise InterfaceError("duplicate or invalid managed key")
        self._keys[key_id] = key
        self.events.append({"event": "registered", "key_id": key_id})

    def retire(self, key_id: str) -> str:
        if key_id not in self._keys:
            raise InterfaceError("managed key is absent")
        digest = hashlib.sha256(self._keys.pop(key_id)).hexdigest()
        self.events.append({"event": "retired", "key_id": key_id, "digest": digest})
        return digest

    def is_unavailable(self, key_id: str) -> bool:
        return key_id not in self._keys

    def assert_scope_clear(self, key_id: str, *known_copies: bytes) -> None:
        if not self.is_unavailable(key_id):
            raise InterfaceError("managed key remains available")
        if known_copies:
            raise InterfaceError("a supplied residual copy remains in scope")
