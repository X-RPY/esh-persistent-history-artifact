"""Executable checks for declared deployment contracts.

The inventory is intentionally scoped to copies supplied by a deployment
adapter. It cannot discover undeclared provider exports or physical copies.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .interface_harness import InterfaceError


@dataclass(frozen=True)
class DeclaredKeyCopy:
    key_id: str
    scope: str
    digest: str
    available: bool = True


class DeclaredKeyInventory:
    """Require every declared copy to be removed before accepting retirement."""

    def __init__(self):
        self._copies: dict[tuple[str, str], DeclaredKeyCopy] = {}
        self._retired: set[str] = set()

    def register_copy(self, key_id: str, scope: str, key: bytes) -> None:
        if not key_id or not scope or type(key) is not bytes:
            raise InterfaceError("key inventory entry is invalid")
        identity = (key_id, scope)
        if identity in self._copies:
            raise InterfaceError("duplicate key inventory scope")
        self._copies[identity] = DeclaredKeyCopy(
            key_id, scope, hashlib.sha256(key).hexdigest())

    def mark_removed(self, key_id: str, scope: str) -> None:
        identity = (key_id, scope)
        item = self._copies.get(identity)
        if item is None:
            raise InterfaceError("removal was not declared in the inventory")
        self._copies[identity] = DeclaredKeyCopy(
            item.key_id, item.scope, item.digest, available=False)

    def retire(self, key_id: str) -> tuple[str, ...]:
        scopes = tuple(item.scope for item in self._copies.values()
                       if item.key_id == key_id)
        if not scopes:
            raise InterfaceError("cannot retire an unregistered key")
        self._retired.add(key_id)
        return scopes

    def assert_closed(self, key_id: str) -> None:
        if key_id not in self._retired:
            raise InterfaceError("key has no retirement decision")
        residual = tuple(item.scope for item in self._copies.values()
                         if item.key_id == key_id and item.available)
        if residual:
            raise InterfaceError(
                "declared key inventory still has recoverable copies: "
                + ", ".join(residual))

    def snapshot(self) -> tuple[DeclaredKeyCopy, ...]:
        return tuple(self._copies.values())
