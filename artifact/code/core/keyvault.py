"""Profile-S key vault for the epoch key manager.

The prototype originally kept the AES key of every epoch next to the history
records it protects (a *colocated* key).  That is enough to exercise the
lifecycle, but it cannot support the claim that a snapshot of the data volume
does not expose the history: the snapshot carries the keys as well.

This module adds the missing piece instead of modelling it.  ``VaultedKeyManager``
implements the interface ``EncryptedHistory`` uses (``current_epoch``,
``current_key``, ``key_for_epoch``) but stores each node-epoch key in a
directory that is *not* the data directory.  The separation is a filesystem
fact, and the module reports what it can and cannot establish:

* it can establish that the bytes of a retired key are absent from the vault
  directory after a successful retirement;
* it cannot establish that they are absent from the storage medium (the file
  system may keep them in a journal, a copy-on-write snapshot, or a flash
  translation layer), and it cannot establish that the vault lives on a
  different physical device.

Nothing here claims physical erasure; ``evidence()`` says so explicitly.
"""

from __future__ import annotations

import os
import random
import re
import tempfile
import time
from pathlib import Path
from typing import Any

from core.epoch import AES_KEY_BYTES, ProbabilitySource

KEY_SUFFIX = ".key"


class VaultedKeyManager:
    """Epoch keys kept in a directory separate from the history records.

    The public surface mirrors :class:`core.epoch.EpochKeyManager` so that the
    existing ``EncryptedHistory`` / ``HistoryStore`` code paths run unchanged
    against it. ``separated_from`` checks directory ancestry only. Profile S
    additionally requires the declared key-availability contract; two sibling
    directories on one volume do not establish that contract. A vault has one
    writer; this prototype does not provide inter-process locking or restart
    recovery. Existing node-key files cause initialization to fail closed.
    """

    def __init__(self, vault_directory: Path | str, node_id: str = "node") -> None:
        self.vault_directory = Path(vault_directory)
        self.vault_directory.mkdir(parents=True, exist_ok=True)
        self.node_id = str(node_id)
        if not re.fullmatch(r'[A-Za-z0-9_-]+', self.node_id):
            raise ValueError('node_id must be a safe file-name component')
        if self.vault_entries():
            raise FileExistsError('existing node keys require explicit recovery; refusing initialization')
        self.current_epoch = 0
        self.current_key = bytearray(os.urandom(AES_KEY_BYTES))
        self.retained_keys: dict[int, bytes] = {}
        self.last_deletion_failed = False
        self._persist(self.current_epoch, bytes(self.current_key))

    # -- paths -----------------------------------------------------------

    def _key_path(self, epoch: int) -> Path:
        return self.vault_directory / f"{self.node_id}-epoch-{epoch:08d}{KEY_SUFFIX}"

    def _persist(self, epoch: int, key: bytes) -> Path:
        path = self._key_path(epoch)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".vault-", dir=self.vault_directory
        )
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
            for attempt in range(8):
                try:
                    os.replace(temporary_path, path)
                    break
                except OSError as exc:
                    retryable = (os.name == 'nt' and
                                 getattr(exc, 'winerror', None) in (5, 32, 33))
                    if not retryable or attempt == 7:
                        raise
                    time.sleep(0.01 * 2**attempt)
            if os.name == "posix":
                directory_fd = os.open(self.vault_directory, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if temporary_path.exists():
                try:
                    temporary_path.unlink()
                except OSError:
                    pass
        return path

    # -- rotation and lookup ---------------------------------------------

    def rotate(
        self,
        deletion_failure_probability: float = 0.0,
        rng: ProbabilitySource | None = None,
    ) -> bytes:
        """Persist the successor before retiring the currently usable key.

        A sampled deletion failure keeps the retired key on purpose, which is
        the behaviour the analysis charges to the freshness budget.
        """
        if not 0.0 <= deletion_failure_probability <= 1.0:
            raise ValueError("deletion_failure_probability must be in [0, 1]")
        source = rng if rng is not None else random.SystemRandom()
        old_epoch = self.current_epoch
        old_key = self.current_key
        deletion_failed = source.random() < deletion_failure_probability
        next_epoch = old_epoch + 1
        next_key = bytearray(os.urandom(AES_KEY_BYTES))
        # Failure before publication preserves the old active key. A candidate
        # file left by a post-replace error is overwritten on a later retry.
        try:
            self._persist(next_epoch, bytes(next_key))
        except BaseException:
            next_key[:] = b"\x00" * len(next_key)
            raise
        self.current_epoch = next_epoch
        self.current_key = next_key
        self.last_deletion_failed = deletion_failed
        try:
            if deletion_failed:
                self.retained_keys[old_epoch] = bytes(old_key)
            else:
                self._erase(old_epoch)
        except Exception:
            # The successor is already published. Preserve recoverability and
            # expose retirement failure instead of reporting successful deletion.
            self.retained_keys[old_epoch] = bytes(old_key)
            self.last_deletion_failed = True
            raise
        finally:
            old_key[:] = b"\x00" * len(old_key)
        return bytes(self.current_key)

    def _erase(self, epoch: int) -> None:
        path = self._key_path(epoch)
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        self.retained_keys.pop(epoch, None)

    def key_for_epoch(self, epoch: int) -> bytes | None:
        if epoch == self.current_epoch:
            return bytes(self.current_key)
        retained = self.retained_keys.get(epoch)
        if retained is not None:
            return retained
        path = self._key_path(epoch)
        if path.exists():
            return path.read_bytes()
        return None

    # -- honest reporting -------------------------------------------------

    def separated_from(self, data_directory: Path | str) -> bool:
        """True when the vault is not inside the directory being snapshotted."""
        vault = self.vault_directory.resolve()
        data = Path(data_directory).resolve()
        return not (vault == data or data in vault.parents or vault in data.parents)

    def vault_entries(self) -> list[Path]:
        return sorted(self.vault_directory.glob(f"{self.node_id}-epoch-*{KEY_SUFFIX}"))

    def evidence(self, data_directory: Path | str) -> dict[str, Any]:
        return {
            "vault_directory": str(self.vault_directory),
            "data_directory": str(Path(data_directory)),
            "separated": self.separated_from(data_directory),
            "vault_entries": len(self.vault_entries()),
            "retained_keys": sorted(self.retained_keys),
            "last_deletion_failed": self.last_deletion_failed,
            "claims": {
                "separated_bytes_absent_after_retirement": (
                    not self.retained_keys and not any(
                        p != self._key_path(self.current_epoch) for p in self.vault_entries()
                    )
                ),
                "physical_erasure": False,
                "independent_physical_device": False,
                "kms_or_hsm_backing": False,
            },
        }
