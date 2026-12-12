"""Single-writer local commit store for an already-certified PSS share."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class StaleEpochError(ValueError):
    pass


class PersistentPSSNode:
    """Persist certified shares, keys and receipts behind one recovery manifest.

    Certificate validity is delegated to ``verify_certificate``. This class is
    a local single-writer recovery component. It does not implement PSS,
    Byzantine agreement, anti-rollback state or power-loss guarantees.
    """

    def __init__(self, directory, node, session, verify_certificate, *, hook=None):
        if not re.fullmatch(r'[A-Za-z0-9_-]+', node) or not session:
            raise ValueError('invalid node or session')
        if not callable(verify_certificate):
            raise TypeError('verify_certificate must be callable')
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.node = node
        self.session = session
        self.verify_certificate = verify_certificate
        self.hook = hook or (lambda _: None)
        self.closed = False
        self.lock = (self.directory/f'{node}.commit.lock').open('a+b')
        try:
            self._acquire_lock()
            self._load_and_recover()
        except BaseException:
            self.close()
            raise

    @property
    def manifest_path(self):
        return self.directory/f'{self.node}.commit.json'

    def key_path(self, epoch):
        return self.directory/f'{self.node}-key-{epoch:08d}.bin'

    def record_path(self, epoch):
        return self.directory/f'{self.node}-record-{epoch:08d}.bin'

    def slot_path(self, slot):
        return self.directory/f'{self.node}-slot-{slot}.json'

    @staticmethod
    def _canonical(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

    @staticmethod
    def _digest(value):
        return hashlib.sha256(value).hexdigest()

    def _acquire_lock(self):
        self.lock.seek(0, os.SEEK_END)
        if self.lock.tell() == 0:
            self.lock.write(b'0')
            self.lock.flush()
        self.lock.seek(0)
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(self.lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(self.lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _sync_directory(self):
        if os.name == 'posix':
            descriptor = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def _atomic_write(self, destination, data):
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f'.{self.node}-commit-', dir=self.directory
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            for attempt in range(8):
                try:
                    os.replace(temporary, destination)
                    break
                except OSError as exc:
                    retryable = (os.name == 'nt' and
                                 getattr(exc, 'winerror', None) in (5, 32, 33))
                    if not retryable or attempt == 7:
                        raise
                    time.sleep(.01 * 2**attempt)
            self._sync_directory()
        finally:
            temporary.unlink(missing_ok=True)

    def _write_manifest(self, state):
        raw = self._canonical(state)
        wrapped = dict(state=state, sha256=self._digest(raw))
        self._atomic_write(self.manifest_path, self._canonical(wrapped))

    def _associated_data(self, epoch, certificate_digest):
        return self._canonical(dict(
            session=self.session, node=self.node, epoch=epoch,
            certificate_digest=certificate_digest, record_type='pss-share'
        ))

    def _encode_record(self, epoch, share, certificate):
        key = os.urandom(32)
        nonce = os.urandom(12)
        certificate_digest = self._digest(certificate)
        payload = self._canonical(dict(
            version=1, session=self.session, node=self.node, epoch=epoch,
            certificate=certificate.hex(), certificate_digest=certificate_digest,
            share=share.hex()
        ))
        ciphertext = nonce + AESGCM(key).encrypt(
            nonce, payload, self._associated_data(epoch, certificate_digest)
        )
        return key, ciphertext, certificate_digest

    def _decode_record(self, epoch, slot, key):
        raw = self.record_path(epoch).read_bytes()
        if self._digest(raw) != slot['record_digest']:
            raise ValueError('record digest mismatch')
        if len(raw) < 28 or len(key) != 32:
            raise ValueError('invalid key or encrypted record length')
        certificate_digest = slot['certificate_digest']
        plaintext = AESGCM(key).decrypt(
            raw[:12], raw[12:], self._associated_data(epoch, certificate_digest)
        )
        record = json.loads(plaintext)
        if (record.get('version') != 1 or record.get('session') != self.session
                or record.get('node') != self.node or record.get('epoch') != epoch
                or record.get('certificate_digest') != certificate_digest):
            raise ValueError('record context mismatch')
        certificate = bytes.fromhex(record['certificate'])
        share = bytes.fromhex(record['share'])
        if self._digest(certificate) != certificate_digest:
            raise ValueError('certificate digest mismatch')
        if not self.verify_certificate(certificate, epoch):
            raise ValueError('stored certificate rejected')
        return share, certificate

    def _load_and_recover(self):
        wrapped = json.loads(self.manifest_path.read_bytes())
        state = wrapped['state']
        if wrapped['sha256'] != self._digest(self._canonical(state)):
            raise ValueError('manifest checksum mismatch')
        if set(state) != {'version', 'node', 'session', 'epoch', 'active_slot', 'pending_retire'}:
            raise ValueError('invalid manifest schema')
        if (state['version'] != 1 or state['node'] != self.node
                or state['session'] != self.session or type(state['epoch']) is not int
                or state['epoch'] < 0 or state['active_slot'] not in (0, 1)):
            raise ValueError('invalid manifest context')
        pending = state['pending_retire']
        if (not isinstance(pending, list)
                or any(type(epoch) is not int or not 0 <= epoch < state['epoch'] for epoch in pending)
                or len(pending) != len(set(pending))):
            raise ValueError('invalid retirement journal')
        slot = json.loads(self.slot_path(state['active_slot']).read_bytes())
        if (slot.get('epoch') != state['epoch'] or slot.get('node') != self.node
                or slot.get('session') != self.session):
            raise ValueError('active slot context mismatch')
        key = self.key_path(state['epoch']).read_bytes()
        if self._digest(key) != slot.get('key_digest'):
            raise ValueError('active key missing or corrupt')
        share, certificate = self._decode_record(state['epoch'], slot, key)
        self.state = state
        self.slot = slot
        self.current_share = share
        self.current_certificate = certificate
        if pending:
            for epoch in pending:
                self.key_path(epoch).unlink(missing_ok=True)
            self._sync_directory()
            state = dict(state, pending_retire=[])
            self._write_manifest(state)
            self.state = state
        self._discard_uncommitted_future()

    def _discard_uncommitted_future(self):
        current = self.state['epoch']
        for pattern in (f'{self.node}-key-*.bin', f'{self.node}-record-*.bin'):
            for path in self.directory.glob(pattern):
                suffix = path.stem.rsplit('-', 1)[-1]
                if suffix.isdecimal() and int(suffix) > current:
                    path.unlink()
        self._sync_directory()

    @classmethod
    def initialize(cls, directory, node, session, share, certificate,
                   verify_certificate, *, hook=None):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        instance = cls.__new__(cls)
        if not re.fullmatch(r'[A-Za-z0-9_-]+', node) or not session:
            raise ValueError('invalid node or session')
        instance.directory = directory
        instance.node = node
        instance.session = session
        instance.verify_certificate = verify_certificate
        instance.hook = hook or (lambda _: None)
        instance.closed = False
        instance.lock = (directory/f'{node}.commit.lock').open('a+b')
        try:
            instance._acquire_lock()
            if instance.manifest_path.exists() or list(directory.glob(f'{node}-*')):
                raise FileExistsError('refusing to overwrite existing commit store')
            if not verify_certificate(certificate, 0):
                raise ValueError('initial certificate rejected')
            key, ciphertext, certificate_digest = instance._encode_record(0, share, certificate)
            instance._atomic_write(instance.key_path(0), key)
            instance._atomic_write(instance.record_path(0), ciphertext)
            instance.hook('initial_objects_persisted')
            slot = dict(version=1, node=node, session=session, epoch=0,
                        key_digest=instance._digest(key),
                        record_digest=instance._digest(ciphertext),
                        certificate_digest=certificate_digest)
            instance._atomic_write(instance.slot_path(0), instance._canonical(slot))
            instance._write_manifest(dict(version=1, node=node, session=session,
                                          epoch=0, active_slot=0, pending_retire=[]))
            instance._load_and_recover()
            return instance
        except BaseException:
            instance.close()
            raise

    @property
    def epoch(self):
        return self.state['epoch']

    def receipt(self):
        body = self._canonical(dict(
            session=self.session, node=self.node, epoch=self.epoch,
            slot=self.state['active_slot'], record_digest=self.slot['record_digest'],
            certificate_digest=self.slot['certificate_digest']))
        return dict(epoch=self.epoch, digest=self._digest(body))

    def commit(self, epoch, share, certificate):
        if self.closed:
            raise RuntimeError('commit store is closed')
        if type(epoch) is not int or epoch < 0:
            raise ValueError('invalid epoch')
        if not self.verify_certificate(certificate, epoch):
            raise ValueError('certificate rejected')
        certificate_digest = self._digest(certificate)
        if epoch < self.epoch:
            raise StaleEpochError('stale commit cannot roll back current state')
        if epoch == self.epoch:
            if (self.slot['certificate_digest'] == certificate_digest
                    and self.current_share == share):
                return self.receipt()
            raise ValueError('conflicting commit for current epoch')
        if epoch != self.epoch + 1:
            raise ValueError('commit must advance exactly one epoch')
        old_epoch = self.epoch
        key, ciphertext, certificate_digest = self._encode_record(epoch, share, certificate)
        inactive = 1 - self.state['active_slot']
        try:
            self._atomic_write(self.key_path(epoch), key)
            self._atomic_write(self.record_path(epoch), ciphertext)
            self.hook('candidate_persisted')
            slot = dict(version=1, node=self.node, session=self.session, epoch=epoch,
                        key_digest=self._digest(key),
                        record_digest=self._digest(ciphertext),
                        certificate_digest=certificate_digest)
            self._atomic_write(self.slot_path(inactive), self._canonical(slot))
            self.hook('slot_persisted')
            state = dict(version=1, node=self.node, session=self.session,
                         epoch=epoch, active_slot=inactive,
                         pending_retire=[old_epoch])
            self._write_manifest(state)
            self.state, self.slot = state, slot
            self.current_share, self.current_certificate = share, certificate
            self.hook('manifest_committed')
            self.hook('receipt_durable')
            self.key_path(old_epoch).unlink(missing_ok=True)
            self._sync_directory()
            self.hook('old_key_retired')
            state = dict(state, pending_retire=[])
            self._write_manifest(state)
            self.state = state
            self.hook('retirement_recorded')
            return self.receipt()
        except BaseException:
            self.close()
            raise

    def read_current(self):
        if self.closed:
            raise RuntimeError('commit store is closed')
        key = self.key_path(self.epoch).read_bytes()
        return self._decode_record(self.epoch, self.slot, key)

    def close(self):
        if not self.closed:
            self.closed = True
            if hasattr(self, 'lock'):
                self.lock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
