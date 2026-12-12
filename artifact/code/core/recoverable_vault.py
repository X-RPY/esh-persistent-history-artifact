"""Single-writer, process-crash-recoverable local vault research component.

The manifest selects an epoch and lists pending retirements. Recovery retries
cleanup and discards uncommitted future keys. A held OS file lock excludes
cooperating processes and is released by process exit. Checksums detect accidental
corruption, not malicious rollback. This component is separate from the legacy
vault: it is not a PSS commit coordinator, protected key service, or power-loss
durability claim. Callers must stop after an exception and explicitly reopen.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path


class RecoverableVault:
    def __init__(self, directory, node='node', *, create=False, hook=None):
        if not re.fullmatch(r'[A-Za-z0-9_-]+', node):
            raise ValueError('unsafe node component')
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.node, self.hook = node, hook or (lambda _: None)
        self.closed = False
        self.failed = False
        self.lock = (self.directory/f'{node}.lock').open('a+b')
        try:
            # A byte must exist for the Windows range lock. Do not truncate it.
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
        except OSError as exc:
            self.lock.close()
            raise BlockingIOError('vault already owned by another writer') from exc
        try:
            if create:
                if self.manifest.exists() or self.entries():
                    raise FileExistsError('refusing to overwrite existing vault')
                key = os.urandom(32)
                self._atomic(self.key_path(0), key)
                self._write(dict(version=1, node=node, epoch=0,
                                 key_digest=self.digest(key), pending=[], retained=[]))
            self._load()
            self._recover()
        except BaseException:
            self.close()
            raise

    @property
    def manifest(self):
        return self.directory/f'{self.node}.manifest.json'

    def key_path(self, epoch):
        return self.directory/f'{self.node}-epoch-{epoch:08d}.key'

    def entries(self):
        return sorted(self.directory.glob(f'{self.node}-epoch-*.key'))

    @staticmethod
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

    def _atomic(self, destination, data):
        descriptor, temp_name = tempfile.mkstemp(prefix=f'.{self.node}-write-', dir=self.directory)
        temp = Path(temp_name)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            for attempt in range(8):
                try:
                    os.replace(temp, destination)
                    break
                except OSError as exc:
                    if (os.name != 'nt' or getattr(exc, 'winerror', None) not in (5, 32, 33)
                            or attempt == 7):
                        raise
                    time.sleep(.01 * 2**attempt)
            self._sync_directory()
        finally:
            temp.unlink(missing_ok=True)

    def _sync_directory(self):
        if os.name == 'posix':
            fd = os.open(self.directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def _write(self, state):
        raw = self.canonical(state)
        self._atomic(self.manifest, self.canonical(dict(state=state, sha256=self.digest(raw))))

    def _load(self):
        wrapped = json.loads(self.manifest.read_bytes())
        state = wrapped['state']
        if wrapped['sha256'] != self.digest(self.canonical(state)):
            raise ValueError('manifest checksum mismatch')
        if set(state) != {'version', 'node', 'epoch', 'key_digest', 'pending', 'retained'}:
            raise ValueError('invalid manifest schema')
        epoch = state['epoch']
        if state['version'] != 1 or state['node'] != self.node or type(epoch) is not int or epoch < 0:
            raise ValueError('invalid manifest context')
        for field in ('pending', 'retained'):
            values = state[field]
            if not isinstance(values, list) or any(type(e) is not int or not 0 <= e < epoch for e in values):
                raise ValueError('invalid retirement list')
            if len(values) != len(set(values)):
                raise ValueError('duplicate retirement entry')
        if set(state['pending']) & set(state['retained']):
            raise ValueError('conflicting retirement disposition')
        key = self.key_path(epoch).read_bytes()
        if len(key) != 32 or self.digest(key) != state['key_digest']:
            raise ValueError('selected key is missing or corrupt')
        allowed = {epoch, *state['pending'], *state['retained']}
        self.orphans = []
        for path in self.entries():
            suffix = path.name.removeprefix(f'{self.node}-epoch-').removesuffix('.key')
            if not suffix.isdecimal() or len(path.read_bytes()) != 32:
                raise ValueError('malformed key file')
            e = int(suffix)
            if path != self.key_path(e):
                raise ValueError('noncanonical key path')
            if e not in allowed:
                if e <= epoch:
                    raise ValueError('untracked historical key')
                self.orphans.append(path)
        for e in state['retained']:
            if not self.key_path(e).is_file():
                raise ValueError('declared retained key missing')
        self.state = state
        self.current_epoch, self.current_key = epoch, bytearray(key)

    def _recover(self):
        # Only managed future keys and pending retired keys are removed. The
        # validated manifest is authoritative; never infer current=max(filename).
        for path in self.orphans:
            path.unlink()
        for epoch in self.state['pending']:
            self.key_path(epoch).unlink(missing_ok=True)
        self._sync_directory()
        if self.state['pending']:
            new = dict(self.state, pending=[])
            self._write(new)
            self.state = new

    def rotate(self, *, retain_old=False):
        if self.closed or self.failed:
            raise RuntimeError('closed/failed owner must reopen before use')
        if type(retain_old) is not bool:
            raise ValueError('retain_old must be boolean')
        old = self.current_epoch
        new_key = os.urandom(32)
        new = dict(self.state, epoch=old+1, key_digest=self.digest(new_key),
                   pending=[] if retain_old else [old],
                   retained=self.state['retained']+([old] if retain_old else []))
        try:
            self._atomic(self.key_path(old+1), new_key)
            self.hook('candidate_persisted')
            self._write(new)
            self.hook('manifest_committed')
            self.current_key[:] = b'\0'*len(self.current_key)
            self.state, self.current_epoch, self.current_key = new, old+1, bytearray(new_key)
            self.hook('memory_published')
            if not retain_old:
                self.hook('before_retirement')
                self.key_path(old).unlink()
                self._sync_directory()
                self.hook('retired_unlinked')
                self._write(dict(new, pending=[]))
                self.state = dict(new, pending=[])
            self.hook('cleanup_recorded')
            return bytes(self.current_key)
        except BaseException:
            self.failed = True
            raise

    def key_for_epoch(self, epoch):
        if self.closed or self.failed:
            raise RuntimeError('closed/failed owner must reopen before use')
        if type(epoch) is not int or epoch < 0:
            raise ValueError('invalid epoch')
        if epoch == self.current_epoch or epoch in self.state['retained']:
            return self.key_path(epoch).read_bytes()
        return None

    def close(self):
        if not self.closed:
            self.closed = True
            if hasattr(self, 'current_key'):
                self.current_key[:] = b'\0'*len(self.current_key)
            self.lock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
