"""AES-GCM 历史记录、稳定序列化与原子文件写入。"""

from __future__ import annotations

import base64
import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import AES_KEY_BYTES, AES_NONCE_BYTES
from core.epoch import EpochKeyManager


def _replace_with_retry(source: Path, destination: Path) -> None:
    """处理 Windows 上短暂的索引器/杀毒软件文件占用。"""

    last_error: OSError | None = None
    for attempt in range(8):
        try:
            os.replace(source, destination)
            return
        except OSError as exc:
            last_error = exc
            retryable = exc.errno in {13, 16} or (
                os.name == "nt" and getattr(exc, "winerror", None) in {5, 32, 33}
            )
            if not retryable or attempt == 7:
                raise
            time.sleep(0.01 * (2**attempt))
    if last_error is not None:  # pragma: no cover
        raise last_error


def encrypt(key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
    """使用 AES-256-GCM 返回 ``nonce || ciphertext || tag``。"""
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256-GCM 密钥必须为 32 字节")
    nonce = os.urandom(AES_NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, associated_data)


def decrypt(key: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
    """验证并解密 AES-256-GCM 密文。"""
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-256-GCM 密钥必须为 32 字节")
    minimum_length = AES_NONCE_BYTES + 16
    if len(ciphertext) < minimum_length:
        raise ValueError("AES-GCM 密文长度不足")
    nonce = ciphertext[:AES_NONCE_BYTES]
    body = ciphertext[AES_NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, body, associated_data)


@dataclass(frozen=True, slots=True)
class HistoryContext:
    """绑定到历史密文的会话、节点、时代和记录类型。"""

    session_id: str
    node_id: int
    epoch: int
    record_type: str = "refresh-state"

    def associated_data(self) -> bytes:
        """生成稳定、无歧义的 AEAD 关联数据。"""
        if self.node_id < 0 or self.epoch < 0:
            raise ValueError("node_id 和 epoch 必须非负")
        fields = {
            "epoch": self.epoch,
            "node_id": self.node_id,
            "record_type": self.record_type,
            "session_id": self.session_id,
        }
        return json.dumps(
            fields,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class EncryptedRecord:
    """可持久化的历史上下文与认证密文。"""

    context: HistoryContext
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        """编码为稳定 JSON，便于快照与篡改tests。"""
        payload = {
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
            "epoch": self.context.epoch,
            "node_id": self.context.node_id,
            "record_type": self.context.record_type,
            "session_id": self.context.session_id,
            "version": 1,
        }
        return json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    @classmethod
    def from_bytes(cls, encoded: bytes) -> EncryptedRecord:
        """解析记录并拒绝未知版本、缺失字段和非法 Base64。"""
        try:
            payload = json.loads(encoded.decode("utf-8"))
            if payload["version"] != 1:
                raise ValueError("不支持的历史记录版本")
            context = HistoryContext(
                session_id=str(payload["session_id"]),
                node_id=int(payload["node_id"]),
                epoch=int(payload["epoch"]),
                record_type=str(payload["record_type"]),
            )
            ciphertext = base64.b64decode(payload["ciphertext"], validate=True)
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise ValueError("历史记录编码无效") from exc
        return cls(context=context, ciphertext=ciphertext)


class EncryptedHistory:
    """按时代索引的密态历史。"""

    def __init__(self, key_manager: EpochKeyManager) -> None:
        self.key_manager = key_manager
        self._records: dict[int, EncryptedRecord] = {}

    def append(self, context: HistoryContext, plaintext: bytes) -> EncryptedRecord:
        """使用当前时代密钥加密一条最小历史记录。"""
        if context.epoch != self.key_manager.current_epoch:
            raise ValueError("记录时代必须等于当前密钥时代")
        if context.epoch in self._records:
            raise ValueError("同一节点同一时代只能保存一条刷新记录")
        ciphertext = encrypt(
            bytes(self.key_manager.current_key),
            plaintext,
            context.associated_data(),
        )
        record = EncryptedRecord(context=context, ciphertext=ciphertext)
        self._records[context.epoch] = record
        return record

    def decrypt(self, epoch: int) -> bytes | None:
        """解密仍有密钥的时代；密钥缺失或认证失败时返回 ``None``。"""
        record = self._records.get(epoch)
        key = self.key_manager.key_for_epoch(epoch)
        if record is None or key is None:
            return None
        try:
            return decrypt(key, record.ciphertext, record.context.associated_data())
        except InvalidTag:
            return None

    def records(self) -> tuple[EncryptedRecord, ...]:
        """按时代顺序返回不可变记录快照。"""
        return tuple(self._records[epoch] for epoch in sorted(self._records))


class HistoryStore:
    """通过临时文件、文件同步和原子替换写入时代密文。"""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)

    def write(self, record: EncryptedRecord, durable: bool = True) -> Path:
        """完整写入临时文件后替换目标文件。"""
        destination = self.directory / f"epoch-{record.context.epoch:08d}.json"
        descriptor, temporary_name = tempfile.mkstemp(prefix=".history-", dir=self.directory)
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(record.to_bytes())
                stream.flush()
                if durable:
                    os.fsync(stream.fileno())
            _replace_with_retry(temporary_path, destination)
            # On POSIX, syncing the containing directory makes the rename
            # durable across a subsequent power loss.  Windows does not
            # expose an equivalent portable directory-fsync API, so the
            # benchmark/documentation must treat rename durability there as
            # platform-dependent rather than a cryptographic guarantee.
            if durable and os.name == "posix":
                directory_fd = os.open(self.directory, os.O_RDONLY)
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
        return destination

    def read(
        self, epoch: int, expected_context: HistoryContext | None = None
    ) -> EncryptedRecord:
        """检查请求上下文；调用方仍须用可信上下文执行 AEAD 认证。"""
        if epoch < 0:
            raise ValueError("epoch 必须非负")
        path = self.directory / f"epoch-{epoch:08d}.json"
        record = EncryptedRecord.from_bytes(path.read_bytes())
        if record.context.epoch != epoch:
            raise ValueError("历史记录时代与请求不一致")
        if expected_context is not None and record.context != expected_context:
            raise ValueError("历史记录上下文与预期不一致")
        return record
