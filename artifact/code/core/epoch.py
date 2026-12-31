"""ESH 五阶段时代状态机、暴露记账与独立时代密钥。"""

from __future__ import annotations

import os
import random
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from config import AES_KEY_BYTES


class ProbabilitySource(Protocol):
    """删除失败模拟需要的随机接口。"""

    def random(self) -> float:
        """返回区间 ``[0, 1)`` 内的随机数。"""


class EpochPhase(str, Enum):
    """时代切换的五个可观察阶段。"""

    OPEN = "open"
    PREPARE = "prepare"
    COMMIT = "commit"
    ERASE = "erase"
    CLOSED = "closed"


@dataclass(slots=True)
class EpochState:
    """实现paper中的开放、准备、提交、擦除和关闭状态转换。"""

    current_epoch: int = 0
    phase: EpochPhase = EpochPhase.OPEN
    candidate_epoch: int | None = None

    def prepare(self) -> None:
        """创建下一时代候选状态，但保持当前提交状态有效。"""
        if self.phase is not EpochPhase.OPEN:
            raise ValueError("只有 open 阶段可以开始 prepare")
        self.candidate_epoch = self.current_epoch + 1
        self.phase = EpochPhase.PREPARE

    def commit(self) -> None:
        """将完整候选槽标记为新的提交状态。"""
        if self.phase is not EpochPhase.PREPARE or self.candidate_epoch is None:
            raise ValueError("commit 必须紧随完整 prepare")
        self.current_epoch = self.candidate_epoch
        self.phase = EpochPhase.COMMIT

    def erase(self) -> None:
        """进入旧密钥删除阶段。"""
        if self.phase is not EpochPhase.COMMIT:
            raise ValueError("erase 必须紧随 commit")
        self.phase = EpochPhase.ERASE

    def close(self) -> None:
        """关闭旧时代并完成本轮转换。"""
        if self.phase is not EpochPhase.ERASE:
            raise ValueError("close 必须紧随 erase")
        self.phase = EpochPhase.CLOSED

    def reopen(self) -> None:
        """把已关闭转换推进到下一轮开放状态。"""
        if self.phase is not EpochPhase.CLOSED:
            raise ValueError("只有 closed 阶段可以重新 open")
        self.candidate_epoch = None
        self.phase = EpochPhase.OPEN


@dataclass(slots=True)
class ExposureLedger:
    """按时代记录敌手实际取得的不同节点状态。"""

    exposed: dict[int, set[int]] = field(default_factory=dict)

    def observe(self, epoch: int, node_id: int) -> None:
        """记录一个节点在指定时代的暴露。"""
        if epoch < 0 or node_id < 0:
            raise ValueError("epoch 和 node_id 必须非负")
        self.exposed.setdefault(epoch, set()).add(node_id)

    def observe_transition(self, old_epoch: int, node_id: int) -> None:
        """转换窗口腐化同时计入旧时代与新时代。"""
        self.observe(old_epoch, node_id)
        self.observe(old_epoch + 1, node_id)

    def count(self, epoch: int) -> int:
        """返回指定时代已暴露的不同节点数。"""
        return len(self.exposed.get(epoch, set()))

    def acceptable(self, epoch: int, threshold: int) -> bool:
        """判断指定时代是否仍满足门限隐私的必要暴露条件。"""
        if threshold < 0:
            raise ValueError("threshold 必须非负")
        return self.count(epoch) <= threshold


class EpochKeyManager:
    """管理当前独立时代密钥及显式模拟的残留旧密钥。"""

    def __init__(self) -> None:
        self.current_epoch = 0
        self.current_key = bytearray(os.urandom(AES_KEY_BYTES))
        self.retained_keys: dict[int, bytes] = {}
        self.last_deletion_failed = False

    def rotate(
        self,
        deletion_failure_probability: float = 0.0,
        rng: ProbabilitySource | None = None,
    ) -> bytes:
        """安装独立新密钥，并在模型中抽样一次旧密钥删除结果。"""
        if not 0.0 <= deletion_failure_probability <= 1.0:
            raise ValueError("删除失败概率必须位于 [0, 1]")
        source = rng if rng is not None else random.SystemRandom()
        old_epoch = self.current_epoch
        old_key = self.current_key
        self.last_deletion_failed = source.random() < deletion_failure_probability
        if self.last_deletion_failed:
            self.retained_keys[old_epoch] = bytes(old_key)

        self.current_key = bytearray(os.urandom(AES_KEY_BYTES))
        self.current_epoch += 1
        old_key[:] = b"\x00" * len(old_key)
        return bytes(self.current_key)

    def key_for_epoch(self, epoch: int) -> bytes | None:
        """返回当前密钥或模型中确实残留的旧密钥。"""
        if epoch == self.current_epoch:
            return bytes(self.current_key)
        return self.retained_keys.get(epoch)
