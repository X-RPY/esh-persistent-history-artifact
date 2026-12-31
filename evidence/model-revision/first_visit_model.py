"""持久状态攻击的批量蒙特卡洛实验。

攻击成功仅指攻击者从同一已完成时代取得至少 ``t+1`` 个不同节点份额。
实现使用 NumPy 按批次处理独立试验，不在 Python 中逐试验、逐时代创建
集合，因此可在保持原统计口径的同时显著缩短运行时间。
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

# 允许从项目根目录直接运行本文件，同时与统一入口共享同一模块布局。
_CODE_ROOT = Path(__file__).resolve().parents[1]
for _module_root in (_CODE_ROOT / "config", _CODE_ROOT / "libraries"):
    if str(_module_root) not in sys.path:
        sys.path.insert(0, str(_module_root))

import numpy as np
from numpy.typing import NDArray

from config import (
    DEFAULT_ATTACK_INTERVAL,
    DEFAULT_ATTACK_START,
    DEFAULT_CONFIGURATIONS,
    DEFAULT_CORRELATED_FAILURE_PROBABILITY,
    DEFAULT_CORRUPTIONS_PER_ATTACK,
    DEFAULT_EPSILON_VALUES,
    DEFAULT_RESULT_DIRECTORY,
    DEFAULT_SECURITY_BATCH_SIZE,
    DEFAULT_SECURITY_EPOCHS,
    DEFAULT_SECURITY_SEED,
    DEFAULT_SECURITY_TRIALS,
)

POLICIES = ("no_history", "plaintext_history", "long_term_key", "epoch_key_rotation")
RESULT_FILENAME = "security.csv"


@dataclass(frozen=True, slots=True)
class SimulationConfig:
    """移动腐化与密钥残留实验的配置。"""

    node_count: int
    threshold: int
    epochs: int = 70
    attack_start: int = 9
    attack_interval: int = 2
    corruptions_per_attack: int = 1
    deletion_failure_probability: float = 0.0
    correlated_failure_probability: float = 0.0
    include_active_share_observations: bool = False
    transition_window: bool = False

    def validate(self) -> None:
        """在分配大型 NumPy 数组前拒绝无效配置。"""
        if not 0 <= self.threshold < self.node_count:
            raise ValueError("必须满足 0 <= threshold < node_count")
        if self.epochs <= 0 or not 0 <= self.attack_start < self.epochs:
            raise ValueError("时代范围无效")
        if self.attack_interval <= 0:
            raise ValueError("attack_interval 必须为正整数")
        if not 1 <= self.corruptions_per_attack <= self.node_count:
            raise ValueError("单次腐化节点数超出范围")
        if not 0.0 <= self.deletion_failure_probability <= 1.0:
            raise ValueError("删除失败概率必须位于 [0, 1]")
        if not 0.0 <= self.correlated_failure_probability <= 1.0:
            raise ValueError("相关失败概率必须位于 [0, 1]")
        if self.transition_window and not self.include_active_share_observations:
            raise ValueError("transition_window 需要启用当前份额观测")

    def attack_epochs(self) -> NDArray[np.int64]:
        """返回执行移动腐化的时代编号。"""
        return np.arange(
            self.attack_start,
            self.epochs,
            self.attack_interval,
            dtype=np.int64,
        )


@dataclass(frozen=True, slots=True)
class BatchOutcome:
    """一批独立试验的失陷标记和观测统计。"""

    compromised: NDArray[np.bool_]
    first_success_epoch: NDArray[np.int64]
    distinct_nodes_observed: NDArray[np.int64]


def _configuration_seed(policy: str, config: SimulationConfig, base_seed: int) -> int:
    """为每个配置派生稳定且互不复用的 NumPy 随机种子。"""
    material = json.dumps(
        {"policy": policy, **asdict(config)},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(material).digest()
    return base_seed ^ int.from_bytes(digest[:8], "big")


def _sample_attack_targets(
    rng: np.random.Generator,
    trials: int,
    attacks: int,
    node_count: int,
    corruptions_per_attack: int,
) -> NDArray[np.int64]:
    """为每次攻击无放回选点；不同攻击之间允许再次选择同一节点。"""
    if corruptions_per_attack == 1:
        return rng.integers(0, node_count, size=(trials, attacks, 1), dtype=np.int64)
    scores = rng.random((trials, attacks, node_count))
    return np.argpartition(scores, corruptions_per_attack - 1, axis=2)[
        :, :, :corruptions_per_attack
    ]


def simulate_batch(
    policy: str,
    config: SimulationConfig,
    trials: int,
    rng: np.random.Generator,
) -> BatchOutcome:
    """在一个批次中执行全部攻击时代，返回逐试验结果。"""
    if policy not in POLICIES:
        raise ValueError(f"未知策略: {policy}")
    config.validate()
    if trials <= 0:
        raise ValueError("trials 必须为正整数")

    attack_epochs = config.attack_epochs()
    targets = _sample_attack_targets(
        rng,
        trials,
        len(attack_epochs),
        config.node_count,
        config.corruptions_per_attack,
    )
    # Cumulative corruption is correct for plaintext and long-term-key
    # baselines. Epoch keys need the first observation time: a node corrupted
    # in epoch e can expose a residual key from an earlier epoch, but cannot
    # reveal a key generated in epoch e or any later epoch.
    corrupted_nodes = np.zeros((trials, config.node_count), dtype=np.bool_)
    first_observed_epoch = np.full(
        (trials, config.node_count), config.epochs + 1, dtype=np.int64
    )
    active_shares: NDArray[np.bool_] | None = None
    if config.include_active_share_observations:
        active_shares = np.zeros(
            (trials, config.epochs, config.node_count), dtype=np.bool_
        )
    compromised = np.zeros(trials, dtype=np.bool_)
    first_success = np.full(trials, -1, dtype=np.int64)

    residual_keys: NDArray[np.bool_] | None = None
    if policy == "epoch_key_rotation" and (
        config.deletion_failure_probability > 0
        or config.correlated_failure_probability > 0
    ):
        independent = rng.random((trials, config.epochs, config.node_count)) < (
            config.deletion_failure_probability
        )
        # 一次宿主机/快照级事件可同时影响同一时代的全部节点。显式建模该
        # 相关项可避免把独立伯努利假设误写成真实云平台的必然性质。
        correlated = rng.random((trials, config.epochs, 1)) < (
            config.correlated_failure_probability
        )
        residual_keys = independent | correlated

    trial_indices = np.arange(trials)
    for attack_index, current_epoch in enumerate(attack_epochs):
        selected = targets[:, attack_index, :]
        for column in range(config.corruptions_per_attack):
            corrupted_nodes[trial_indices, selected[:, column]] = True
            selected_nodes = selected[:, column]
            first_observed_epoch[trial_indices, selected_nodes] = np.minimum(
                first_observed_epoch[trial_indices, selected_nodes], current_epoch
            )
            if active_shares is not None:
                active_shares[trial_indices, current_epoch, selected[:, column]] = True
                if config.transition_window and current_epoch > 0:
                    active_shares[trial_indices, current_epoch - 1, selected[:, column]] = True

        if policy in {"plaintext_history", "long_term_key"}:
            newly_compromised = corrupted_nodes.sum(axis=1) >= config.threshold + 1
            candidate_epoch = np.full(trials, current_epoch, dtype=np.int64)
        elif residual_keys is not None or active_shares is not None:
            if residual_keys is not None:
                key_epochs = np.arange(current_epoch + 1, dtype=np.int64)[None, :, None]
                observed_after_key = (
                    first_observed_epoch[:, None, :] > key_epochs
                ) & (first_observed_epoch[:, None, :] <= current_epoch)
                exposure = (
                    residual_keys[:, : current_epoch + 1, :]
                    & observed_after_key
                )
            else:
                exposure = np.zeros(
                    (trials, current_epoch + 1, config.node_count), dtype=np.bool_
                )
            if active_shares is not None:
                active = active_shares[:, :current_epoch + 1, :]
                if exposure.shape[1] < active.shape[1]:
                    exposure = np.concatenate(
                        [exposure, np.zeros((trials, 1, config.node_count), dtype=np.bool_)],
                        axis=1,
                    )
                exposure = exposure | active
            readable_counts = np.count_nonzero(exposure, axis=2)
            success_by_epoch = readable_counts >= config.threshold + 1
            newly_compromised = np.any(success_by_epoch, axis=1)
            # Report the target key/share epoch that first reached threshold,
            # rather than the attack epoch at which the simulator discovered
            # the compromise.  These are distinct quantities when residual
            # keys survive until a later corruption.
            candidate_epoch = np.argmax(success_by_epoch, axis=1).astype(np.int64)
        else:
            newly_compromised = np.zeros(trials, dtype=np.bool_)
            candidate_epoch = np.full(trials, -1, dtype=np.int64)

        first_hit = newly_compromised & ~compromised
        first_success[first_hit] = candidate_epoch[first_hit]
        compromised |= newly_compromised

    return BatchOutcome(
        compromised=compromised,
        first_success_epoch=first_success,
        distinct_nodes_observed=corrupted_nodes.sum(axis=1),
    )


def wilson_interval(successes: int, trials: int) -> tuple[float, float]:
    """计算二项比例的双侧 Wilson 95% 置信区间。"""
    if trials <= 0:
        raise ValueError("trials 必须为正整数")
    z_value = 1.959963984540054
    probability = successes / trials
    denominator = 1 + z_value**2 / trials
    center = (probability + z_value**2 / (2 * trials)) / denominator
    margin = (
        z_value
        * math.sqrt((probability * (1 - probability) + z_value**2 / (4 * trials)) / trials)
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def full_capture_epoch_probability(config: SimulationConfig) -> float:
    """返回所有节点均被读取时，单时代至少 ``t+1`` 个密钥残留的概率。

    独立残留项先按二项分布计算，再与同一时代全节点相关失败混合。这样
    CSV 的解析参考值与 Monte Carlo 实际采样的删除模型保持一致。
    """
    epsilon = config.deletion_failure_probability
    independent_tail = sum(
        math.comb(config.node_count, count)
        * epsilon**count
        * (1 - epsilon) ** (config.node_count - count)
        for count in range(config.threshold + 1, config.node_count + 1)
    )
    gamma = config.correlated_failure_probability
    return gamma + (1.0 - gamma) * independent_tail


def summarize(
    policy: str,
    config: SimulationConfig,
    trials: int,
    base_seed: int,
    batch_size: int,
) -> dict[str, int | float | str]:
    """分批运行一个配置并汇总试验级统计量。"""
    if batch_size <= 0:
        raise ValueError("batch_size 必须为正整数")
    rng = np.random.default_rng(_configuration_seed(policy, config, base_seed))
    successes = 0
    first_epochs: list[int] = []
    distinct_nodes_total = 0

    completed = 0
    while completed < trials:
        current_batch = min(batch_size, trials - completed)
        outcome = simulate_batch(policy, config, current_batch, rng)
        successes += int(outcome.compromised.sum())
        first_epochs.extend(int(epoch) for epoch in outcome.first_success_epoch if epoch >= 0)
        distinct_nodes_total += int(outcome.distinct_nodes_observed.sum())
        completed += current_batch

    low, high = wilson_interval(successes, trials)
    median_first_epoch = float(np.median(first_epochs)) if first_epochs else ""
    reference_scope = (
        "residual_keys_only"
        if config.include_active_share_observations
        else "residual_keys_model"
    )
    return {
        "policy": policy,
        **asdict(config),
        "trials": trials,
        "compromised_trials": successes,
        "compromise_probability": successes / trials,
        "ci95_low": low,
        "ci95_high": high,
        "median_first_success_epoch": median_first_epoch,
        "mean_distinct_nodes_observed": distinct_nodes_total / trials,
        "full_capture_epoch_probability": full_capture_epoch_probability(config),
        "analytic_reference_scope": reference_scope,
        "engine": "numpy-batched",
    }


def run_matrix(
    trials: int,
    base_seed: int,
    batch_size: int = DEFAULT_SECURITY_BATCH_SIZE,
    configurations: tuple[tuple[int, int], ...] = DEFAULT_CONFIGURATIONS,
    epochs: int = DEFAULT_SECURITY_EPOCHS,
    attack_start: int = DEFAULT_ATTACK_START,
    attack_interval: int = DEFAULT_ATTACK_INTERVAL,
    corruptions_per_attack: int = DEFAULT_CORRUPTIONS_PER_ATTACK,
    epsilon_values: tuple[float, ...] = DEFAULT_EPSILON_VALUES,
    correlated_failure_probability: float = DEFAULT_CORRELATED_FAILURE_PROBABILITY,
    include_active_share_observations: bool = False,
    transition_window: bool = False,
) -> list[dict[str, int | float | str]]:
    """运行paper四基线与删除失败概率矩阵。"""
    rows: list[dict[str, int | float | str]] = []
    for node_count, threshold in configurations:
        base = SimulationConfig(
            node_count=node_count,
            threshold=threshold,
            epochs=epochs,
            attack_start=attack_start,
            attack_interval=attack_interval,
            corruptions_per_attack=corruptions_per_attack,
            include_active_share_observations=include_active_share_observations,
            transition_window=transition_window,
        )
        for policy in ("no_history", "plaintext_history", "long_term_key"):
            rows.append(summarize(policy, base, trials, base_seed, batch_size))
        for epsilon in epsilon_values:
            rows.append(
                summarize(
                    "epoch_key_rotation",
                    SimulationConfig(
                        node_count=node_count,
                        threshold=threshold,
                        epochs=epochs,
                        attack_start=attack_start,
                        attack_interval=attack_interval,
                        corruptions_per_attack=corruptions_per_attack,
                        deletion_failure_probability=epsilon,
                        correlated_failure_probability=correlated_failure_probability,
                        include_active_share_observations=include_active_share_observations,
                        transition_window=transition_window,
                    ),
                    trials,
                    base_seed,
                    batch_size,
                )
            )
    return rows


def write_results(
    rows: list[dict[str, int | float | str]],
    output_directory: Path,
    trials: int,
    seed: int,
    elapsed_seconds: float,
) -> None:
    """以 UTF-8 CSV 和 JSON 元数据写出可复现实验结果。"""
    if not rows:
        raise ValueError("没有可写出的实验结果")
    output_directory.mkdir(parents=True, exist_ok=True)
    csv_path = output_directory / RESULT_FILENAME
    with csv_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    metadata = {
        "base_seed": seed,
        "elapsed_seconds": elapsed_seconds,
        "engine": "numpy-batched",
        "schema_version": 2,
        "success_definition": "同一已完成时代至少 t+1 个不同节点份额",
        "trials_per_configuration": trials,
    }
    (output_directory / "security_meta.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def main() -> None:
    """解析命令行并运行安全模型实验。"""
    parser = argparse.ArgumentParser(description="运行持久状态攻击蒙特卡洛实验")
    parser.add_argument("--trials", type=int, default=DEFAULT_SECURITY_TRIALS)
    parser.add_argument("--seed", type=int, default=DEFAULT_SECURITY_SEED)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_SECURITY_BATCH_SIZE)
    parser.add_argument("--epochs", type=int, default=DEFAULT_SECURITY_EPOCHS)
    parser.add_argument("--attack-start", type=int, default=DEFAULT_ATTACK_START)
    parser.add_argument("--attack-interval", type=int, default=DEFAULT_ATTACK_INTERVAL)
    parser.add_argument(
        "--corruptions-per-attack",
        type=int,
        default=DEFAULT_CORRUPTIONS_PER_ATTACK,
    )
    parser.add_argument(
        "--correlated-failure",
        type=float,
        default=DEFAULT_CORRELATED_FAILURE_PROBABILITY,
    )
    parser.add_argument(
        "--full-exposure",
        action="store_true",
        help="同时记录当前时代份额观测；默认保留历史残留子模型口径",
    )
    parser.add_argument(
        "--transition-window",
        action="store_true",
        help="在 PREPARE--ERASE 窗口把观测节点计入相邻两个时代",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_RESULT_DIRECTORY)
    args = parser.parse_args()

    started = time.perf_counter()
    rows = run_matrix(
        args.trials,
        args.seed,
        args.batch_size,
        epochs=args.epochs,
        attack_start=args.attack_start,
        attack_interval=args.attack_interval,
        corruptions_per_attack=args.corruptions_per_attack,
        correlated_failure_probability=args.correlated_failure,
        include_active_share_observations=args.full_exposure,
        transition_window=args.transition_window,
    )
    elapsed = time.perf_counter() - started
    write_results(rows, args.output, args.trials, args.seed, elapsed)
    print(f"完成 {len(rows)} 个配置，用时 {elapsed:.3f} 秒")
    print(f"结果写入 {args.output / RESULT_FILENAME}")


if __name__ == "__main__":
    main()
