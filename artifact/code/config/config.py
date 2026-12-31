"""experiments共用参数。

本文件只保存会影响experiments口径的参数。运行时选项由命令行传入，避免通过
修改全局变量切换“理论模式”“真实模式”而得到不可比较的结果。
"""

from __future__ import annotations

from pathlib import Path

# Shamir 分享与 Pedersen 承诺使用同一标量域。该值是 secp256k1 基点的
# 素数阶，因此多项式等式和群指数等式在同一个域中成立。
FIELD_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

AES_KEY_BYTES = 32
AES_NONCE_BYTES = 12

DEFAULT_CONFIGURATIONS = (
    (5, 2),
    (7, 3),
    (10, 4),
    (15, 7),
    (20, 9),
)

# Release defaults match the定稿experiments口径，确保不带--trials运行也复现paper表格。
DEFAULT_SECURITY_TRIALS = 10_000
DEFAULT_SECURITY_SEED = 20_260_819
DEFAULT_SECURITY_BATCH_SIZE = 4_096
DEFAULT_SECURITY_EPOCHS = 70
DEFAULT_ATTACK_START = 9
DEFAULT_ATTACK_INTERVAL = 2
DEFAULT_CORRUPTIONS_PER_ATTACK = 1

# 删除失败灵敏度experiments同时覆盖独立失败和宿主机级相关失败。相关失败概率
# 表示某一时代发生平台级故障、使该时代全部节点的旧密钥均残留的概率。
DEFAULT_EPSILON_VALUES = (0.0, 0.0001, 0.001, 0.01, 0.05)
DEFAULT_CORRELATED_FAILURE_PROBABILITY = 0.0

DEFAULT_PROTOCOL_ROUNDS = 10
DEFAULT_PROTOCOL_WARMUP = 2
DEFAULT_WORKERS = 1

# recovery_experimentexperiments验证诚实执行正确性和目标节点视图的线性泄漏秩。
DEFAULT_RECOVERY_TRIALS = 5_000
DEFAULT_RECOVERY_NODE_COUNT = 7
DEFAULT_RECOVERY_THRESHOLD = 3

# 定时器experiments为离散事件模拟，不调用 sleep。延迟采用对数正态分布，
# median/p95 直接决定分布参数；单位统一为毫秒。
DEFAULT_TIMING_TRIALS = 10_000
DEFAULT_TIMEOUT_VALUES_MS = (25.0, 50.0, 100.0, 200.0, 500.0)
DEFAULT_NETWORK_MEDIAN_MS = 20.0
DEFAULT_NETWORK_P95_MS = 80.0
# 正式网络敏感性experiments采用 1% 独立消息丢失；若需要无故障基线，运行时
# 显式传入 ``--packet-loss 0``，避免把paper中的 1% 口径误跑成 0%。
DEFAULT_PACKET_LOSS_RATE = 0.01

# config文件位于code/config，项目根目录需要向上两级解析。
PROJECT_ROOT = Path(__file__).resolve().parents[2]
# 所有运行产物集中到项目根目录的“artifacts”，与docs和日志约定一致。
DEFAULT_RESULT_DIRECTORY = PROJECT_ROOT / "artifacts"
