"""secp256k1 标量域上的 Shamir 分享与插值。"""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from typing import Protocol

from config import FIELD_ORDER


class RandomSource(Protocol):
    """密码学随机源与tests伪随机源共同满足的最小接口。"""

    def randrange(self, start: int, stop: int) -> int:
        """返回区间 ``[start, stop)`` 内的随机整数。"""


def node_x(node_id: int) -> int:
    """把从零开始的节点编号映射为非零 Shamir 横坐标。"""
    if node_id < 0:
        raise ValueError("node_id 必须为非负整数")
    return node_id + 1


def evaluate_polynomial(coefficients: Sequence[int], x: int) -> int:
    """使用 Horner 方法计算多项式在 ``x`` 处的值。"""
    if not coefficients:
        raise ValueError("多项式至少需要一个系数")
    value = 0
    for coefficient in reversed(coefficients):
        value = (value * x + coefficient) % FIELD_ORDER
    return value


def sample_polynomial(
    constant: int,
    degree: int,
    rng: RandomSource | None = None,
) -> tuple[int, ...]:
    """生成次数至多为 ``degree``、常数项固定的随机多项式。"""
    if degree < 0:
        raise ValueError("degree 必须为非负整数")
    source = rng if rng is not None else secrets.SystemRandom()
    coefficients = [constant % FIELD_ORDER]
    coefficients.extend(source.randrange(0, FIELD_ORDER) for _ in range(degree))
    return tuple(coefficients)


def share_secret(
    secret: int,
    node_count: int,
    threshold: int,
    rng: RandomSource | None = None,
) -> tuple[tuple[int, int], ...]:
    """生成 ``node_count`` 个 Shamir 份额 ``(x_i, f(x_i))``。"""
    if not 0 <= threshold < node_count:
        raise ValueError("必须满足 0 <= threshold < node_count")
    polynomial = sample_polynomial(secret, threshold, rng)
    return tuple(
        (node_x(node_id), evaluate_polynomial(polynomial, node_x(node_id)))
        for node_id in range(node_count)
    )


def interpolate_at_zero(
    points: Sequence[tuple[int, int]],
    threshold: int,
) -> int:
    """使用最小的 ``threshold + 1`` 个点recovery_experiment多项式常数项。"""
    required = threshold + 1
    if len(points) < required:
        raise ValueError(f"至少需要 {required} 个份额")
    selected = tuple(points[:required])
    coordinates = [x for x, _ in selected]
    if 0 in coordinates:
        raise ValueError("Shamir 横坐标不得为零")
    if len(coordinates) != len(set(coordinates)):
        raise ValueError("Shamir 横坐标不得重复")

    secret = 0
    for index, (x_i, y_i) in enumerate(selected):
        numerator = 1
        denominator = 1
        for other_index, (x_j, _) in enumerate(selected):
            if index == other_index:
                continue
            numerator = numerator * (-x_j) % FIELD_ORDER
            denominator = denominator * (x_i - x_j) % FIELD_ORDER
        coefficient = numerator * pow(denominator, -1, FIELD_ORDER)
        secret = (secret + y_i * coefficient) % FIELD_ORDER
    return secret


def scalar_to_bytes(value: int) -> bytes:
    """把标量编码为固定 32 字节大端格式。"""
    if not 0 <= value < FIELD_ORDER:
        raise ValueError("标量不在有效域内")
    return value.to_bytes(32, "big")


def scalar_from_hex(encoded: str) -> int:
    """解析严格的 32 字节十六进制标量。"""
    try:
        raw = bytes.fromhex(encoded)
    except (TypeError, ValueError) as exc:
        raise ValueError("标量不是合法十六进制") from exc
    if len(raw) != 32:
        raise ValueError("标量编码必须为 32 字节")
    value = int.from_bytes(raw, "big")
    if value >= FIELD_ORDER:
        raise ValueError("标量超出 secp256k1 标量域")
    return value

