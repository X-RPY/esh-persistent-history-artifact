"""Synchronous disjoint-committee Shamir resharing with abort.

The caller supplies a shared authenticated bulletin board and private delivery.
Indices are public nonzero field coordinates. The local driver represents the
two network functionalities in memory. The commitment to an opening (v,r)
is g**v h**r in the configured prime-order subgroup.
"""
from dataclasses import dataclass
import secrets


@dataclass(frozen=True)
class Group:
    p: int
    q: int
    g: int
    h: int

    def commit(self, value, blind):
        return pow(self.g, value, self.p) * pow(self.h, blind, self.p) % self.p

    def combine(self, values, weights):
        product = 1
        for value, weight in zip(values, weights, strict=True):
            product = product * pow(value, weight % self.q, self.p) % self.p
        return product

    def check_header(self, row, anchor, t):
        return (isinstance(row, tuple) and len(row) == t + 1 and row[0] == anchor
                and all(type(c) is int and 0 < c < self.p and pow(c, self.q, self.p) == 1
                        for c in row))

    def evaluate_header(self, row, x):
        return self.combine(row, (pow(x, j, self.q) for j in range(len(row))))


def evaluate(poly, x, q):
    value = 0
    for coefficient in reversed(poly):
        value = (value * x + coefficient) % q
    return value


def weights(xs, q):
    """Public Lagrange weights for evaluation at zero."""
    out = []
    for i in xs:
        numerator = denominator = 1
        for j in xs:
            if j != i:
                numerator = numerator * (-j) % q
                denominator = denominator * (i - j) % q
        out.append(numerator * pow(denominator, -1, q) % q)
    return tuple(out)


def genesis(group, secret, n, t, draw=secrets.randbelow):
    if not (1 <= t and 3*t < n < group.q and 0 <= secret < group.q):
        raise ValueError("invalid sharing parameters")
    f = (secret, *(draw(group.q) for _ in range(t)))
    r = tuple(draw(group.q) for _ in range(t + 1))
    header = tuple(group.commit(a, b) for a, b in zip(f, r))
    return header, tuple((evaluate(f, x, group.q), evaluate(r, x, group.q))
                         for x in range(1, n + 1))


def deal(group, opening, n, t, draw=secrets.randbelow):
    f, r = ((c, *(draw(group.q) for _ in range(t))) for c in opening)
    header = tuple(group.commit(a, b) for a, b in zip(f, r))
    return header, tuple((evaluate(f, x, group.q), evaluate(r, x, group.q))
                         for x in range(1, n + 1))


def handoff(group, old_header, rows, t, complain=(), corrupt_receivers=()):
    """One canonical board round. None denotes public abort; inputs are immutable.

    Each row contains an old dealer's board header and its addressed private
    messages. Omitted rows/messages force abort in this all-ready protocol.
    The driver validates every receiver; the proof needs checks only at honest
    receivers and allows arbitrary receipts from corrupt receivers.
    """
    n = len(rows)
    if not 1 <= t or not 3*t < n < group.q or len(old_header) != t + 1:
        raise ValueError("invalid committee or threshold")
    if len(set(corrupt_receivers)) > t or any(y not in range(1, n+1) for y in corrupt_receivers):
        raise ValueError("invalid corrupt receiver set")
    if complain:
        return None
    for x, row in enumerate(rows, 1):
        if row is None:
            return None
        header, messages = row
        if not group.check_header(header, group.evaluate_header(old_header, x), t):
            return None
        if len(messages) != n:
            return None
        for y, opening in enumerate(messages, 1):
            if y in corrupt_receivers:
                continue
            if (not isinstance(opening, tuple) or len(opening) != 2
                    or any(type(z) is not int or not 0 <= z < group.q for z in opening)
                    or group.commit(*opening) != group.evaluate_header(header, y)):
                return None
    w = weights(range(1, n + 1), group.q)
    next_header = tuple(group.combine([row[0][j] for row in rows], w) for j in range(t + 1))
    next_points = tuple(tuple(sum(a * row[1][y][k] for a, row in zip(w, rows)) % group.q
                              for k in (0, 1)) if y+1 not in corrupt_receivers else None for y in range(n))
    return next_header, next_points

