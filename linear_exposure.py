"""Exact recoverability of a fixed linear share/refresh view over a prime field.

This is an algebraic checker, not an implementation of an online monitor.
Rows describe actual available plaintexts (including decrypted history).
Unopened ciphertexts do not contribute a row. Only small prime fields are
accepted here so primality validation is transparent and bounded.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LinearView:
    q: int
    epochs: int
    threshold: int

    def __post_init__(self):
        if not isinstance(self.q, int) or not 2 <= self.q <= 10007:
            raise ValueError('q must be a prime <= 10007')
        if any(self.q % d == 0 for d in range(2, int(self.q ** .5) + 1)):
            raise ValueError('q is not prime')
        if self.epochs < 1 or self.threshold < 0:
            raise ValueError('invalid dimensions')

    @property
    def width(self):
        return 1 + self.epochs * self.threshold

    def share(self, epoch: int, x: int):
        if not 0 <= epoch < self.epochs or not 1 <= x < self.q:
            raise ValueError('invalid epoch or coordinate')
        row = [0] * self.width
        row[0] = 1
        for j in range(self.threshold):
            row[1 + epoch*self.threshold + j] = pow(x, j+1, self.q)
        return row

    def delta(self, epoch: int, x: int):
        if not 0 <= epoch < self.epochs-1:
            raise ValueError('no successor epoch')
        a, b = self.share(epoch, x), self.share(epoch+1, x)
        return [(v-u) % self.q for u, v in zip(a, b)]

    def analyze(self, rows):
        """Return rank and a checked reconstruction witness when one exists.

        If witness w exists, w * observed_values equals the secret for every
        coefficient vector. Otherwise uniform independent coefficient vectors
        make this fixed linear view independent of the secret.
        """
        rows = [list(r) for r in rows]
        if any(len(r) != self.width for r in rows):
            raise ValueError('row width mismatch')
        basis = {}
        for i, original in enumerate(rows):
            row = [v % self.q for v in original]
            combination = [int(k == i) for k in range(len(rows))]
            for pivot in sorted(basis):
                factor = row[pivot]
                b, c = basis[pivot]
                row = [(a-factor*v) % self.q for a, v in zip(row, b)]
                combination = [(a-factor*v) % self.q for a, v in zip(combination, c)]
            pivot = next((k for k, v in enumerate(row) if v), None)
            if pivot is not None:
                inv = pow(row[pivot], -1, self.q)
                basis[pivot] = ([v*inv % self.q for v in row],
                                [v*inv % self.q for v in combination])
        target = [1] + [0]*(self.width-1)
        witness = [0]*len(rows)
        for pivot in sorted(basis):
            factor = target[pivot]
            b, c = basis[pivot]
            target = [(a-factor*v) % self.q for a, v in zip(target, b)]
            witness = [(a+factor*v) % self.q for a, v in zip(witness, c)]
        recoverable = not any(target)
        if recoverable:
            reconstructed_row = [sum(w*r[j] for w, r in zip(witness, rows)) % self.q
                                 for j in range(self.width)]
            assert reconstructed_row == [1] + [0]*(self.width-1)
        return dict(rank=len(basis), secret_recoverable=recoverable,
                    witness=witness if recoverable else None)
