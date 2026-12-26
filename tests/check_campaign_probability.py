"""Exhaustive rational check for a small paired-observation schedule."""
import json
import sys
from fractions import Fraction
from itertools import product
from pathlib import Path


def enumerate_small():
    # Two nodes, four epochs, uniformly random visits at epochs 1 and 3.
    successes = 0
    total = 0
    for visits in product(range(2), repeat=2):
        for mask in product((False, True), repeat=8):
            observed = [set() for _ in range(4)]
            for epoch, node in zip((1, 3), visits):
                for prev in range(epoch):
                    if mask[2*prev+node]:
                        observed[prev].add(node)
                observed[epoch].add(node)
                observed[epoch-1].add(node)
            successes += any(len(s) >= 2 for s in observed)
            total += 1
    return Fraction(successes, total)


def main():
    small = enumerate_small()
    assert small == Fraction(3, 8)
    result = dict(scope="exhaustive small-instance check only",
                  small_exact=str(small), small_assignments=1024,
                  configuration=dict(n=2, threshold=1, epochs=4,
                                     attack_epochs=[1, 3], epsilon="1/2"))
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, default=str))


if __name__ == "__main__":
    main()
