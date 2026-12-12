"""Exact rational checks of the exposure and two-world coupling bounds."""
import itertools
import json
import sys
from fractions import Fraction
from math import comb
from pathlib import Path


def independent_tail(nodes, threshold, p):
    return sum(
        comb(nodes, k) * p**k * (1-p)**(nodes-k)
        for k in range(threshold, nodes+1)
    )


def check_sharpness():
    cases = 0
    for nodes in range(1, 8):
        for threshold in range(1, nodes+1):
            subsets = list(itertools.combinations(range(nodes), threshold))
            for numerator in range(11):
                p = Fraction(numerator, 10)
                event_mass = min(Fraction(1), nodes*p/threshold)
                subset_mass = event_mass/len(subsets)
                masses = [Fraction(0)] * nodes
                total = 1-event_mass
                for subset in subsets:
                    total += subset_mass
                    for i in subset:
                        masses[i] += subset_mass
                assert total == 1 and all(mass <= p for mass in masses)
                assert sum(masses) == threshold*event_mass
                assert independent_tail(nodes, threshold, p) <= event_mass
                cases += 1
    return cases


def check_coupling():
    reference = [int(i < 10) for i in range(20)]
    for flips_0 in range(11):
        for flips_1 in range(11):
            deployed_0 = [bit if i >= flips_0 else 0 for i, bit in enumerate(reference)]
            deployed_1 = [bit if i < 20-flips_1 else 1 for i, bit in enumerate(reference)]
            discrepancy_0 = sum(a != b for a, b in zip(reference, deployed_0))
            discrepancy_1 = sum(a != b for a, b in zip(reference, deployed_1))
            difference = abs(sum(deployed_0) - sum(deployed_1))
            assert difference == discrepancy_0 + discrepancy_1 == flips_0 + flips_1
    return 121


if __name__ == '__main__':
    p = Fraction(1, 100)
    result = {
        'homogeneous_residue_cases': check_sharpness(),
        'two_world_coupling_cases': check_coupling(),
        'example': {
            'n': 15, 't': 7, 'exposed': 0, 'residue_marginal': str(p),
            'dependence_free_bound': str(15*p/8),
            'independent_tail': float(independent_tail(15, 8, p)),
        },
    }
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('Exact exposure and coupling checks passed:', result)
