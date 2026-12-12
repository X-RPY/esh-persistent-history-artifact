"""Exact small-field checks and production-field correctness controls.

Enumeration validates finite instances of the algebra in the accompanying proof;
it is not an empirical estimate of cryptographic distinguishing advantage.
"""
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'artifact/code'), str(ROOT / 'artifact/code/config')]
from core.shamir import sample_polynomial, evaluate_polynomial, interpolate_at_zero
from config import FIELD_ORDER


def main(output):
    q, n, t = 7, 5, 2
    coefficients = list(itertools.product(range(q), repeat=t))
    sets = [s for k in range(t + 1) for s in itertools.combinations(range(1, n + 1), k)]
    def histogram(secret, observed):
        return Counter(tuple((secret + a*x + b*x*x) % q for x in observed)
                       for a, b in coefficients)
    comparisons = 0
    for observed in sets:
        reference = histogram(0, observed)
        for secret in range(q):
            if histogram(secret, observed) != reference:
                raise RuntimeError('secret-dependent permitted projection')
            comparisons += 1
    # Independent epochs: explicitly compare full joint view multiplicities.
    joint_comparisons = 0
    for left in sets:
        for right in sets:
            base = None
            for secret in range(q):
                h0, h1 = histogram(secret, left), histogram(secret, right)
                joint = Counter({(x, y): cx*cy for x,cx in h0.items() for y,cy in h1.items()})
                if base is None:
                    base = joint
                elif joint != base:
                    raise RuntimeError('secret-dependent two-epoch view')
                joint_comparisons += 1
    # Refresh by a uniform zero polynomial is a bijection on coefficient pairs.
    refreshed = Counter(((a + u) % q, (b + v) % q)
                        for a,b in coefficients for u,v in coefficients)
    if set(refreshed.values()) != {q**t} or len(refreshed) != q**t:
        raise RuntimeError('refresh distribution check failed')
    if histogram(0, (1, 2, 3)) == histogram(1, (1, 2, 3)):
        raise RuntimeError('threshold negative control failed')
    # Public refresh deltas break the intended share-only view: the new share
    # at x=3 maps back to an old third share. Interpolate in the production field.
    secret = 42
    f = sample_polynomial(secret, 2)
    g = sample_polynomial(0, 2)
    old = [(x, evaluate_polynomial(f, x)) for x in (1,2)]
    y_new = (evaluate_polynomial(f, 3) + evaluate_polynomial(g, 3)) % FIELD_ORDER
    mapped_old = (y_new - evaluate_polynomial(g, 3)) % FIELD_ORDER
    public_delta_reconstruction = interpolate_at_zero(old + [(3, mapped_old)], 2)
    if public_delta_reconstruction != secret:
        raise RuntimeError('public refresh delta control failed')
    # Existing Shamir implementation: 1,000 successive fresh zero-polynomial
    # additions preserve the same secret; all 10 threshold subsets reconstruct.
    current = sample_polynomial(secret, 2)
    reconstructions = 0
    for _ in range(1000):
        delta = sample_polynomial(0, 2)
        current = tuple((a+b) % FIELD_ORDER for a,b in zip(current, delta))
        points = [(x, evaluate_polynomial(current, x)) for x in range(1,6)]
        for subset in itertools.combinations(points, 3):
            if interpolate_at_zero(subset, 2) != secret:
                raise RuntimeError('production-field correctness failure')
            reconstructions += 1
    result = dict(field=q, nodes=n, threshold=t, permitted_sets=len(sets),
                  single_epoch_comparisons=comparisons, two_epoch_comparisons=joint_comparisons,
                  refresh_coefficient_pairs=q**(2*t), threshold_negative_control=True,
                  public_delta_attack_reconstructs=True, production_field_epochs=1000,
                  production_field_reconstructions=reconstructions,
                  scope='passive share-only views; private hidden refresh increments; exact algebra checks, not malicious PSS')
    Path(output).write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main(sys.argv[1])
