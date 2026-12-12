"""Exhaustive view distributions and positive attack controls, with exact counts."""
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from linear_exposure import LinearView


def main(output):
    model = LinearView(7, 2, 2)
    cases = [
        ('two-old-shares', [model.share(0, 1), model.share(0, 2)], False),
        ('threshold', [model.share(0, x) for x in (1, 2, 3)], True),
        ('two-per-epoch-hidden-deltas', [model.share(e, x) for e in (0, 1) for x in (1, 2)], False),
        ('cross-epoch-attack', [model.share(0, 1), model.share(0, 2), model.share(1, 3), model.delta(0, 3)], True),
        ('delta-only', [model.delta(0, x) for x in (1, 2, 3)], False),
        ('duplicate-share', [model.share(0, 1)]*3, False),
        ('empty', [], False),
        ('insufficient-delta', [model.share(0, 1), model.share(1, 3), model.delta(0, 3)], False),
    ]
    results = []
    assignments = list(itertools.product(range(7), repeat=4))
    for name, rows, expected in cases:
        result = model.analyze(rows)
        assert result['secret_recoverable'] == expected, name
        views = []
        for secret in range(7):
            counts = Counter()
            for coefficients in assignments:
                z = (secret,)+coefficients
                view = tuple(sum(a*b for a, b in zip(row, z)) % 7 for row in rows)
                counts[view] += 1
                if expected:
                    assert sum(a*b for a, b in zip(result['witness'], view)) % 7 == secret
            views.append(counts)
        equal = all(c == views[0] for c in views[1:])
        disjoint = all(set(views[i]).isdisjoint(views[j]) for i in range(7) for j in range(i))
        assert equal == (not expected), name
        assert disjoint == expected, name
        results.append(dict(name=name, rows=rows, **result, distributions_equal=equal,
                            supports_disjoint=disjoint, assignments=7*len(assignments)))
    for q in (1, 4, 9, 10009):
        try:
            LinearView(q, 2, 2)
        except ValueError:
            pass
        else:
            raise AssertionError('invalid field accepted')
    try:
        model.analyze([[1, 2]])
    except ValueError:
        pass
    else:
        raise AssertionError('malformed view accepted')
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(dict(field=7, epochs=2, threshold=2, cases=results,
                                   total_assignments=sum(r['assignments'] for r in results)), indent=2), encoding='utf-8')
    print('8 exhaustive cases, 5 invalid-input guards passed')


if __name__ == '__main__':
    main(sys.argv[1])
