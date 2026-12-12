"""Exact adaptive linear-read experiment; does not simulate ciphertext opening.

The ideal read service holds all coefficients and mediates every linear output.
The monitor sees proposed rows, not hidden backups; this is a restricted service
instance, not deployment evidence or an adaptive ESH encryption reduction.
"""
import itertools
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from linear_exposure import LinearView


def main(output):
    m = LinearView(5, 2, 1)
    result = []
    for strategy in range(3):
        distributions = []
        rejected = accepted = 0
        for secret in range(5):
            counts = Counter()
            for a, b in itertools.product(range(5), repeat=2):
                z, rows, transcript, values = [secret, a, b], [], [], []
                for step in range(4):
                    previous = values[-1] if values else 0
                    x = 1+(previous+step+strategy) % 4
                    epoch = (previous+strategy+step) % 2
                    kind = 'delta' if step >= 2 and (strategy+previous) % 2 else 'share'
                    row = m.delta(0, x) if kind == 'delta' else m.share(epoch, x)
                    proposal = (kind, 0 if kind == 'delta' else epoch, x)
                    if m.analyze(rows+[row])['secret_recoverable']:
                        transcript.append((proposal, 'stop'))
                        rejected += 1
                        break
                    value = sum(u*v for u, v in zip(row, z)) % 5
                    rows.append(row)
                    values.append(value)
                    transcript.append((proposal, value))
                    accepted += 1
                counts[tuple(transcript)] += 1
            distributions.append(counts)
        assert all(c == distributions[0] for c in distributions[1:]), strategy
        result.append(dict(strategy=strategy, assignments=125, accepted_reads=accepted,
                           stopped_executions=rejected, secret_view_distributions_equal=True))
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(dict(field=5, threshold=1, epochs=2,
                                   scope='adaptive linear oracle, not AEAD/key-backup service',
                                   cases=result, total_assignments=375), indent=2), encoding='utf-8')
    print('3 adaptive strategies, 375 assignments: full transcript distributions identical for all secrets')


if __name__ == '__main__':
    main(sys.argv[1])
