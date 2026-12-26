"""Check that discovery time and compromised target time remain distinct."""

from __future__ import annotations

import sys
from dataclasses import replace
from unittest.mock import Mock, patch
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "artifact" / "code" / "experiments"))

from security_model import SimulationConfig, simulate_batch


def check_event_reference():
    """Compare a scalar event ledger with the vectorized implementation."""
    rng = np.random.default_rng(98)
    for count in (1, 2):
        for active, window in ((False, False), (True, False), (True, True)):
            cfg = SimulationConfig(4, 2, epochs=5, attack_start=0, attack_interval=1,
                                   corruptions_per_attack=count, deletion_failure_probability=0.3,
                                   correlated_failure_probability=0.15,
                                   include_active_share_observations=active, transition_window=window)
            for _ in range(30):
                visits = [rng.choice(4, size=count, replace=False) for _ in range(5)]
                independent = rng.random((1, 5, 4))
                common = rng.random((1, 5, 1))
                residue = (independent[0] < 0.3) | (common[0] < 0.15)
                draws = Mock()
                draws.random.side_effect = [independent, common]
                with patch("security_model._sample_attack_targets", return_value=np.array([visits])):
                    result = simulate_batch("epoch_key_rotation", cfg, 1, draws)
                known = [set() for _ in range(5)]
                expected = (-1, -1)
                for when, nodes in enumerate(visits):
                    for node in nodes:
                        for prior in range(when):
                            if residue[prior, node]:
                                known[prior].add(node)
                        if active:
                            known[when].add(node)
                        if window and when:
                            known[when-1].add(node)
                    reached = [e for e, shares in enumerate(known) if len(shares) >= 3]
                    if reached:
                        expected = when, min(reached)
                        break
                assert (result.first_compromise_discovery_epoch.item(),
                        result.first_compromised_target_epoch.item()) == expected


def main() -> int:
    check_event_reference()
    config = SimulationConfig(
        node_count=3,
        threshold=1,
        epochs=4,
        attack_start=0,
        attack_interval=1,
        deletion_failure_probability=1.0,
    )
    config.validate()
    outcome = simulate_batch(
        "epoch_key_rotation", config, 1000, np.random.default_rng(42)
    )
    observed = outcome.first_compromise_discovery_epoch >= 0
    if not observed.any():
        raise SystemExit("test setup did not produce any compromise")
    if not (
        outcome.first_compromised_target_epoch[observed]
        <= outcome.first_compromise_discovery_epoch[observed]
    ).all():
        raise SystemExit("target epoch must not follow its discovery epoch")
    if not (
        outcome.first_compromised_target_epoch[observed]
        < outcome.first_compromise_discovery_epoch[observed]
    ).any():
        raise SystemExit("test setup did not distinguish target and discovery time")
    # Only node 0's epoch-1 key survives. The first visit is too early.
    # Visiting node 0 again in epoch 3 must make that residual key readable.

    trace_config = replace(config, threshold=0, deletion_failure_probability=0.5)
    draws = np.ones((1, 4, 3))
    draws[0, 1, 0] = 0
    for visits, expected in [([0, 1, 2, 0], (3, 1)), ([0, 1, 2, 2], (-1, -1))]:
        rng = Mock()
        rng.random.side_effect = [draws, np.ones((1, 4, 1))]
        with patch("security_model._sample_attack_targets", return_value=np.array(visits).reshape(1, 4, 1)):
            result = simulate_batch("epoch_key_rotation", trace_config, 1, rng)
        assert (result.first_compromise_discovery_epoch.item(),
                result.first_compromised_target_epoch.item()) == expected
    for policy in ("plaintext_history", "long_term_key"):
        with patch("security_model._sample_attack_targets", return_value=np.array([0, 0, 1, 2]).reshape(1, 4, 1)):
            result = simulate_batch(policy, config, 1, np.random.default_rng(1))
        assert (result.first_compromise_discovery_epoch.item(),
                result.first_compromised_target_epoch.item()) == (2, 0)
    print(
        "PASS: epoch-key outcomes report the first discovery epoch separately "
        "from the earliest compromised target epoch"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
