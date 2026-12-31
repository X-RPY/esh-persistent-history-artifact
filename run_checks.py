"""Run bounded local experiments; refuse to overwrite previous outputs."""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    if not __debug__ or os.environ.get('PYTHONOPTIMIZE') not in (None, '', '0'):
        parser.error('run the replay with Python assertions enabled')
    out.mkdir(parents=True, exist_ok=False)
    a = ROOT / 'artifact'
    commands = [
        ('keyvault-faults', ['-B', str(ROOT/'tests/test_keyvault_failures.py')]),
        ('vault-recovery', ['-B', str(ROOT/'tests/check_recoverable_vault.py'), str(out/'vault-recovery.json')]),
        ('persistent-pss-commit', ['-B', str(ROOT/'tests/check_persistent_pss.py'), str(out/'persistent-pss.json')]),
        ('lifecycle-comparison', ['-B', str(ROOT/'tests/check_lifecycle_comparison.py'), str(out/'lifecycle-comparison.json')]),
        ('adaptive-aead-boundary', ['-B', str(ROOT/'tests/check_adaptive_aead_boundary.py'), str(out/'adaptive-aead-boundary.json')]),
        ('active-pss-wrapper', ['-B', str(ROOT/'tests/check_active_pss_wrapper.py'), str(out/'active-pss-wrapper.json')]),
        ('pedersen-handoff', ['-B', str(ROOT/'tests/check_pedersen_handoff.py'), str(out/'pedersen-handoff.json')]),
        ('barriered-active-pss', ['-B', str(ROOT/'tests/check_barriered_active_pss.py'), str(out/'barriered-active-pss.json')]),
        ('event-view', ['-B', str(ROOT/'tests/check_event_view.py'), str(out/'event-view.json')]),
        ('adaptive-linear', ['-B', str(ROOT/'tests/check_adaptive_linear.py'), str(out/'adaptive-linear.json')]),
        ('passive-instance', ['-B', str(ROOT/'tests/check_passive_instance.py'), str(out/'passive-instance.json')]),
        ('linear-exposure', ['-B', str(ROOT/'tests/check_linear_exposure.py'), str(out/'linear-exposure.json')]),
        ('exposure-bounds', ['-B', str(ROOT/'tests/check_exposure_bounds.py'), str(out/'exposure-bounds.json')]),
        ('security-model-semantics', ['-B', str(ROOT/'tests/check_security_model_semantics.py')]),
        ('concrete-interfaces', ['-B', str(ROOT/'tests/check_concrete_interfaces.py'), str(out/'concrete-interfaces.json')]),
        ('external-contracts', ['-B', str(ROOT/'tests/check_external_contracts.py'), str(out/'external-contracts.json')]),
        ('declared-key-inventory', ['-B', str(ROOT/'tests/check_declared_key_inventory.py'), str(out/'declared-key-inventory.json')]),
        ('exact-campaign', ['-B', str(ROOT/'tests/check_campaign_probability.py'), str(out/'exact-campaign.json')]),
        ('fault-matrix-summary', ['-B', str(ROOT/'tests/check_fault_matrix_summary.py')]),
        ('same-contract', ['-B', str(ROOT/'tests/check_same_contract.py'), str(out/'same-contract')]),
        ('backup-scope', ['-B', str(ROOT/'tests/check_backup_scope.py'), str(out/'backup-scope.json')]),
        ('backup-generation-matrix', ['-B', str(ROOT/'tests/check_backup_generation_matrix.py'), str(out/'backup-generation-matrix.json')]),
        ('backup-ledger', ['-B', str(ROOT/'tests/check_backup_ledger.py'), str(out/'backup-ledger.json')]),
        ('profile-s', ['-B', str(a/'code/experiments/profile_s_prototype.py'), '--output', str(out/'profile-s'), '--epochs', '8', '--nodes', '5', '--threshold', '2', '--takeover-epoch', '3']),
        ('profile-s-check', ['-B', str(a/'check-profile-s-result.py'), str(out/'profile-s/profile-s-prototype.json')]),
        ('model-revision', ['-B', str(ROOT/'tests/check_model_revision.py'), str(out/'model-revision.json')]),
        ('security-matrix', ['-B', str(a/'code/experiments/security_model.py'), '--trials', '10000', '--seed', '20260819', '--full-exposure', '--transition-window', '--output', str(out/'security')]),
        ('security-check', ['-B', str(a/'check-security-model.py'), str(out/'security/security.csv'), str(out/'security/security_meta.json')]),
    ]
    import cryptography
    import numpy
    summary = dict(python=sys.version, executable=sys.executable, platform=platform.platform(),
                   cryptography=cryptography.__version__, numpy=numpy.__version__, steps=[])
    for name, argv in commands:
        start = time.perf_counter()
        with (out/f'{name}.log').open('w', encoding='utf-8') as log:
            run = subprocess.run([sys.executable]+argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        summary['steps'].append(dict(name=name, command=[sys.executable]+argv,
                                     exit_code=run.returncode, seconds=time.perf_counter()-start))
        (out/'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
        print(name, run.returncode, flush=True)
        if run.returncode:
            return run.returncode
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
              for folder in ('tests', 'artifact/code') for p in (ROOT/folder).rglob('*.py')}
    for p in ROOT.glob('*.py'):
        hashes[str(p.relative_to(ROOT))] = hashlib.sha256(p.read_bytes()).hexdigest()
    (out/'source-hashes.json').write_text(json.dumps(hashes, indent=2), encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
