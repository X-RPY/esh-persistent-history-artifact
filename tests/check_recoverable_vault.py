"""Real child-process exits, OS lock exclusion and fail-closed controls."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'artifact/code'))
from core.recoverable_vault import RecoverableVault


def child(mode, directory, point):
    if mode == 'crash':
        def hook(p):
            if p == point:
                os._exit(73)
        with RecoverableVault(directory, hook=hook) as v:
            v.rotate()
    elif mode == 'locked':
        try:
            with RecoverableVault(directory):
                pass
        except BlockingIOError:
            return 19
        return 0
    else:
        raise ValueError(mode)
    return 0


def main(output):
    records = []
    with tempfile.TemporaryDirectory(prefix='esh-recovery-') as temp:
        root = Path(temp)
        points = ('candidate_persisted', 'manifest_committed', 'memory_published',
                  'before_retirement', 'retired_unlinked', 'cleanup_recorded')
        for repetition in range(3):
            for point in points:
                d = root/f'{point}-{repetition}'
                with RecoverableVault(d, create=True) as v:
                    old_digest = hashlib.sha256(v.key_for_epoch(0)).hexdigest()
                proc = subprocess.run([sys.executable, '-B', __file__, '--child', 'crash', str(d), point],
                                      capture_output=True, text=True, timeout=30)
                assert proc.returncode == 73, proc.stderr
                with RecoverableVault(d) as v:
                    expected = int(point != 'candidate_persisted')
                    assert v.current_epoch == expected
                    assert not v.state['pending']
                    assert len(v.entries()) == 1
                    if expected == 0:
                        assert hashlib.sha256(v.key_for_epoch(0)).hexdigest() == old_digest
                        assert not v.key_path(1).exists()
                    else:
                        assert v.key_for_epoch(0) is None and not v.key_path(0).exists()
                    selected = bytes(v.current_key)
                # A second clean restart is idempotent, including cleanup.
                with RecoverableVault(d) as again:
                    assert bytes(again.current_key) == selected and again.current_epoch == expected
                records.append(dict(case='process_exit', boundary=point, repetition=repetition,
                                    exit_code=proc.returncode, recovered_epoch=expected,
                                    files_after_recovery=1, second_recovery_identical=True))
        d = root/'lock'
        with RecoverableVault(d, create=True):
            proc = subprocess.run([sys.executable, '-B', __file__, '--child', 'locked', str(d), '-'],
                                  capture_output=True, text=True, timeout=30)
            assert proc.returncode == 19, proc.stderr
        with RecoverableVault(d) as v:
            v.rotate(retain_old=True)
        with RecoverableVault(d) as v:
            assert v.current_epoch == 1 and len(v.key_for_epoch(0)) == 32
            v.rotate()
            assert v.key_for_epoch(1) is None and v.key_for_epoch(0) is not None
        records.append(dict(case='cross_process_lock_and_retention', passed=True))
        for corruption in ('truncated_manifest', 'checksum', 'missing_key', 'corrupt_key', 'historical_orphan'):
            d = root/corruption
            with RecoverableVault(d, create=True) as v:
                if corruption == 'historical_orphan':
                    v.rotate()
            if corruption == 'truncated_manifest':
                v.manifest.write_bytes(b'{')
            elif corruption == 'checksum':
                wrapper = json.loads(v.manifest.read_bytes())
                wrapper['sha256'] = '0'*64
                v.manifest.write_text(json.dumps(wrapper))
            elif corruption == 'missing_key':
                v.key_path(0).unlink()
            elif corruption == 'corrupt_key':
                v.key_path(0).write_bytes(b'X'*32)
            else:
                v.key_path(0).write_bytes(b'X'*32)
            before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
            try:
                RecoverableVault(d)
            except (ValueError, FileNotFoundError):
                pass
            else:
                raise AssertionError(corruption)
            after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in d.iterdir()}
            assert before == after, corruption
            records.append(dict(case=corruption, failed_closed_without_mutation=True))
        d = root/'exception'
        def fail(p):
            if p == 'manifest_committed':
                raise OSError('injected after commit')
        with RecoverableVault(d, create=True, hook=fail) as v:
            try:
                v.rotate()
            except OSError:
                pass
            else:
                raise AssertionError('missing injected failure')
            try:
                v.rotate()
            except RuntimeError:
                pass
            else:
                raise AssertionError('failed owner still mutable')
        with RecoverableVault(d) as v:
            assert v.current_epoch == 1 and not v.state['pending']
        records.append(dict(case='exception_owner_poison_and_reopen', passed=True))
        # Negative boundary: restoring a complete old key+manifest is internally
        # consistent and is accepted. The checksum is not an anti-rollback root.
        d = root/'rollback'
        with RecoverableVault(d, create=True) as v:
            snapshot = {p.name: p.read_bytes() for p in (v.manifest, v.key_path(0))}
            v.rotate()
        for name, raw in snapshot.items():
            (d/name).write_bytes(raw)
        with RecoverableVault(d) as v:
            assert v.current_epoch == 0
        records.append(dict(case='consistent_snapshot_rollback', accepted_old_epoch=0,
                            anti_rollback_claim=False))
    out = Path(output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(dict(scope='local OS process exit, not power loss or PSS integration',
                                  cases=records, passed=len(records)), indent=2), encoding='utf-8')
    print(f'{len(records)} recovery/guard cases passed; 18 actual process-exit paths')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--child':
        raise SystemExit(child(*sys.argv[2:]))
    main(sys.argv[1])
