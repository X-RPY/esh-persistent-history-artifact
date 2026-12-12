"""Exercise share, key, certificate and receipt recovery across real exits."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'artifact/code'))
from core.persistent_pss import PersistentPSSNode, StaleEpochError


def verify(certificate, epoch):
    return certificate == f'certificate:{epoch}'.encode()


def crash_child(directory, stage):
    def hook(point):
        if point == stage:
            os._exit(73)
    with PersistentPSSNode(directory, 'node0', 'session-test', verify, hook=hook) as node:
        node.commit(1, b'share-epoch-1', b'certificate:1')


def child_main(args):
    if args[1] == '--crash-child':
        crash_child(args[2], args[3])
        return 0
    raise ValueError('unknown child mode')


def initialize(directory):
    return PersistentPSSNode.initialize(
        directory, 'node0', 'session-test', b'share-epoch-0',
        b'certificate:0', verify
    )


def assert_state(directory, expected_epoch, expected_share):
    with PersistentPSSNode(directory, 'node0', 'session-test', verify) as node:
        assert node.epoch == expected_epoch
        share, certificate = node.read_current()
        assert share == expected_share
        assert certificate == f'certificate:{expected_epoch}'.encode()
        assert node.receipt()['epoch'] == expected_epoch
        key_files = list(Path(directory).glob('node0-key-*.bin'))
        assert len(key_files) == 1
        assert key_files[0].name.endswith(f'{expected_epoch:08d}.bin')
        return node.receipt()


def main(output):
    stages = ('candidate_persisted', 'slot_persisted', 'manifest_committed',
              'receipt_durable', 'old_key_retired', 'retirement_recorded')
    cases = []
    with tempfile.TemporaryDirectory(prefix='esh-pss-commit-') as temp:
        root = Path(temp)
        for repetition in range(3):
            for stage in stages:
                directory = root/f'{stage}-{repetition}'
                with initialize(directory):
                    pass
                process = subprocess.run(
                    [sys.executable, '-B', str(Path(__file__).resolve()),
                     '--crash-child', str(directory), stage],
                    cwd=ROOT, check=False, capture_output=True, text=True
                )
                assert process.returncode == 73, (stage, process.returncode, process.stderr)
                expected_epoch = 0 if stage in stages[:2] else 1
                expected_share = b'share-epoch-0' if expected_epoch == 0 else b'share-epoch-1'
                first_receipt = assert_state(directory, expected_epoch, expected_share)
                if expected_epoch == 0:
                    with PersistentPSSNode(directory, 'node0', 'session-test', verify) as node:
                        retry_receipt = node.commit(1, b'share-epoch-1', b'certificate:1')
                        assert retry_receipt['epoch'] == 1
                    assert_state(directory, 1, b'share-epoch-1')
                else:
                    second_receipt = assert_state(directory, 1, b'share-epoch-1')
                    assert first_receipt == second_receipt
                cases.append(dict(stage=stage, repetition=repetition,
                                  recovered_epoch=expected_epoch,
                                  retried_after_precommit=expected_epoch == 0))

        directory = root/'guards'
        with initialize(directory) as node:
            try:
                node.commit(1, b'share', b'bad-certificate')
            except ValueError:
                pass
            else:
                raise AssertionError('invalid certificate accepted')
            after_invalid = node.receipt()
            try:
                PersistentPSSNode(directory, 'node0', 'session-test', verify)
            except (BlockingIOError, PermissionError):
                pass
            else:
                raise AssertionError('second writer was not excluded')
        assert after_invalid == assert_state(directory, 0, b'share-epoch-0')
        with PersistentPSSNode(directory, 'node0', 'session-test', verify) as node:
            receipt = node.commit(1, b'share-epoch-1', b'certificate:1')
            assert node.commit(1, b'share-epoch-1', b'certificate:1') == receipt
            try:
                node.commit(0, b'share-epoch-0', b'certificate:0')
            except StaleEpochError:
                pass
            else:
                raise AssertionError('stale commit rolled state backward')
            try:
                node.commit(1, b'conflicting-share', b'certificate:1')
            except ValueError:
                pass
            else:
                raise AssertionError('conflicting current-epoch retry accepted')
        assert_state(directory, 1, b'share-epoch-1')

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    result = dict(
        scope='local authenticated-certificate callback and process-crash recovery; not PSS network or power-loss validation',
        crash_boundaries=len(stages), repetitions=3,
        real_process_exit_paths=len(cases), cases=cases,
        guards=['invalid-certificate-no-mutation', 'single-writer-lock',
                'idempotent-commit-retry', 'stale-epoch-rejected',
                'conflicting-retry-rejected'],
        invariant='recovered share, certificate, key and receipt always match one committed epoch',
        source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print('18 process-exit paths and 5 commit/recovery guards passed')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--crash-child':
        raise SystemExit(child_main(sys.argv))
    main(sys.argv[1])
