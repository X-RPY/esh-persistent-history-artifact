"""Fault injection on the research copy; no remote services are contacted."""
import sys
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CODE = Path(os.environ.get('ESH_TEST_CODE_ROOT', ROOT / 'artifact/code'))
sys.path[:0] = [str(CODE), str(CODE / 'config')]
from core.keyvault import VaultedKeyManager


class RotationFailures(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.vault = VaultedKeyManager(self.temp.name)

    def test_write_failure_preserves_old_active_state(self):
        v = self.vault
        old = bytes(v.current_key)
        with patch.object(v, '_persist', side_effect=OSError('write injected')):
            with self.assertRaises(OSError):
                v.rotate()
        self.assertEqual(v.current_epoch, 0)
        self.assertEqual(bytes(v.current_key), old)
        self.assertEqual(v._key_path(0).read_bytes(), old)
        self.assertFalse(v.last_deletion_failed)

    def test_post_replace_failure_keeps_old_key_and_retry_overwrites_candidate(self):
        v = self.vault
        old = bytes(v.current_key)
        persist = v._persist
        def fail_after_replace(epoch, key):
            persist(epoch, key)
            raise OSError('post-replace injected')
        with patch.object(v, '_persist', side_effect=fail_after_replace):
            with self.assertRaises(OSError):
                v.rotate()
        orphan = v._key_path(1).read_bytes()
        self.assertEqual(v.current_epoch, 0)
        self.assertEqual(v.key_for_epoch(0), old)
        self.assertEqual(v._key_path(0).read_bytes(), old)
        v.rotate()
        self.assertEqual(v.current_epoch, 1)
        self.assertEqual(v._key_path(1).read_bytes(), bytes(v.current_key))
        self.assertNotEqual(bytes(v.current_key), orphan)
        self.assertIsNone(v.key_for_epoch(0))

    def test_retirement_error_is_propagated_and_flagged(self):
        v = self.vault
        old = bytes(v.current_key)
        with patch.object(v, '_erase', side_effect=PermissionError('unlink injected')):
            with self.assertRaises(PermissionError):
                v.rotate()
        self.assertEqual(v.current_epoch, 1)
        self.assertEqual(v._key_path(1).read_bytes(), bytes(v.current_key))
        self.assertEqual(v.key_for_epoch(0), old)
        self.assertTrue(v.last_deletion_failed)

    def test_retirement_error_after_unlink_keeps_explicit_residue(self):
        v = self.vault
        old = bytes(v.current_key)
        def fail_after_unlink(epoch):
            v._key_path(epoch).unlink()
            raise OSError('retirement acknowledgement injected')
        with patch.object(v, '_erase', side_effect=fail_after_unlink):
            with self.assertRaises(OSError):
                v.rotate()
        self.assertEqual(v.key_for_epoch(0), old)
        self.assertTrue(v.last_deletion_failed)
        self.assertEqual(v.current_epoch, 1)

    def test_sampled_retention_is_flagged(self):
        v = self.vault
        old = bytes(v.current_key)
        v.rotate(deletion_failure_probability=1)
        self.assertTrue(v.last_deletion_failed)
        self.assertEqual(v.key_for_epoch(0), old)
        self.assertEqual(v._key_path(0).read_bytes(), old)

    def test_success_retires_old_epoch_and_wipes_old_buffer(self):
        v = self.vault
        old_buffer = v.current_key
        v.rotate()
        self.assertEqual(v.current_epoch, 1)
        self.assertIsNone(v.key_for_epoch(0))
        self.assertFalse(v._key_path(0).exists())
        self.assertEqual(old_buffer, bytearray(len(old_buffer)))

    def test_reinitialize_existing_node_fails_without_overwriting_keys(self):
        v = self.vault
        v.rotate()
        before = {p.name: p.read_bytes() for p in v.vault_entries()}
        with self.assertRaises(FileExistsError):
            VaultedKeyManager(self.temp.name)
        self.assertEqual(before, {p.name: p.read_bytes() for p in v.vault_entries()})

    def test_path_components_are_rejected(self):
        for node in ('../escape', 'nested/node', 'nested\\node', '', '..'):
            with self.subTest(node=node), self.assertRaises(ValueError):
                VaultedKeyManager(self.temp.name, node_id=node)

    def test_retention_evidence_does_not_report_absence(self):
        v = self.vault
        v.rotate(deletion_failure_probability=1)
        self.assertFalse(v.evidence(Path(self.temp.name)/'data')['claims'][
            'separated_bytes_absent_after_retirement'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
