"""Verify packaged bytes. Use --strict to check the complete file set."""
import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re

root = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument('--strict', action='store_true')
args = parser.parse_args()
listed = set()
for line in (root/'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
    digest, sep, name = line.partition('  ')
    if not sep or not re.fullmatch('[0-9a-f]{64}', digest) or not name:
        raise SystemExit('invalid inventory entry')
    if name in listed or name == 'SHA256SUMS.txt' or PurePosixPath(name).as_posix() != name:
        raise SystemExit('noncanonical or duplicate inventory entry')
    listed.add(name)
    member = root / name
    if member.resolve() != member or not member.is_relative_to(root) or not member.is_file():
        raise SystemExit('invalid or missing inventory path')
    if hashlib.sha256(member.read_bytes()).hexdigest() != digest:
        raise SystemExit('digest mismatch: '+name)
if args.strict:
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*')
              if '.git' not in p.relative_to(root).parts and (p.is_file() or p.is_symlink())}
    if actual != listed | {'SHA256SUMS.txt'}:
        raise SystemExit('file set differs from the inventory')
print(f'PASS: {len(listed)} file digests' + (' and exact file set' if args.strict else ''))
