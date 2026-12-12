"""Verify exactly the files listed in the package integrity inventory."""
import hashlib
from pathlib import Path

root = Path(__file__).resolve().parent
count = 0
for line in (root/'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
    expected, relative = line.split('  ', 1)
    p = (root/relative).resolve()
    if not p.is_relative_to(root) or not p.is_file():
        raise SystemExit('invalid or missing inventory path')
    if hashlib.sha256(p.read_bytes()).hexdigest() != expected:
        raise SystemExit('digest mismatch: '+relative)
    count += 1
print(f'PASS: {count} file digests')
