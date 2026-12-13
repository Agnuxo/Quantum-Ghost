"""Verify the extracted distribution with Python's standard library."""
from hashlib import sha256
from pathlib import Path
import sys

root=Path(__file__).resolve().parents[1]
seen=set()
for line in (root/'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
    expected,name=line.split('  ',1)
    item=(root/name).resolve()
    if not item.is_relative_to(root) or item in seen or not item.is_file():
        sys.exit('Missing or invalid entry '+name)
    if sha256(item.read_bytes()).hexdigest()!=expected:
        sys.exit('SHA-256 mismatch '+name)
    seen.add(item)

present={item.resolve() for item in root.rglob('*') if item.is_file() and item!=root/'SHA256SUMS.txt'
         and not set(item.relative_to(root).parts).intersection({'.git','node_modules','__pycache__'})}
if seen!=present:
    sys.exit('Unexpected files. Check a fresh extraction.')
print('Verified',len(seen),'files. Digests are unsigned.')
