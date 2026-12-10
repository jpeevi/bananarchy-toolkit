#!/usr/bin/env python3
"""Compare live startup-path inventory with offline manifest. No remote code execution."""
import sys
from pathlib import Path
expected={line.rstrip('\n').split('  ',1)[1] for line in Path(sys.argv[1]).read_text().splitlines() if '  ' in line}
actual={line for line in Path(sys.argv[2]).read_text().splitlines() if line.startswith('/')}
# Some expected files are hardlinks or generated runtime configs; differences are leads, not malware proof.
new=sorted(actual-expected)
for x in new: print('REVIEW unexpected or unmanifested startup/config file:',repr(x))
print(f'Live inventory: {len(actual)} paths; {len(new)} require review. Host keys generated at boot may be normal.')
sys.exit(2 if new or not actual else 0)
