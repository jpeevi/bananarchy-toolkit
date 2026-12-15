#!/usr/bin/env python3
"""Evaluate startup inventory and hash output; no remote execution."""
import argparse, shlex, sys
from pathlib import Path

# Exact standard OpenSSH key paths observed on clean installs. No wildcard.
HOST_PRIVATE_KEYS = frozenset('/etc/ssh/ssh_host_'+kind+'_key'
                              for kind in ('ed25519','ecdsa','rsa','mldsa44_ed25519'))
HOST_KEY_PATHS = HOST_PRIVATE_KEYS | {p+'.pub' for p in HOST_PRIVATE_KEYS}


def inventory(baseline, live):
    expected=set(baseline.read_text().splitlines())
    actual=set(live.read_text().splitlines())
    if not actual or any(not x.startswith('/') for x in actual):
        print('INCOMPLETE: invalid or empty live startup inventory'); return 2
    # Fresh installations generate host keys; never excuse missing or modified baseline files.
    allowed=HOST_KEY_PATHS
    for path in sorted((actual-expected)&allowed): print('EXPECTED generated host key path:',repr(path))
    new=sorted(actual-expected-allowed); missing=sorted(expected-actual)
    for x in new: print('REVIEW new startup/config path:',repr(x))
    for x in missing: print('REVIEW missing startup/config path:',repr(x))
    print(f'Live inventory: {len(actual)} paths; {len(new)} new; {len(missing)} missing. Generated host keys may be normal.')
    return 2 if new or missing else 0


def hashes(manifest, report):
    expected={line.split('  ',1)[1] for line in manifest.read_text().splitlines()}
    ok=set(); failed=set()
    for line in report.read_text(errors='replace').splitlines():
        for suffix, dest in ((': OK',ok),(': FAILED',failed),(': FAILED open or read',failed)):
            if not line.endswith(suffix): continue
            path=line[:-len(suffix)]
            # GNU sha256sum may shell-quote filenames in diagnostics; older
            # implementations print literal paths. Never execute report text.
            if path not in expected and path.startswith(("'", '"')):
                try: parts=shlex.split(path)
                except ValueError: parts=[]
                if len(parts)==1: path=parts[0]
            if path in expected: dest.add(path)
            break
    if failed:
        print(f'FAIL: {len(failed)} listed files mismatched or could not be read'); return 1
    if not expected or ok!=expected:
        print(f'INCOMPLETE: only {len(ok)}/{len(expected)} listed files confirmed'); return 2
    print(f'All {len(ok)} listed file hashes confirmed'); return 0


def main():
    p=argparse.ArgumentParser(); p.add_argument('mode',choices=['inventory','hashes']); p.add_argument('baseline',type=Path); p.add_argument('live',type=Path); a=p.parse_args()
    return hashes(a.baseline,a.live) if a.mode=='hashes' else inventory(a.baseline,a.live)

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,IndexError) as e: print('INCOMPLETE: '+str(e)); sys.exit(2)
