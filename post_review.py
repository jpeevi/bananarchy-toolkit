#!/usr/bin/env python3
"""Evaluate startup inventory and hash output; no remote execution."""
import argparse, re, sys
from pathlib import Path


def inventory(baseline, live, hardened=False):
    expected=set(baseline.read_text().splitlines())
    actual=set(live.read_text().splitlines())
    if not actual or any(not x.startswith('/') for x in actual):
        print('INCOMPLETE: invalid or empty live startup inventory'); return 2
    # Only after fresh verification of the committed hardening stage. Original
    # manifest is never changed; all other additions/removals remain visible.
    allowed={'/etc/init.d/bananarchy-usb-ssh-guard', '/etc/ssh/sshd_config.d/00-bananarchy-usb-only.conf'} if hardened else set()
    for path in sorted((actual-expected)&allowed): print('EXPECTED verified hardening addition:',repr(path))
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
            if line.endswith(suffix) and line[:-len(suffix)] in expected:
                dest.add(line[:-len(suffix)]); break
    if failed:
        print(f'FAIL: {len(failed)} listed files mismatched or could not be read'); return 1
    if not expected or ok!=expected:
        print(f'INCOMPLETE: only {len(ok)}/{len(expected)} listed files confirmed'); return 2
    print(f'All {len(ok)} listed file hashes confirmed'); return 0


def main():
    p=argparse.ArgumentParser(); p.add_argument('mode',choices=['inventory','inventory-hardened','hashes']); p.add_argument('baseline',type=Path); p.add_argument('live',type=Path); a=p.parse_args()
    return hashes(a.baseline,a.live) if a.mode=='hashes' else inventory(a.baseline,a.live,a.mode=='inventory-hardened')

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,IndexError) as e: print('INCOMPLETE: '+str(e)); sys.exit(2)
