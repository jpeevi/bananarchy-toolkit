#!/usr/bin/env bash
# Local syntax and regression checks. No physical device operations.
set -Eeuo pipefail
umask 077
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
[[ $EUID != 0 ]] || { echo 'Run tests as your ordinary laptop user, not sudo/root.' >&2; exit 1; }
[[ $# == 0 ]] || { echo 'Usage: ./run-tests.sh' >&2; exit 1; }
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cd "$BASE"
for c in python3 bash tee mktemp; do
  command -v "$c" >/dev/null || { echo "Missing dependency: $c" >&2; exit 1; }
done
STATE_ROOT=${XDG_STATE_HOME:-$HOME/.local/state}
STATE=$STATE_ROOT/minibanana-toolkit
if [[ -d $STATE_ROOT/bananarchy-minimal-toolkit ]]; then
  STATE=$STATE_ROOT/bananarchy-minimal-toolkit
fi
STATE=$STATE/test-logs
mkdir -p -- "$STATE"
LOG=$(mktemp "$STATE/tests-$(date +%Y%m%d-%H%M%S)-XXXXXX.log")
printf 'Test log: %s\n' "$LOG"
run(){
  printf 'MiniBanana OS Toolkit local tests\n'
  python3 --version || return 1
  printf '+ Shell syntax checks (host Bash and phone POSIX shell)\n'
  bash -n minibanana-toolkit.sh || return 1
  bash -n bananarchy-toolkit.sh || return 1
  bash -n run-tests.sh || return 1
  printf '+ Compile Python source (no bytecode written)\n'
  python3 - <<'PY' || return 1
from pathlib import Path
for name in ('rom_inspect.py', 'post_review.py', 'tests.py'):
    compile(Path(name).read_bytes(), name, 'exec')
    print(f'{name}: syntax OK')
PY
  printf 'Synthetic tests use isolated disk-capacity fixtures; the real 12 GB ROM staging guard is unchanged.\n'
  printf 'Real filesystem dependencies:\n'
  local dep missing=0
  for dep in mkfs.ext4 e2fsck resize2fs guestfish; do
    if command -v "$dep"; then :; else printf '  MISSING: %s\n' "$dep"; missing=1; fi
  done
  if (( missing )); then
    printf 'Real filesystem integration will be skipped; Ubuntu/Debian packages: e2fsprogs libguestfs-tools.\n'
  else
    printf 'Real filesystem dependencies found; integration will be attempted using actual storage and tools.\n'
  fi
  printf '+ python3 -u tests.py\n'
  python3 -u tests.py
}
set +e
run 2>&1 | tee "$LOG"
statuses=("${PIPESTATUS[@]}")
set -e
printf 'Test log: %s\n' "$LOG"
if (( statuses[0] != 0 || statuses[1] != 0 )); then
  printf 'FAILED: test runner=%s, log writer=%s\n' "${statuses[@]}" >&2
  if (( statuses[0] != 0 )); then exit "${statuses[0]}"; else exit "${statuses[1]}"; fi
fi
printf 'Test suite completed. Review the unittest summary for skipped tests; hardware is not tested.\n'
