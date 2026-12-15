#!/usr/bin/env bash
# Compatibility launcher; the implementation now lives in minibanana-toolkit.sh.
set -euo pipefail
BASE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec "$BASE/minibanana-toolkit.sh" "$@"
