#!/usr/bin/env -S --default-signal=INT,TERM bash
# MiniBanana OS Toolkit for Nokia Argon. All destructive commands are allowlisted.
set -Eeuo pipefail
umask 077
SELF=$(realpath -- "$0")
BASE=$(dirname -- "$SELF")
STATE_ROOT=${XDG_STATE_HOME:-$HOME/.local/state}
# Keep existing receipts at their original absolute paths and share the old lock.
STATE=$STATE_ROOT/minibanana-toolkit
if [[ -d $STATE_ROOT/bananarchy-minimal-toolkit ]]; then
 STATE=$STATE_ROOT/bananarchy-minimal-toolkit
fi
mkdir -p -- "$STATE"
STATE=$(realpath -- "$STATE")
export LC_ALL=C

say(){ printf '%s\n' "$*"; }
die(){ say "ERROR: $*" >&2; exit 1; }
need(){ local c; for c; do command -v "$c" >/dev/null || die "Missing dependency: $c"; done; }
cmd(){ printf '+ '; printf '%q ' "$@"; printf '\n'; "$@"; }
ask(){ IFS= read -r -p "$1" REPLY </dev/tty || die 'Interactive terminal required'; }
ask_yes(){ ask "$1 [y/N]: "; [[ $REPLY == y || $REPLY == Y ]]; }
confirm(){ ask_yes "$1" || die 'Cancelled; no further changes'; }
# Foreground terminal interrupts reach SSH, timeout and the launcher together.
critical=0; pending_signal=0; active_pid=; archive_tmp=
cancel(){
 local rc=$1
 if (( critical )); then
   pending_signal=$rc
   say 'Cancellation deferred until the active userdata operation finishes.' >&2
   return
 fi
 trap '' INT TERM
 if [[ -n $active_pid ]]; then
   kill -TERM "$active_pid" 2>/dev/null || :
   wait "$active_pid" 2>/dev/null || :
 fi
 if [[ -n $archive_tmp ]]; then rm -f -- "$archive_tmp"; fi
 say 'Cancelled; no further device changes. Existing logs and receipts retained.' >&2
 if [[ -n ${RUN:-} && -s $RUN/flashed-serial ]]; then
   printf 'Resume read-only verification after boot: %q post %q\n' "$SELF" "$RUN" >&2
 fi
 exit "$rc"
}
trap 'cancel 130' INT
trap 'cancel 143' TERM
# Wait asynchronously so a signal addressed to the launcher also cancels the inspector.
# Bash background jobs otherwise inherit ignored SIGINT; restore normal handling.
inspect_cmd(){
 local rc=0
 printf '+ '; printf '%q ' "$@"; printf '\n'
 env --default-signal=INT,QUIT "$@" <&0 &
 active_pid=$!
 wait "$active_pid" || rc=$?
 active_pid=
 if (( rc == 130 || rc == 143 )); then cancel "$rc"; fi
 return "$rc"
}
# A write has no terminal interaction. Isolate it from terminal-generated
# signals even if fastboot or its runtime changes inherited signal handlers.
# A synchronous wait lets Bash defer the trap until the command returns.
protected_cmd(){
 printf '+ '; printf '%q ' "$@"; printf '\n'
 env --ignore-signal=INT,TERM setsid --wait "$@" </dev/null
}
finish_critical(){
 critical=0
 if (( pending_signal )); then cancel "$pending_signal"; fi
}
# Never run untrusted-image parsing or SSH with host root privileges.
[[ $EUID != 0 ]] || die 'Run as your normal laptop user, not sudo/root.'
usage(){ cat <<'EOF'
Usage: ./minibanana-toolkit.sh [menu|detect|check ROM [SHA256]|prepare [--no-clamav] ROM [SHA256]|install RUN_DIRECTORY|clean|post RUN_DIRECTORY|modem|health|ux|ssh_policy|date-time RUN_DIRECTORY [TIMEZONE]|reboot|ssh-fastboot]
Default: interactive menu, verbose logging. Use a trusted publisher checksum when available.
Supported: Nokia 8110 4G (Argon), MiniBanana OS and legacy Bananarchy Minimal MBR images, installed LK2nd.
EOF
}
new_run(){ RUN=$(mktemp -d "$STATE/run-$(date +%Y%m%d-%H%M%S)-XXXXXX"); export RUN; say "Run directory: $RUN"; }
# All commands use a pinned serial, never a default device.
get_fastboot(){
 need fastboot timeout
 local list
 list=$(timeout --foreground 15 fastboot devices) || die 'Fastboot enumeration failed'
 say "$list" >&2
 mapfile -t DEVICES < <(awk '$2=="fastboot" {print $1}' <<<"$list")
 [[ ${#DEVICES[@]} == 1 ]] || die 'Connect exactly one device in LK2nd Fastboot mode'
 SERIAL=${DEVICES[0]}; [[ $SERIAL =~ ^[a-zA-Z0-9._:-]+$ ]] || die 'Unexpected serial format'
 FB=(fastboot -s "$SERIAL")
}
getvar(){
 local key=$1 out val
 out=$(timeout --foreground 15 "${FB[@]}" getvar "$key" 2>&1) || { say "$out" >&2; return 1; }
 say "$out" >&2
 # Key may itself contain colons; strip exact prefix rather than greedy regex.
 val=$(awk -v k="$key" '{sub(/^\(bootloader\)[[:space:]]*/, ""); if(index($0,k ":")==1){s=substr($0,length(k)+2); sub(/^[[:space:]]*/,"",s); sub(/[[:space:]\r]+$/,"",s); print s; exit}}' <<<"$out")
 [[ -n $val ]] || return 1; printf '%s\n' "$val"
}
bytes(){ python3 - "$1" <<'PY'
import re,sys
s=sys.argv[1]
if not re.fullmatch(r'0[xX][0-9a-fA-F]+|[0-9]+',s): sys.exit(1)
n=int(s,16 if s.lower().startswith('0x') else 10)
if not 0<n<=8*1024**3: sys.exit(1)
print(n)
PY
}
identify(){
 local product model dev version bootloader raw sysraw
 get_fastboot
 product=$(getvar product || true); model=$(getvar lk2nd:model || true); dev=$(getvar lk2nd:device || true)
 version=$(getvar lk2nd:version || true); bootloader=$(getvar version-bootloader || true)
 say "Target serial=$SERIAL product=$product model=$model device=$dev lk2nd=$version bootloader=$bootloader"
 local argon=0 lk=0
 for item in "$product" "$model" "$dev"; do
   case "${item,,}" in argon|nokia-argon|nokia,argon|"nokia 8110 4g") argon=1;; esac
 done
 [[ -n $version || -n $model || -n $dev || ${bootloader,,} == *lk2nd* ]] && lk=1
 ((argon && lk)) || die 'Cannot positively identify Nokia Argon with LK2nd. No write allowed. Inspect getvar output; do not bypass.'
 # If a device-specific result explicitly points elsewhere, stop even if another field looks correct.
 case "${dev,,}" in ''|argon|nokia-argon|nokia,argon|msm8909|msm8905) ;; *) die "Unexpected LK2nd device: $dev";; esac
 case "${model,,}" in ''|argon|nokia-argon|nokia,argon|"nokia 8110 4g") ;; *) die "Unexpected LK2nd model: $model";; esac
 raw=$(getvar partition-size:userdata) || die 'Cannot read userdata capacity'
 CAP=$(bytes "$raw") || die 'Invalid userdata capacity'
 sysraw=$(getvar partition-size:system) || die 'Cannot read system capacity'
 SYS_CAP=$(bytes "$sysraw") || die 'Invalid system capacity'
 # Known Argon layout: 800 MiB system, ~1.37 GiB userdata; fail closed on changed layouts.
 [[ $SYS_CAP == 838860800 && $CAP -ge 1300000000 && $CAP -le 1600000000 ]] || die 'Partition geometry is not the supported Argon layout'
 say "Capacity userdata=$CAP bytes, system=$SYS_CAP bytes"
}
prepare(){
 local rom=$1 sha=$2 cap=$3 skip=${4:-no}
 local -a options=()
 [[ $skip == no ]] || options+=(--no-clamav)
 need python3 e2fsck resize2fs guestfish sha256sum
 [[ -f $rom ]] || die 'ROM not found'
 # Fixed private workspace; conservative free space requirement.
 local avail; avail=$(df -PB1 "$RUN" | awk 'NR==2 {print $4}')
 [[ $avail =~ ^[0-9]+$ && $avail -ge 12000000000 ]] || die 'Need at least 12 GB free in the state directory for staging and inspection'
 inspect_cmd python3 "$BASE/rom_inspect.py" prepare "$rom" "$RUN" "$cap" "$sha" "${options[@]}"
 IFS= read -r IMAGE < "$RUN/flash-path"; IFS= read -r EXPECTED < "$RUN/flash.sha256"
 [[ $IMAGE == "$RUN/original.img" || $IMAGE == "$RUN/compact.img" ]] || die 'Unexpected prepared image path'
 say "Review findings in $RUN/findings.txt. Heuristics are not a safety guarantee."
}
# A completed preparation binds the exact candidate and its review evidence to
# the target. Local checksums detect accidental changes, not a hostile host user.
receipt_files=(flash-path flash.sha256 clamav.status manifest.sha256 startup-paths.txt version findings.txt prepared-target prepared-publisher)
receipt_digest(){
 local f
 for f in "${receipt_files[@]}"; do
   [[ -f $RUN/$f && ! -L $RUN/$f ]] || return 1
 done
 (cd "$RUN" && sha256sum -- "${receipt_files[@]}")
}
record_preparation(){
 printf '%s\n' "$SERIAL" "$CAP" "$SYS_CAP" > "$RUN/prepared-target"
 printf '%s\n' "$1" > "$RUN/prepared-publisher"
 receipt_digest > "$RUN/prepared.sha256.tmp" || die 'Could not record preparation'
 mv -- "$RUN/prepared.sha256.tmp" "$RUN/prepared.sha256"
 printf "Preparation complete. Install using: %q install %q\n" "$SELF" "$RUN"
}
load_preparation(){
 local actual saved
 [[ -f $RUN/prepared.sha256 && ! -L $RUN/prepared.sha256 ]] || die 'No completed preparation record; run prepare first'
 [[ ! -e $RUN/install-started && ! -L $RUN/install-started && ! -e $RUN/flashed-serial ]] || die 'Installation already attempted; use a fresh preparation'
 actual=$(receipt_digest) || die 'Prepared evidence missing or invalid'
 saved=$(cat -- "$RUN/prepared.sha256") || die 'Cannot read preparation record'
 [[ $actual == "$saved" ]] || die 'Prepared evidence changed'
 IFS= read -r IMAGE < "$RUN/flash-path"; IFS= read -r EXPECTED < "$RUN/flash.sha256"
 [[ $IMAGE == "$RUN/original.img" || $IMAGE == "$RUN/compact.img" ]] || die 'Unexpected prepared image path'
 [[ -f $IMAGE && ! -L $IMAGE && $EXPECTED =~ ^[0-9a-f]{64}$ ]] || die 'Invalid prepared image or checksum'
 IFS= read -r AV_STATUS < "$RUN/clamav.status"
 case "$AV_STATUS" in passed|skipped|unavailable) ;; *) die 'ClamAV preparation did not complete';; esac
 IFS= read -r PUBLISHER < "$RUN/prepared-publisher"
 [[ -z $PUBLISHER || $PUBLISHER =~ ^[0-9a-fA-F]{64}$ ]] || die 'Invalid publisher checksum record'
}
verify_prepared_target(){
 local expected actual
 expected=$(cat -- "$RUN/prepared-target")
 actual=$(printf '%s\n' "$SERIAL" "$CAP" "$SYS_CAP")
 [[ $actual == "$expected" ]] || die 'Prepared target or partition capacity changed'
}
verify_image(){ local now; now=$(sha256sum -- "$IMAGE"); [[ ${now%% *} == "$EXPECTED" ]] || die 'Prepared image changed'; [[ $(stat -c %s "$IMAGE") -le $CAP ]] || die 'Prepared image exceeds current capacity'; }
# SSH only: the image already includes the owner's public key and policy.
remote_setup(){
 need ssh
 local trust=ask
 [[ ${1:-} != strict ]] || trust=yes
 local key=${MINIBANANA_SSH_KEY:-${BANANARCHY_SSH_KEY:-$HOME/.ssh/bananarchy-minimal}}
 ask "SSH identity file [$key]: "; key=${REPLY:-$key}; key=${key/#\~/$HOME}
 [[ -f $key && -r $key ]] || die 'SSH identity file missing or unreadable'
 say 'Verify the phone SSH fingerprint before accepting it (Device status > SSH fingerprint on supported images). Clean installs generate new host keys.'
 say 'SSH may ask for host-key confirmation or a private-key passphrase. Ctrl+C cancels verification.'
 REMOTE=(ssh -F /dev/null -T -o IdentitiesOnly=yes -i "$key" -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 -o "StrictHostKeyChecking=$trust" -o GlobalKnownHostsFile=/dev/null -o ForwardAgent=no -o ClearAllForwardings=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o "UserKnownHostsFile=$RUN/known_hosts" -p 22 root@172.16.42.1)
}
remote(){ timeout --foreground --kill-after=5s 600 "${REMOTE[@]}" "$@"; }
# Only the read-only config transfer gets longer keepalive tolerance.
# Retain the command deadline and pin the already accepted host key.
archive_remote(){
 local destination=$1 rc=0
 local -a args=("${REMOTE[@]}")
 local i
 for i in "${!args[@]}"; do
   case "${args[i]}" in
     ServerAliveCountMax=2) args[i]=ServerAliveCountMax=12;;
     StrictHostKeyChecking=ask) args[i]=StrictHostKeyChecking=yes;;
   esac
 done
 # Redirect only the child, not this function: a signal trap exiting a
 # redirected function can retain Bash's saved log-pipe descriptor while
 # the EXIT trap waits for tee to see EOF. Track the timeout process so
 # direct launcher signals terminate the transfer as well as Ctrl+C.
 env --default-signal=INT,QUIT timeout --foreground --kill-after=5s 600 "${args[@]}" 'tar -C / -cf - etc usr/local' <&0 > "$destination" &
 active_pid=$!
 wait "$active_pid" || rc=$?
 active_pid=
 return "$rc"
}
# Tar readers may accept EOF or a damaged header after valid entries.
# Require both end markers at the next expected header and zero padding.
archive_complete(){
 python3 - "$1" <<'PYARCHIVE'
import sys, tarfile
try:
    with open(sys.argv[1], 'rb') as f, tarfile.open(fileobj=f, mode='r:') as t:
        count = 0
        for member in t:
            count += 1
            if count > 500000:
                raise ValueError('member limit')
        f.seek(t.offset)
        if not count or f.read(1024) != bytes(1024):
            raise ValueError('missing tar end markers')
        while True:
            data = f.read(65536)
            if not data:
                break
            if any(data):
                raise ValueError('nonzero trailing data')
        if f.tell() % 512:
            raise ValueError('incomplete tar block')
except (OSError, tarfile.TarError, ValueError, OverflowError):
    print('INCOMPLETE: live security tar is truncated or invalid', file=sys.stderr)
    sys.exit(1)
PYARCHIVE
}
collect_security_archive(){
 local attempt rc
 archive_tmp=$(mktemp "$RUN/post-config.XXXXXX.tar") || return 1
 for attempt in 1 2 3; do
   say "Live security archive: attempt $attempt/3 (120-second SSH keepalive tolerance)."
   rc=0
   archive_remote "$archive_tmp" || rc=$?
   if (( rc == 130 || rc == 143 )); then cancel "$rc"; fi
   if (( rc == 0 )); then
     if archive_complete "$archive_tmp"; then
       say 'Live security archive transfer complete.'
       return 0
     fi
   else
     say "Live security archive transfer failed (exit $rc)."
     # Non-transport tar failures, e.g. unreadable files, are not retried.
     if (( rc != 255 && rc != 124 && rc != 137 )); then break; fi
   fi
   if (( attempt < 3 )); then say 'Retrying read-only archive transfer from the beginning.'; fi
 done
 rm -f -- "$archive_tmp"; archive_tmp=
 say 'INCOMPLETE: live security archive unavailable; no partial archive scanned.'
 return 1
}
identity_live(){
 local compatible
 compatible=$(remote 'tr "\000" "\n" </proc/device-tree/compatible 2>/dev/null || tr "\000" "\n" </sys/firmware/devicetree/base/compatible 2>/dev/null') || return 1
 say "Live DT compatible: $compatible"
 grep -Exq 'nokia,(argon|8110-4g)' <<<"$compatible" && remote 'test -x /usr/local/sbin/minimal-tui && test -x /usr/local/sbin/minimal-modem && test -x /usr/local/sbin/minimal-sharing'
}
# Shared POSIX shell snippets: also exercised by the regression suite.
backing_script(){ cat <<'SH'
set -e
mountinfo=${1:-/proc/self/mountinfo}
blockdir=${2:-/sys/class/block}
rootloop=
for path in / /boot; do
 src=$(awk -v p="$path" '$5==p {for(i=1;i<=NF;i++)if($i=="-"){print $(i+2); exit}}' "$mountinfo")
 echo "$path source=$src"
 case "$path:$src" in
  /:/dev/loop[0-9]*p2|/boot:/dev/loop[0-9]*p1) ;;
  *) exit 1;;
 esac
 loop=${src##*/}; loop=${loop%p[12]}
 case "$loop" in loop[0-9]*) ;; *) exit 1;; esac
 case "${loop#loop}" in *[!0-9]*) exit 1;; esac
 if [ "$path" = / ]; then rootloop=$loop; else [ "$loop" = "$rootloop" ] || exit 1; fi
 back=$(cat "$blockdir/$loop/loop/backing_file")
 echo "Backing: $back"
 case "$back" in /dev/mmcblk0p39|/dev/disk/by-partlabel/userdata) ;; *) exit 1;; esac
done
SH
}
serial_script(){ cat <<'SH'
# Collect labelled serial sources, not the ADB transport identifier.
for f in /proc/device-tree/serial-number /sys/firmware/devicetree/base/serial-number; do
 if [ -r "$f" ]; then
  v=$(tr -d '\000\r\n' < "$f") && [ -n "$v" ] && printf 'dt=%s\n' "$v"
  break
 fi
done
if [ -r /proc/cmdline ]; then
 awk '{for(i=1;i<=NF;i++) if($i ~ /^androidboot[.]serialno=/) {sub(/^androidboot[.]serialno=/,"",$i); print "cmdline=" $i}}' /proc/cmdline
fi
if command -v getprop >/dev/null 2>&1; then
 v=$(getprop ro.boot.serialno) && [ -n "$v" ] && printf 'bootprop=%s\n' "$v"
fi
exit 0
SH
}
valid_serial(){ [[ $1 =~ ^[a-zA-Z0-9._:-]+$ && ${#1} -le 128 && ${1,,} != unknown && ${1,,} != none && ! $1 =~ ^0+$ ]]; }
# Only exact agreement with the bootloader's explicit serialno is evidence of a binding.
# Disagreement between different subsystems is not proof of a different physical phone.
serial_binding(){
 local recorded=$1 evidence=$2 line value matched=0 conflict=0
 valid_serial "$recorded" || return 2
 while IFS= read -r line; do
   [[ -n $line ]] || continue
   case "$line" in dt=*|cmdline=*|bootprop=*) value=${line#*=};; *) conflict=1; continue;; esac
   if ! valid_serial "$value"; then conflict=1; continue; fi
   if [[ $value == "$recorded" ]]; then matched=1; else conflict=1; fi
 done <<<"$evidence"
 ((matched && ! conflict)) || return 2
}
# An explicit, confirmed clock change, separate from read-only diagnostics.
date_time_script(){ cat <<'SH'
set -e
[ "$(id -u)" = 0 ] || exit 2
case "$epoch" in ''|*[!0-9]*) exit 2;; esac
# Stage and verify the exact laptop TZif data before changing the clock.
tmp=$(mktemp /etc/.localtime.XXXXXX)
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 2' HUP INT TERM
head -c 1048577 > "$tmp"
[ "$(wc -c < "$tmp")" -le 1048576 ] && [ "$(head -c 4 "$tmp")" = TZif ] || exit 2
actual=$(sha256sum "$tmp")
[ "${actual%% *}" = "$zonehash" ] || exit 2
chmod 0644 "$tmp"
date -u -s "@$epoch" >/dev/null
# A failure after setting the clock is a partial change, not success.
mv -fT -- "$tmp" /etc/localtime
unset TZ
actual=$(sha256sum /etc/localtime)
[ "${actual%% *}" = "$zonehash" ] || exit 2
result=$(date '+%s %z')
printf 'CLOCK_RESULT=%s\n' "$result"
SH
}
date_time(){
 local zone=${1:-} zonefile=/etc/localtime label='laptop system timezone' recorded live epoch zonehash result now reported offset expected
 need date head sha256sum ssh
 [[ -s $RUN/flashed-serial && -s $RUN/flashed-serialno && -s $RUN/known_hosts && ! -L $RUN/known_hosts ]] || die 'Completed flash, bootloader serialno and trusted run known_hosts required; complete post verification first'
 IFS= read -r recorded < "$RUN/flashed-serialno"
 valid_serial "$recorded" || die 'Invalid recorded bootloader serialno'
 if [[ -n $zone ]]; then
   [[ $zone =~ ^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$ ]] || die 'Invalid timezone name'
   zonefile=/usr/share/zoneinfo/$zone; label=$zone
 fi
 python3 - "$zonefile" <<'PYZONE' || die 'Timezone data unavailable or invalid on laptop'
import os, sys, zoneinfo
with open(sys.argv[1], 'rb') as f:
    if not 0 < os.fstat(f.fileno()).st_size <= 1048576: sys.exit(1)
    zoneinfo.ZoneInfo.from_file(f)
PYZONE
 zonehash=$(sha256sum -- "$zonefile"); zonehash=${zonehash%% *}
 remote_setup strict
 identity_live || die 'Live target not verified'
 live=$(remote "$(serial_script)") || die 'Live serial evidence unavailable'
 serial_binding "$recorded" "$live" || die 'Flashed-device binding unproven; no clock change'
 remote "$(backing_script)" || die 'Internal userdata backing not verified; no clock change'
 say "Laptop time ($label): $(TZ=":$zonefile" date '+%Y-%m-%d %H:%M:%S %Z %z')"
 say 'This changes the running phone clock and /etc/localtime only. Verify your laptop clock is correct.'
 confirm 'Synchronize phone date and time?'
 epoch=$(date +%s); [[ $epoch =~ ^[0-9]+$ ]] || die 'Invalid laptop timestamp'
 result=$(remote "epoch=$epoch; zonehash=$zonehash; $(date_time_script)" < "$zonefile") || die 'Clock synchronization failed or interrupted; time or timezone may have changed; verify before retrying'
 now=$(date +%s)
 [[ $result =~ ^CLOCK_RESULT=([0-9]+)\ ([+-][0-9]{4})$ ]] || die 'Clock change could not be verified'
 reported=${BASH_REMATCH[1]}; offset=${BASH_REMATCH[2]}
 [[ ${#reported} -le 12 ]] || die 'Invalid phone timestamp'
 expected=$(TZ=":$zonefile" date -d "@$reported" +%z) || die 'Cannot verify timezone offset'
 [[ $offset == "$expected" ]] && (( reported >= epoch-2 && reported <= now+2 && now-reported <= 10 )) || die 'Clock or timezone verification failed; check phone and retry'
 say "Phone date and time verified: $(TZ=":$zonefile" date -d "@$reported" '+%Y-%m-%d %H:%M:%S %Z %z')"
 say 'Clock synchronized. Persistence across reboot is not verified.'
}
# Only execute read-only fixed commands as root on the phone. Never escalate on the host.
# If the user has no passwordless sudo, report missing evidence rather than prompting for a password in a data stream.
privileged(){
 local quoted; quoted="'${1//\'/\'\\\'\'}'"
 remote "if [ \"\$(id -u)\" = 0 ]; then sh -c $quoted; elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c $quoted; else exit 125; fi"
}
modem_script(){ cat <<'SH'
command -v minimal-modem >/dev/null 2>&1 || { echo 'INCOMPLETE: Minimal modem helper unavailable'; exit 2; }
mode=$(minimal-modem status) || exit 2
printf 'Modem stack: %s\n' "$mode"
case "$mode" in
 OFF) echo 'Modem intentionally OFF; cellular functions not tested'; echo BANANARCHY_MODEM_STATUS=0; exit 0;;
 ON) ;;
 *) echo 'INCOMPLETE: modem stack not fully on or off'; echo BANANARCHY_MODEM_STATUS=2; exit 2;;
esac
command -v mmcli >/dev/null 2>&1 || { echo 'INCOMPLETE: mmcli unavailable'; exit 2; }
raw=$(mmcli -m any -K 2>&1) || { echo 'INCOMPLETE: modem object unavailable'; exit 2; }
field(){ printf '%s\n' "$raw" | awk -F: -v key="$1" '$1 ~ "^[[:space:]]*" key "[[:space:]]*$" {sub(/^[^:]*:[[:space:]]*/, ""); sub(/[[:space:]]+$/, ""); print; exit}'; }
state=$(field 'modem[.]generic[.]state'); reg=$(field 'modem[.]3gpp[.]registration-state'); sim=$(field 'modem[.]generic[.]sim'); lock=$(field 'modem[.]generic[.]unlock-required')
printf 'Modem state: %s\nRegistration: %s\nSIM object: %s\nSIM lock: %s\n' "$state" "$reg" "$sim" "$lock"
result=0
case "$state" in failed) echo 'FAIL: modem failed'; result=1;; registered|connected|connecting|enabled|searching) ;; *) echo 'INCOMPLETE: modem not operational'; result=2;; esac
case "$sim" in /org/freedesktop/ModemManager1/SIM/*) if mmcli -i "$sim" -K >/dev/null 2>&1; then echo 'SIM object readable'; else echo 'INCOMPLETE: SIM object inaccessible'; [ "$result" = 1 ] || result=2; fi;; *) echo 'INCOMPLETE: no SIM object'; [ "$result" = 1 ] || result=2;; esac
case "$lock" in none|sim-pin2|sim-puk2) ;; *) echo 'INCOMPLETE: SIM lock not clear'; [ "$result" = 1 ] || result=2;; esac
case "$reg" in home|roaming) ;; *) echo 'INCOMPLETE: cellular registration not established'; [ "$result" = 1 ] || result=2;; esac
found=0
for f in "${1:-/sys/class/remoteproc}"/remoteproc*/name; do
 [ -r "$f" ] || continue
 name=$(cat "$f") || continue
 case "$name" in 4080000.remoteproc)
  found=1; st=$(cat "${f%/name}/state") || st=unknown
  printf 'Modem remoteproc %s: %s\n' "$name" "$st"
  case "$st" in running) ;; crashed) echo 'FAIL: modem remoteproc crashed'; result=1;; *) echo 'INCOMPLETE: modem remoteproc not running'; [ "$result" = 1 ] || result=2;; esac;;
 esac
done
if [ "$found" = 0 ]; then echo 'INCOMPLETE: modem remoteproc identity unavailable'; [ "$result" = 1 ] || result=2; fi
printf 'BANANARCHY_MODEM_STATUS=%s\n' "$result"
exit "$result"
SH
}
health_script(){ cat <<'SH'
result=0
date || result=2
uptime || result=2
uname -r || result=2
df -h / /boot || result=2
lsblk || result=2
if command -v rc-status >/dev/null 2>&1; then
 services=$(rc-status --nocolor) || { echo 'INCOMPLETE: rc-status failed'; exit 2; }
 printf '%s\n' "$services"
 if printf '%s\n' "$services" | grep -Ei '\[[[:space:]]*(crashed|failed)[[:space:]]*\]'; then echo 'FAIL: crashed/failed service'; echo 'BANANARCHY_SERVICE_STATUS=1'; exit 1; fi
else echo 'INCOMPLETE: service manager unavailable'; result=2; fi
printf 'BANANARCHY_SERVICE_STATUS=%s\n' "$result"
exit "$result"
SH
}
kernel_script(){ cat <<'SH'
x=$(dmesg) || exit 2
if printf '%s\n' "$x" | grep -Ei 'Oops:|Unable to handle kernel paging request|EXT4-fs error|Kernel panic'; then echo 'FAIL: kernel/filesystem error'; echo 'BANANARCHY_KERNEL_STATUS=1'; exit 1; fi
printf '%s\n' "$x" | grep -Ei 'fatal|crash|oops|paging request|EXT4-fs error|I/O error'
r=$?
case "$r" in 0) echo 'REVIEW: kernel error patterns found'; exit 2;; 1) echo 'No selected kernel error patterns found'; echo 'BANANARCHY_KERNEL_STATUS=0'; exit 0;; *) exit 2;; esac
SH
}
modem(){
 local rc=0 out
 out=$(remote "$(modem_script)" 2>&1) || rc=$?
 say "$out"
 if [[ $rc == 1 ]] && grep -Fxq 'BANANARCHY_MODEM_STATUS=1' <<<"$out"; then return 1; fi
 if [[ $rc == 0 ]] && grep -Fxq 'BANANARCHY_MODEM_STATUS=0' <<<"$out"; then return 0; fi
 say 'INCOMPLETE: modem verification not established'; return 2
}
health(){
 local rc=0 kr=0 services logs
 services=$(remote "$(health_script)" 2>&1) || rc=$?
 say "$services"
 logs=$(privileged "$(kernel_script)" 2>&1) || kr=$?
 say "$logs"
 if [[ $kr == 1 ]] && grep -Fxq 'BANANARCHY_KERNEL_STATUS=1' <<<"$logs"; then say 'Kernel/filesystem failure reported'; return 1; fi
 if [[ $rc == 1 ]] && grep -Fxq 'BANANARCHY_SERVICE_STATUS=1' <<<"$services"; then return 1; fi
 if [[ $rc == 0 && $kr == 0 ]] && grep -Fxq 'BANANARCHY_SERVICE_STATUS=0' <<<"$services" && grep -Fxq 'BANANARCHY_KERNEL_STATUS=0' <<<"$logs"; then return 0; fi
 say 'INCOMPLETE: health or kernel review pending'; return 2
}
# Read-only effective SSH policy check; never installs or patches anything.
ssh_policy_script(){ cat <<'SH'
set -e
[ "$(id -u)" = 0 ] || exit 2
set -f
set -- $SSH_CONNECTION
[ "$#" = 4 ] && [ "$3" = 172.16.42.1 ] && [ "$4" = 22 ] || exit 2
case "$1" in 172.16.42.*) ;; *) exit 2;; esac
ip -o -4 addr show dev usb0 | grep -Eq ' inet 172[.]16[.]42[.]1/' || exit 2
sshd -t || exit 2
# Newer OpenSSH uses capitalized directive names. Preserve values (notably usernames).
policy_config(){
 raw=$(sshd -T -C "$1") || return 2
 printf '%s\n' "$raw" | LC_ALL=C awk '{sub(/^[^[:space:]]+/,tolower($1)); print}'
}
usb=$(policy_config user=root,host=usb-client,addr="$1",laddr=172.16.42.1,lport=22) || exit 2
outside=$(policy_config user=root,host=wlan-client,addr=192.168.1.2,laddr=192.168.1.1,lport=22) || exit 2
other=$(policy_config user=root,host=other-client,addr=192.168.1.2,laddr=172.16.42.1,lport=22) || exit 2
localoutside=$(policy_config user=root,host=usb-client,addr="$1",laddr=192.168.1.1,lport=22) || exit 2
for cfg in "$usb" "$outside" "$other" "$localoutside"; do
 for rule in 'passwordauthentication no' 'kbdinteractiveauthentication no' 'pubkeyauthentication yes' 'allowusers root' 'disableforwarding yes'; do
  printf '%s\n' "$cfg" | grep -Fxq "$rule" || { echo "FAIL: SSH policy: $rule"; exit 1; }
 done
done
printf '%s\n' "$usb" | grep -Eq '^permitrootlogin (prohibit-password|without-password)$' || { echo 'FAIL: USB root policy'; exit 1; }
for cfg in "$outside" "$other" "$localoutside"; do
 printf '%s\n' "$cfg" | grep -Fxq 'permitrootlogin no' || { echo 'FAIL: non-USB root policy'; exit 1; }
done
[ -s /root/.ssh/authorized_keys ] || { echo 'FAIL: root authorized keys missing'; exit 1; }
[ "$(stat -c %u:%a /root/.ssh)" = 0:700 ] && [ "$(stat -c %u:%a /root/.ssh/authorized_keys)" = 0:600 ] || { echo 'FAIL: SSH key file ownership/mode'; exit 1; }
echo 'PASS: baked SSH policy (effective config and key-file permissions; not firewall or live negative connection tests)'
echo BANANARCHY_SSH_POLICY=0
SH
}
ssh_policy(){
 local out rc=0
 out=$(remote "$(ssh_policy_script)" 2>&1) || rc=$?
 say "$out"
 if [[ $rc == 0 ]] && grep -Fxq BANANARCHY_SSH_POLICY=0 <<<"$out"; then return 0; fi
 if [[ $rc == 1 ]] && grep -q '^FAIL:' <<<"$out"; then return 1; fi
 say 'INCOMPLETE: baked SSH policy not verified'; return 2
}
ux(){
 remote 'result=0; for b in minimal-tui minimal-console minimal-keypad minimal-modem minimal-sharing minimal-reboot; do if [ -x "/usr/local/sbin/$b" ]; then echo "$b: present"; else echo "$b: missing"; exit 1; fi; done; rc-service minimal-keypad status || result=2; printf "Keypad mode: "; cat /run/minimal-keypad.mode || result=2; printf "Modem: "; minimal-modem status || result=2; printf "Sharing: "; minimal-sharing status || result=2; nmcli -t -f DEVICE,TYPE,STATE device status || result=2; cat /sys/class/tty/tty0/active || result=2; ip -br addr show usb0 || result=2; exit "$result"'
}
post(){
 local failed=0 incomplete=0 want got live flashed recorded= bound=0 hr=0 rc=0 backing_ok=0
 [[ -s $RUN/version && -s $RUN/manifest.sha256 && -f $RUN/startup-paths.txt && -s $RUN/flashed-serial ]] || die 'No completed flash record and pre-install evidence in this run'
 IFS= read -r flashed < "$RUN/flashed-serial"
 [[ $flashed =~ ^[a-zA-Z0-9._:-]+$ ]] || die 'Invalid recorded Fastboot serial'
 say 'POST-INSTALL CHECKS: connect phone by USB; allow terminal UI to boot. No automatic trust of new SSH keys.'
 remote_setup post
 if ! identity_live; then say 'VERDICT: VERIFICATION INCOMPLETE — live Argon identity not confirmed'; return 2; fi
 # Old run directories remain usable, but cannot establish the new binding without serialno evidence.
 if [[ -s $RUN/flashed-serialno ]]; then IFS= read -r recorded < "$RUN/flashed-serialno" || recorded=''; fi
 say "Recorded Fastboot transport serial: $flashed; bootloader serialno: ${recorded:-unavailable}"
 live=$(remote "$(serial_script)") || live=''
 say "Live boot identity evidence: ${live:-unavailable}"
 if serial_binding "$recorded" "$live"; then
   bound=1; say 'Live boot serial evidence matches recorded Fastboot serialno (not independent attestation).'
 else
   incomplete=1
   say 'INCOMPLETE: flashed-device binding unproven; remaining read-only checks concern the connected Argon only.'
   say 'Any differences or failures below are not attributable to the flashed device.'
 fi
 IFS= read -r want < "$RUN/version"
 got=$(remote 'cat /etc/os-release; uname -m; cat /proc/self/mountinfo; lsblk; df -h / /boot') || { say 'VERDICT: VERIFICATION INCOMPLETE — post-install connection failed'; return 2; }
 say "$got"
 if ! grep -Eq '^ID="?(bananarchy|postmarketos|alpine)"?$' <<<"$got" || { ! grep -Fxq "VERSION_ID=$want" <<<"$got" && ! grep -Fxq "VERSION_ID=\"$want\"" <<<"$got"; }; then say 'FAIL: release identity mismatch'; failed=1; fi
 if ! grep -Eq '^armv[67]l$' <<<"$got"; then say 'FAIL: live architecture mismatch'; failed=1; fi
 if remote "$(backing_script)"; then backing_ok=1; else say 'Internal userdata backing not verified'; incomplete=1; fi
 say 'Comparing immutable file hashes using read-only privileged access (verbose per file).'
 privileged 'sha256sum -c -; r=$?; printf "\nBANANARCHY_HASH_EXIT=%s\n" "$r"; exit "$r"' < "$RUN/manifest.sha256" > "$RUN/post-hashes.txt" 2>&1 || hr=$?
 cat "$RUN/post-hashes.txt"
 python3 "$BASE/post_review.py" hashes "$RUN/manifest.sha256" "$RUN/post-hashes.txt" || rc=$?
 if [[ $rc == 1 ]] || grep -Fxq 'BANANARCHY_HASH_EXIT=1' "$RUN/post-hashes.txt"; then say 'FAIL: listed file hash mismatch or read failure'; failed=1
 elif [[ $rc == 0 && $hr == 0 ]] && grep -Fxq 'BANANARCHY_HASH_EXIT=0' "$RUN/post-hashes.txt"; then say 'Manifest comparison passed'
 else say 'INCOMPLETE: privileged hash access or transport unavailable/incomplete'; incomplete=1; fi
 say 'Checking for unexpected startup/security files (readable paths only).'
 if collect_security_archive; then
   if ! python3 "$BASE/rom_inspect.py" scan-live "$archive_tmp" --startup-baseline "$RUN/startup-paths.txt"; then incomplete=1; fi
   rm -f -- "$archive_tmp"; archive_tmp=
 else
   incomplete=1
 fi
 say 'Read-only verification of SSH policy baked into the ROM; no patching.'
 rc=0; ssh_policy || rc=$?; case "$rc" in 1) failed=1;; 0) ;; *) incomplete=1;; esac
 rc=0; ux || rc=$?; if (( rc != 0 )); then say 'INCOMPLETE: TUI/connectivity diagnostics'; incomplete=1; fi
 if privileged 'for p in /etc/init.d /etc/modprobe.d /etc/local.d /usr/local /etc/ssh; do if [ -d "$p" ]; then find "$p" \( -type f -o -type l \) -print || exit 2; fi; done' > "$RUN/post-startup-paths.txt"; then
   if ! python3 "$BASE/post_review.py" inventory "$RUN/startup-paths.txt" "$RUN/post-startup-paths.txt"; then incomplete=1; fi
 else say 'INCOMPLETE: privileged startup inventory unavailable'; incomplete=1; fi
 say 'Post-install filesystem check: live mounts and logs only; offline fsck/readback not supported by this workflow.'
 rc=0; health || rc=$?; case "$rc" in 1) failed=1;; 0) ;; *) incomplete=1;; esac
 rc=0; modem || rc=$?; case "$rc" in 1) failed=1;; 0) ;; *) incomplete=1;; esac
 say 'Device-reported evidence is not independent attestation.'
 if (( ! bound )); then
   say "Connected-device diagnostic flags: failure=$failed incomplete=$incomplete (not attributed to flashed device)."
   say 'VERDICT: VERIFICATION INCOMPLETE — flashed-device binding unproven; review connected-device diagnostics.'
   return 2
 fi
 ((failed==0)) || { say 'VERDICT: FAILED (identity, content or device-health mismatch)'; return 1; }
 say "Post-check flags: additional incomplete/review=$incomplete"
 say 'VERDICT: VERIFICATION INCOMPLETE — full raw readback, offline fsck and independent attestation unavailable.'
 return 2
}
install(){
 local original_serial serialno original_receipt
 load_preparation
 original_receipt=$(cat -- "$RUN/prepared.sha256")
 identify; original_serial=$SERIAL; verify_prepared_target
 say "Using completed preparation: $RUN"
 say "Review findings in $RUN/findings.txt"
 case "$AV_STATUS" in
 passed) say 'ClamAV: passed during preparation (not proof of safety)';;
 skipped|unavailable) say "WARNING: ClamAV NOT SCANNED ($AV_STATUS); do not install known-detected or untrusted ROMs."; confirm 'Proceed without a completed antivirus scan?';;
 esac
 [[ -n $PUBLISHER ]] || { say 'No trusted checksum: authenticity not established.'; confirm 'Proceed without a trusted publisher checksum?'; }
 confirm 'Have you reviewed the security findings?'
 say 'Remove microSD and SIM; ensure battery is charged, cable reliable, personal data backed up. Flashing userdata replaces the existing OS/data in userdata. System and all other partitions are preserved.'
 confirm "Replace userdata and install on device $SERIAL?"
 # Reidentify after user confirmation.
 identify; [[ $SERIAL == "$original_serial" ]] || die 'Connected device changed'
 # Revalidate all evidence before the first destructive command.
 load_preparation; verify_prepared_target
 [[ $(cat -- "$RUN/prepared.sha256") == "$original_receipt" ]] || die 'Preparation record changed after confirmation'
 serialno=$(getvar serialno || true)
 if ! valid_serial "$serialno"; then serialno=''; say 'Bootloader serialno unavailable; later device binding may be incomplete.'; fi
 verify_image
 printf '%s\n' started > "$RUN/install-started"
 say 'Beginning destructive operation. Do not disconnect. Ctrl+C is deferred until the write finishes.'
 critical=1
 protected_cmd "${FB[@]}" flash userdata "$IMAGE" || die 'Flash failed; remain in Fastboot; do not boot partial image'
 printf '%s\n' "$serialno" > "$RUN/flashed-serialno"
 printf '%s\n' "$SERIAL" > "$RUN/flashed-serial"
 finish_critical
 cmd "${FB[@]}" reboot || die 'Reboot command failed; flash record retained for repeat post-check'
 say 'Flash acknowledged by Fastboot; not an installation verification.'
 say 'After the phone has booted, press Enter for mandatory post-install checks. If it cannot boot, press Enter to attempt anyway.'
 ask 'Continue: '
 post
}
clean(){
 identify; local saved=$SERIAL
 say 'This erases userdata only. The device may have no bootable OS afterward. Not secure sanitization. No automatic reboot.'
 confirm "Erase userdata on device $SERIAL?"
 identify; [[ $SERIAL == "$saved" ]] || die 'Device changed'
 critical=1
 protected_cmd "${FB[@]}" erase userdata || die 'userdata erase failed'
 finish_critical
 say 'Userdata erase acknowledged; leave phone in Fastboot to install a ROM.'
}
menu(){
 local n rom sha dir
 while true; do
 cat <<'EOF'

MINIBANANA OS TOOLKIT — verbose mode
 1 Detect LK2nd Fastboot device
 2 Check ROM integrity, compatibility and suspicious content (no ClamAV)
 3 Check capacity and prepare ROM (optional ClamAV, no flash)
 4 Clean target device (userdata only)
 5 Install from completed preparation (mandatory checks)
 6 Repeat post-install verification
 7 Modem and SIM status
 8 Device health and kernel logs
 9 Reboot from Fastboot
10 Reboot to Fastboot over USB SSH
11 Copy most recent log to clipboard
12 TUI, keypad and WLAN diagnostics
13 Verify baked SSH policy (read-only)
14 Date and time (synchronize over verified USB SSH)
 0 Exit
EOF
 ask 'Select: '; n=$REPLY
 case "$n" in
 1) "$SELF" detect || true;;
 2|3) ask 'ROM ZIP/IMG path (no shell quotes): '; rom=$REPLY; rom=${rom/#\~/$HOME}; ask 'Trusted SHA-256 (blank if unavailable): '; sha=$REPLY
      if [[ $n == 2 ]]; then "$SELF" check "$rom" "$sha" || true
      else ask 'Run ClamAV? [Y/n]: '; case "$REPLY" in ''|y|Y) "$SELF" prepare "$rom" "$sha" || true;; n|N) "$SELF" prepare --no-clamav "$rom" "$sha" || true;; *) say 'Invalid selection';; esac; fi;;
 5) ask 'Completed preparation run directory: '; dir=$REPLY; dir=${dir/#\~/$HOME}; "$SELF" install "$dir" || true;;
 4) "$SELF" clean || true;;
 6) ask 'Run directory printed at installation: '; dir=$REPLY; "$SELF" post "$dir" || true;;
 7) "$SELF" modem || true;; 8) "$SELF" health || true;; 9) "$SELF" reboot || true;; 10) "$SELF" ssh-fastboot || true;;
 11) if command -v xclip >/dev/null && [[ -f $STATE/latest-log ]]; then dir=$(cat "$STATE/latest-log"); say 'Logs may contain private device details; review before sharing.'; xclip -selection clipboard < "$dir" || true; else say 'xclip or log unavailable'; fi;;
 12) "$SELF" ux || true;; 13) "$SELF" ssh_policy || true;;
 14) ask 'Completed installation run directory: '; dir=$REPLY; dir=${dir/#\~/$HOME}; ask 'Timezone (blank = laptop system timezone): '; if [[ -n $REPLY ]]; then "$SELF" date-time "$dir" "$REPLY" || true; else "$SELF" date-time "$dir" || true; fi;;
 0) return;; *) say 'Invalid selection';;
 esac
 done
}
main(){
 local action=${1:-menu}; shift || true
 case "$action" in menu) menu; return;; -h|--help|help) usage; return;; esac
 need python3 timeout sha256sum setsid
 if [[ $action == prepare || $action == install || $action == clean || $action == reboot || $action == ssh-fastboot || $action == post || $action == date-time ]]; then
   need flock; exec 9>"$STATE/device.lock"; flock -n 9 || die 'Another device operation is running'
 fi
 if [[ $action == post || $action == install || $action == date-time ]]; then
   [[ $# == 1 || ( $action == date-time && $# == 2 ) ]] || die 'Supply run directory'; RUN=$(realpath -- "$1"); [[ $(dirname -- "$RUN") == "$STATE" && ${RUN##*/} == run-* && -d $RUN ]] || die 'Use an existing toolkit run directory'
 else new_run; fi
 local logfile; logfile=$(mktemp "$RUN/log-XXXXXX.txt"); printf '%s\n' "$logfile" > "$STATE/latest-log"
 exec 3>&1 4>&2
 # The logger must outlive terminal interrupts and must not own the device lock.
 # Do not depend on a shell subshell's inherited trap disposition.
 exec > >(exec 9>&-; exec env --ignore-signal=INT,TERM setsid --wait tee -i -p -a "$logfile") 2>&1
 log_pid=$!
 # Flush the log before exiting, including errors and final verdicts.
 trap 'rc=$?; trap - EXIT; exec 1>&3 2>&4 3>&- 4>&-; wait "$log_pid" || :; exit "$rc"' EXIT
 say "Verbose log: $logfile"
 case "$action" in
 detect) need fastboot; local listing; listing=$(timeout --foreground 15 fastboot devices) || die 'Fastboot enumeration failed'; if grep -q fastboot <<<"$listing"; then identify; else say 'No Fastboot device detected.'; fi;;
 check) [[ $# -ge 1 && $# -le 2 ]] || die 'Supply ROM [SHA256]'; prepare "$1" "${2:-}" 0 yes;;
 prepare) local skip=no; if [[ ${1:-} == --no-clamav ]]; then skip=yes; shift; fi
          [[ $# -ge 1 && $# -le 2 && $1 != --* ]] || die 'Supply [--no-clamav] ROM [SHA256]'; identify; prepare "$1" "${2:-}" "$CAP" "$skip"; record_preparation "${2:-}";;
 install) install;;
 clean) clean;;
 post) post;;
 date-time) date_time "${2:-}";;
 modem|health|ux|ssh_policy) remote_setup; identity_live || die 'Live target not verified'; "$action";;
 reboot) identify; confirm "Reboot device $SERIAL?"; cmd "${FB[@]}" reboot;;
 ssh-fastboot) remote_setup; identity_live || die 'Live Minimal target not verified'; confirm 'Reboot connected Minimal phone to Fastboot?'; remote '/usr/local/sbin/minimal-reboot fastboot';;
 *) usage; die 'Unknown action';;
 esac
}
main "$@"
