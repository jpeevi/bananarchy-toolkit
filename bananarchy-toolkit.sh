#!/usr/bin/env bash
# Nokia Argon / Bananarchy raw-image toolkit. All destructive commands are allowlisted.
set -Eeuo pipefail
umask 077
SELF=$(realpath -- "$0")
BASE=$(dirname -- "$SELF")
STATE=${XDG_STATE_HOME:-$HOME/.local/state}/bananarchy-toolkit
mkdir -p -- "$STATE"
STATE=$(realpath -- "$STATE")
export LC_ALL=C

say(){ printf '%s\n' "$*"; }
die(){ say "ERROR: $*" >&2; exit 1; }
need(){ local c; for c; do command -v "$c" >/dev/null || die "Missing dependency: $c"; done; }
cmd(){ printf '+ '; printf '%q ' "$@"; printf '\n'; "$@"; }
ask(){ printf '%s' "$1" >&2; IFS= read -r REPLY </dev/tty || die 'Interactive terminal required'; }
ask_yes(){ ask "$1 [y/N]: "; [[ $REPLY == y || $REPLY == Y ]]; }
confirm(){ ask_yes "$1" || die 'Cancelled; no further changes'; }
# Never run untrusted-image parsing or SSH with host root privileges.
[[ $EUID != 0 ]] || die 'Run as your normal laptop user, not sudo/root.'
usage(){ cat <<'EOF'
Usage: ./bananarchy-toolkit.sh [menu|detect|check ROM [SHA256]|prepare [--no-clamav] ROM [SHA256]|install RUN_DIRECTORY|clean|post RUN_DIRECTORY|modem|health|reboot|adb-fastboot]
Default: interactive menu, verbose logging. Use a trusted publisher checksum when available.
Supported: Nokia 8110 4G (Argon), Bananarchy MBR images, installed LK2nd.
EOF
}
new_run(){ RUN=$(mktemp -d "$STATE/run-$(date +%Y%m%d-%H%M%S)-XXXXXX"); export RUN; say "Run directory: $RUN"; }
# All commands use a pinned serial, never a default device.
get_fastboot(){
 need fastboot timeout
 local list
 list=$(timeout 15 fastboot devices) || die 'Fastboot enumeration failed'
 say "$list" >&2
 mapfile -t DEVICES < <(awk '$2=="fastboot" {print $1}' <<<"$list")
 [[ ${#DEVICES[@]} == 1 ]] || die 'Connect exactly one device in LK2nd Fastboot mode'
 SERIAL=${DEVICES[0]}; [[ $SERIAL =~ ^[a-zA-Z0-9._:-]+$ ]] || die 'Unexpected serial format'
 FB=(fastboot -s "$SERIAL")
}
getvar(){
 local key=$1 out val
 out=$(timeout 15 "${FB[@]}" getvar "$key" 2>&1) || { say "$out" >&2; return 1; }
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
 cmd python3 "$BASE/rom_inspect.py" prepare "$rom" "$RUN" "$cap" "$sha" "${options[@]}"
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
 [[ ! -e $RUN/install-started && ! -L $RUN/install-started && ! -e $RUN/flashed-serial && ! -e $RUN/security-hardening.status ]] || die 'Installation already attempted; use a fresh preparation'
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
# ADB enumeration may launch a detached daemon. Keep it off the logging pipes
# and close the saved output fds (3/4) and device-operation lock (9) in the child.
# Replay stdout/stderr separately so callers can still parse the device list.
adb_list(){
 local out err rc=0
 out=$(mktemp "$RUN/adb-enumeration-XXXXXX.stdout") || return 1
 err=$(mktemp "$RUN/adb-enumeration-XXXXXX.stderr") || return 1
 timeout 15 adb devices -l </dev/null >"$out" 2>"$err" 3>&- 4>&- 9>&- || rc=$?
 cat -- "$err" >&2 || return 1
 cat -- "$out" || return 1
 return "$rc"
}
# Remote transport. SSH uses per-install known_hosts, not the global known_hosts or bypassed checking.
remote_setup(){
 local action=${1:-diagnostics}; ask 'Transport [ssh/adb] (default ssh): '; local mode=${REPLY:-ssh}
 if [[ $mode == ssh ]]; then
   need ssh; ask 'USB SSH destination [user@172.16.42.1]: '; local target=${REPLY:-user@172.16.42.1}
   [[ $target =~ ^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+$ && $target != -* ]] || die 'Invalid SSH destination'
   ask 'SSH port [22]: '; local port=${REPLY:-22}; [[ $port =~ ^[0-9]{1,5}$ ]] && ((10#$port>=1 && 10#$port<=65535)) || die 'Invalid port'
   say 'Verify the phone SSH fingerprint before accepting it. New clean installs generate new keys.'
   REMOTE=(ssh -T -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 -o StrictHostKeyChecking=ask -o ForwardAgent=no -o ClearAllForwardings=yes -o "UserKnownHostsFile=$RUN/known_hosts" -p "$port" "$target")
   REMOTE_TTY=(ssh -tt -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 -o StrictHostKeyChecking=ask -o ForwardAgent=no -o ClearAllForwardings=yes -o "UserKnownHostsFile=$RUN/known_hosts" -p "$port" "$target")
   TRANSPORT=ssh; SSH_TARGET=$target; SSH_PORT=$port
 elif [[ $mode == adb ]]; then
   need adb; local listing; listing=$(adb_list) || die 'ADB enumeration failed'; say "$listing"
   mapfile -t adbs < <(awk '$2=="device" {print $1}' <<<"$listing")
   [[ ${#adbs[@]} == 1 && ${adbs[0]} =~ ^[A-Za-z0-9._-]+$ ]] || die 'Connect one authorized USB ADB device (network ADB not supported)'
   ASERIAL=${adbs[0]}; REMOTE=(adb -s "$ASERIAL" shell -T); REMOTE_TTY=(adb -s "$ASERIAL" shell -t); TRANSPORT=adb
 else die 'Unsupported transport'; fi
}
remote(){
 if [[ $TRANSPORT == adb ]]; then
   timeout 600 "${REMOTE[@]}" "$@" 3>&- 4>&- 9>&-
 else timeout 600 "${REMOTE[@]}" "$@"; fi
}
identity_live(){
 local compatible
 compatible=$(remote 'tr "\000" "\n" </proc/device-tree/compatible 2>/dev/null || tr "\000" "\n" </sys/firmware/devicetree/base/compatible 2>/dev/null') || return 1
 say "Live DT compatible: $compatible"
 grep -Exq 'nokia,(argon|8110-4g)' <<<"$compatible"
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
# Only execute read-only fixed commands as root on the phone. Never escalate on the host.
# If the user has no passwordless sudo, report missing evidence rather than prompting for a password in a data stream.
privileged(){
 local quoted; quoted="'${1//\'/\'\\\'\'}'"
 remote "if [ \"\$(id -u)\" = 0 ]; then sh -c $quoted; elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c $quoted; else exit 125; fi"
}
modem_script(){ cat <<'SH'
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
 case "$name" in *modem*|*mpss*|*MPSS*)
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
 # Additional QMI evidence is diagnostic only; do not print subscriber identifiers.
 remote 'command -v qmicli >/dev/null && { sudo -n timeout 10 qmicli -d qrtr://0 --dms-get-operating-mode; sudo -n timeout 10 qmicli -d qrtr://0 --nas-get-serving-system; }; true' || true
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
# Sensitive interactive sudo/passwd output goes directly to the real terminal,
# never through the persistent log or clipboard pipeline. Each invocation opens
# a new SSH connection, with the same per-install trusted host key.
security_command(){
 local action=$1 recorded=$2 payload quoted command
 [[ $action == apply || $action == commit || $action == verify ]] && valid_serial "$recorded" || return 1
 payload=$(cat "$BASE/security-hardening.sh") || return 1
 quoted="'${payload//\'/\'\\\'\'}'"
 command="payload=$quoted; if [ \"\$(id -u)\" = 0 ]; then sh -c \"\$payload\" hardening $action \"\$SSH_CONNECTION\" \"\$payload\" '$recorded'; else sudo sh -c \"\$payload\" hardening $action \"\$SSH_CONNECTION\" \"\$payload\" '$recorded'; fi"
 timeout 600 "${REMOTE_TTY[@]}" "$command" </dev/tty >/dev/tty 2>/dev/tty 3>&- 4>&- 9>&-
}
security_stage(){
 local recorded=$1 evidence
 if [[ $TRANSPORT != ssh || ${SSH_TARGET:-} != user@172.16.42.1 || ${SSH_PORT:-} != 22 ]]; then
   say 'INCOMPLETE: hardening requires the normal USB SSH connection user@172.16.42.1:22.'; return 2
 fi
 # Non-mutating probe; the privileged stage checks address, interface and route again.
 if ! remote 'set -f; set -- $SSH_CONNECTION; [ "$#" = 4 ] && [ "$1" = 172.16.42.2 ] && [ "$3" = 172.16.42.1 ] && [ "$4" = 22 ] && ip -o -4 addr show dev usb0 | grep -Eq " inet 172[.]16[.]42[.]1/" && echo BANANARCHY_HARDEN_USB_READY' | grep -Fxq BANANARCHY_HARDEN_USB_READY; then
   say 'INCOMPLETE: USB-only hardening preflight could not confirm the documented USB link.'; return 2
 fi
 if [[ -f $RUN/security-hardening.status ]] && grep -Fxq committed "$RUN/security-hardening.status"; then
   say 'Rechecking previously committed USB-only hardening; sudo may prompt privately.'
   if security_command verify "$recorded"; then say 'Security hardening verified again.'; return 0; fi
   say 'INCOMPLETE: committed hardening could not be reverified.'; return 2
 fi
 say 'Security hardening is recommended: remove the identified third-party SSH key, restrict SSH to usb0, disable root/debug SSH, and change the default password.'
 say 'Keep Wi-Fi/mobile data disconnected. A five-minute rollback watchdog protects an uncommitted configuration; do not reboot during this transaction.'
 say 'Sudo and password prompts go directly to the terminal and are intentionally excluded from logs.'
 if ! ask_yes 'Apply USB-only SSH hardening?'; then say 'INCOMPLETE: security hardening declined/skipped; original SSH exposure may remain.'; return 2; fi
 evidence=$(remote "$(serial_script)") || return 2
 serial_binding "$recorded" "$evidence" || { say 'INCOMPLETE: device binding changed; no hardening attempted.'; return 2; }
 printf '%s\n' pending > "$RUN/security-hardening.status"
 if ! security_command apply "$recorded"; then say 'INCOMPLETE: hardening apply failed; inspect private terminal and phone rollback state. Do not enable other networks.'; return 2; fi
 evidence=$(remote "$(serial_script)") || { say 'INCOMPLETE: USB reconnection failed; watchdog should roll back pending changes.'; return 2; }
 serial_binding "$recorded" "$evidence" || { say 'INCOMPLETE: fresh connection identity unproven; do not commit; watchdog should roll back.'; return 2; }
 if ! security_command commit "$recorded"; then say 'INCOMPLETE: security commit/password change failed; inspect phone rollback state.'; return 2; fi
 printf '%s\n' committed > "$RUN/security-hardening.status"
 if ! security_command verify "$recorded"; then say 'INCOMPLETE: hardening committed but fresh-session verification failed; use local console if necessary.'; return 2; fi
 say 'USB-only SSH hardening verified by fresh connection. Reboot persistence and non-USB connectivity tests remain unverified.'
 return 0
}
post(){
 local failed=0 incomplete=0 want got live flashed recorded= bound=0 hr=0 rc=0 backing_ok=0 inventory_mode=inventory
 [[ -s $RUN/version && -s $RUN/manifest.sha256 && -f $RUN/startup-paths.txt && -s $RUN/flashed-serial ]] || die 'No completed flash record and pre-install evidence in this run'
 IFS= read -r flashed < "$RUN/flashed-serial"
 [[ $flashed =~ ^[a-zA-Z0-9._:-]+$ ]] || die 'Invalid recorded Fastboot serial'
 say 'POST-INSTALL CHECKS: connect phone by USB; allow desktop to boot. No automatic trust of new SSH keys.'
 remote_setup post
 if ! identity_live; then say 'VERDICT: VERIFICATION INCOMPLETE — live Argon identity not confirmed'; return 2; fi
 # Old run directories remain usable, but cannot establish the new binding without serialno evidence.
 if [[ -s $RUN/flashed-serialno ]]; then IFS= read -r recorded < "$RUN/flashed-serialno" || recorded=''; fi
 say "Recorded Fastboot transport serial: $flashed; bootloader serialno: ${recorded:-unavailable}"
 if [[ $TRANSPORT == adb ]]; then say "Live ADB transport serial (diagnostic only): $ASERIAL"; fi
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
 if ! grep -Eq '^ID="?bananarchy"?$' <<<"$got" || { ! grep -Fxq "VERSION_ID=$want" <<<"$got" && ! grep -Fxq "VERSION_ID=\"$want\"" <<<"$got"; }; then say 'FAIL: release identity mismatch'; failed=1; fi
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
 if remote 'tar -C / -cf - etc usr/local' > "$RUN/post-config.tar"; then
   if ! python3 "$BASE/rom_inspect.py" scan-live "$RUN/post-config.tar"; then incomplete=1; fi
 else
   say 'Live security archive incomplete (permissions or transport); attempting scan of available entries.'
   python3 "$BASE/rom_inspect.py" scan-live "$RUN/post-config.tar" || true
   incomplete=1
 fi
 rm -f -- "$RUN/post-config.tar"
 # Never mutate an unbound device or one with confirmed baseline mismatches.
 if (( bound && backing_ok && ! failed )); then
   if [[ $hr != 0 || $rc != 0 ]]; then say 'WARNING: original immutable hash verification was incomplete; hardening is not ROM attestation.'; fi
   if security_stage "$recorded"; then inventory_mode=inventory-hardened; else incomplete=1; fi
 else say 'INCOMPLETE: security hardening not attempted (binding, backing or baseline verification failed).'; incomplete=1; fi
 if privileged 'for p in /etc/init.d /etc/modprobe.d /etc/local.d /usr/local /etc/ssh; do if [ -d "$p" ]; then find "$p" \( -type f -o -type l \) -print || exit 2; fi; done' > "$RUN/post-startup-paths.txt"; then
   if ! python3 "$BASE/post_review.py" "$inventory_mode" "$RUN/startup-paths.txt" "$RUN/post-startup-paths.txt"; then incomplete=1; fi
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
 say 'Remove microSD and SIM; ensure battery is charged, cable reliable, personal data backed up. Erasing userdata and system removes the existing OS/data. No other partition is written.'
 confirm "Erase userdata/system and install on device $SERIAL?"
 # Reidentify after user confirmation.
 identify; [[ $SERIAL == "$original_serial" ]] || die 'Connected device changed'
 # Revalidate all evidence before the first destructive command.
 load_preparation; verify_prepared_target
 [[ $(cat -- "$RUN/prepared.sha256") == "$original_receipt" ]] || die 'Preparation record changed after confirmation'
 serialno=$(getvar serialno || true)
 if ! valid_serial "$serialno"; then serialno=''; say 'Bootloader serialno unavailable; later device binding may be incomplete.'; fi
 verify_image
 printf '%s\n' started > "$RUN/install-started"
 say 'Beginning destructive operation. Do not disconnect.'
 cmd "${FB[@]}" erase userdata || die 'userdata erase failed; no flash/reboot attempted'
 cmd "${FB[@]}" flash userdata "$IMAGE" || die 'Flash failed; remain in Fastboot; do not boot partial image'
 cmd "${FB[@]}" erase system || die 'system erase failed; no reboot attempted'
 printf '%s\n' "$serialno" > "$RUN/flashed-serialno"
 printf '%s\n' "$SERIAL" > "$RUN/flashed-serial"
 cmd "${FB[@]}" reboot || die 'Reboot command failed; flash record retained for repeat post-check'
 say 'Flash/erase acknowledged by Fastboot; not an installation verification.'
 say 'After the phone has booted, press Enter for mandatory post-install checks. If it cannot boot, press Enter to attempt anyway.'
 ask 'Continue: '
 post
}
clean(){
 identify; local saved=$SERIAL
 say 'This erases userdata and system only. The device may have no bootable OS afterward. Not secure sanitization. No automatic reboot.'
 confirm "Erase userdata and system on device $SERIAL?"
 identify; [[ $SERIAL == "$saved" ]] || die 'Device changed'
 cmd "${FB[@]}" erase userdata || die 'userdata erase failed'
 cmd "${FB[@]}" erase system || die 'system erase failed'
 say 'Both erase operations acknowledged; leave phone in Fastboot to install a ROM.'
}
menu(){
 local n rom sha dir
 while true; do
 cat <<'EOF'

BANANARCHY ROM TOOLKIT — verbose mode
 1 Detect Fastboot / ADB device
 2 Check ROM integrity, compatibility and suspicious content (no ClamAV)
 3 Check capacity and prepare ROM (optional ClamAV, no flash)
 4 Clean target device (userdata + system only)
 5 Install from completed preparation (mandatory checks)
 6 Repeat post-install verification
 7 Modem and SIM status
 8 Device health and kernel logs
 9 Reboot from Fastboot
10 ADB reboot to bootloader
11 Copy most recent log to clipboard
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
 7) "$SELF" modem || true;; 8) "$SELF" health || true;; 9) "$SELF" reboot || true;; 10) "$SELF" adb-fastboot || true;;
 11) if command -v xclip >/dev/null && [[ -f $STATE/latest-log ]]; then dir=$(cat "$STATE/latest-log"); say 'Logs may contain private device details; review before sharing.'; xclip -selection clipboard < "$dir" || true; else say 'xclip or log unavailable'; fi;;
 0) return;; *) say 'Invalid selection';;
 esac
 done
}
main(){
 local action=${1:-menu}; shift || true
 case "$action" in menu) menu; return;; -h|--help|help) usage; return;; esac
 need python3 timeout sha256sum
 if [[ $action == prepare || $action == install || $action == clean || $action == reboot || $action == adb-fastboot || $action == post ]]; then
   need flock; exec 9>"$STATE/device.lock"; flock -n 9 || die 'Another device operation is running'
 fi
 if [[ $action == post || $action == install ]]; then
   [[ $# == 1 ]] || die 'Supply run directory'; RUN=$(realpath -- "$1"); [[ $(dirname -- "$RUN") == "$STATE" && ${RUN##*/} == run-* && -d $RUN ]] || die 'Use an existing toolkit run directory'
 else new_run; fi
 local logfile; logfile=$(mktemp "$RUN/log-XXXXXX.txt"); printf '%s\n' "$logfile" > "$STATE/latest-log"
 exec 3>&1 4>&2
 exec > >(tee -a "$logfile") 2>&1
 log_pid=$!
 # Flush the log before exiting, including errors and final verdicts.
 trap 'rc=$?; trap - EXIT; exec 1>&3 2>&4 3>&- 4>&-; wait "$log_pid" || :; exit "$rc"' EXIT
 say "Verbose log: $logfile"
 case "$action" in
 detect) if command -v fastboot >/dev/null; then timeout 15 fastboot devices -l || true; fi; if command -v adb >/dev/null; then adb_list || say "WARNING: ADB enumeration failed" >&2; fi; if command -v fastboot >/dev/null && timeout 15 fastboot devices | grep -q fastboot; then identify; else say "No Fastboot device; ADB detection is shown above."; fi;;
 check) [[ $# -ge 1 && $# -le 2 ]] || die 'Supply ROM [SHA256]'; prepare "$1" "${2:-}" 0 yes;;
 prepare) local skip=no; if [[ ${1:-} == --no-clamav ]]; then skip=yes; shift; fi
          [[ $# -ge 1 && $# -le 2 && $1 != --* ]] || die 'Supply [--no-clamav] ROM [SHA256]'; identify; prepare "$1" "${2:-}" "$CAP" "$skip"; record_preparation "${2:-}";;
 install) install;;
 clean) clean;;
 post) post;;
 modem|health) remote_setup; identity_live || die 'Live target not verified'; "$action";;
 reboot) identify; confirm "Reboot device $SERIAL?"; cmd "${FB[@]}" reboot;;
 adb-fastboot) remote_setup; [[ $TRANSPORT == adb ]] || die 'Select adb'; identity_live || die 'Live target not verified'; confirm "Reboot device $ASERIAL to bootloader?"; cmd adb -s "$ASERIAL" reboot bootloader 3>&- 4>&- 9>&-; say 'Enter visible LK2nd Fastboot menu if necessary; then prepare and select install.';;
 *) usage; die 'Unknown action';;
 esac
}
main "$@"
