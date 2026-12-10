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
confirm(){ ask "Type $1 exactly to continue: "; [[ $REPLY == "$1" ]] || die 'Cancelled; no further changes'; }
# Never run untrusted-image parsing or SSH with host root privileges.
[[ $EUID != 0 ]] || die 'Run as your normal laptop user, not sudo/root.'
usage(){ cat <<'EOF'
Usage: ./bananarchy-toolkit.sh [menu|detect|check ROM [SHA256]|prepare ROM [SHA256]|install ROM [SHA256]|clean|post RUN_DIRECTORY|modem|health|reboot|adb-fastboot]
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
 local rom=$1 sha=$2 cap=$3
 need python3 e2fsck resize2fs guestfish sha256sum
 [[ -f $rom ]] || die 'ROM not found'
 # Fixed private workspace; conservative free space requirement.
 local avail; avail=$(df -PB1 "$RUN" | awk 'NR==2 {print $4}')
 [[ $avail =~ ^[0-9]+$ && $avail -ge 12000000000 ]] || die 'Need at least 12 GB free in the state directory for staging and inspection'
 cmd python3 "$BASE/rom_inspect.py" prepare "$rom" "$RUN" "$cap" "$sha"
 IFS= read -r IMAGE < "$RUN/flash-path"; IFS= read -r EXPECTED < "$RUN/flash.sha256"
 [[ $IMAGE == "$RUN/original.img" || $IMAGE == "$RUN/compact.img" ]] || die 'Unexpected prepared image path'
 say "Review findings in $RUN/findings.txt. Heuristics are not a safety guarantee."
}
verify_image(){ local now; now=$(sha256sum -- "$IMAGE"); [[ ${now%% *} == "$EXPECTED" ]] || die 'Prepared image changed'; [[ $(stat -c %s "$IMAGE") -le $CAP ]] || die 'Prepared image exceeds current capacity'; }
# Remote transport. SSH uses per-install known_hosts, not the global known_hosts or bypassed checking.
remote_setup(){
 local action=${1:-diagnostics}; ask 'Transport [ssh/adb] (default ssh): '; local mode=${REPLY:-ssh}
 if [[ $mode == ssh ]]; then
   need ssh; ask 'USB SSH destination [user@172.16.42.1]: '; local target=${REPLY:-user@172.16.42.1}
   [[ $target =~ ^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+$ && $target != -* ]] || die 'Invalid SSH destination'
   ask 'SSH port [22]: '; local port=${REPLY:-22}; [[ $port =~ ^[0-9]{1,5}$ ]] && ((10#$port>=1 && 10#$port<=65535)) || die 'Invalid port'
   say 'Verify the phone SSH fingerprint before accepting it. New clean installs generate new keys.'
   REMOTE=(ssh -T -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 -o StrictHostKeyChecking=ask -o ForwardAgent=no -o ClearAllForwardings=yes -o "UserKnownHostsFile=$RUN/known_hosts" -p "$port" "$target")
   REMOTE_TTY=(ssh -t -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 -o StrictHostKeyChecking=ask -o ForwardAgent=no -o ClearAllForwardings=yes -o "UserKnownHostsFile=$RUN/known_hosts" -p "$port" "$target")
   TRANSPORT=ssh
 elif [[ $mode == adb ]]; then
   need adb; local listing; listing=$(timeout 15 adb devices -l) || die 'ADB enumeration failed'; say "$listing"
   mapfile -t adbs < <(awk '$2=="device" {print $1}' <<<"$listing")
   [[ ${#adbs[@]} == 1 && ${adbs[0]} =~ ^[A-Za-z0-9._-]+$ ]] || die 'Connect one authorized USB ADB device (network ADB not supported)'
   ASERIAL=${adbs[0]}; REMOTE=(adb -s "$ASERIAL" shell -T); REMOTE_TTY=(adb -s "$ASERIAL" shell -t); TRANSPORT=adb
 else die 'Unsupported transport'; fi
}
remote(){ "${REMOTE[@]}" "$@"; }
identity_live(){
 local compatible
 compatible=$(remote 'tr "\000" "\n" </proc/device-tree/compatible 2>/dev/null || tr "\000" "\n" </sys/firmware/devicetree/base/compatible 2>/dev/null') || return 1
 say "Live DT compatible: $compatible"
 grep -Exq 'nokia,(argon|8110-4g)' <<<"$compatible"
}
modem(){
 remote 'uptime; command -v mmcli >/dev/null && { mmcli -L; mmcli -m any 2>&1 | grep -viE "imei|equipment id|imsi|iccid|own numbers|device id"; }; for f in /sys/class/remoteproc/remoteproc*/state; do [ -r "$f" ] && { printf "%s: " "$f"; cat "$f"; }; done; command -v qmicli >/dev/null && { sudo -n timeout 10 qmicli -d qrtr://0 --dms-get-operating-mode; sudo -n timeout 10 qmicli -d qrtr://0 --nas-get-serving-system; }; true'
}
health(){
 remote 'date; uptime; uname -r; df -h / /boot; lsblk; command -v rc-status >/dev/null && rc-status --nocolor; true'
 if [[ $TRANSPORT == ssh ]]; then
   "${REMOTE_TTY[@]}" 'sudo dmesg | grep -Ei "fatal|crash|oops|paging request|EXT4-fs error|I/O error" | tail -60; true'
 else remote 'dmesg | grep -Ei "fatal|crash|oops|paging request|EXT4-fs error|I/O error" | tail -60; true'; fi
}
post(){
 local failed=0 incomplete=0 want got live
 [[ -s $RUN/version && -s $RUN/manifest.sha256 ]] || die 'No pre-install manifest in this run'
 say 'POST-INSTALL CHECKS: connect phone by USB; allow desktop to boot. No automatic trust of new SSH keys.'
 remote_setup post
 if ! identity_live; then say 'VERDICT: VERIFICATION INCOMPLETE — live Argon identity not confirmed'; return 2; fi
 IFS= read -r want < "$RUN/version"
 got=$(remote 'cat /etc/os-release; uname -m; cat /proc/self/mountinfo; lsblk; df -h / /boot') || { say 'VERDICT: VERIFICATION INCOMPLETE — post-install connection failed'; return 2; }
 say "$got"
 if ! grep -Eq '^ID="?bananarchy"?$' <<<"$got" || { ! grep -Fxq "VERSION_ID=$want" <<<"$got" && ! grep -Fxq "VERSION_ID=\"$want\"" <<<"$got"; }; then say 'FAIL: release identity mismatch'; failed=1; fi
 if ! grep -Eq '^armv[67]l$' <<<"$got"; then say 'FAIL: live architecture mismatch'; failed=1; fi
 # Check that / and /boot are loop partitions from internal userdata, not an inserted SD card.
 if ! remote 'set -e; for path in / /boot; do src=$(awk -v p="$path" '\''$5==p {for(i=1;i<=NF;i++)if($i=="-"){print $(i+2); exit}}'\'' /proc/self/mountinfo); echo "$path source=$src"; case "$src" in /dev/loop[0-9]*p[12]) loop=${src##*/}; loop=${loop%p[12]}; back=$(cat /sys/class/block/$loop/loop/backing_file); echo "Backing: $back"; case "$back" in /dev/mmcblk0p39|/dev/disk/by-partlabel/userdata) ;; *) exit 1;; esac;; *) exit 1;; esac; done'; then say 'Internal userdata backing not verified'; incomplete=1; fi
 say 'Comparing immutable file hashes against the pre-install manifest (verbose per file).'
 # Non-root read access may be denied; do not claim verified in that case.
 if remote 'sha256sum -c -' < "$RUN/manifest.sha256" > "$RUN/post-hashes.txt" 2>&1; then
   cat "$RUN/post-hashes.txt"; say 'Manifest comparison passed'
 else
   cat "$RUN/post-hashes.txt"; say 'File hash mismatches, unreadable files or transport failure'; incomplete=1
   if grep -Eq ': FAILED$' "$RUN/post-hashes.txt"; then failed=1; fi
 fi
 say 'Checking for unexpected startup/security files (readable paths only).'
 # Archive only system configuration and local executables. No extraction on host.
 if remote 'tar -C / -cf - etc usr/local' > "$RUN/post-config.tar"; then
   if ! python3 "$BASE/rom_inspect.py" scan-live "$RUN/post-config.tar"; then incomplete=1; fi
 else
   say 'Live security archive incomplete (permissions or transport); attempting scan of available entries.'
   python3 "$BASE/rom_inspect.py" scan-live "$RUN/post-config.tar" || true
   incomplete=1
 fi
 rm -f -- "$RUN/post-config.tar"
 if remote 'find /etc/init.d /etc/modprobe.d /etc/local.d /usr/local /etc/ssh -type f -print' > "$RUN/post-startup-paths.txt"; then
   if ! python3 "$BASE/post_review.py" "$RUN/manifest.sha256" "$RUN/post-startup-paths.txt"; then incomplete=1; fi
 else incomplete=1; fi
 say 'Post-install filesystem check: live mounts and logs only; offline fsck/readback not supported by this workflow.'
 # Obtain kernel diagnostics without a pipeline masking permission failure.
 if [[ $TRANSPORT == ssh ]]; then
   if ! "${REMOTE_TTY[@]}" 'sudo sh -c '\''x=$(dmesg) || exit 2; printf "%s\n" "$x" | grep -Ei "fatal|crash|oops|paging request|EXT4-fs error|I/O error"; [ "$?" -eq 1 ]'\''' ; then say 'Kernel errors found or privileged log check unavailable'; incomplete=1; fi
 else
   if ! remote 'x=$(dmesg) || exit 2; printf "%s\n" "$x" | grep -Ei "fatal|crash|oops|paging request|EXT4-fs error|I/O error"; [ "$?" -eq 1 ]'; then incomplete=1; fi
 fi
 modem || incomplete=1
 say 'Security review is limited to pre-install heuristics and post-install manifest/startup-path checks. Device-reported evidence is not independent attestation.'
 ((failed==0)) || { say 'VERDICT: FAILED (identity or content mismatch)'; return 1; }
 # Raw partition readback, offline fsck, full live malware scan and network registration cannot be guaranteed.
 say "Post-check flags: additional incomplete/review=$incomplete"
 say 'VERDICT: VERIFICATION INCOMPLETE — booted image checked; full raw readback/offline fsck and cellular functionality not established.'
 return 2
}
install(){
 local rom=$1 sha=$2 original_serial
 identify; original_serial=$SERIAL
 prepare "$rom" "$sha" "$CAP"
 [[ -n $sha ]] || { say 'No trusted checksum: authenticity not established.'; confirm UNVERIFIED-PUBLISHER; }
 confirm REVIEWED-FINDINGS
 say 'Remove microSD and SIM; ensure battery is charged, cable reliable, personal data backed up. Erasing userdata and system removes the existing OS/data. No other partition is written.'
 confirm "INSTALL-$SERIAL"
 # Reidentify after potentially long image preparation and user confirmation.
 identify; [[ $SERIAL == "$original_serial" ]] || die 'Connected device changed'
 verify_image
 say 'Beginning destructive operation. Do not disconnect.'
 cmd "${FB[@]}" erase userdata || die 'userdata erase failed; no flash/reboot attempted'
 cmd "${FB[@]}" flash userdata "$IMAGE" || die 'Flash failed; remain in Fastboot; do not boot partial image'
 cmd "${FB[@]}" erase system || die 'system erase failed; no reboot attempted'
 cmd "${FB[@]}" reboot || die 'Reboot command failed'
 say 'Flash/erase acknowledged by Fastboot; not an installation verification.'
 printf '%s\n' "$SERIAL" > "$RUN/flashed-serial"
 say 'After the phone has booted, press Enter for mandatory post-install checks. If it cannot boot, press Enter to attempt anyway.'
 ask 'Continue: '
 post
}
clean(){
 identify; local saved=$SERIAL
 say 'This erases userdata and system only. The device may have no bootable OS afterward. Not secure sanitization. No automatic reboot.'
 confirm "ERASE-$SERIAL"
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
 2 Check ROM integrity, compatibility and suspicious content
 3 Check capacity and prepare compact ROM (no flash)
 4 Clean target device (userdata + system only)
 5 Clean install (mandatory pre/post checks)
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
 2|3|5) ask 'ROM ZIP/IMG path (no shell quotes): '; rom=$REPLY; rom=${rom/#\~/$HOME}; ask 'Trusted SHA-256 (blank if unavailable): '; sha=$REPLY; case "$n" in 2) "$SELF" check "$rom" "$sha" || true;; 3) "$SELF" prepare "$rom" "$sha" || true;; 5) "$SELF" install "$rom" "$sha" || true;; esac;;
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
 if [[ $action == install || $action == clean || $action == reboot || $action == adb-fastboot ]]; then
   need flock; exec 9>"$STATE/device.lock"; flock -n 9 || die 'Another device operation is running'
 fi
 if [[ $action == post ]]; then
   [[ $# == 1 ]] || die 'Supply run directory'; RUN=$(realpath -- "$1"); [[ $RUN == "$STATE"/run-* && -d $RUN ]] || die 'Use an existing toolkit run directory'
 else new_run; fi
 local logfile; logfile=$(mktemp "$RUN/log-XXXXXX.txt"); printf '%s\n' "$logfile" > "$STATE/latest-log"
 exec 3>&1 4>&2
 exec > >(tee -a "$logfile") 2>&1
 log_pid=$!
 # Flush the log before exiting, including errors and final verdicts.
 trap 'rc=$?; trap - EXIT; exec 1>&3 2>&4 3>&- 4>&-; wait "$log_pid" || :; exit "$rc"' EXIT
 say "Verbose log: $logfile"
 case "$action" in
 detect) if command -v fastboot >/dev/null; then timeout 15 fastboot devices -l || true; fi; if command -v adb >/dev/null; then timeout 15 adb devices -l || true; fi; if command -v fastboot >/dev/null && timeout 15 fastboot devices | grep -q fastboot; then identify; else say "No Fastboot device; ADB detection is shown above."; fi;;
 check) [[ $# -ge 1 && $# -le 2 ]] || die 'Supply ROM [SHA256]'; prepare "$1" "${2:-}" 0;;
 prepare) [[ $# -ge 1 && $# -le 2 ]] || die 'Supply ROM [SHA256]'; identify; prepare "$1" "${2:-}" "$CAP";;
 install) [[ $# -ge 1 && $# -le 2 ]] || die 'Supply ROM [SHA256]'; install "$1" "${2:-}";;
 clean) clean;;
 post) post;;
 modem|health) remote_setup; identity_live || die 'Live target not verified'; "$action";;
 reboot) identify; confirm "REBOOT-$SERIAL"; cmd "${FB[@]}" reboot;;
 adb-fastboot) remote_setup; [[ $TRANSPORT == adb ]] || die 'Select adb'; identity_live || die 'Live target not verified'; confirm "BOOTLOADER-$ASERIAL"; cmd adb -s "$ASERIAL" reboot bootloader; say 'Enter visible LK2nd Fastboot menu if necessary; then select install.';;
 *) usage; die 'Unknown action';;
 esac
}
main "$@"
