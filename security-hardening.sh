#!/bin/sh
# Executed only on the identified phone by the host toolkit. No host sudo.
# Root-only backups; never print authorized keys, shadow contents or passwords.
set -eu
umask 077
R=
BACK=/root/bananarchy-usb-ssh-backup
DROP=/etc/ssh/sshd_config.d/00-bananarchy-usb-only.conf
GUARD=/etc/init.d/bananarchy-usb-ssh-guard
RULES=/etc/bananarchy-usb-ssh.nft
CONF=/etc/conf.d/sshd
MARK=/etc/bananarchy-no-debug-sshd
DEBUG=/etc/init.d/bananarchy-sshd-debug
KEYS='/etc/skel/.ssh/authorized_keys /root/.ssh/authorized_keys /home/user/.ssh/authorized_keys'
KNOWN='SHA256:eVy/VhaTIcVRXWqCYFOSsXfBOBC+RW+WNafJfw/OZng'
FILES="$DROP $GUARD $RULES $CONF $MARK $DEBUG $KEYS"
fail(){ printf 'SECURITY ERROR: %s\n' "$*" >&2; return 1; }
msg(){ printf 'SECURITY: %s\n' "$*"; }
require_usb(){
 # Require the documented USB IPv4 link, not merely the SSH destination string.
 [ "$1" != '' ] || return 1
 # The four fields originate in sshd, not a user-provided host argument.
 set -f; set -- $1; set +f
 [ "$#" = 4 ] && [ "$1" = 172.16.42.2 ] && [ "$3" = 172.16.42.1 ] && [ "$4" = 22 ] || return 1
 ip -o -4 addr show dev usb0 | grep -Eq ' inet 172[.]16[.]42[.]1/' || return 1
 ip -4 route get 172.16.42.2 | grep -Eq '(^|[[:space:]])dev usb0([[:space:]]|$)' || return 1
}
require_serial(){
 expected=$1; matched=0
 [ -n "$expected" ] || return 1
 case "$expected" in *[!A-Za-z0-9._:-]*) return 1;; esac
 for f in "$R/proc/device-tree/serial-number" "$R/sys/firmware/devicetree/base/serial-number"; do
  if [ -r "$f" ]; then
   v=$(tr -d '\000\r\n' < "$f") || return 1
   if [ -n "$v" ]; then [ "$v" = "$expected" ] || return 1; matched=1; fi
   break
  fi
 done
 if [ -r "$R/proc/cmdline" ]; then
  set -f
  for v in $(awk '{for(i=1;i<=NF;i++) if($i ~ /^androidboot[.]serialno=/) {sub(/^androidboot[.]serialno=/,"",$i); print $i}}' "$R/proc/cmdline"); do
   [ "$v" = "$expected" ] || return 1; matched=1
  done
  set +f
 fi
 if command -v getprop >/dev/null 2>&1; then
  v=$(getprop ro.boot.serialno) || return 1
  if [ -n "$v" ]; then [ "$v" = "$expected" ] || return 1; matched=1; fi
 fi
 [ "$matched" = 1 ]
}
regular_or_absent(){
 parent=${1%/*}
 while [ -n "$parent" ]; do [ ! -L "$R$parent" ] || return 1; parent=${parent%/*}; done
 [ ! -L "$R$1" ] && { [ ! -e "$R$1" ] || [ -f "$R$1" ]; }
}
write_file(){
 # Atomically create a root-owned managed file. Caller provides content on stdin.
 dest=$1; mode=$2
 tmp=$(mktemp "$R${dest%/*}/.usb-ssh-XXXXXX") || return 1
 if ! cat > "$tmp" || ! chmod "$mode" "$tmp" || ! mv -f "$tmp" "$R$dest"; then rm -f "$tmp"; return 1; fi
}
key_filter(){
 # Print only the retained lines into a private file. Inspect the actual key blob,
 # including keys with authorized_keys options or a changed comment.
 src=$1; dst=$2; keytmp=$3
 : > "$dst" || return 1
 while IFS= read -r line || [ -n "$line" ]; do
   blob=$(printf '%s\n' "$line" | awk '{for(i=1;i<NF;i++) if($i=="ssh-ed25519" && $(i+1) ~ /^[A-Za-z0-9+\/=]+$/){print $(i+1); exit}}')
   if [ -n "$blob" ]; then
     printf 'ssh-ed25519 %s\n' "$blob" > "$keytmp" || return 1
     key_info=$(ssh-keygen -lf "$keytmp" 2>/dev/null) || return 1
     fp=$(printf '%s\n' "$key_info" | awk 'NR==1{print $2}')
     [ -n "$fp" ] || return 1
     if [ "$fp" = "$KNOWN" ]; then continue; fi
   fi
   printf '%s\n' "$line" >> "$dst" || return 1
 done < "$src"
}
copy_preserved(){ (
 src=$1; dst=$2
 cp -p "$src" "$dst" || return 1
 mode=$(stat -c %a "$src") && owner=$(stat -c %u:%g "$src") || return 1
 # Some cp implementations do not restore mode when destination already exists.
 if [ "$(stat -c %u:%g "$dst")" != "$owner" ]; then chown "$owner" "$dst" || return 1; fi
 chmod "$mode" "$dst" || return 1
 [ "$(stat -c %a:%u:%g "$dst")" = "$(stat -c %a:%u:%g "$src")" ] || return 1
); }
filter_keys(){
 for p in $KEYS; do
   [ -f "$R$p" ] || continue
   keyout=$(mktemp "$BACK/filtered-XXXXXX") || return 1
   keytmp=$(mktemp "$BACK/key-XXXXXX") || return 1
   key_filter "$R$p" "$keyout" "$keytmp" || return 1
   if ! cmp -s "$R$p" "$keyout"; then
     desttmp=$(mktemp "$R${p%/*}/.usb-ssh-XXXXXX") || return 1
     copy_preserved "$R$p" "$desttmp" && cat "$keyout" > "$desttmp" && mv -f "$desttmp" "$R$p" || return 1
     msg "Removed identified third-party key from $p"
   fi
   rm -f "$keyout" "$keytmp"
 done
}
keys_clean(){
 for p in $KEYS; do
   regular_or_absent "$p" || return 1
   [ -f "$R$p" ] || continue
   keyout=$(mktemp "$BACK/verify-filter-XXXXXX") || return 1
   keytmp=$(mktemp "$BACK/verify-key-XXXXXX") || return 1
   if ! key_filter "$R$p" "$keyout" "$keytmp" || ! cmp -s "$R$p" "$keyout"; then rm -f "$keyout" "$keytmp"; return 1; fi
   rm -f "$keyout" "$keytmp"
 done
}
render_drop(){ cat <<'CONFEOF'
# Managed by Bananarchy toolkit v1.3. USB IPv4 only.
AddressFamily inet
Port 22
ListenAddress 172.16.42.1
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
DisableForwarding yes
AllowAgentForwarding no
AllowTcpForwarding no
GatewayPorts no
X11Forwarding no
PermitTunnel no
CONFEOF
}
render_rules(){ cat <<'NFTEOF'
table inet bananarchy_usb_ssh {
 chain input {
  type filter hook input priority -150; policy accept;
  tcp dport 2222 drop
  meta nfproto ipv6 tcp dport 22 drop
  tcp dport 22 iifname != "usb0" drop
  ip daddr != 172.16.42.1 tcp dport 22 drop
 }
}
NFTEOF
}
render_guard(){ cat <<'RCEOF'
#!/sbin/openrc-run
# Install the USB-only firewall before the normal SSH daemon starts.
description="Bananarchy USB-only SSH firewall"
depend() {
 need localmount
 after nftables firewall msm-modem-uim-selection
 before sshd bananarchy-sshd-debug
}
start() {
 ebegin "Applying USB-only SSH firewall"
 local batch i result=0
 batch=$(mktemp /run/bananarchy-ssh-nft.XXXXXX) || { eend 1; return 1; }
 if nft list table inet bananarchy_usb_ssh >/dev/null 2>&1; then
  printf 'delete table inet bananarchy_usb_ssh\n' > "$batch" || result=1
 fi
 if [ "$result" = 0 ]; then cat /etc/bananarchy-usb-ssh.nft >> "$batch" && nft -c -f "$batch" && nft -f "$batch" || result=1; fi
 rm -f "$batch"
 if [ "$result" != 0 ]; then eend 1; return 1; fi
 # SSH binds to a fixed address. Fail closed if the gadget is not ready.
 i=0
 while ! ip -o -4 addr show dev usb0 2>/dev/null | grep -Eq ' inet 172[.]16[.]42[.]1/'; do
  i=$((i+1)); [ "$i" -lt 60 ] || { eend 1 "USB address unavailable"; return 1; }
  sleep 1
 done
 eend 0
}
stop() {
 # Never remove restrictions simply because the service is stopped.
 ebegin "Retaining USB-only SSH firewall"
 eend 0
}
RCEOF
}
# Select the actual listening daemon, not the PATH's PAM-free alternative.
# ss lists the same master PID for IPv4/IPv6; reject ambiguous or foreign listeners.
main_listener(){
 listing=$(ss -H -ltnp) || return 1
 rawpids=$(printf '%s\n' "$listing" | awk '$4 ~ /:22$/ {if ($0 !~ /pid=[0-9]+/) {bad=1;next} n=split($0,a,"pid=");for(i=2;i<=n;i++){sub(/[^0-9].*/,"",a[i]);print a[i]}} END{if(bad)exit 1}') || return 1
 pids=$(printf '%s\n' "$rawpids" | sort -u) || return 1
 case "$pids" in ''|*[!0-9]*) return 1;; esac
 pid=$pids
 binary=$(readlink "$R/proc/$pid/exe") || return 1
 case "$binary" in /usr/sbin/sshd|/usr/sbin/sshd.pam) ;; *) return 1;; esac
 printf '%s %s\n' "$pid" "$binary"
}
select_binary(){
 info=$(main_listener) || return 1
 SSHD_BIN=${info#* }
 [ -x "$R$SSHD_BIN" ] || return 1
 # If PAM is explicitly configured, never silently validate with a binary
 # that ignores it. An unsupported active daemon requires manual review.
 if grep -Eiq '^[[:space:]]*UsePAM[[:space:]]+yes([[:space:]]|$)' "$R/etc/ssh/sshd_config" "$R"/etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
   [ "$SSHD_BIN" = /usr/sbin/sshd.pam ] || { fail 'active SSH daemon is not the PAM-enabled binary'; return 1; }
 fi
}
validate_main(){
 if [ -z "${SSHD_BIN:-}" ]; then select_binary || return 1; fi
 "$R$SSHD_BIN" -t -f "$R/etc/ssh/sshd_config"
}
port_listening(){ (
 listing=$(ss -H -ltnp) || return 1
 printf '%s\n' "$listing" | awk -v port=":$1" '$4 ~ (port "$"){found=1} END{exit !found}'
); }
# A stopped OpenRC service can still own a listening master. Identify it by
# socket ownership, executable and the explicit debug config argument, never
# by name alone or an untrusted/stale pidfile. Empty output means no listener.
debug_listener(){ (
 listing=$(ss -H -ltnp) || return 1
 rows=$(printf '%s\n' "$listing" | awk '$4 ~ /:2222$/ {print}') || return 1
 [ -n "$rows" ] || return 0
 rawpid=$(printf '%s\n' "$rows" | awk '
  $4 != "172.16.42.1:2222" {bad=1}
  {n=split($0,a,"pid="); if(n!=2){bad=1;next} sub(/[^0-9].*/,"",a[2]); if(a[2] !~ /^[0-9]+$/){bad=1;next} print a[2]}
  END{if(bad)exit 1}') || return 1
 pid=$(printf '%s\n' "$rawpid" | sort -u) || return 1
 case "$pid" in ''|*[!0-9]*|0|1) return 1;; esac
 # Reject ownership of any other listening port by this PID.
 printf '%s\n' "$listing" | awk -v p="$pid" '$4 !~ /:2222$/ && $0 ~ ("pid=" p "([^0-9]|$)"){bad=1} END{exit bad?1:0}' || return 1
 binary=$(readlink "$R/proc/$pid/exe") || return 1
 case "$binary" in /usr/sbin/sshd|/usr/sbin/sshd.pam) ;; *) return 1;; esac
 args=$(tr '\000' ' ' < "$R/proc/$pid/cmdline") || return 1
 printf '%s\n' "$args" | awk '{for(i=1;i<NF;i++)if($i=="-f" && $(i+1)=="/etc/ssh/sshd_config_debug") found=1} END{exit !found}' || return 1
 printf '%s\n' "$pid"
); }
stop_debug_listener(){ (
 pid=$(debug_listener) || { fail 'diagnostic listener ownership/configuration is unproven'; return 1; }
 if [ -n "$pid" ]; then
   # Recheck immediately before signalling. Never signal the normal master.
   confirmed=$(debug_listener) || return 1
   [ "$confirmed" = "$pid" ] || { fail 'diagnostic listener changed during shutdown'; return 1; }
   kill -TERM "$pid" || { fail 'could not terminate diagnostic listener'; return 1; }
   i=0
   while :; do
     remaining=$(debug_listener) || return 1
     [ -n "$remaining" ] || break
     [ "$remaining" = "$pid" ] || { fail 'unexpected replacement diagnostic listener'; return 1; }
     i=$((i+1)); [ "$i" -lt 10 ] || { fail 'diagnostic listener did not close'; return 1; }; sleep 1
   done
   msg 'Diagnostic SSH listener closed.'
 fi
 # Only reset stale OpenRC bookkeeping after the actual socket is closed.
 if rc-service bananarchy-sshd-debug status >/dev/null 2>&1; then
   rc-service bananarchy-sshd-debug zap 8>&- || { fail 'could not reset diagnostic service state'; return 1; }
 fi
 remaining=$(debug_listener) || return 1
 [ -z "$remaining" ] || return 1
); }
# A shipped debug init script can lack its executable bit even while the
# daemon is alive. Repair it only within the backed-up transaction.
debug_source_safe(){
 [ -f "$R$DEBUG" ] && regular_or_absent "$DEBUG" || return 1
 [ "$(stat -c %u:%g "$R$DEBUG")" = 0:0 ] || return 1
 mode=$(stat -c %a "$R$DEBUG") || return 1
 case "$mode" in [0-7][0145][0145]) ;; *) return 1;; esac
 [ "$(head -n 1 "$R$DEBUG")" = '#!/sbin/openrc-run' ] || return 1
}
ensure_debug_executable(){
 debug_source_safe || return 1
 [ -x "$R$DEBUG" ] || chmod u+x "$R$DEBUG"
}
check_config(){
 validate_main || return 1
 for who in root user; do
  effective=$("$R$SSHD_BIN" -T -f "$R/etc/ssh/sshd_config" -C "user=$who,host=localhost,addr=172.16.42.2,laddr=172.16.42.1,lport=22") || return 1
  # OpenSSH versions differ in the capitalization of -T keywords. Normalize
  # only the keyword; never case-fold values (e.g. authorized key paths).
  effective=$(printf '%s\n' "$effective" | LC_ALL=C awk 'NF { $1=tolower($1); print }') || return 1
  for expected in 'addressfamily inet' 'port 22' 'listenaddress 172.16.42.1:22' 'permitrootlogin no' 'disableforwarding yes' 'passwordauthentication yes' 'pubkeyauthentication yes' 'authorizedkeysfile .ssh/authorized_keys' 'authorizedkeyscommand none'; do
   printf '%s\n' "$effective" | grep -Fxq "$expected" || { fail "effective SSH setting not verified for $who: $expected"; return 1; }
  done
  [ "$(printf '%s\n' "$effective" | grep -c '^listenaddress ')" = 1 ] || return 1
  [ "$(printf '%s\n' "$effective" | grep -c '^port ')" = 1 ] || return 1
 done
}
check_listeners(){
 # Check all sshd listeners, and any listener on the reserved SSH ports.
 listeners=$(ss -H -ltnp) || return 1
 printf '%s\n' "$listeners" | awk '
  $4 ~ /:22$/ || $4 ~ /:2222$/ || /"sshd(\.pam)?(:[^"]*)?"/ {
   if ($4 != "172.16.42.1:22" || $0 !~ /"sshd(\.pam)?(:[^"]*)?"/) bad=1; else good=1
  }
  END {exit !(good && !bad)}'
}
managed_hashes(){
 # Excludes user passwords and keys; verify these by policy instead of freezing them.
 (cd "$R/" && sha256sum "${DROP#/}" "${GUARD#/}" "${RULES#/}" "${CONF#/}" "${MARK#/}")
}
verify_policy(){
 select_binary && check_config && check_listeners && keys_clean || return 1
 [ -f "$R$MARK" ] && [ -L "$R/etc/runlevels/default/bananarchy-usb-ssh-guard" ] || return 1
 [ "$(readlink -f "$R/etc/runlevels/default/bananarchy-usb-ssh-guard")" = "$R$GUARD" ] || return 1
 for link in "$R"/etc/runlevels/*/bananarchy-sshd-debug; do [ ! -e "$link" ] && [ ! -L "$link" ] || return 1; done
 grep -Fxq 'rc_need="${rc_need:-} bananarchy-usb-ssh-guard"' "$R$CONF" || return 1
 managed_hashes > "$BACK/current-hashes" && cmp -s "$BACK/managed-hashes" "$BACK/current-hashes" || return 1
 nft -s list table inet bananarchy_usb_ssh > "$BACK/current-rules" && cmp -s "$BACK/live-rules" "$BACK/current-rules" || return 1
 rc-service bananarchy-usb-ssh-guard status >/dev/null 2>&1 || return 1
 msg 'USB address, SSH listener, effective settings, managed hashes, key policy and IPv4/IPv6 firewall verified.'
}
backup_files(){
 mkdir "$BACK/files" || return 1
 for p in $FILES; do
  regular_or_absent "$p" || return 1
  if [ -f "$R$p" ]; then
   mkdir -p "$BACK/files${p%/*}" && copy_preserved "$R$p" "$BACK/files$p" || return 1
  fi
 done
}
restore_files(){
 for p in $FILES; do
  if [ -f "$BACK/files$p" ]; then
   restoretmp=$(mktemp "$R${p%/*}/.usb-restore-XXXXXX") || return 1
   copy_preserved "$BACK/files$p" "$restoretmp" && mv -f "$restoretmp" "$R$p" || return 1
  else rm -f "$R$p" || return 1; fi
 done
}
set_state(){ printf '%s\n' "$1" > "$BACK/state.new" && mv -f "$BACK/state.new" "$BACK/state"; }
reload_main(){
 select_binary && validate_main || return 1
 info=$(main_listener) || return 1
 [ "${info#* }" = "$SSHD_BIN" ] || return 1
 # Reload the verified listening master directly: OpenRC's generic validation
 # can invoke the PAM-free binary even when the PAM daemon is running.
 kill -HUP "${info%% *}"
}
rollback(){
 [ "$(cat "$BACK/state" 2>/dev/null || true)" = pending ] || return 0
 msg 'Rolling back uncommitted hardening (original SSH exposure may return; keep networks offline).'
 # Remove the managed runlevel entry while its script still exists.
 if [ -L "$R/etc/runlevels/default/bananarchy-usb-ssh-guard" ]; then rc-update del bananarchy-usb-ssh-guard default || return 1; fi
 if rc-service bananarchy-usb-ssh-guard status >/dev/null 2>&1; then rc-service bananarchy-usb-ssh-guard zap || return 1; fi
 restore_files || return 1
 # OpenRC may reject runlevel operations on a non-executable init script.
 # Temporarily repair its owner-execute bit before re-enabling or starting it.
 if [ -f "$BACK/debug-enabled" ] || [ -f "$BACK/debug-running" ]; then
   ensure_debug_executable || return 1
   if [ -f "$BACK/debug-enabled" ] && [ ! -L "$R/etc/runlevels/default/bananarchy-sshd-debug" ]; then
     if ! rc-update add bananarchy-sshd-debug default; then chmod "$(stat -c %a "$BACK/files$DEBUG")" "$R$DEBUG"; return 1; fi
   fi
   if [ -f "$BACK/debug-running" ] && ! port_listening 2222; then
     if ! rc-service bananarchy-sshd-debug start 8>&-; then chmod "$(stat -c %a "$BACK/files$DEBUG")" "$R$DEBUG"; return 1; fi
   fi
   chmod "$(stat -c %a "$BACK/files$DEBUG")" "$R$DEBUG" || return 1
 fi
 if main_listener >/dev/null 2>&1; then reload_main || return 1
 elif rc-service sshd status >/dev/null 2>&1; then rc-service sshd restart 8>&- || return 1
 else rc-service sshd start 8>&- || return 1; fi
 if nft list table inet bananarchy_usb_ssh >/dev/null 2>&1; then nft delete table inet bananarchy_usb_ssh || return 1; fi
 i=0; until main_listener >/dev/null 2>&1; do i=$((i+1)); [ "$i" -lt 15 ] || { fail 'rollback did not restore the normal SSH listener'; return 1; }; sleep 1; done
 if [ -f "$BACK/debug-running" ] && ! port_listening 2222; then fail 'rollback did not restore diagnostic listener'; return 1; fi
 select_binary && validate_main || return 1
 set_state rolledback || return 1
 msg 'Rollback completed. Original configuration and local listeners restored; password changes, if any, are not reversed. Host must verify fresh USB SSH connectivity.'
}
preflight(){
 for c in ip nft ssh-keygen rc-service rc-update ss flock nohup setsid cmp mktemp sha256sum awk grep passwd readlink stat sort head; do command -v "$c" >/dev/null 2>&1 || { fail "missing device dependency: $c"; return 1; }; done
 [ -f "$R/etc/ssh/sshd_config" ] && [ -d "$R/etc/ssh/sshd_config.d" ] && [ -d "$R/etc/conf.d" ] || return 1
 # Refuse unknown Match/Include arrangements rather than assume a global setting wins.
 if grep -Eiq '^[[:space:]]*Match[[:space:]]' "$R/etc/ssh/sshd_config"; then fail 'unsupported SSH Match block'; return 1; fi
 for f in "$R"/etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  if grep -Eiq '^[[:space:]]*(Match|Include)[[:space:]]' "$f"; then fail 'unsupported SSH drop-in Match/Include'; return 1; fi
 done
 includes=$(awk 'tolower($1)=="include"{print $2; if(NF!=2)print "unexpected"}' "$R/etc/ssh/sshd_config")
 [ "$includes" = /etc/ssh/sshd_config.d/\*.conf ] || { fail 'unsupported main SSH Include layout'; return 1; }
 for p in "$DROP" "$RULES" "$GUARD"; do [ ! -e "$R$p" ] && [ ! -L "$R$p" ] || { fail "managed path already exists: $p"; return 1; }; done
 if nft list table inet bananarchy_usb_ssh >/dev/null 2>&1; then fail 'managed firewall table already exists'; return 1; fi
 for link in "$R"/etc/runlevels/*/bananarchy-sshd-debug; do
  [ -e "$link" ] || [ -L "$link" ] || continue
  [ "$link" = "$R/etc/runlevels/default/bananarchy-sshd-debug" ] || { fail 'unexpected diagnostic SSH runlevel'; return 1; }
 done
 rc-service sshd status >/dev/null 2>&1 || { fail 'normal SSH service is not running'; return 1; }
 select_binary && validate_main || { fail 'could not validate the active SSH daemon before modifying anything'; return 1; }
 debug_listener >/dev/null || { fail 'unrecognized diagnostic SSH listener; no changes made'; return 1; }
 if port_listening 2222 || [ -L "$R/etc/runlevels/default/bananarchy-sshd-debug" ]; then
   debug_source_safe || { fail 'unsafe or missing diagnostic service script'; return 1; }
 fi
 # Ensure all original paths are safe before staging. No package installation here.
 for p in $FILES; do regular_or_absent "$p" || { fail "unsafe existing path: $p"; return 1; }; done
}
archive_rolledback(){
 [ ! -L "$BACK" ] || return 1
 [ -e "$BACK" ] || return 0
 [ -d "$BACK" ] && [ "$(stat -c %u:%a "$BACK")" = 0:700 ] || return 1
 case "$(cat "$BACK/state" 2>/dev/null || true)" in rolledback|aborted-before-changes) ;; *) fail 'existing backup is not a completed rollback; do not overwrite'; return 1;; esac
 # Legacy watchdogs use the fixed backup path. Never replace it while one
 # is still sleeping: otherwise it could roll back the new transaction.
 for f in "$R"/proc/[0-9]*/cmdline; do
   [ -r "$f" ] || continue
   args=$(tr '\000' '\n' < "$f" 2>/dev/null) || continue
   if printf '%s\n' "$args" | grep -Fxq "$BACK/runner" && printf '%s\n' "$args" | grep -Fxq rollback-watch; then
     fail 'previous rollback watchdog is still active; retry after it exits'; return 1
   fi
 done
 archived=$(mktemp -d "${BACK}.rolledback.XXXXXX") || return 1
 mv "$BACK" "$archived/backup" || return 1
 msg "Preserved completed rollback backup at $archived/backup"
}
apply_policy(){
 payload=$1
 preflight || return 1
 archive_rolledback || return 1
 mkdir -m 700 "$BACK" || return 1
 set_state aborted-before-changes || return 1
 backup_files || return 1
 printf '%s\n' "$payload" > "$BACK/runner" && chmod 700 "$BACK/runner" || return 1
 render_rules > "$BACK/candidate.nft" && nft -c -f "$BACK/candidate.nft" || return 1
 if [ -L "$R/etc/runlevels/default/bananarchy-sshd-debug" ]; then : > "$BACK/debug-enabled"; fi
 if port_listening 2222 || rc-service bananarchy-sshd-debug status >/dev/null 2>&1; then : > "$BACK/debug-running"; fi
 # Prepare a rollback watchdog before touching system files. It is detached from SSH.
 set_state pending || return 1
 nohup setsid sh "$BACK/runner" rollback-watch </dev/null > "$BACK/watchdog.log" 2>&1 8>&- &
 i=0
 until [ -f "$BACK/watchdog-ready" ]; do i=$((i+1)); [ "$i" -lt 6 ] || { set_state aborted-before-changes; return 1; }; sleep 1; done
 msg 'Rollback watchdog armed (300 seconds). Do not reboot during the transaction.'
 if ! apply_changes; then rollback || msg 'Automatic rollback could not finish; use local console recovery.'; return 1; fi
 msg 'Staged USB-only SSH policy; a new USB SSH session must commit it.'
}
apply_changes(){
 render_drop | write_file "$DROP" 644 || return 1
 render_guard | write_file "$GUARD" 755 || return 1
 render_rules | write_file "$RULES" 600 || return 1
 { if [ -f "$R$CONF" ]; then cat "$R$CONF"; fi; printf '\n%s\n' 'rc_need="${rc_need:-} bananarchy-usb-ssh-guard"'; } | write_file "$CONF" 600 || return 1
 printf '%s\n' 'Managed by Bananarchy toolkit v1.3' | write_file "$MARK" 644 || return 1
 filter_keys && check_config || return 1
 rc-update add bananarchy-usb-ssh-guard default && rc-service bananarchy-usb-ssh-guard start 8>&- || return 1
 if [ -f "$BACK/debug-enabled" ] || [ -f "$BACK/debug-running" ]; then ensure_debug_executable || return 1; fi
 if [ -f "$BACK/debug-enabled" ]; then rc-update del bananarchy-sshd-debug default || return 1; fi
 if [ -f "$BACK/debug-running" ] || [ -f "$BACK/debug-enabled" ]; then stop_debug_listener || return 1; fi
 reload_main || { fail 'normal SSH reload failed'; return 1; }
 # sshd HUP may rebind asynchronously.
 i=0; until check_listeners; do i=$((i+1)); [ "$i" -lt 10 ] || { fail 'post-reload SSH listeners did not match policy'; return 1; }; sleep 1; done
 managed_hashes > "$BACK/managed-hashes" && nft -s list table inet bananarchy_usb_ssh > "$BACK/live-rules" || return 1
 verify_policy
}
commit_policy(){
 [ "$(cat "$BACK/state" 2>/dev/null || true)" = pending ] || { fail 'no pending hardening transaction'; return 1; }
 verify_policy || { fail 'staged policy not verified'; return 1; }
 msg 'Choose a NEW unique password for user; input is not logged by the toolkit.'
 before=$(awk -F: '$1=="user"{print $2;exit}' "$R/etc/shadow") || return 1
 [ -n "$before" ] || return 1
 passwd user || return 1
 after=$(awk -F: '$1=="user"{print $2;exit}' "$R/etc/shadow") || return 1
 [ -n "$after" ] && [ "$before" != "$after" ] || { fail 'password record did not change'; return 1; }
 # No hash/password is written to a log or to the backup.
 set_state committed || return 1
 msg 'Password record changed (cannot prove password uniqueness). Transaction committed.'
}
# Hidden SSIDs may not appear in a scan. Activate an explicit NM profile instead.
# Only personal WPA profiles are created/reused; do not guess open/enterprise security.
connect_hidden_wifi(){ (
 ssid=$1; iface=$2
 uuid=''; created=no; changed=no; radio=no; success=no
 cleanup_hidden(){
   [ "$success" = yes ] && return 0
   if [ "$radio" = yes ]; then nmcli radio wifi off || msg 'WARNING: could not disable Wi-Fi radio'; fi
   if [ "$created" = yes ]; then
     nmcli connection delete uuid "$uuid" || msg 'WARNING: could not remove newly created Wi-Fi profile'
   elif [ "$changed" = yes ]; then
     nmcli connection modify uuid "$uuid" 802-11-wireless.hidden "$old_hidden" connection.autoconnect "$old_auto" || msg 'WARNING: could not restore previous Wi-Fi profile settings'
   fi
 }
 trap 'cleanup_hidden' 0
 trap 'exit 1' HUP INT TERM
 profiles=$(nmcli -t -f UUID,TYPE connection show) || { fail 'Wi-Fi profile inventory unavailable'; return 1; }
 candidates=$(printf '%s\n' "$profiles" | awk -F: '$2=="wifi" || $2=="802-11-wireless" {print $1}')
 for candidate in $candidates; do
   case "$candidate" in ''|*[!0-9A-Fa-f-]*) fail 'invalid Wi-Fi profile identity'; return 1;; esac
   existing_ssid=$(nmcli -e no -g 802-11-wireless.ssid connection show uuid "$candidate") || return 1
   [ "$existing_ssid" = "$ssid" ] || continue
   [ -z "$uuid" ] || { fail 'multiple profiles match this SSID; resolve the ambiguity in NetworkManager'; return 1; }
   uuid=$candidate
 done
 if [ -n "$uuid" ]; then
   keymgmt=$(nmcli -g 802-11-wireless-security.key-mgmt connection show uuid "$uuid") || return 1
   case "$keymgmt" in wpa-psk|sae) ;; *) fail 'existing hidden profile is not WPA-Personal'; return 1;; esac
   binding=$(nmcli -g connection.interface-name connection show uuid "$uuid") || return 1
   case "$binding" in ''|--|"$iface") ;; *) fail 'existing Wi-Fi profile is bound to another interface'; return 1;; esac
   old_hidden=$(nmcli -g 802-11-wireless.hidden connection show uuid "$uuid") || return 1
   old_auto=$(nmcli -g connection.autoconnect connection show uuid "$uuid") || return 1
   case "$old_hidden:$old_auto" in yes:yes|yes:no|no:yes|no:no) ;; *) return 1;; esac
   changed=yes
   nmcli connection modify uuid "$uuid" 802-11-wireless.hidden yes || return 1
 else
   uuid=$(cat /proc/sys/kernel/random/uuid) || return 1
   case "$uuid" in ''|*[!0-9A-Fa-f-]*) return 1;; esac
   created=yes
   nmcli connection add type wifi ifname "$iface" con-name "bananarchy-$uuid" connection.uuid "$uuid" connection.autoconnect no 802-11-wireless.ssid "$ssid" 802-11-wireless.hidden yes 802-11-wireless-security.key-mgmt wpa-psk 802-11-wireless-security.psk-flags 0 || { fail 'hidden Wi-Fi profile creation failed'; return 1; }
 fi
 radio=yes
 nmcli radio wifi on || return 1
 msg 'Activating hidden WPA-Personal profile; enter the Wi-Fi password if requested.'
 nmcli --ask --wait 90 connection up uuid "$uuid" ifname "$iface" || { fail 'hidden Wi-Fi activation failed; disabling radio and cleaning up'; return 1; }
 state=$(nmcli -g GENERAL.STATE device show "$iface") || return 1
 case "$state" in 100|100\ *) ;; *) fail 'Wi-Fi connected state not verified'; return 1;; esac
 active=$(nmcli -t -f UUID,DEVICE connection show --active) || return 1
 [ "$(printf '%s\n' "$active" | awk -F: -v dev="$iface" '$2==dev{print $1}')" = "$uuid" ] || { fail 'requested hidden profile is not active'; return 1; }
 verify_policy || { fail 'SSH policy recheck failed; disabling Wi-Fi'; return 1; }
 nmcli connection modify uuid "$uuid" connection.autoconnect yes || return 1
 saved=$(nmcli -g connection.autoconnect,802-11-wireless.hidden connection show uuid "$uuid") || return 1
 [ "$saved" = "$(printf 'yes\nyes')" ] || { fail 'hidden profile persistence not verified'; return 1; }
 # Inspect secret presence without printing or passing the value in argv.
 if ! nmcli --show-secrets -e no -g 802-11-wireless-security.psk connection show uuid "$uuid" | awk 'length($0)>0 && $0!="--"{found=1} END{exit !found}'; then
   msg 'WARNING: saved Wi-Fi password not confirmed; automatic reconnection may require authentication.'
 fi
 success=yes
 msg 'Wi-Fi associated; USB-only SSH policy still verified locally. Internet access and external network isolation not independently tested.'
); }
# Optional post-install configuration, always on the bound USB device.
# nmcli handles password input on its private interactive TTY, never in argv.
connect_wifi(){ (
 ssid=$1; hidden=$2
 case "$hidden" in yes|no) ;; *) return 1;; esac
 case "$ssid" in ''|-*) fail 'invalid SSID'; return 1;; esac
 [ "${#ssid}" -le 32 ] && ! printf '%s' "$ssid" | LC_ALL=C grep -q '[[:cntrl:]]' || return 1
 [ "$(cat "$BACK/state" 2>/dev/null || true)" = committed ] && verify_policy || { fail 'USB-only SSH hardening must be committed and verified before Wi-Fi'; return 1; }
 command -v nmcli >/dev/null 2>&1 || { fail 'NetworkManager nmcli unavailable'; return 1; }
 export LC_ALL=C
 devices=$(nmcli -t -f DEVICE,TYPE device status) || return 1
 iface=$(printf '%s\n' "$devices" | awk -F: '$2=="wifi"{print $1}') || return 1
 case "$iface" in ''|*[!A-Za-z0-9_.-]*) fail 'exactly one Wi-Fi interface required'; return 1;; esac
 if [ "$hidden" = yes ]; then connect_hidden_wifi "$ssid" "$iface"; return $?; fi
 nmcli radio wifi on || return 1
 if ! nmcli --ask --wait 90 device wifi connect "$ssid" ifname "$iface" hidden "$hidden"; then
   nmcli radio wifi off || true
   fail 'Wi-Fi connection failed; Wi-Fi radio disabled if supported'; return 1
 fi
 state=$(nmcli -g GENERAL.STATE device show "$iface") || state=''
 case "$state" in 100|100\ *) ;; *) nmcli radio wifi off || true; fail 'Wi-Fi connected state not verified'; return 1;; esac
 # Persist the selected connection, not a name that might be ambiguous.
 active=$(nmcli -t -f UUID,DEVICE connection show --active) || active=''
 uuid=$(printf '%s\n' "$active" | awk -F: -v dev="$iface" '$2==dev{print $1}') || uuid=''
 case "$uuid" in ''|*[!0-9A-Fa-f-]*) nmcli radio wifi off || true; fail 'Wi-Fi profile identity unavailable'; return 1;; esac
 if ! nmcli connection modify uuid "$uuid" connection.autoconnect yes 802-11-wireless.hidden "$hidden"; then
   nmcli radio wifi off || true; fail 'Wi-Fi profile persistence failed'; return 1
 fi
 saved=$(nmcli -g connection.autoconnect,802-11-wireless.hidden connection show uuid "$uuid") || saved=''
 [ "$saved" = "$(printf 'yes\n%s' "$hidden")" ] || { nmcli radio wifi off || true; fail 'Wi-Fi profile persistence not verified'; return 1; }
 if ! verify_policy; then nmcli radio wifi off || true; fail 'SSH policy recheck failed; Wi-Fi radio disabled if supported'; return 1; fi
 msg 'Wi-Fi associated; USB-only SSH policy still verified locally. Internet access and external network isolation not independently tested.'
); }
set_timezone(){ (
 zone=$1
 # Allow ordinary IANA identifiers and UTC aliases, not arbitrary paths.
 case "$zone" in ''|/*|*..*|*[!A-Za-z0-9_+./-]*|*/|posix/*|right/*) fail 'invalid timezone'; return 1;; esac
 target=/usr/share/zoneinfo/$zone
 [ -f "$R$target" ] && [ "$(head -c 4 "$R$target")" = TZif ] || { fail 'timezone data unavailable'; return 1; }
 [ ! -d "$R/etc/localtime" ] && { [ ! -e "$R/etc/localtime" ] || [ -f "$R/etc/localtime" ]; } || return 1
 regular_or_absent /etc/timezone || return 1
 tmp=$(mktemp -d "$R/etc/.bananarchy-tz.XXXXXX") || return 1
 trap 'rm -rf -- "$tmp"' 0
 if [ -e "$R/etc/localtime" ] || [ -L "$R/etc/localtime" ]; then cp -a "$R/etc/localtime" "$tmp/old-localtime" || return 1; fi
 if [ -f "$R/etc/timezone" ]; then copy_preserved "$R/etc/timezone" "$tmp/old-timezone" || return 1; fi
 ln -s "$target" "$tmp/localtime" && printf '%s\n' "$zone" > "$tmp/timezone" && chmod 644 "$tmp/timezone" || return 1
 mv -fT "$tmp/localtime" "$R/etc/localtime" || return 1
 if ! mv -fT "$tmp/timezone" "$R/etc/timezone" || [ "$(readlink "$R/etc/localtime")" != "$target" ] || [ "$(cat "$R/etc/timezone")" != "$zone" ]; then
   if [ -e "$tmp/old-localtime" ] || [ -L "$tmp/old-localtime" ]; then mv -fT "$tmp/old-localtime" "$R/etc/localtime" || return 1; else rm -f "$R/etc/localtime" || return 1; fi
   if [ -f "$tmp/old-timezone" ]; then mv -fT "$tmp/old-timezone" "$R/etc/timezone" || return 1; else rm -f "$R/etc/timezone" || return 1; fi
   fail 'timezone change failed; original settings restored'; return 1
 fi
 msg "Timezone persisted: $zone"
 if [ -z "$R" ]; then
   (unset TZ; date '+Local time: %Y-%m-%d %H:%M:%S %Z (%z)') || true
   if command -v chronyc >/dev/null 2>&1; then chronyc tracking || msg 'NTP tracking unavailable'; else msg 'NTP tracking tool unavailable'; fi
   msg 'Timezone does not set the system clock; NTP synchronization may still be pending.'
 fi
); }
# Live selection only: existing ROM policy and SIM provisioning remain untouched.
mode_field(){ printf '%s\n' "$1" | awk -v k="$2" '{p=index($0,":"); if(p){a=substr($0,1,p-1); gsub(/[[:space:]]/,"",a); if(a==k){v=substr($0,p+1); sub(/^[[:space:]]+/,"",v); sub(/[[:space:]]+$/,"",v); n++; out=v}}} END{if(n!=1) exit 1; print out}'; }
mode_supported(){ printf '%s\n' "$1" | awk -v want="$2" '/^modem[.]generic[.]supported-modes[.]value\[[0-9]+\][[:space:]]*:/ {sub(/^[^:]*:[[:space:]]*/,""); sub(/[[:space:]]+$/,""); if($0==want) n++} END{exit(n!=1)}'; }
mm_mode_parts(){
 case "$1" in 'allowed: '*'; preferred: '*) ;; *) return 1;; esac
 mm_allowed=${1#allowed: }; mm_allowed=${mm_allowed%%; preferred:*}
 mm_preferred=${1##*; preferred: }
 case "$mm_allowed" in 2g|3g|4g|'2g, 3g'|'2g, 4g'|'3g, 4g'|'2g, 3g, 4g') ;; *) return 1;; esac
 mm_allowed=$(printf '%s' "$mm_allowed" | sed 's/, /|/g') || return 1
 case "$mm_preferred" in none) ;; 2g|3g|4g) case "|$mm_allowed|" in *"|$mm_preferred|"*) ;; *) return 1;; esac;; *) return 1;; esac
}
qmi_mode_read(){
 qmi_info=$(timeout 15 qmicli -d qrtr://0 --nas-get-system-selection-preference 2>/dev/null) || return 1
 qmi_mode=$(printf '%s\n' "$qmi_info" | awk -F"'" '/^[[:space:]]*Mode preference: / {n++; v=$2} END{if(n!=1 || v=="") exit 1; print v}') || return 1
 case "$qmi_mode" in gsm|umts|lte|'gsm, umts'|'gsm, lte'|'umts, lte'|'gsm, umts, lte') ;; *) return 1;; esac
 qmi_mode=$(printf '%s' "$qmi_mode" | sed 's/, /|/g') || return 1
}
qmi_lte_first(){ printf '%s\n' "$qmi_info" | awk -F"'" '/^[[:space:]]*Acquisition order preference: / {n++; m=split($2,a,", "); for(i=1;i<=m;i++){if(a[i]=="lte") l=i; if(a[i]=="gsm") g=i}} END{exit !(n==1 && l && g && l<g)}'; }
network_mode(){ (
 case "$1" in
  2g) wanted='allowed: 2g; preferred: none'; rat=gsm;;
  4g) wanted='allowed: 4g; preferred: none'; rat=lte;;
  2g-4g) wanted='allowed: 2g, 4g; preferred: 4g'; rat='gsm|lte';;
  *) fail 'invalid network mode'; return 1;;
 esac
 [ "$(cat "$BACK/state" 2>/dev/null || true)" = committed ] && verify_policy || { fail 'committed USB-only SSH policy required'; return 1; }
 for flag in /run/bananarchy/airplane-mode /run/bananarchy/cell-off /run/bananarchy-power-policy/rat_parked; do
   [ ! -e "$R$flag" ] || { fail 'airplane, cellular-off or standby RAT policy is active'; return 1; }
 done
 if [ -e "$R/tmp/sxmo_dsds_active" ]; then
   [ "$(cat "$R/tmp/sxmo_dsds_active")" = 0 ] || { fail 'independent dual-SIM mode changes are unsupported'; return 1; }
 fi
 export LC_ALL=C
 command -v mmcli >/dev/null 2>&1 || { fail 'mmcli unavailable'; return 1; }
 listing=$(timeout 15 mmcli -L 2>/dev/null) || { fail 'modem inventory unavailable'; return 1; }
 modem_id=$(printf '%s\n' "$listing" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\/org\/freedesktop\/ModemManager1\/Modem\/[0-9]+$/){n++; p=$i}} END{if(n!=1) exit 1; print p}') || { fail 'exactly one modem required'; return 1; }
 mm_info=$(timeout 15 mmcli -m "$modem_id" -K 2>/dev/null) || return 1
 mode_supported "$mm_info" "$wanted" || { fail 'requested network mode is not advertised'; return 1; }
 state=$(mode_field "$mm_info" modem.generic.state) || return 1
 old=$(mode_field "$mm_info" modem.generic.current-modes) || return 1
 if [ "$state" = failed ]; then
   [ "$(mode_field "$mm_info" modem.generic.state-failed-reason)" = sim-missing ] && [ "$(mode_field "$mm_info" modem.generic.power-state)" = off ] || { fail 'modem failed for a reason other than missing SIM with power off'; return 1; }
   command -v qmicli >/dev/null 2>&1 && qmi_mode_read || { fail 'QMI mode readback unavailable'; return 1; }
   prior=$qmi_mode
   if [ "$rat" = 'gsm|lte' ]; then qmi_lte_first || { fail 'existing QMI acquisition order does not prefer LTE'; return 1; }; fi
   if [ "$prior" != "$rat" ]; then
     if ! timeout 15 qmicli -d qrtr://0 "--nas-set-system-selection-preference=$rat" >/dev/null 2>&1 || ! qmi_mode_read || [ "$qmi_mode" != "$rat" ] || { [ "$rat" = 'gsm|lte' ] && ! qmi_lte_first; } || ! verify_policy; then
       if timeout 15 qmicli -d qrtr://0 "--nas-set-system-selection-preference=$prior" >/dev/null 2>&1 && qmi_mode_read && [ "$qmi_mode" = "$prior" ]; then msg 'Previous QMI mode mask restored'; else msg 'WARNING: previous QMI mode not verified after failure'; fi
       fail 'QMI mode change not verified'; return 1
     fi
   else verify_policy || return 1; fi
   msg "Verified QMI mode mask: $rat (no SIM; modem power unchanged)."
 else
   case "$state" in disabled|enabled|searching|registered) ;; *) fail 'modem not idle/operational; disconnect cellular data first'; return 1;; esac
   mm_mode_parts "$old" && mode_supported "$mm_info" "$old" || { fail 'previous ModemManager mode cannot be safely restored'; return 1; }
   prior_allowed=$mm_allowed; prior_preferred=$mm_preferred
   mm_mode_parts "$wanted" || return 1
   if [ "$old" != "$wanted" ]; then
     if ! timeout 30 mmcli -m "$modem_id" "--set-allowed-modes=$mm_allowed" "--set-preferred-mode=$mm_preferred" >/dev/null 2>&1 || ! after=$(timeout 15 mmcli -m "$modem_id" -K 2>/dev/null) || [ "$(mode_field "$after" modem.generic.current-modes)" != "$wanted" ] || ! verify_policy; then
       if timeout 30 mmcli -m "$modem_id" "--set-allowed-modes=$prior_allowed" "--set-preferred-mode=$prior_preferred" >/dev/null 2>&1 && after=$(timeout 15 mmcli -m "$modem_id" -K 2>/dev/null) && [ "$(mode_field "$after" modem.generic.current-modes)" = "$old" ]; then msg 'Previous ModemManager mode restored'; else msg 'WARNING: previous ModemManager mode not verified after failure'; fi
       fail 'ModemManager mode change not verified'; return 1
     fi
   else verify_policy || return 1; fi
   msg "Verified ModemManager mode: $wanted"
 fi
 msg 'Live readback only. ROM standby/DSDS policies may override this mode; persistence and cellular calling are not verified.'
); }

main(){
 [ "$(id -u)" = 0 ] || { fail 'root on phone required'; exit 1; }
 action=${1:-}; connection=${2:-}; payload=${3:-}; recorded=${4:-}
 if [ "$action" = rollback-watch ]; then : > "$BACK/watchdog-ready"; sleep 300; fi
 if [ "$action" != rollback-watch ] && [ "$action" != rollback-local ]; then require_usb "$connection" && require_serial "$recorded" || { fail 'USB link or flashed-device identity not confirmed in this session'; exit 1; }; fi
 command -v flock >/dev/null 2>&1 || { fail 'flock missing on phone'; exit 1; }
 exec 8>/run/bananarchy-usb-ssh.lock
 flock -x 8 || exit 1
 case "$action" in
  apply) apply_policy "$payload";;
  commit) commit_policy;;
  verify) [ "$(cat "$BACK/state" 2>/dev/null || true)" = committed ] && verify_policy;;
  wifi) connect_wifi "$payload" "${5:-}";;
  timezone) set_timezone "$payload";;
  network-mode) network_mode "$payload";;
  rollback-watch) rollback;;
  rollback-local)
   [ "${2:-}" = RESTORE-ORIGINAL-SSH ] && [ -z "${SSH_CONNECTION:-}" ] && [ -t 0 ] || { fail 'local console and explicit RESTORE-ORIGINAL-SSH token required'; exit 1; }
   if [ "$(cat "$BACK/state" 2>/dev/null || true)" = committed ]; then set_state pending || exit 1; fi
   rollback;;
  *) fail 'unsupported hardening action';;
 esac
}
main "$@"
