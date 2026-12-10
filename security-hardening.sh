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
KEYS='/etc/skel/.ssh/authorized_keys /root/.ssh/authorized_keys /home/user/.ssh/authorized_keys'
KNOWN='SHA256:eVy/VhaTIcVRXWqCYFOSsXfBOBC+RW+WNafJfw/OZng'
FILES="$DROP $GUARD $RULES $CONF $MARK $KEYS"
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
filter_keys(){
 for p in $KEYS; do
   [ -f "$R$p" ] || continue
   keyout=$(mktemp "$BACK/filtered-XXXXXX") || return 1
   keytmp=$(mktemp "$BACK/key-XXXXXX") || return 1
   key_filter "$R$p" "$keyout" "$keytmp" || return 1
   if ! cmp -s "$R$p" "$keyout"; then
     desttmp=$(mktemp "$R${p%/*}/.usb-ssh-XXXXXX") || return 1
     cp -p "$R$p" "$desttmp" && cat "$keyout" > "$desttmp" && mv -f "$desttmp" "$R$p" || return 1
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
check_config(){
 sshd -t -f "$R/etc/ssh/sshd_config" || return 1
 for who in root user; do
  effective=$(sshd -T -f "$R/etc/ssh/sshd_config" -C "user=$who,host=localhost,addr=172.16.42.2,laddr=172.16.42.1,lport=22") || return 1
  for expected in 'addressfamily inet' 'port 22' 'listenaddress 172.16.42.1:22' 'permitrootlogin no' 'disableforwarding yes' 'passwordauthentication yes' 'pubkeyauthentication yes' 'authorizedkeysfile .ssh/authorized_keys' 'authorizedkeyscommand none'; do
   printf '%s\n' "$effective" | grep -Fxq "$expected" || return 1
  done
  [ "$(printf '%s\n' "$effective" | grep -c '^listenaddress ')" = 1 ] || return 1
  [ "$(printf '%s\n' "$effective" | grep -c '^port ')" = 1 ] || return 1
 done
}
check_listeners(){
 # Check all sshd listeners, and any listener on the reserved SSH ports.
 listeners=$(ss -H -ltnp) || return 1
 printf '%s\n' "$listeners" | awk '
  $4 ~ /:22$/ || $4 ~ /:2222$/ || /"sshd"/ {
   if ($4 != "172.16.42.1:22" || $0 !~ /"sshd"/) bad=1; else good=1
  }
  END {exit !(good && !bad)}'
}
managed_hashes(){
 # Excludes user passwords and keys; verify these by policy instead of freezing them.
 (cd "$R/" && sha256sum "${DROP#/}" "${GUARD#/}" "${RULES#/}" "${CONF#/}" "${MARK#/}")
}
verify_policy(){
 check_config && check_listeners && keys_clean || return 1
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
   mkdir -p "$BACK/files${p%/*}" && cp -p "$R$p" "$BACK/files$p" || return 1
  fi
 done
}
restore_files(){
 for p in $FILES; do
  if [ -f "$BACK/files$p" ]; then
   restoretmp=$(mktemp "$R${p%/*}/.usb-restore-XXXXXX") || return 1
   cp -p "$BACK/files$p" "$restoretmp" && mv -f "$restoretmp" "$R$p" || return 1
  else rm -f "$R$p" || return 1; fi
 done
}
set_state(){ printf '%s\n' "$1" > "$BACK/state.new" && mv -f "$BACK/state.new" "$BACK/state"; }
reload_main(){
 sshd -t -f "$R/etc/ssh/sshd_config" || return 1
 # Reload the master rather than restarting/killing the current SSH session.
 rc-service sshd reload 8>&-
}
rollback(){
 [ "$(cat "$BACK/state" 2>/dev/null || true)" = pending ] || return 0
 msg 'Rolling back uncommitted hardening (original SSH exposure may return; keep networks offline).'
 # Remove the managed runlevel entry while its script still exists.
 if [ -L "$R/etc/runlevels/default/bananarchy-usb-ssh-guard" ]; then rc-update del bananarchy-usb-ssh-guard default || return 1; fi
 if rc-service bananarchy-usb-ssh-guard status >/dev/null 2>&1; then rc-service bananarchy-usb-ssh-guard zap || return 1; fi
 restore_files || return 1
 if [ -f "$BACK/debug-enabled" ] && [ ! -L "$R/etc/runlevels/default/bananarchy-sshd-debug" ]; then rc-update add bananarchy-sshd-debug default || return 1; fi
 if rc-service sshd status >/dev/null 2>&1; then reload_main || return 1; else rc-service sshd start 8>&- || return 1; fi
 if [ -f "$BACK/debug-running" ] && ! rc-service bananarchy-sshd-debug status >/dev/null 2>&1; then rc-service bananarchy-sshd-debug start 8>&- || return 1; fi
 if nft list table inet bananarchy_usb_ssh >/dev/null 2>&1; then nft delete table inet bananarchy_usb_ssh || return 1; fi
 set_state rolledback || return 1
 msg 'Rollback completed. Original configuration restored; password changes, if any, are not reversed.'
}
preflight(){
 for c in ip nft sshd ssh-keygen rc-service rc-update ss flock nohup setsid cmp mktemp sha256sum awk grep passwd readlink; do command -v "$c" >/dev/null 2>&1 || { fail "missing device dependency: $c"; return 1; }; done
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
 # Ensure all original paths are safe before staging. No package installation here.
 for p in $FILES; do regular_or_absent "$p" || { fail "unsafe existing path: $p"; return 1; }; done
}
apply_policy(){
 payload=$1
 [ ! -e "$BACK" ] && [ ! -L "$BACK" ] || { fail 'existing security backup; use verify or local recovery, do not overwrite'; return 1; }
 preflight || return 1
 mkdir -m 700 "$BACK" || return 1
 backup_files || return 1
 printf '%s\n' "$payload" > "$BACK/runner" && chmod 700 "$BACK/runner" || return 1
 render_rules > "$BACK/candidate.nft" && nft -c -f "$BACK/candidate.nft" || return 1
 if [ -L "$R/etc/runlevels/default/bananarchy-sshd-debug" ]; then : > "$BACK/debug-enabled"; fi
 if rc-service bananarchy-sshd-debug status >/dev/null 2>&1; then : > "$BACK/debug-running"; fi
 # Prepare a rollback watchdog before touching system files. It is detached from SSH.
 set_state pending || return 1
 nohup setsid sh "$BACK/runner" rollback-watch </dev/null > "$BACK/watchdog.log" 2>&1 8>&- &
 i=0
 until [ -f "$BACK/watchdog-ready" ]; do i=$((i+1)); [ "$i" -lt 6 ] || { set_state aborted; return 1; }; sleep 1; done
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
 if [ -f "$BACK/debug-enabled" ]; then rc-update del bananarchy-sshd-debug default || return 1; fi
 if [ -f "$BACK/debug-running" ]; then rc-service bananarchy-sshd-debug stop || return 1; fi
 reload_main || return 1
 # sshd HUP may rebind asynchronously.
 i=0; until check_listeners; do i=$((i+1)); [ "$i" -lt 10 ] || return 1; sleep 1; done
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
  rollback-watch) rollback;;
  rollback-local)
   [ "${2:-}" = RESTORE-ORIGINAL-SSH ] && [ -z "${SSH_CONNECTION:-}" ] && [ -t 0 ] || { fail 'local console and explicit RESTORE-ORIGINAL-SSH token required'; exit 1; }
   if [ "$(cat "$BACK/state" 2>/dev/null || true)" = committed ]; then set_state pending || exit 1; fi
   rollback;;
  *) fail 'unsupported hardening action';;
 esac
}
main "$@"
