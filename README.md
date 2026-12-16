# MiniBanana OS Toolkit

*Minimal Linux. Classic phone experience.*

Laptop-side ROM installer, verifier and diagnostics toolkit for **MiniBanana OS**, formerly Bananarchy Minimal, an experimental image on the Nokia 8110 4G (`nokia-argon`) with LK2nd already installed. Based on the original Bananarchy ROM Toolkit v1.3. This version is intentionally not for the full Bananarchy desktop ROM or KaiOS.

## Setup (Ubuntu/Debian)

```sh
sudo apt install fastboot openssh-client python3 e2fsprogs libguestfs-tools util-linux coreutils xclip
chmod +x minibanana-toolkit.sh bananarchy-toolkit.sh run-tests.sh
./run-tests.sh
./minibanana-toolkit.sh
```

Optional: install ClamAV (`clamav`, with current signatures). Run the toolkit as your ordinary laptop user; configure your distribution's USB Fastboot permissions if necessary. Do not run the toolkit or untrusted image inspection as root. The toolkit requires at least 12 GB free in its state directory. Use only trusted ROMs and retain a previous working image and a personal-data backup.

## Upgrade and compatibility

Extract the complete `minibanana-toolkit/` folder alongside the old project. Launch `./minibanana-toolkit.sh`; `./bananarchy-toolkit.sh` is retained as a compatibility entry point. The OS itself is not renamed by this toolkit update: existing ROM filenames, image identity checks, remote status markers, helper paths and SSH keys remain valid. No OS rebuild or SSH patch is needed.

If `guestfish` fails to start on Ubuntu due to an unreadable `/boot/vmlinuz-*`, use a private user-readable copy of the running kernel rather than relaxing the system kernel permissions:

```sh
mkdir -p ~/.local/share/guestfs
sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
    "/boot/vmlinuz-$(uname -r)" ~/.local/share/guestfs/vmlinuz
export SUPERMIN_KERNEL="$HOME/.local/share/guestfs/vmlinuz"
export SUPERMIN_MODULES="/lib/modules/$(uname -r)"
export SUPERMIN_KERNEL_VERSION="$(uname -r)"
libguestfs-test-tool
```

Run the toolkit and tests in the same shell. Refresh the private copy and variables after changing kernels. The toolkit does not change system kernel permissions.

## Installation

Build the Minimal image with the public key corresponding to `~/.ssh/bananarchy-minimal`, using `rebuild-minibanana.sh` (the legacy launcher still works). Use `minibanana-os-nokia-argon.img` or a ZIP containing exactly one supported userdata image. The legacy `bananarchy-minimal-nokia-argon.img` and hostname remain supported. Neither diagnostic `boot-*.img` is a userdata image.

Connect exactly one Argon in LK2nd Fastboot mode, then choose Detect, Prepare and Install in the menu, or use:

```sh
./minibanana-toolkit.sh detect
./minibanana-toolkit.sh prepare /path/to/minibanana-os-nokia-argon.img
./minibanana-toolkit.sh install /path/to/completed/run-directory
```

Pass an independently trusted SHA-256 after the ROM path if available. The prepare action does not flash anything. It verifies the MBR layout, partition labels and filesystems, ARM/Argon boot identity, Minimal executable markers and hostname, and exports read-only filesystem archives via libguestfs. It records a hash manifest and heuristic findings. A larger image can be compacted only after the existing filesystem tree-preservation checks. Review findings before installing; hashes and heuristic scans do not prove authenticity or absence of malware. `prepare --no-clamav` explicitly skips antivirus, with a separate installation consent gate. The `check` command is offline and does not create an installable preparation receipt.

Install revalidates the preparation receipt, candidate digest, serial and supported partition geometry. It prompts for confirmation, then uses only `fastboot -s SERIAL flash userdata IMAGE` and `fastboot -s SERIAL reboot`. No separate erase is needed. System, boot, bootloader, recovery, and factory/calibration partitions are never erased or flashed by this toolkit. **Flashing userdata replaces the existing OS and personal data in userdata.** The separate Clean option erases only userdata after confirmation; it may leave the phone unbootable and does not reboot. Clean is not necessary for an ordinary install.

## USB SSH — no patch stage

Minimal's existing builder installs the owner's public key and key-only root SSH policy. The toolkit does not install keys, change passwords, rewrite configuration, restart SSH, modify firewalls, or perform the original post-install hardening transaction. Configure policy changes in the OS builder instead.

SSH uses the fixed USB destination `root@172.16.42.1:22` and defaults to `~/.ssh/bananarchy-minimal` (override with `MINIBANANA_SSH_KEY` or the legacy `BANANARCHY_SSH_KEY`, or choose an identity file at the prompt). Use the **private** key on the laptop, never upload or copy it to the phone. The toolkit uses its own per-run known_hosts and requires confirmation of a new host key; independently verify the fingerprint under **Device status > SSH fingerprint** on supported MiniBanana OS versions, or from the phone's local Terminal, e.g. `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. An SSH key mismatch must be investigated, not bypassed. A new clean image generates its own host keys. Repeat post checks reuse the installation's known_hosts; standalone diagnostics have new run directories.

The read-only policy check uses `sshd -t` and `sshd -T -C` for the actual USB address and representative non-USB source/local addresses. It verifies root-only public-key login, password and keyboard-interactive disabled, forwarding disabled and the authorized_keys owner/mode. It checks that the USB IP is present on usb0. It does not prove physical interface isolation, firewall enforcement, active daemon configuration, or live negative login tests. Authorized key content is included in the offline/post-install manifest when present. The policy check prints no key contents.

## Menu and commands

| Menu | CLI action | Purpose |
|---|---|---|
| 0 | Interactive only | Exit |
| 1 | `detect` | Identify one supported LK2nd Fastboot target |
| 2 | `check ROM [SHA256]` | Offline inspection without preparing an installation |
| 3 | `prepare [--no-clamav] ROM [SHA256]` | Device capacity check and preparation |
| 4 | `clean` | Explicit userdata-only erase |
| 5 | `install RUN_DIRECTORY` | Flash userdata, reboot, mandatory post checks |
| 6 | `post RUN_DIRECTORY` | Repeat read-only verification |
| 7 | `modem` | Read-only modem status; OFF is intentional, not a cellular test |
| 8 | `health` | OpenRC, kernel and filesystem diagnostics |
| 9 | `reboot` | Reboot from Fastboot |
| 10 | `ssh-fastboot` | Confirm and request Fastboot using Minimal's existing reboot helper |
| 11 | Interactive only | Copy most recent log to clipboard |
| 12 | `ux` | TUI/keypad helpers, keypad mode, modem/sharing status, WLAN and USB link state |
| 13 | `ssh_policy` | Verify baked SSH policy without applying changes |
| 14 | `date-time RUN_DIRECTORY [TIMEZONE]` | Confirm and synchronize the phone clock and timezone |

### Date and time

With the phone booted and connected over USB, use option 14 or `./minibanana-toolkit.sh date-time RUN_DIRECTORY Asia/Kolkata`. Omit the timezone to copy the laptop system timezone. This requires a completed installation receipt with matching live boot serial evidence, internal userdata backing and an already verified per-run SSH host key (strict checking; no new-key acceptance). Confirm that the laptop clock is correct before approving. The action sets the running clock and replaces `/etc/localtime` with verified TZif data from the laptop; it does not install packages, change SSH policy, touch other partitions or reboot. It verifies the resulting UTC offset and reported clock against the laptop. A failure during the operation can leave the clock or timezone changed; check and retry if necessary. Clock persistence after reboot is not guaranteed, and no hardware RTC is written.

### Cancellation and resuming verification

Ctrl+C cancels interactive prompts, preparation and read-only diagnostics. The exit status is 130 for Ctrl+C (143 for SIGTERM); incomplete preparation is not installable. Offline inspection helpers are stopped as a process group. SSH uses a foreground timeout so host-key and passphrase prompts can use the laptop terminal. Cancellation retains logs and completed receipts. If a userdata flash or erase is already running, cancellation is deferred until that operation returns; do not disconnect. A cancelled successful flash retains its receipt and does not automatically reboot if cancellation was requested during the write. Boot the phone before resuming verification. If a flash fails, remain in Fastboot and do not boot the partial image.

After a successful flash, use `./minibanana-toolkit.sh post RUN_DIRECTORY` to repeat read-only verification without flashing again. Live security archive collection tolerates up to approximately 120 seconds of unanswered SSH keepalives (other SSH commands retain their existing timeout settings), with a 600-second foreground command deadline per attempt. It retries transport failures or incomplete tar streams up to three total attempts using the already accepted per-run host key. Each attempt starts a fresh transfer; only a structurally complete archive from a successful command is scanned. If retries fail or tar reports a non-transport error, the archive check remains incomplete and later read-only checks continue. Temporary archives are removed on completion, handled failure or cancellation. Keep the original run directory and its `known_hosts`; independently verify any new host key. An interrupt is not a successful verification. Ctrl+C targets the foreground terminal process group; a SIGTERM sent only to the launcher may wait for synchronous SSH or other foreground commands to return.

Clipboard copying uses xclip. Review device information before sharing logs. No ADB transport or legacy SSH patch is provided.

## Verification and limitations

New installations store private records under `${XDG_STATE_HOME:-$HOME/.local/state}/minibanana-toolkit/`. If the previous `bananarchy-minimal-toolkit/` directory already exists, the launcher and tests continue using it (even if the new directory also exists). This preserves existing absolute image paths, completed preparation receipts and the shared operation lock. Do not rename or move existing run directories; receipts include absolute paths. Records from the older full-ROM toolkit are not supported. Keep needed logs and remove obsolete run directories manually when no operation is in progress; image staging uses substantial storage. Post-install checks compare immutable-file hashes, inventory, kernel/health, Minimal helpers, and serial evidence. Exact standard Ed25519, ECDSA, RSA and ML-DSA44/Ed25519 host-key paths are expected first-boot inventory additions, not proof of key origin. The live archive scan recognizes newly observed root-owned regular private keys with mode 0600 at those paths; offline bundled keys and unexpected live key paths still require review. Hash reports accept both literal and shell-quoted manifest filenames. SSH policy checks normalize directive names for compatibility with newer OpenSSH without changing values or policy requirements. A confirmed mismatch fails the check; unavailable evidence remains incomplete. OFF modem status means telephony is intentionally untested; no modem is started by diagnostics. The post verdict remains incomplete even after successful listed checks because independent attestation, raw readback and offline filesystem checks on the installed device are unavailable. Full hardware verification, real WLAN sharing and actual Fastboot reboot remain separate tests.

The toolkit is experimental, like the OS. Never rely on it for emergency communication. See `TEST-RESULTS.txt` for the actual local verification performed for this update.

## Credits

MiniBanana OS Toolkit is a renamed adaptation of the Bananarchy ROM Toolkit v1.3, targeting the Bananarchy Minimal profile derived from [Bananarchy](https://code.luxferre.top/luxferre/bananarchy). Existing upstream attribution remains intact; this rename does not change upstream licensing or imply upstream endorsement.
