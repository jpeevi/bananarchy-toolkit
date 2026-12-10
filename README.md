# Bananarchy ROM Toolkit 1.0 (Nokia Argon)

Linux laptop only. Verbose by default. Supports the **Nokia 8110 4G (nokia-argon)** with LK2nd already installed, using a Bananarchy raw MBR image in a ZIP or `.img`. It is not a universal Android flasher. ADB is an optional transport for supported running systems; flashing is through Fastboot. Existing Bananarchy normally uses USB SSH. Nothing on the phone is changed merely by checking an image.

## Install dependencies (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install fastboot adb e2fsprogs libguestfs-tools python3 util-linux coreutils openssh-client xclip
```

Python 3.11+ and Bash 4+ required. `guestfish` must work as your **ordinary laptop user** (check `guestfish --version` and `libguestfs-test-tool`); installing a usable host kernel/appliance or adjusting distro-specific libguestfs permissions may be required. Optional antivirus: `sudo apt install clamav` and update its signature database using your distribution's normal procedure. Antivirus failure/detection/limit refusal blocks installation when installed. No automatic software or ROM downloads. Use trusted downloads and publisher-provided SHA-256 values from an independently trusted channel, not a checksum bundled only in the same untrusted ZIP.

## Run

Extract the ZIP, then from its top-level folder:

```bash
chmod +x bananarchy-toolkit.sh
./bananarchy-toolkit.sh
```

All menu actions are verbose. Example direct commands (paths may contain spaces):

```bash
./bananarchy-toolkit.sh detect
./bananarchy-toolkit.sh check ~/Downloads/bananarchy-nokia-argon-a1205-airtrain.zip
./bananarchy-toolkit.sh prepare ~/Downloads/bananarchy-nokia-argon-a1205-airtrain.zip
./bananarchy-toolkit.sh install ~/Downloads/bananarchy-nokia-argon-a1205-airtrain.zip
```

You may append the independently trusted 64-character SHA-256 to `check`, `prepare`, or `install`. Without one, the toolkit reports authenticity **unverified** and requires `UNVERIFIED-PUBLISHER` before installation. Do not proceed with a ROM of unknown origin. A matching hash authenticates the file only to the extent that the source of that hash is authentic; there is no built-in publisher signature trust store.

### Recommended first use

1. Remove SIM and microSD while the phone is powered off. Back up personal files separately. Ensure the battery is charged and the USB cable reliable. Enter the visible LK2nd Fastboot menu (Argon: D-pad Down while powering on, or the OS's Reboot to loader menu).
2. Run option 1. It must positively identify the phone and LK2nd, not merely report a generic chipset. The expected system partition is 800 MiB and userdata is approximately 1.4 GB (decimal). If identification fails, do not bypass it; inspect the printed `getvar` output. Only exact known Argon identifiers are allowed; some LK2nd variants may not expose them.
3. Option 2 checks the ROM without a device; option 3 also checks actual device capacity and prepares a compact copy if needed. Review the report. Option 5 repeats mandatory pre-checks, requests explicit confirmations, then erases **userdata**, flashes the prepared raw image to **userdata**, erases **system**, and reboots. No bootloader image from the ZIP is flashed. `fastboot erase userdata` is an additional clean-install operation; the previously supplied Bananarchy Method B guide documents flashing userdata, erasing system, and rebooting. Erasing user data is irreversible and not secure sanitization. Do not disconnect during writes.
4. After boot, press Enter and choose SSH (default user@172.16.42.1 port 22; port 2222 may be supported) or authorized USB ADB. Verify the device SSH fingerprint from a trusted local display/console before accepting it. The toolkit uses a private per-run SSH known_hosts file rather than removing your laptop's old known_hosts entry. It does not disable SSH checking. The mandatory post-check will be attempted, even if boot fails. Do not reuse old local patches automatically; this is a clean installation.
5. Option 6 repeats post-verification using the printed run directory. Option 7 checks modem/SIM and option 8 checks system health; they require the live Argon identity. Some privileged QMI/log checks require sudo access; direct QMI commands use noninteractive sudo and may be unavailable. Kernel health uses an interactive SSH sudo prompt. SIM registration and call reliability still require testing with a SIM and actual coverage.

Option 4 is **standalone destructive cleaning**, erasing userdata and system only. It intentionally does not reboot; there may be no bootable OS until a new ROM is flashed. It does not need a ROM and cannot perform post-ROM checks by itself. Normally prefer option 5 rather than option 4 followed by option 5. Option 10 can reboot a compatible, authorized USB ADB device into the bootloader; then verify LK2nd Fastboot mode physically and use option 5. No raw ADB `dd`, arbitrary partition names, EDL, bootloader unlocking, Android sideload, or factory/calibration writes. If an erase or flash fails, the script stops and does not reboot a partially installed system.

## What is verified

- **Before install:** ZIP path/duplicate/symlink/encryption/CRC checks, SHA-256, strict two-partition sector-aligned MBR, ext filesystem labels/sizes and `e2fsck -fn` for both partitions, Argon DTB/boot config evidence, ARM32 ELF evidence and Bananarchy release metadata. This is compatibility evidence, not cryptographic attestation. Filesystems are read through a read-only libguestfs appliance instead of being mounted on the host. ROM scripts are not run during inspection. Host parsing tools still have their own security risk; keep them updated.
- **Resize:** never modifies your input. Splits the MBR image into private working files, keeps the boot region unchanged, and attempts offline root shrink when needed. If resize2fs refuses solely on its conservative minimum estimate, it may retry with `-f` on a fresh disposable copy; the final resize attempt must succeed before a flash is possible, and the resized result must pass read-only fsck and a before/after tree comparison of file contents, ownership, modes and link targets. No guarantee of support for unusual future layouts; ACLs/xattrs are not compared. The rebuilt partition bytes are checked against the inspected copies and the final image hash is rechecked before flashing. A shrink failure stops installation. The target gets 32 MiB of image-size margin; no eMMC repartitioning.
- **Security:** static patterns for suspicious shell behavior and credential-transfer commands, preinstalled authorized/private-key paths, setuid/setgid and world-writable startup paths. Findings are leads, not proof of malicious intent. Optional ClamAV checks boot and root archives; no guarantee against obfuscation, custom malware, firmware blobs, unknown signatures or scanner limits. Read the report even when no detections occur. No automated external upload of ROM contents.
- **After install:** checks live device-tree identity, Bananarchy version and ARM architecture, root/boot backing device where recognizable, live mounts and storage, hashes of regular files from `/usr`, `/bin`, `/sbin`, `/lib` and selected startup/config paths plus boot files, extra startup paths, and a second heuristic scan of readable `/etc` and `/usr/local` files, kernel error patterns, modem and SIM report. Hardlinks/symlink targets on the live device and unreadable files are not fully covered; first-boot generated configuration can cause expected differences. Inspect them manually, rather than treating all changes as malicious. No online `fsck` of the mounted root, no guaranteed Fastboot raw readback, no independent remote attestation, no proof of cellular registration, no full post-boot disk malware scan. Therefore even a successful scoped comparison ends **VERIFICATION INCOMPLETE** (exit 2); identity/version/hash mismatches are **FAILED** (exit 1). Acknowledged Fastboot writes are not proof of a successful boot. Device-supplied checks can be falsified by malicious OS code.

## Files and logs

Private state under `~/.local/state/bananarchy-toolkit/` (or `$XDG_STATE_HOME/bananarchy-toolkit`) contains run logs, original staged copies, split files, compact images if required, manifest, findings and SSH keys for that run. Successful pre-checks remove temporary tar archives. Failed inspections can leave private scratch files; remove entire completed run directories manually once no longer needed, retaining the manifest if you need repeat checks. Requires at least 12 GB free to start, and sufficient additional disk space proportional to image size. Menu option 11 copies the most recent log using `xclip`. Review logs before sharing; they may contain identifying device details despite modem field redaction. No secrets are deliberately collected or printed by the security scan. Do not run multiple copies against the same device; device write operations use an advisory host lock.

## Verification of toolkit itself

See `TEST-RESULTS.txt`. Run the synthetic tests using `python3 tests.py` as an ordinary laptop user. The tests use isolated mock programs, not actual phones. Actual device and real filesystem tool integration must be verified on your laptop before trusting installation. Start with read-only checks. Official installation reference: https://bananarchy.top/guide.html (Method B, previously supplied guide); upstream Fastboot bootloader: https://github.com/msm8916-mainline/lk2nd. The live guide was not accessible during toolkit preparation.
