# Election Day `RBO_DATA` volume

Republic Ballot OS boots from a write-protected OS stick. The live root is
read-only SquashFS; runtime writes that are not durably saved disappear at
power-off. The ML-DSA-65 secret key stays in RAM and is never written to disk.

Power-loss recovery uses a second writable volume:

1. Format a dedicated USB stick, or a second partition on the OS stick, as
   **ext4** (journaling) with filesystem label `RBO_DATA`. Prefer ext4 over
   FAT32. Keep mount options `nosuid,nodev,noexec`.
2. Insert that volume before polls open. `mount-rbo-data.sh` mounts **only**
   `LABEL=RBO_DATA` at `/mnt/rbo-data`. Random USB storage stays unmounted.
3. The kiosk service sets `RBO_DATA_DIR=/mnt/rbo-data`. On every accepted
   ballot the kiosk freshly shuffles all CVRs in the current part, signs the
   running snapshot with that part's ephemeral ML-DSA-65 key, and atomically
   writes `part_XX/state.json`. The ballot is accepted in RAM and in the UI
   only after that durable write succeeds.
4. If power drops mid-day, every already-accepted ballot remains in the last
   complete `state.json`. After reboot the kiosk leaves prior `part_XX/`
   directories untouched, generates a **new** ephemeral keypair, prints a new
   witnessed zero tape, and continues as `part_{XX+1}/`. The status strip
   shows `Prior parts recovered: N ballots`. Poll workers reconcile a single
   ambiguous in-flight ballot against the poll book and ballot box. Paper
   remains the source of truth.
5. On a clean close the kiosk writes `part_XX/bundle.json`, then unlinks
   `part_XX/state.json` and fsyncs the directory.

Development hosts can skip the mount helper and export a directory directly:

```bash
export RBO_DATA_DIR=/path/to/writable/election-day-data
python3 -m ui.app
```

Verify a recovery stick offline:

```bash
python3 -m crypto.verify_bundle /mnt/rbo-data
```

The verifier reports per-part status and combined verified totals. For each
`part_XX/` directory it ignores leftover `*.tmp` files, uses `bundle.json`
when present, otherwise uses `state.json` after a power cut, and still
accepts legacy `batch_NNNN.json` parts. Zero-length or corrupt JSON, a
tampered signature, a mismatched tally, or a part with no valid verified
record fails closed.

## Residual NAND wear-leveling risk

Even with atomic `os.replace()` and a fresh CSPRNG shuffle on every ballot,
raw block-level carving of unencrypted USB flash could recover historical
`N` versus `N-1` snapshots and infer voter order. The operational mitigation
is physical chain of custody on `RBO_DATA` equal to the paper ballot box,
post-close export to read-only archive media, and secure retirement or
destruction of `RBO_DATA`. Offline county public-key snapshot encryption is
the planned future cryptographic upgrade.

## udev / systemd integration

The live image ships:

- `/usr/local/sbin/mount-rbo-data.sh`
- `/etc/systemd/system/rbo-data-mount.service`
- `/etc/udev/rules.d/99-rbo-data.rules`

`rbo-data-mount.service` runs before the kiosk. The udev rule sets
`ENV{SYSTEMD_WANTS}+=rbo-data-mount.service` so systemd, not a udev `RUN+=`
helper, mounts `RBO_DATA` if the stick is inserted after boot. Other USB
storage is marked with `UDISKS_IGNORE=1`. The mount helper accepts only a
resolved `/dev` block device labeled `RBO_DATA`, refuses symlink mountpoints
and stamp files, and mounts with `rw,nosuid,nodev,noexec`. The OS boot
partition is never remounted writable.
