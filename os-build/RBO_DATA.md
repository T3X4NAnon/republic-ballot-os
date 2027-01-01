# Election Day Persistent Storage (`RBO_DATA`)

Republic Ballot OS uses **one single USB stick only** (since v0.1.3).
Starting in **v0.1.4**, the minimum stick size is **16 GB**; 32 GB is optional/recommended. The read-only OS and the `RBO_DATA` partition live on that same
physical stick, so there is no second USB stick that could become an
injection surface. Operators never have to format `ext4` by hand.

## Single USB stick only (16 GB minimum)

1. Flash `republic-ballot-os-0.1.6-amd64.iso` to a USB drive of at least 16 GB (32 GB optional).
2. Boot the precinct PC from that USB drive.
3. On first boot, `rbo-data-mount.service` (`/usr/local/sbin/mount-rbo-data.sh`
   and `tabulator/rbo_provision.py`) identifies the exact physical USB drive
   that booted Republic Ballot OS. If that drive has no `RBO_DATA`
   partition, it uses the trailing unallocated space on that same drive,
   appends an `ext4` partition labeled `RBO_DATA`, and mounts it at
   `/mnt/rbo-data` with `rw,nosuid,nodev,noexec`. Set
   `RBO_AUTO_PROVISION=0` to resolve an existing boot-USB `RBO_DATA`
   partition only; the helper then never runs `sfdisk` or `mkfs.ext4`.
4. Internal drives (NVMe, SATA, SAS, ATA, virtio) are never touched, and
   existing OS/EFI partitions are never modified. Later boots find the
   existing `RBO_DATA` partition on the boot drive and mount it again.

## No second `RBO_DATA` USB stick

Republic Ballot OS does **not** support a second or separate `RBO_DATA`
USB stick. `RBO_DATA` is accepted only when it is a partition of the exact
USB drive that booted Republic Ballot OS. If any other USB stick, internal
disk, or block device carries an `RBO_DATA` label, it is ignored, the
refusal is logged (`rbo_provision: refusing RBO_DATA device ...`), and it is
never mounted. The mount helper has no label-based fallback lookup.

The live root is read-only SquashFS loaded into RAM (`boot=live toram`);
runtime writes that are not durably saved disappear at power-off. The
ML-DSA-87 secret key stays in RAM and is never written to disk.

## Persistent storage guard

- **Real elections** (any election definition whose `election_id` does not
  start with `sample-`, or whenever `RBO_REQUIRE_DATA=1` is set): the kiosk
  requires `RBO_DATA` to be mounted before opening polls.
- **Built-in sample election** (`sample-county-2026-test`): works with
  `RBO_DATA` mounted (persistent) and clearly indicates RAM-only sample mode
  if booted without `RBO_DATA`.

## Per-ballot durable state

1. The kiosk service sets `RBO_DATA_DIR=/mnt/rbo-data`. On every accepted
   ballot the kiosk freshly shuffles all CVRs in the current part, signs the
   running snapshot with that part's ephemeral ML-DSA-87 key, and atomically
   writes `part_XX/state.json`. The ballot is accepted in RAM and in the UI
   only after that durable write succeeds.
2. If power drops mid-day, every already-accepted ballot remains in the last
   complete `state.json`. After reboot the kiosk leaves prior `part_XX/`
   directories untouched, generates a **new** ephemeral keypair, prints a new
   witnessed zero tape, and continues as `part_{XX+1}/`. The status strip
   shows `Prior parts recovered: N ballots`. Poll workers reconcile a single
   ambiguous in-flight ballot against the poll book and ballot box. Paper
   remains the source of truth.
3. On a clean close the kiosk writes `part_XX/bundle.json`, then unlinks
   `part_XX/state.json` and fsyncs the directory.

Development hosts can skip the mount helper and export a directory directly:

```bash
export RBO_DATA_DIR=/path/to/writable/election-day-data
python3 -m ui.app
```

Verify recovery data offline:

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
is physical chain of custody on the single Republic Ballot OS USB stick equal
to the paper ballot box, post-close export to read-only archive media, and
secure retirement or destruction of the stick. Offline county public-key
snapshot encryption is the planned future cryptographic upgrade.

## udev / systemd integration

The live image ships:

- `/usr/local/sbin/mount-rbo-data.sh`
- `/etc/systemd/system/rbo-data-mount.service`
- `/etc/udev/rules.d/99-rbo-data.rules`

`rbo-data-mount.service` runs before the kiosk. If an `RBO_DATA` volume
appears after boot, the udev rule asks systemd to start
`rbo-data-mount.service`; the helper still mounts it only if it is a
partition of the boot USB drive. Other USB storage is marked with
`UDISKS_IGNORE=1`. A separate watch rule,
`/etc/udev/rules.d/99-rbo-usb-storage-watch.rules`, asks systemd to record
unauthorized USB storage insertions so the kiosk can log them and show a
poll-worker banner. The mount helper refuses symlink mountpoints and stamp
files, requires `blkid`, accepts only an `ext4` filesystem labeled
`RBO_DATA`, and mounts with `-t ext4` and `rw,nosuid,nodev,noexec`. The OS
boot partition is never remounted writable. See
[docs/USB_STORAGE.md](../docs/USB_STORAGE.md).

## Early Voting Daily-Stick Protocol

For early voting, each voting day uses its own fresh Republic Ballot OS USB
stick (16 GB minimum; 32 GB optional/recommended).

1. **Before the day:** prepare one fresh stick per early-voting day and label
   it with the voting site and the date.
2. **Each morning:** boot that day's stick and print a fresh witnessed zero
   tape before polls open.
3. **At close of polls each evening:** print the signed daily tape, shut down,
   pull that day's stick, and seal it in a tamper-evident bag together with
   that day's paper ballot box.

Each day's stick and that day's paper ballot box then travel and are stored
together, giving a 1-to-1 daily physical and cryptographic audit trail.
