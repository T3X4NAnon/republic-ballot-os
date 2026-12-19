# Election Day `RBO_DATA` volume

Republic Ballot OS boots from a write-protected OS stick. The live root is
read-only SquashFS; runtime writes that are not checkpointed disappear at
power-off. The ML-DSA-65 secret key stays in RAM and is never written to disk.

Power-loss recovery uses a second writable volume:

1. Format a dedicated USB stick, or a second partition on the OS stick, with
   filesystem label `RBO_DATA`.
2. Insert that volume before polls open. `mount-rbo-data.sh` mounts **only**
   `LABEL=RBO_DATA` at `/mnt/rbo-data`. Random USB storage stays unmounted.
3. The kiosk service sets `RBO_DATA_DIR=/mnt/rbo-data` and writes an
   fsync-flushed, ML-DSA-65-signed, shuffled batch checkpoint every
   `RBO_BATCH_SIZE` ballots (default 25): `part_01/batch_0001.json`,
   `part_01/batch_0002.json`, and so on.
4. If power drops mid-day, completed batches remain verifiable as Part 1
   under the morning's witnessed public-key fingerprint. After reboot the
   kiosk generates a **new** ephemeral keypair, prints a new witnessed zero
   tape, and continues as Part 2. Ballots scanned after the last completed
   checkpoint must be rescanned; paper remains the source of truth.

Development hosts can skip the mount helper and export a directory directly:

```bash
export RBO_DATA_DIR=/path/to/writable/election-day-data
export RBO_BATCH_SIZE=25
python3 -m ui.app
```

Verify a recovery stick offline:

```bash
python3 -m crypto.verify_bundle /mnt/rbo-data
```

The verifier reports per-part status and combined verified totals.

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
