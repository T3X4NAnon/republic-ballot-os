# Unauthorized USB storage detection

Republic Ballot OS uses **one** USB stick: the 32 GB drive that boots the
live image and holds the `RBO_DATA` partition. After boot, any other USB
thumb drive or USB disk stays unmounted. Starting with this release, the
precinct machine also **detects** that insertion, writes a tamper-evident
audit record, and shows a plain-English alert on the Precinct Tabulator
screen.

This note is for poll workers, presiding judges, county clerks, and
auditors.

## What poll workers see

If someone plugs in an unauthorized USB drive:

1. Republic Ballot OS refuses to open or mount that drive.
2. A large red banner appears at the top of the Precinct Tabulator screen:

   **Unauthorized USB drive blocked**

   The banner tells the poll worker to remove the USB drive now and tell
   the presiding judge.
3. Scanning, tallying, and already accepted ballots continue. The banner
   does not erase ballots and does not close the precinct.
4. The banner stays on the screen until a poll worker taps
   **I removed the USB drive and told the presiding judge**.
5. That tap is recorded in the audit log with the time of the tap and the
   original insertion record.

USB scanners, printers, keyboards, mice, and touchscreens do **not**
trigger this banner. The Republic Ballot OS boot stick does **not**
trigger this banner.

## What is allowed

| Device | Result |
| --- | --- |
| The single Republic Ballot OS boot USB stick, including its `RBO_DATA` partition | Allowed. No alert. |
| USB ballot scanner | Allowed. No alert. |
| USB audit-tape printer | Allowed. No alert. |
| USB keyboard, mouse, or touchscreen | Allowed. No alert. |
| Any other USB thumb drive, USB hard disk, or USB card reader with storage | Blocked, logged, and shown on the kiosk banner. |

A second USB stick labeled `RBO_DATA` is still refused and never mounted.
See [os-build/RBO_DATA.md](../os-build/RBO_DATA.md).

## What is recorded

Each blocked insertion is appended to a SHA3-256 hash-chained USB audit
log. The record includes:

- UTC timestamp
- USB vendor ID and product ID
- serial number, when the drive reports one
- device name and port path
- `blocked: true` and `mounted: false`

When the precinct is open, the same event is also appended to the
precinct SHA3-256 audit chain that is signed into the closing bundle.
A poll worker's acknowledgment is a second chained event that points at
the original insertion record.

The USB audit file is written to `RBO_DATA` when that volume is mounted,
so the record survives a precinct close. If `RBO_DATA` is not mounted,
the live image keeps the chain on the RAM overlay until power-off.

Auditors can verify the precinct bundle as usual:

```bash
python -m crypto.verify_bundle precinct_bundle.json
```

The verifier accepts the system events `unauthorized_usb_blocked` and
`unauthorized_usb_alert_dismissed`. Per-ballot scan events are still
omitted from the timestamped audit log.

## How detection works

The live image ships:

- `/etc/udev/rules.d/99-rbo-usb-storage-watch.rules`
- `/etc/systemd/system/rbo-usb-storage-watch@.service`
- `/usr/local/sbin/rbo-usb-storage-watch.sh`
- `/etc/systemd/system/rbo-usb-storage-scan.service`
- `tabulator/usb_guard.py`

When a USB disk appears, udev asks systemd to start the watch helper.
The helper queues the kernel device name. It does not mount the device
and it does not run from a udev `RUN` rule. The kiosk classifies the
device, ignores the boot stick and non-storage peripherals, and raises
the banner only for unauthorized USB storage.

Existing udev policy still marks non-`RBO_DATA` USB storage with
`UDISKS_IGNORE=1`. The mount helper still mounts only the boot stick's
`RBO_DATA` partition.

## Hardware video demo

Use the live ISO on a precinct PC. Do not use a second USB stick as
`RBO_DATA`.

1. Boot Republic Ballot OS from the single 32 GB USB stick.
2. Confirm the Precinct Tabulator screen loads and no USB alert banner
   is showing.
3. Plug in the USB scanner and USB printer. Confirm they work and that
   no unauthorized-USB banner appears.
4. Open the precinct and scan at least one paper ballot.
5. Plug in a spare USB thumb drive that is **not** the boot stick.
6. Confirm:
   - the spare drive is not mounted (`findmnt` shows no new USB storage
     mount other than `/mnt/rbo-data`)
   - the red banner appears with the remove-the-drive and tell-the-judge
     instructions
   - the previously scanned ballot is still accepted
7. Remove the spare drive. Confirm the banner stays until the poll worker
   taps the acknowledgment button.
8. Tap **I removed the USB drive and told the presiding judge**. Confirm
   the banner clears.
9. Close the precinct and verify the signed bundle. The audit log should
   contain `unauthorized_usb_blocked` and
   `unauthorized_usb_alert_dismissed`.

## Residual limits

This control detects USB **storage** that the kernel enumerates as a
disk. It does not replace physical port seals, chassis seals, or the
rule that unused ports stay blocked. A device that never appears as USB
storage is outside this banner. Keep the Election Day media SOP in
[SECURITY.md](../SECURITY.md).
