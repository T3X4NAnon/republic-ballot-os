# Republic Ballot OS

Republic Ballot OS is a public-domain reference implementation of an
**air-gapped, read-only** precinct system for optical scanning and tabulation
of hand-marked paper ballots. It is released under [CC0 1.0 Universal](LICENSE)
so any state, county, candidate, journalist, or auditor can inspect, build, and
deploy it with no licensing fee and no vendor lock-in.

This repository is an engineering reference. It is not a certified voting
system. Election officials remain responsible for statute, procedure, and
chain of custody.

## What it does

1. Boots a minimal Debian live image from read-only SquashFS into RAM.
2. Scans hand-marked paper ballots only from a physical USB SANE scanner.
   If no scanner is attached, scanning fails closed with a hardware error.
3. Reads fiducial marks and bubble fill ratios with a deterministic OMR engine.
4. Flags overvotes and marginal marks for bipartisan adjudication.
5. Keeps a SHA3-256 hash-chained audit log of system and session events,
   including unauthorized USB storage insertions and poll-worker alert
   acknowledgments.
6. Cryptographically shuffles Cast Vote Records before hashing and signing.
7. Prints opening and closing paper audit tapes that bind the
   ephemeral ML-DSA-87 public-key fingerprint to the physical machine.
8. Optionally writes an fsync-flushed, signed running snapshot of every
   accepted ballot to a writable Election Day volume labeled `RBO_DATA`.
9. Signs the precinct bundle with NIST FIPS 204 **ML-DSA-87**.
10. Verifies a single-session bundle or a multi-part power-loss recovery
    directory offline: signature, audit chain, shuffled CVRs, and tally math.

```mermaid
flowchart LR
  Ballot[Hand-marked paper ballot] --> Scanner[USB SANE scanner]
  Scanner --> OMR[Fiducial + OMR engine]
  OMR -->|valid / undervote| CVR[In-memory CVRs]
  OMR -->|overvote / marginal| Adj[Bipartisan adjudication]
  CVR --> Shuffle[SystemRandom shuffle]
  Shuffle --> Sign[ML-DSA-87 precinct signature]
  Shuffle --> Checkpoint[Signed RBO_DATA state.json]
  Sign --> Bundle[Exported precinct bundle]
  Bundle --> Verify[Offline verifier]
  OMR --> UI[Localhost kiosk UI]
```

## Hardware requirements

| Role | Reference hardware |
| --- | --- |
| Tabulator PC | Commodity x86_64 desktop or mini-PC, preferably assembled in the United States, 4 GB RAM minimum, USB 3 ports |
| Scanner | USB SANE-compatible flatbed **or** high-speed duplex ADF sheet-fed scanner, including HP `hpaio` multifunction units and driverless USB eSCL devices exposed by `ipp-usb` |
| Display | USB or HDMI touchscreen kiosk panel, or a conventional monitor with a mouse |
| Printer | USB CUPS printer from a county or state office fleet: IPP Everywhere, HP, Brother, Ricoh, Kyocera, Konica Minolta, Xerox, Lexmark, Canon, Epson, Samsung, OKI, and similar open-source Bookworm `main` drivers |
| Power | UPS sized for the PC, scanner, display, and printer |
| OS media | Single USB stick for the live ISO, 16 GB minimum (32 GB optional/recommended) |
| Election Day data | Auto-created `ext4` `RBO_DATA` partition on that same USB stick; no second stick is used or accepted |
| Export media | Separate witnessed media for the signed bundle |
| Network | None. Unplug Ethernet. Disable Wi-Fi, Bluetooth, and remote-management firmware |

The live image omits NetworkManager, wpa_supplicant, OpenSSH, Bluetooth, and
wireless firmware. Kernel network modules are blacklisted in
`os-build/modprobe.d/no-network.conf`.

Plug a USB scanner or printer in after boot. Native SANE and CUPS USB
backends enumerate classic devices directly. Modern IPP-over-USB
multifunction machines are bridged by `ipp-usb` onto `127.0.0.1`, and
`rbo-usb-peripherals.sh` registers a local CUPS queue plus a localhost
eSCL URL for `sane-airscan`. mDNS, WS-Discovery, CUPS browsing, and
`saned` stay disabled, so plug-and-play never leaves the machine. The
full family list is in [docs/HARDWARE.md](docs/HARDWARE.md).

If any other USB thumb drive or USB disk is plugged in after boot,
Republic Ballot OS leaves it unmounted, records a tamper-evident audit
event, and shows a plain-English banner on the Precinct Tabulator
screen. The banner tells the poll worker to remove the drive and notify
the presiding judge, and it stays visible until the poll worker taps an
acknowledgment. USB scanners, printers, keyboards, mice, and the boot
stick do not raise that banner. See [docs/USB_STORAGE.md](docs/USB_STORAGE.md).

## Touchscreen kiosk

The live image includes `xserver-xorg-input-libinput` for modern capacitive
panels and `xserver-xorg-input-evdev` for older resistive or USB kiosk screens.
`unclutter` hides the pointer, and `.xinitrc` disables screen blanking and DPMS
so the display stays awake through election day.

Chromium launches with touch events enabled and pinch-zoom, overscroll
navigation, error dialogs, and update checks turned off. The kiosk UI uses
large touch targets and suppresses long-press context menus. Election and
precinct metadata come from the pre-loaded read-only election definition.
Poll workers type only their full names when confirming the clock at opening
and when locking the tally at closing. Those names are sealed in the audit
record and are not printed on the public tapes.

The default theme is a bright, high-contrast light theme. Poll workers can
toggle Light / Dark and A- / A+ text size without leaving the tap-only flow.

## Repository layout

```
crypto/          ML-DSA-87 signing, SHA3-256 audit log, shuffled CVRs, offline verifier
tabulator/       Ballot spec, OMR, scanner, printer, precinct session, RBO_DATA helper
ui/              Localhost-only kiosk (FastAPI + vanilla HTML/CSS/JS, light theme by default)
os-build/        Reproducible Debian minbase live-ISO pipeline and RBO_DATA mount notes
docs/            Hardware, scanner, printer, and unauthorized USB storage notes
demo/            Non-partisan sample election definition
tests/           pytest suite and printable test-ballot generator
```

## Quick-start

The kiosk runs on localhost. Production scanning requires a physical SANE USB
scanner. Unit tests use fixtures under `tests/` only; those helpers are not
copied into the live OS image.

Install the pinned constant-time `liboqs` runtime first, then the Python
packages. The signer loads `liboqs.so` through the small `crypto/liboqs.py`
`ctypes` wrapper.

```bash
sudo apt-get install cmake gcc make
sudo os-build/build-liboqs.sh --prefix /usr/local
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest
.venv/bin/python -m ui.app
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The kiosk page receives a
per-boot bearer token automatically; poll workers do not type it. That token
keeps the Chromium session tap-only. It is not a defense against another
process already running on the single-user kiosk: any local client that can
open `http://127.0.0.1:8080/` can read the token from the page. See
[SECURITY.md](SECURITY.md) for the local-kiosk threat model.

1. Confirm the integrity, air-gap, and public-key fingerprint status strip.
2. Read the on-screen date and time. Correct it on the same screen if needed.
   Two poll workers enter their full names and confirm. Scanning stays locked
   until that confirmation is sealed into the audit chain.
3. Tap **Open precinct and print zero tape**. Witnesses compare the full
   ML-DSA-87 SHA3-256 fingerprint on the tape with the kiosk status strip.
   The tape shows the validated date and time, handwritten initial and
   signature lines, and no typed poll-worker names.
4. Attach a SANE USB scanner and tap **Scan paper ballot**. If no scanner is
   present, the kiosk reports a hardware error and records no ballot.
   Driverless USB eSCL scanners appear after `ipp-usb` publishes a localhost
   endpoint; see [docs/HARDWARE.md](docs/HARDWARE.md).
5. Inspect the OMR overlay.
6. At close, any two poll workers on duty enter their full names, lock the
   day's tally, and print the closing tape. Download the signed bundle and
   tap **Verify bundle**.

The same verifier runs offline for a single bundle or a recovery directory:

```bash
.venv/bin/python -m crypto.verify_bundle var/session/precinct_bundle.json
.venv/bin/python -m crypto.verify_bundle /mnt/rbo-data
.venv/bin/python -m crypto.verify_bundle --inspect-sealed-workers --custody var/session/custody var/session/precinct_bundle.json
```

Generate a printable test ballot for OMR development or a paper logic-and-accuracy
test. This helper is confined to `tests/` and is excluded from the live OS:

```bash
.venv/bin/python tests/generate_ballot.py --out /tmp/ballot.png
```

## Ballot secrecy

The SHA3-256 hash-chained audit log records system and session events only:
boot clock checks, clock confirmation, precinct open, zero tape printed,
hardware or storage errors, unauthorized USB storage insertions, poll-worker
USB alert acknowledgments, closing sign-off, and precinct close. Each record
includes a strictly increasing sequence number and a kernel monotonic
timestamp. Per-ballot acceptance is not written as a timestamped audit event.
Poll-worker full names stay in a sealed audit envelope whose hash is chained;
the public tapes never print those names.

Cast Vote Records are **not** stored or exported in scan order. Before each
durable `part_XX/state.json` snapshot or the final bundle is hashed and
signed, the kiosk shuffles the full CVR list with
`secrets.SystemRandom().shuffle(...)`. Exported CVRs omit per-ballot
timestamps, sequential scan numbers, and `prev_hash` links. An observer who
notes voter arrival order therefore cannot map a published CVR back to a
voter.

## Public-key witnessing

At precinct open the kiosk generates an ephemeral ML-DSA-87 keypair. The
secret key stays in process memory and is never written to disk. The full
SHA3-256 fingerprint of the public key is printed prominently on the opening
zero tape beside bipartisan witness signature lines, repeated on the closing
tally tape, and shown in the kiosk status strip. Witnesses compare those
three copies so the RAM keypair is bound out-of-band to the physical machine.

## Power-loss recovery

Use a UPS plus the single Republic Ballot OS USB stick (16 GB minimum; 32 GB optional), which carries both the read-only OS and the auto-provisioned `RBO_DATA` partition:

| Volume | Role |
| --- | --- |
| Boot partition of the single USB stick | Read-only live image |
| `RBO_DATA` partition on the same USB stick | Per-ballot signed `state.json` snapshots |

`RBO_DATA` is mounted only from a partition of the USB drive that booted Republic Ballot OS. A second or separate USB stick labeled `RBO_DATA` is ignored and never mounted, so there is no second USB stick injection surface. For development, set `RBO_DATA_DIR`. The `RBO_DATA` partition is formatted as
**ext4** (journaling). Keep the live-image mount options `nosuid,nodev,noexec`.
FAT32 is a weaker choice for crash consistency. The live image mounts
**only** that label at `/mnt/rbo-data` with `nosuid,nodev,noexec` and leaves
random USB storage unmounted. Hotplug asks systemd to start
`rbo-data-mount.service` instead of running the mount helper directly from
udev. A separate udev rule asks systemd to record unauthorized USB storage
insertions for the kiosk banner and audit log. See
[os-build/RBO_DATA.md](os-build/RBO_DATA.md) and
[docs/USB_STORAGE.md](docs/USB_STORAGE.md).

On every accepted ballot the kiosk freshly shuffles **all** CVRs in the
current `part_XX`, signs the running snapshot with that part's ephemeral
ML-DSA-87 key, and atomically writes `part_XX/state.json` (`tmp` → `flush` →
`fsync` → `os.replace` → directory `fsync`). The ballot is committed in RAM
and shown as accepted only after that write succeeds. If `RBO_DATA` is
unplugged, read-only, or full, the kiosk fails closed and reports a storage
error.

If power drops mid-day, every already-accepted ballot remains in the last
complete `state.json`. After reboot the kiosk leaves prior `part_XX/`
directories untouched, starts clean with a **new** ephemeral keypair and a
new witnessed zero tape, and writes new ballots into `part_{XX+1}/`. The
status strip shows `Prior parts recovered: N ballots` so poll workers can
reconcile a single ambiguous in-flight ballot against the poll book. Paper
remains the source of truth.

## Localhost API hardening

FastAPI/uvicorn binds only to `127.0.0.1`. The kiosk rejects any `Host`
header other than `127.0.0.1:8080` or `localhost:8080`, disables CORS,
rejects unexpected `Origin` values, rejects browser `Sec-Fetch-Site:
cross-site` requests, and requires a per-boot bearer token generated with
`secrets.token_urlsafe(32)` on `/api/` routes. The token is injected into
the kiosk page so the Chromium session stays tap-only and seamless.

This is a **single-user, localhost, read-only Chromium kiosk**. The token
and fetch-site checks reduce browser CSRF and DNS-rebinding risk. They do
**not** authenticate one local process against another. A program already
running as the kiosk user can `GET /`, read
`<meta name="rbo-kiosk-token">`, and call the API. Physical control of the
precinct machine is the trust boundary for that case.

## Reproducible ISO build

The image builder uses Debian `minbase`, a pinned package list, and
`SOURCE_DATE_EPOCH`. `debootstrap --variant=minbase` does not pre-create
`/etc/modprobe.d/`, so the builder installs the network-module blacklist with
`install -D`.

The default pins are the verified 2026-12-19 `snapshot.debian.org` archives
`debian/20261219T143539Z` and `debian-security/20261219T173317Z`. Bookworm
is on LTS: the main `debian` snapshot still publishes `cups`
`2.4.2-3+deb12u9`, while `debian-security` publishes `2.4.2-3+deb12u11`.
The builder therefore adds the security mirror after debootstrap and refuses
to continue if installed `cups` is older than DLA-4952-1
`2.4.2-3+deb12u10`. `verify-image.sh --image` repeats that floor against
the SquashFS `dpkg` status. DLA-4952-1 is documented as covering
CVE-2025-58436, CVE-2025-61915, and CVE-2026-27447. CVE-2026-34990 is a
separate CUPS issue and is **not** claimed fixed by `2.4.2-3+deb12u10` or
`2.4.2-3+deb12u11`; see [SECURITY.md](SECURITY.md).

The builder compiles pinned `liboqs` 0.17.0 from a SHA-256-verified upstream
tarball on the build host and copies only the runtime shared library into the
chroot. Compilers stay off the final SquashFS image. `mksquashfs` is invoked
with explicit timestamps and `SOURCE_DATE_EPOCH` unset for that command so
deterministic SquashFS builds succeed on both 4.6.1+ and older tools.
`grub-mkrescue` writes a hybrid BIOS + UEFI ISO; the build fails if those boot
records are missing.

```bash
sudo apt-get install debootstrap squashfs-tools xorriso grub-pc-bin \
  grub-efi-amd64-bin mtools cmake gcc make
sudo SOURCE_DATE_EPOCH=1767225600 \
  MIRROR=https://snapshot.debian.org/archive/debian/20261219T143539Z/ \
  SECURITY_MIRROR=https://snapshot.debian.org/archive/debian-security/20261219T173317Z/ \
  os-build/build-iso.sh
os-build/verify-image.sh --policy
os-build/verify-image.sh --image os-build/out/republic-ballot-os-0.1.3-amd64.iso
```

The live image copies only the production runtime. `tests/`, printable
ballot-generator helpers, and any simulated scanner are excluded from the
SquashFS root. `verify-image.sh --policy` fails if demo or synthetic ballot
injection code appears in `ui/` or `tabulator/scanner.py`.

`build-iso.sh` writes `SHA256SUMS` and `SHA3-256SUMS` next to the ISO.
Two builds from the same tree, mirror snapshot, and epoch are intended to
produce comparable artifacts. Package contents still depend on the snapshot
mirror remaining available.

Policy verification does not require a completed ISO build:

```bash
os-build/verify-image.sh --policy
```

## Post-quantum verification workflow

1. At precinct open, the kiosk generates an ML-DSA-87 keypair. The secret key
   stays in process memory and is never written into the export bundle or
   onto `RBO_DATA`.
2. System events append to the SHA3-256 audit hash chain. On each accepted
   ballot the full CVR list is shuffled and written as signed `state.json`.
3. At precinct close, the kiosk shuffles the CVR list, canonicalizes the
   payload (election metadata, contests, audit log, shuffled CVRs, and tally),
   hashes it with SHA3-256, and signs those bytes with ML-DSA-87 using
   context `republic-ballot-os-ml-dsa-87`. Legacy ML-DSA-65 records use
   context `republic-ballot-os-v0.1.4`.
4. An auditor on a separate offline machine runs:

```bash
python -m crypto.verify_bundle precinct_bundle.json
python -m crypto.verify_bundle /path/to/RBO_DATA
python -m crypto.verify_bundle --require-cnsa2 precinct_bundle.json
```

By default the verifier accepts legacy ML-DSA-65 records and prints a warning.
Add `--require-cnsa2` when auditing post-upgrade elections to require ML-DSA-87
and reject every legacy ML-DSA-65 record.

The verifier checks, in order:

- bundle, running-state, or legacy checkpoint format and algorithm identifier
- payload SHA3-256
- ML-DSA-87 signature and public-key fingerprint
- audit-log hash chain (session bundles)
- shuffled CVR content hashes, with order-revealing fields rejected
- recomputed tally versus the declared tally
- for recovery directories: per-part status and combined verified totals

Any edited total, swapped CVR, restored scan-order metadata, broken audit
link, or altered signature fails verification.

FIPS 204 sizes used by this implementation (ML-DSA-87, NSA CNSA 2.0 / NIST
Category 5): public key 2592 bytes, secret key 4896 bytes, signature 4627 bytes.
Legacy v0.1.0–v0.1.4 ML-DSA-65 bundles (1952 / 4032 / 3309 bytes) remain
verifiable offline.

Signing uses Open Quantum Safe's compiled, constant-time C `liboqs`
implementation of FIPS 204 ML-DSA-87 (`OQS_SIG_alg_ml_dsa_87`). The Python
runtime talks to `liboqs.so` through the small `crypto/liboqs.py` `ctypes`
wrapper. Bundle format, shuffled CVRs, RAM-only secret keys, SHA3-256
public-key fingerprints, and the offline verifier are unchanged. Formal NIST
FIPS 140-3 or EAC laboratory certification remains a deploying jurisdiction's
certification step.

## OMR rules

| Observation | Software action |
| --- | --- |
| One firm mark, others blank | Count the mark |
| No marks in a contest | Record an undervote |
| More marks than allowed | Record an overvote and flag the ballot |
| Fill between blank and firm | Classify as marginal and flag the ballot |
| Flagged ballot | Exclude from official contest totals until poll workers adjudicate |

The engine does not guess voter intent.

## Security

Read [SECURITY.md](SECURITY.md) for the threat model, the air-gap checklist,
and the vulnerability reporting policy.

## License

[CC0 1.0 Universal](LICENSE). To the extent possible under law, the authors
have waived all copyright and related rights in this work.
