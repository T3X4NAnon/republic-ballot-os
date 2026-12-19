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
4. Flags overvotes and marginal marks for bipartisan human adjudication.
5. Writes Cast Vote Records to a SHA3-256 hash-chained ledger.
6. Prints opening, batch, and closing paper audit tapes.
7. Signs the precinct bundle with NIST FIPS 204 **ML-DSA-65**.
8. Verifies that bundle offline: signature, hash chains, and CVR-to-tally math.

```mermaid
flowchart LR
  Ballot[Hand-marked paper ballot] --> Scanner[USB SANE scanner]
  Scanner --> OMR[Fiducial + OMR engine]
  OMR -->|valid / undervote| CVR[CVR ledger]
  OMR -->|overvote / marginal| Adj[Bipartisan adjudication]
  CVR --> Chain[SHA3-256 hash chain]
  Chain --> Tape[CUPS paper audit tape]
  Chain --> Sign[ML-DSA-65 precinct signature]
  Sign --> Bundle[Exported precinct bundle]
  Bundle --> Verify[Offline verifier]
  OMR --> UI[Localhost kiosk UI]
```

## Hardware requirements

| Role | Reference hardware |
| --- | --- |
| Tabulator PC | Commodity x86_64 desktop or mini-PC, preferably assembled in the United States, 4 GB RAM minimum, USB 3 ports |
| Scanner | USB SANE-compatible flatbed **or** high-speed duplex ADF sheet-fed scanner |
| Display | USB or HDMI touchscreen kiosk panel, or a conventional monitor with a mouse |
| Printer | CUPS-supported laser printer or USB/serial thermal receipt printer |
| Media | Write-protected USB stick for the live ISO; separate witnessed media for the signed bundle |
| Network | None. Unplug Ethernet. Disable Wi-Fi, Bluetooth, and remote-management firmware |

The live image omits NetworkManager, wpa_supplicant, OpenSSH, Bluetooth, and
wireless firmware. Kernel network modules are blacklisted in
`os-build/modprobe.d/no-network.conf`.

## Touchscreen kiosk

The live image includes `xserver-xorg-input-libinput` for modern capacitive
panels and `xserver-xorg-input-evdev` for older resistive or USB kiosk screens.
`unclutter` hides the pointer, and `.xinitrc` disables screen blanking and DPMS
so the display stays awake through election day.

Chromium launches with touch events enabled and pinch-zoom, overscroll
navigation, error dialogs, and update checks turned off. The kiosk UI uses
large touch targets and suppresses long-press context menus. The workflow is
tap-only: election and precinct metadata come from the pre-loaded read-only
election definition, so poll workers never type on the machine.

## Repository layout

```
crypto/          ML-DSA-65 signing, SHA3-256 audit log, offline verifier
tabulator/       Ballot spec, OMR, scanner, printer, precinct session
ui/              Localhost-only kiosk (FastAPI + vanilla HTML/CSS/JS, light theme by default)
os-build/        Reproducible Debian minbase live-ISO pipeline
demo/            Non-partisan sample election definition
tests/           pytest suite and printable test-ballot generator
```

## Quick-start

The kiosk runs on localhost. Production scanning requires a physical SANE USB
scanner. Unit tests use fixtures under `tests/` only; those helpers are not
copied into the live OS image.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest
.venv/bin/python -m ui.app
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080).

1. Confirm the integrity and air-gap status bar.
2. Tap **Open precinct and print zero tape** and review the zero tape.
3. Attach a SANE USB scanner and click **Scan paper ballot**. If no scanner is
   present, the kiosk reports a hardware error and records no ballot.
4. Inspect the OMR overlay and the live CVR hash.
5. Close the precinct, download the signed bundle, and click **Verify bundle**.

The same verifier runs offline:

```bash
.venv/bin/python -m crypto.verify_bundle var/session/precinct_bundle.json
```

Generate a printable test ballot for OMR development or a paper logic-and-accuracy
test. This helper is confined to `tests/` and is excluded from the live OS:

```bash
.venv/bin/python tests/generate_ballot.py --out /tmp/ballot.png
```

## Reproducible ISO build

The image builder uses Debian `minbase`, a pinned package list, and
`SOURCE_DATE_EPOCH`.

```bash
sudo apt-get install debootstrap squashfs-tools xorriso
sudo SOURCE_DATE_EPOCH=1767225600 MIRROR=https://snapshot.debian.org/archive/debian/20250601T000000Z/ \
  os-build/build-iso.sh
os-build/verify-image.sh --policy
os-build/verify-image.sh --image os-build/out/republic-ballot-os-0.1.0-amd64.iso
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

1. At precinct open, the kiosk generates an ML-DSA-65 keypair. The secret key
   stays in process memory and is never written into the export bundle.
2. Each scan appends a CVR and an audit event. Every record stores `prev_hash`
   and a SHA3-256 `hash` of its canonical JSON.
3. At precinct close, the kiosk canonicalizes the payload (election metadata,
   contests, audit log, CVRs, and tally), hashes it with SHA3-256, and signs
   those bytes with ML-DSA-65 using context `republic-ballot-os-v0.1.0`.
4. An auditor on a separate offline machine runs:

```bash
python -m crypto.verify_bundle precinct_bundle.json
```

The verifier checks, in order:

- bundle format and algorithm identifier
- payload SHA3-256
- ML-DSA-65 signature and public-key fingerprint
- audit-log hash chain
- CVR hash chain
- recomputed tally versus the declared tally

Any edited total, swapped CVR, broken chain link, or altered signature fails
verification.

FIPS 204 sizes used by this implementation: public key 1952 bytes, secret key
4032 bytes, signature 3309 bytes.

The signing library in v0.1.0 is the pure-Python `dilithium-py` package so the
path is easy to install and audit. It is an educational implementation and is
not constant-time. Production deployments should substitute a validated
ML-DSA-65 implementation that keeps the same bundle format.

## OMR rules

| Observation | Software action |
| --- | --- |
| One firm mark, others blank | Count the mark |
| No marks in a contest | Record an undervote |
| More marks than allowed | Record an overvote and flag the ballot |
| Fill between blank and firm | Classify as marginal and flag the ballot |
| Flagged ballot | Exclude from official contest totals until humans adjudicate |

The engine does not guess voter intent.

## Security

Read [SECURITY.md](SECURITY.md) for the threat model, the air-gap checklist,
and the vulnerability reporting policy.

## License

[CC0 1.0 Universal](LICENSE). To the extent possible under law, the authors
have waived all copyright and related rights in this work.
