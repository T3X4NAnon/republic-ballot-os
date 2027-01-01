# Security Policy — Republic Ballot OS

Republic Ballot OS is a public reference design for an air-gapped, read-only
paper-ballot optical scanner and tabulator. This document describes the threat
model, the air-gap verification checklist, and how to report vulnerabilities.

## Threat model

### Assets

- Paper ballots and the optical images derived from them
- Cast Vote Records (CVRs) and precinct contest totals
- Ballot secrecy: the unlinkability of a published CVR from voter arrival order
- The SHA3-256 hash-chained audit log of system and session events
- The ML-DSA-87 precinct signing key and exported tally bundle
- Signed `RBO_DATA` per-ballot `state.json` snapshots used after a power loss
- The boot image and application code that produce those records

### Adversaries

- An insider with physical access to the precinct scanner after polls open
- A person who substitutes a USB stick, printer, or scanner
- Malware introduced on removable media used to export a signed bundle
- A browser or remote page that tries to call the kiosk API without the boot token
- A remote attacker who can reach the machine only if the air gap fails
- A later quantum adversary who can break classical signatures (RSA, ECDSA)
- An observer who notes voter order and later inspects an exported CVR list

### In scope

- Silent alteration of a CVR, tally, audit-log record, or running `state.json` snapshot
- Forgery of a precinct bundle signature
- Accidental counting of overvotes or marginal marks
- Injection of synthetic or simulated ballots into the precinct tally
- Silent insertion of an unauthorized USB storage device after boot
- BIOS clock spoofing used to scan ballots before opening or after closing
- Reordering audit events by changing only the wall clock
- Boot of a writable or networked system that can exfiltrate ballot images
- Publication of CVRs in scan order, with timestamps or sequential scan numbers
- Substitution of an unwitnessed signing key
- DNS-rebinding, cross-site browser requests, or unauthenticated localhost
  calls against the kiosk API from a browser context
- Verification of a bundle or multi-part recovery directory on a separate
  offline workstation

### Local kiosk threat model

The precinct UI is a single-user, read-only Chromium kiosk bound to
`127.0.0.1:8080`. `GET /` injects the per-boot bearer token into
`<meta name="rbo-kiosk-token">` so poll workers never type a secret.

That design assumes one trusted kiosk user on a physically controlled
machine:

- Binding, the `Host` allow-list, disabled CORS, `Origin` checks, and
  `Sec-Fetch-Site` checks reduce DNS-rebinding and browser CSRF risk.
- The bearer token stops a browser page that cannot read the kiosk HTML
  from calling `/api/` routes.
- The token is **not** a local-process authentication boundary. Any process
  that can open a TCP connection to `127.0.0.1:8080` can request `GET /`,
  read the token, and call the API. On this appliance that process is
  already inside the single-user kiosk trust boundary.
- Passing the token only at Chromium launch would not change that local
  process model, and it would break the current tap-only page load and the
  existing kiosk tests that read the injected token.

### CUPS CVE-2026-34990

Debian LTS DLA-4952-1 (29 November 2026) updated Bookworm `cups` to
`2.4.2-3+deb12u10` for CVE-2025-58436, CVE-2025-61915, and CVE-2026-27447.
The image builder now requires installed `cups` `>= 2.4.2-3+deb12u10` from
a post-2026-11-29 `debian-security` snapshot.

CVE-2026-34990 is a separate upstream CUPS issue: a local unprivileged user
can coerce `cupsd` into sending a reusable `Authorization: Local` token to
an attacker-controlled localhost IPP service. Debian LTS has **not**
confirmed that CVE as fixed in `2.4.2-3+deb12u10` or the later
`2.4.2-3+deb12u11` regression update. This repository does not claim
otherwise.

Until Debian LTS lists CVE-2026-34990 as fixed, residual risk is reduced
in depth by the air-gapped single-user kiosk. The companion printer-driver
overlay keeps `cupsd` on localhost and `/run/cups/cups.sock`, and limits
`ipp-usb` listeners to ports `60000`–`65535`. Those CUPS and IPP-USB
controls reduce exposure; they are not a substitute for an upstream or
Debian LTS patch.

### Out of scope for v0.1.3

- Ballot stuffing or chain-of-custody failures before a ballot is scanned
- Physical coercion of election officials
- Compromised silicon, firmware implants, or a malicious display
- Formal NIST FIPS 140-3 or EAC laboratory certification under any particular
  election statute
- Recovery of a ballot that was physically halfway through the scanner at the exact instant of power loss
- Stopping a malicious process that already runs as the kiosk user on the
  precinct machine

### Design responses

| Risk | Reference control |
| --- | --- |
| Remote intrusion | No NetworkManager, wpa_supplicant, OpenSSH, Bluetooth, or wireless firmware; kernel NIC and Wi-Fi modules blacklisted; `avahi-daemon`, `cups-browsed`, and `saned` masked; CUPS and `ipp-usb` bound to localhost |
| Persistent malware | Read-only SquashFS root; writes land in a RAM overlay and disappear at power-off |
| Record tampering | Append-only SHA3-256 hash chain for system/session audit events; ML-DSA-87 signatures on shuffled CVR sets |
| Ballot secrecy | CVRs shuffled with `secrets.SystemRandom().shuffle` on every durable snapshot and in the final export; timestamps, sequential scan numbers, and per-ballot `prev_hash` links omitted |
| Key substitution | Full ML-DSA-87 public-key SHA3-256 fingerprint printed on the opening zero tape, repeated on the closing tape, and shown in the kiosk status strip for witness comparison |
| Power loss | UPS plus writable `RBO_DATA` volume; fsync-flushed signed shuffled `state.json` after every accepted ballot; reboot starts a new witnessed keypair as the next part |
| Local API abuse | Bind `127.0.0.1` only; strict `Host` allow-list; CORS disabled; `Origin` and `Sec-Fetch-Site` checks; per-boot bearer token injected into the kiosk page. This is browser/CSRF hardening on a single-user localhost kiosk, not local-process authentication |
| Signature forgery after quantum attack | NSA CNSA 2.0 / NIST FIPS 204 Level 5 ML-DSA-87 signatures on the exported precinct bundle and per-ballot running snapshots (with offline verification compatibility for legacy v0.1.0–v0.1.4 ML-DSA-65 bundles) |
| Ambiguous marks | OMR flags marginal and overvote ballots for bipartisan adjudication |
| Undetected software swap | SHA3-256 self-check of application files; SHA256 and SHA3-256 image manifests |
| Synthetic ballot injection | Production scanning accepts only a physical SANE USB scanner; missing hardware fails closed; test ballot generators stay in `tests/` and are excluded from the live image |
| Unauthorized USB storage | After boot, only the pinned boot stick is accepted as USB storage. Any other USB disk stays unmounted, is recorded in the SHA3-256 audit chain, and raises a poll-worker banner until acknowledged. USB scanners, printers, and HID devices do not raise that banner |
| BIOS clock spoofing | No NTP, GPS, or RF time source. Two poll workers confirm the on-screen date and time before opening. Wall-clock regression or an out-of-window clock records `CLOCK_REGRESSION` or `CLOCK_OUT_OF_WINDOW` and requires two-worker review. Audit order also uses sequence numbers and `CLOCK_MONOTONIC` |
| Tally lock and sealed names | Opening and closing each require two distinct poll-worker full names. Closing workers need not be the opening pair. Names are sealed into the hash chain and omitted from public tapes. Closing permanently locks that session's tally against further scans |
| Secret-key leakage | ML-DSA-87 private key remains in RAM and is never written to disk |

Signing uses Open Quantum Safe's compiled, constant-time C `liboqs`
implementation of FIPS 204 ML-DSA-87. The live image contains only the runtime
shared library. Formal NIST FIPS 140-3 or EAC laboratory certification remains
a deploying jurisdiction's certification step.

## Election Day media SOP

1. Boot from the physically locked, write-protected OS stick.
2. Keep the machine on a UPS.
3. Use one single USB stick only (16 GB minimum; 32 GB optional). On first boot, Republic Ballot OS
   creates the `ext4` `RBO_DATA` partition on that same boot USB drive and
   mounts it with `nosuid,nodev,noexec`. `RBO_DATA` is accepted only from a
   partition of the exact USB drive that booted the system; an `RBO_DATA`
   volume on any other USB stick or disk is logged and never mounted, so
   there is no second USB stick injection surface. Other USB storage stays
   unmounted. If another USB drive is inserted after boot, the kiosk shows
   a plain-English alert, records the blocked insertion, and keeps the
   banner until a poll worker acknowledges it. The OS boot partition stays
   read-only. See [docs/USB_STORAGE.md](docs/USB_STORAGE.md).
4. Confirm the on-screen date and time with two poll workers, then witness the
   opening zero tape, including the full public-key fingerprint and the
   handwritten initial and signature lines. Typed names are not printed.
5. If power fails, leave prior `RBO_DATA` `part_XX/` directories untouched.
   After reboot, read the status-strip count `Prior parts recovered: N ballots`,
   reconcile a single ambiguous in-flight ballot against the poll book and
   ballot box, print and witness a new zero tape, and continue as the next
   part. Paper remains the source of truth.
6. Verify every part offline and confirm the combined totals against paper.

### Residual NAND wear-leveling risk

Atomic `os.replace()` plus a fresh CSPRNG shuffle on every ballot protects
the filesystem-level record. Unencrypted USB flash still has a residual
risk: the NAND flash translation layer may retain historical raw blocks, so
an attacker who later carves the stick could diff snapshot `N` against
snapshot `N-1` and infer voter order. Treat `RBO_DATA` with the same
physical chain of custody as the paper ballot box. After close, export the
signed records to read-only archive media and securely retire or destroy
`RBO_DATA`. Offline county public-key snapshot encryption is the planned
future cryptographic upgrade for this residual risk.

## Air-gap verification checklist

Complete this checklist on every precinct machine before polls open. Record
the results on the opening zero tape envelope.

### Firmware and hardware

- [ ] Machine is a commodity x86_64 PC with a wired USB scanner and USB or
      thermal printer only
- [ ] UPS is online and sized for the precinct kit
- [ ] Ethernet cable is unplugged
- [ ] Wi-Fi and Bluetooth are disabled in BIOS/UEFI
- [ ] Intel AMT / ME, AMD DASH, and any vendor remote-management console are
      disabled
- [ ] Boot order is locked to the verified Republic Ballot OS media
- [ ] USB boot from unverified media is disabled after the live image is inserted
- [ ] Chassis is sealed or witnessed; unused ports are blocked
- [ ] Only the single Republic Ballot OS USB stick (16 GB minimum; 32 GB optional) is used; no second
      USB storage stick is attached
- [ ] `RBO_DATA` is the auto-created partition on that same boot USB stick
- [ ] Plugging in a spare USB thumb drive leaves it unmounted, shows the
      unauthorized USB banner, and records an audit event; USB scanners,
      printers, keyboards, and mice do not raise that banner

### Image and boot

- [ ] `os-build/verify-image.sh --image <iso>` reports PASS
- [ ] SHA-256 and SHA3-256 of the ISO match the published manifests
- [ ] Live media is write-protected
- [ ] Boot command line includes `boot=live toram`
- [ ] Root filesystem is SquashFS and mounted read-only
- [ ] If used, `RBO_DATA` is mounted read-write at `/mnt/rbo-data` and no
      other USB storage is mounted

### Runtime

- [ ] `os-build/verify-image.sh --policy` reports PASS on the source tree used
      to build the image
- [ ] `/etc/modprobe.d/no-network.conf` is present
- [ ] `lsmod` shows no Ethernet, Wi-Fi, or Bluetooth modules
- [ ] `ip link` shows only `lo`, or networking tools are absent
- [ ] NetworkManager, wpa_supplicant, sshd, and bluetoothd are not installed
- [ ] `avahi-daemon`, `cups-browsed`, and `saned` are masked or absent
- [ ] CUPS listens only on `127.0.0.1:631` and `/run/cups/cups.sock`; printer browsing is off
- [ ] `docs/HARDWARE.md` records that `CVE-2026-34990` is not closed by Bookworm `DLA-4952-1`
- [ ] USB scanners and printers enumerate locally; no LAN or mDNS discovery is required
- [ ] Kiosk UI is reachable only at `http://127.0.0.1:8080`
- [ ] Requests with a foreign `Host` header, a cross-site `Sec-Fetch-Site`,
      or without the kiosk bearer token are rejected
- [ ] The scan screen offers only **Scan paper ballot**; no demo or simulated scan control is present
- [ ] A scan with no SANE USB scanner attached fails with a hardware error and records no CVR
- [ ] Status bar SHA3-256 self-check matches the expected application digest
- [ ] Status strip shows the full ML-DSA-87 public-key fingerprint after open
- [ ] Opening zero tape shows every contest at zero
- [ ] Opening zero tape prints the full public-key fingerprint
- [ ] Two witnesses sign the zero tape and confirm the fingerprint matches the
      kiosk status strip

### Close of polls

- [ ] Closing tally tape is printed and signed by two witnesses
- [ ] Closing tape repeats the same public-key fingerprint as the zero tape
- [ ] Signed bundle is exported to write-once or witnessed media
- [ ] `python -m crypto.verify_bundle precinct_bundle.json` reports PASS on a
      separate offline verifier
- [ ] If `RBO_DATA` was used, `python -m crypto.verify_bundle /mnt/rbo-data`
      reports per-part PASS and combined verified totals
- [ ] Paper ballots, tapes, and the bundle are sealed together

## Boot-time OS hash self-verification and honest limits

Starting in v0.1.3, `rbo-os-verify.service` computes the live SHA-256 and
SHA3-256 hashes of `filesystem.squashfs` before `republic-ballot-kiosk.service`
starts, compares them against the manifest embedded at build time in the
initramfs and live medium, and halts kiosk startup on any mismatch. The
live-computed hashes are displayed in the kiosk status strip and printed on
the witnessed Opening Zero Tape.

**Honest auditor boundary:** Self-verification catches bad USB flashes, bit
rot, and casual tampering of the SquashFS image. It cannot by itself defeat an
adversary who replaces *both* the SquashFS image and the verifier/initramfs to
print a forged pass message. Closing that loop requires two external steps:
(1) witnesses comparing the OS hashes printed on the Zero Tape against the
published release manifest, and (2) independently hashing the USB media on a
separate offline computer before polls open and after polls close.

## Software Bill of Materials (SBOM)

Every v0.1.3 ISO build generates a deterministic JSON SBOM
(`republic-ballot-os-0.1.3-amd64.sbom.json`) listing every installed Debian
package (`dpkg-query`), every Python package in the kiosk virtualenv, the
pinned `liboqs` version and tarball SHA-256, the SHA-256 of the staged
`liboqs.so` runtime copied into the live image, and the exact Debian snapshot
timestamps.

## Vulnerability reporting

Report suspected vulnerabilities privately. Do not open a public issue for an
unfixed flaw that could affect an election.

1. **Email:** Send a report to `info@republicballot.org`.
2. **GitHub Security Advisories:** Submit a private advisory at
   `https://github.com/T3X4NAnon/republic-ballot-os/security/advisories/new`.

### Scope and response process

- **In scope:** Air-gap bypasses, cryptographic or ML-DSA-87 signing flaws,
  OMR tabulation errors, `RBO_DATA` auto-provisioning or mount-safety bugs,
  boot-time hash verification bypasses, localhost kiosk API hardening, and
  reproducible ISO build integrity.
- **What to include:** Affected version, impact summary, and a minimal
  reproduction that contains no real voter data.
- **Timeline:** Reports are acknowledged within 7 days, triaged with a clear
  remediation target, and published transparently in the project changelog
  and security audit log once a fix is verified.

### Cryptographic verification steps

```bash
sha256sum -c SHA256SUMS
python3 -c "import hashlib, pathlib; print(hashlib.sha3_256(pathlib.Path('republic-ballot-os-0.1.3-amd64.iso').read_bytes()).hexdigest())"
os-build/verify-image.sh --policy
os-build/verify-image.sh --image os-build/out/republic-ballot-os-0.1.3-amd64.iso
```

This project is a public-domain reference implementation. It is provided
without warranty. Jurisdictions remain responsible for certification, chain of
custody, and election procedure.
