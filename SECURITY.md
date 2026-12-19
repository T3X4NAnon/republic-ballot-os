# Security Policy — Republic Ballot OS

Republic Ballot OS is a public reference design for an air-gapped, read-only
paper-ballot optical scanner and tabulator. This document describes the threat
model, the air-gap verification checklist, and how to report vulnerabilities.

## Threat model

### Assets

- Paper ballots and the optical images derived from them
- Cast Vote Records (CVRs) and precinct contest totals
- The SHA3-256 hash-chained audit log
- The ML-DSA-65 precinct signing key and exported tally bundle
- The boot image and application code that produce those records

### Adversaries

- An insider with physical access to the precinct scanner after polls open
- A person who substitutes a USB stick, printer, or scanner
- Malware introduced on removable media used to export a signed bundle
- A remote attacker who can reach the machine only if the air gap fails
- A later quantum adversary who can break classical signatures (RSA, ECDSA)

### In scope

- Silent alteration of a CVR, tally, or audit-log record
- Forgery of a precinct bundle signature
- Accidental counting of overvotes or marginal marks
- Injection of synthetic or simulated ballots into the precinct tally
- Boot of a writable or networked system that can exfiltrate ballot images
- Verification of a bundle on a separate offline workstation

### Out of scope for v0.1.0

- Ballot stuffing or chain-of-custody failures before a ballot is scanned
- Physical coercion of election officials
- Compromised silicon, firmware implants, or a malicious display
- Formal certification under any particular election statute
- Side-channel resistance of the pure-Python ML-DSA-65 reference library

### Design responses

| Risk | Reference control |
| --- | --- |
| Remote intrusion | No NetworkManager, wpa_supplicant, OpenSSH, Bluetooth, or wireless firmware; kernel NIC and Wi-Fi modules blacklisted |
| Persistent malware | Read-only SquashFS root; writes land in a RAM overlay and disappear at power-off |
| Record tampering | Append-only SHA3-256 hash chains for the audit log and CVR ledger |
| Signature forgery after quantum attack | NIST FIPS 204 ML-DSA-65 signatures on the exported precinct bundle |
| Ambiguous marks | OMR flags marginal and overvote ballots for bipartisan human adjudication |
| Undetected software swap | SHA3-256 self-check of application files; SHA256 and SHA3-256 image manifests |
| Synthetic ballot injection | Production scanning accepts only a physical SANE USB scanner; missing hardware fails closed; test ballot generators stay in `tests/` and are excluded from the live image |

The pure-Python `dilithium-py` implementation is used so any auditor can install
and read the signing path. It is not constant-time. A deploying jurisdiction
should replace it with a validated ML-DSA-65 implementation that preserves the
bundle format.

## Air-gap verification checklist

Complete this checklist on every precinct machine before polls open. Record
the results on the opening zero tape envelope.

### Firmware and hardware

- [ ] Machine is a commodity x86_64 PC with a wired USB scanner and USB or
      thermal printer only
- [ ] Ethernet cable is unplugged
- [ ] Wi-Fi and Bluetooth are disabled in BIOS/UEFI
- [ ] Intel AMT / ME, AMD DASH, and any vendor remote-management console are
      disabled
- [ ] Boot order is locked to the verified Republic Ballot OS media
- [ ] USB boot from unverified media is disabled after the live image is inserted
- [ ] Chassis is sealed or witnessed; unused ports are blocked

### Image and boot

- [ ] `os-build/verify-image.sh --image <iso>` reports PASS
- [ ] SHA-256 and SHA3-256 of the ISO match the published manifests
- [ ] Live media is write-protected
- [ ] Boot command line includes `boot=live toram`
- [ ] Root filesystem is SquashFS and mounted read-only

### Runtime

- [ ] `os-build/verify-image.sh --policy` reports PASS on the source tree used
      to build the image
- [ ] `/etc/modprobe.d/no-network.conf` is present
- [ ] `lsmod` shows no Ethernet, Wi-Fi, or Bluetooth modules
- [ ] `ip link` shows only `lo`, or networking tools are absent
- [ ] NetworkManager, wpa_supplicant, sshd, and bluetoothd are not installed
- [ ] Kiosk UI is reachable only at `http://127.0.0.1:8080`
- [ ] The scan screen offers only **Scan paper ballot**; no demo or simulated scan control is present
- [ ] A scan with no SANE USB scanner attached fails with a hardware error and records no CVR
- [ ] Status bar SHA3-256 self-check matches the expected application digest
- [ ] Opening zero tape shows every contest at zero
- [ ] Two witnesses sign the zero tape

### Close of polls

- [ ] Closing tally tape is printed and signed by two witnesses
- [ ] Signed bundle is exported to write-once or witnessed media
- [ ] `python -m crypto.verify_bundle precinct_bundle.json` reports PASS on a
      separate offline verifier
- [ ] Paper ballots, tapes, and the bundle are sealed together

## Vulnerability reporting

Report suspected vulnerabilities privately. Do not open a public issue for an
unfixed flaw that could affect an election.

1. Use GitHub private vulnerability reporting on
   `T3X4NAnon/republic-ballot-os` when it is enabled.
2. If private reporting is unavailable, contact the repository owner through
   the GitHub account `T3X4NAnon` and request a confidential channel.

Include the affected version, a description of the impact, and a minimal
reproduction that does not contain live voter data. You should receive an
acknowledgement within seven days. Please allow a reasonable remediation
window before public disclosure.

This project is a public-domain reference implementation. It is provided
without warranty. Jurisdictions remain responsible for certification, chain of
custody, and election procedure.
