# Offline scanner and printer support

Republic Ballot OS is an air-gapped, read-only live image. Scanning and
printing use locally attached USB devices only. The image ships open-source
Debian Bookworm `main` drivers from the pinned snapshots
`https://snapshot.debian.org/archive/debian/20261219T143539Z/` and
`https://snapshot.debian.org/archive/debian-security/20261219T173317Z/`.
It does not install `contrib`, `non-free`, or `non-free-firmware`
packages, vendor driver downloads, or wireless printer firmware.

This note is for county clerks, precinct technicians, and auditors who need
to know which office machines work, and how USB plug-and-play behaves with
the network unplugged.

## What poll workers do

1. Boot the verified live ISO. Leave Ethernet unplugged.
2. Connect the ballot scanner and the audit-tape printer by USB.
3. Wait a few seconds. The live image registers local USB queues and
   localhost IPP-USB endpoints automatically.
4. Confirm the on-screen date and time. Two poll workers enter their full
   names. If the clock is wrong, correct it on the same screen. Do not use
   BIOS menus, network time, GPS, or radio clocks.
5. Open the precinct. If no SANE scanner is present, scanning fails closed
   and no Cast Vote Record is stored.
6. Print the opening zero tape. Witnesses compare the ML-DSA-87 fingerprint
   on the tape with the kiosk status strip. Poll workers initial and sign
   the tape by hand. Typed names are not printed.

No printer or scanner setup wizard is required.

USB scanners and printers may be plugged in after boot. A spare USB thumb
drive must not be plugged in. If one is inserted, Republic Ballot OS leaves
it unmounted and shows an unauthorized-USB banner. See
[USB_STORAGE.md](USB_STORAGE.md).

## How USB and IPP-USB work offline

Two local paths cover almost every precinct device:

| Path | Used for | Network needed? |
| --- | --- | --- |
| Native USB SANE backends, including `hpaio` for HP multifunction scanners | Flatbed and ADF ballot scanners | No |
| Native USB CUPS backends plus the PPD and raster drivers listed below | Laser, inkjet, and thermal audit printers | No |
| `ipp-usb` on `127.0.0.1` | Modern driverless IPP Everywhere printers and eSCL scanners on USB MFPs | No |

`ipp-usb` takes a USB printer or multifunction device and exposes it as a
loopback HTTP service. CUPS prints to `ipp://127.0.0.1:<port>/ipp/print`.
`sane-airscan` scans `http://127.0.0.1:<port>/eSCL`. Ports stay in the
60000–65535 range and are bound to `127.0.0.1` only. The registration
helper rejects every other local URI, including `file:` queues and
localhost listeners outside that port range.

The helper `rbo-usb-peripherals.sh` watches USB plug events and
`/var/ipp-usb/dev/*.state`. It creates a local CUPS queue and writes the
matching eSCL URL into `/etc/sane.d/airscan.d/`. That is how driverless
USB machines appear to `scanimage -L` and `lp` with Avahi masked.

## Air-gap rules for printers and scanners

These controls stay in force on every live boot:

- Ethernet, Wi-Fi, Bluetooth, and WWAN kernel modules are blacklisted.
- NetworkManager, wpa_supplicant, OpenSSH, Bluetooth, and wireless firmware
  are absent.
- `avahi-daemon` is a hard dependency of the `ipp-usb` package, so the
  package may be present. The `avahi-daemon.service` and
  `avahi-daemon.socket` units are masked to `/dev/null`. No mDNS listener
  runs.
- `cups-browsed` is purged if a dependency pulled it in, and its unit is
  masked.
- `saned.socket` is masked so the SANE network daemon cannot listen on
  TCP 6566.
- CUPS listens on `127.0.0.1:631` and `/run/cups/cups.sock`. Browsing is
  off. SNMP LAN discovery is disabled. The CUPS web interface is off.
- `ipp-usb` sets `interface = loopback` and `dns-sd = disable`.
- `sane-airscan` sets `discovery = disable` and `ws-discovery = off`.
- Compilers, `wget`, and full `hplip` stay off the live image.

Auditors can confirm the policy on the source tree with
`os-build/verify-image.sh --policy`.

## CVE-2026-34990 and CUPS defense-in-depth

`CVE-2026-34990` is an April 2026 upstream CUPS issue. On affected
schedulers, a local client can coerce `cupsd` into sending a reusable
localhost `Authorization: Local` token to an attacker-controlled IPP
listener, then use that token to persist a `file:` printer queue and
overwrite files as root. Upstream later addressed the scheduler bug in
CUPS 2.4.17.

This live image is built from the verified 2026-12-19 pins
`SNAPSHOT_STAMP=20261219T143539Z` and
`SECURITY_SNAPSHOT_STAMP=20261219T173317Z`. The main `debian` snapshot
still publishes `cups` `2.4.2-3+deb12u9`. Bookworm LTS updates come from
`debian-security`, which publishes `cups` `2.4.2-3+deb12u11`.
Debian LTS advisory `DLA-4952-1` set the floor at
`cups` `2.4.2-3+deb12u10` for other CUPS issues. **`DLA-4952-1`,
`2.4.2-3+deb12u10`, and `2.4.2-3+deb12u11` do not close
`CVE-2026-34990`.** Debian’s tracker still treats Bookworm `cups` as
vulnerable to this CVE. This repository does not claim that any current
Bookworm CUPS package remediates it.

Until a pinned, reviewed Bookworm update actually fixes the scheduler
bug, Republic Ballot OS relies on defense-in-depth:

- The precinct machine stays air-gapped. Ethernet, Wi-Fi, Bluetooth, and
  remote administration stay disabled.
- `cupsd` listens only on `127.0.0.1:631` and `/run/cups/cups.sock`.
- The CUPS systemd socket drop-in resets `ListenStream=` and then binds
  only those two local endpoints.
- `FileDevice No` keeps `file:` printer URIs disabled.
- `WebInterface No` removes the CUPS web UI from the kiosk.
- Print and admin operations require `@SYSTEM` and localhost.
- `republic-ballot-kiosk.service` runs as `User=root` `Group=root`.
  `cups-files.conf` sets `SystemGroup root lpadmin`, and `cupsd.conf`
  uses `AuthType Default` so the root kiosk can print without a password
  prompt.
- `rbo-usb-peripherals.sh` creates IPP queues only for
  `ipp://127.0.0.1:<port>/ipp/print` when `<port>` is an integer in
  `60000`–`65535`. It refuses `file:` URIs and any other local listener.
- `cups-browsed` is purged or masked. Printer sharing and browsing stay
  off.

These controls reduce the chance that a coerced or unexpected local URI
can reach `cupsd`. They are mitigations. They are not a vendor patch for
`CVE-2026-34990`.

## Scanner families

Production scanning accepts only a physical SANE device. The live image
includes:

| Package | Role |
| --- | --- |
| `sane-utils`, `libsane1`, `libsane-common` | SANE tools and the USB backends shipped with `sane-backends` |
| `libsane-hpaio` | HP LaserJet, OfficeJet, and PageWide multifunction scanners over USB |
| `sane-airscan` | Driverless eSCL scanning of USB devices through `ipp-usb` |
| `ipp-usb` | Localhost bridge for IPP-over-USB printers and scanners |

Native SANE USB backends cover a large set of Canon, Epson, HP, Brother,
Fujitsu, Plustek, Avision, and similar sheet-fed or flatbed scanners that
already have an open-source backend in Bookworm `main`.

Driverless eSCL over `ipp-usb` covers current USB multifunction fleets from
HP, Canon, Epson, Brother, Xerox, Ricoh, Kyocera, and Lexmark when the
device speaks IPP-over-USB. WS-Discovery and LAN eSCL are turned off
because they are network protocols.

`libsane-hpaio` is included. The full `hplip` metapackage is not: it depends
on `wget` and a desktop stack the precinct image does not need. USB HP
scanning and printing still work through `hpaio`, `hpcups`, `hpijs`, and
the HP PostScript PPDs.

A scanner that needs a proprietary `non-free` plugin, a Windows-only TWAIN
driver, or a network share is outside this image.

## Printer families

CUPS prints opening and closing audit tapes. The live image keeps
`cups`, `cups-client`, `cups-filters`, and `ipp-usb`, then adds open-source
PPD collections and model drivers:

| Package | Office families covered |
| --- | --- |
| `cups-filters` | Raster, PDF, and IPP Everywhere filters used by driverless and classic queues |
| `openprinting-ppds` | OpenPrinting PostScript PPDs for many office lasers |
| `foomatic-db-compressed-ppds` | Foomatic PPDs for Ricoh, Savin, Lanier, Kyocera, Konica Minolta, Xerox, Lexmark, Sharp, Toshiba, and similar fleets |
| `printer-driver-gutenprint` | Broad Gutenprint coverage, including many Epson, Canon, and dye-sub devices |
| `printer-driver-hpcups` | HP LaserJet and OfficeJet CUPS raster driver |
| `printer-driver-hpijs`, `hpijs-ppds` | Older HP inkjet and LaserJet devices that still use HPIJS |
| `printer-driver-postscript-hp` | HP PostScript PPDs |
| `printer-driver-pxljr` | HP Color LaserJet 35xx/36xx |
| `printer-driver-pnm2ppa` | Older HP GDI / PPA printers |
| `printer-driver-brlaser` | Brother laser printers that speak Brother's laser language |
| `printer-driver-ptouch` | Brother P-touch label printers, if a county uses them for seals or labels |
| `printer-driver-splix` | Samsung and Xerox SPL2 / SPLc lasers |
| `printer-driver-foo2zjs` | ZjStream printers, including some HP, Minolta, Samsung, and Xerox models whose firmware is already on the device |
| `printer-driver-escpr` | Epson ESC/P-R inkjets |
| `printer-driver-c2esp` | Kodak ESP all-in-one inkjets |
| `printer-driver-cjet` | Canon LBP lasers |
| `printer-driver-m2300w` | Konica Minolta magicolor 2300W / 2400W |
| `printer-driver-min12xxw` | Konica Minolta PagePro 12xxW / 13xxW / 14xxW |
| `printer-driver-sag-gdi` | Ricoh Aficio SP 1000S / SP 1100S |
| `printer-driver-fujixerox` | Fuji Xerox office printers |
| `printer-driver-oki` | OKI Data office printers |

Driverless IPP Everywhere USB printers use `cups-filters` and `ipp-usb`
even when no model-specific PPD exists.

## Devices that stay unsupported

The live image will not load:

- Network, Wi-Fi, AirPrint-over-LAN, or shared print-server queues
- Vendor packages from `non-free` or `contrib`, including
  `hannah-foo2zjs` firmware downloaders
- Printers that refuse to print until a proprietary firmware blob is
  fetched from the internet
- Windows-only GDI printers with no open-source Bookworm `main` driver

If a county printer needs a firmware download, replace it with a
PostScript, PCL, IPP Everywhere, or otherwise open-source-supported USB
model before Election Day.

## Suggested precinct kit

| Role | Practical choice |
| --- | --- |
| Ballot scanner | USB duplex ADF scanner with a SANE backend, or a USB eSCL MFP that `ipp-usb` can expose on localhost |
| Audit printer | USB monochrome laser with PostScript, PCL, Brother, HP, or IPP Everywhere support |
| Connection | Direct USB cable. No print server, no Wi-Fi Direct, no Ethernet crossover |
| Spare | A second USB laser and a second USB scanner from the same supported families |

Test the exact scanner and printer models during logic-and-accuracy with
the same live ISO that will boot on Election Day.
