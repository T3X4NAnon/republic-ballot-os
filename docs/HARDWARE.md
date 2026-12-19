# Offline scanner and printer support

Republic Ballot OS is an air-gapped, read-only live image. Scanning and
printing use locally attached USB devices only. The image ships open-source
Debian Bookworm `main` drivers from the pinned snapshot
`https://snapshot.debian.org/archive/debian/20250601T000000Z/`. It does not
install `contrib`, `non-free`, or `non-free-firmware` packages, vendor
driver downloads, or wireless printer firmware.

This note is for county clerks, precinct technicians, and auditors who need
to know which office machines work, and how USB plug-and-play behaves with
the network unplugged.

## What poll workers do

1. Boot the verified live ISO. Leave Ethernet unplugged.
2. Connect the ballot scanner and the audit-tape printer by USB.
3. Wait a few seconds. The live image registers local USB queues and
   localhost IPP-USB endpoints automatically.
4. Open the precinct. If no SANE scanner is present, scanning fails closed
   and no Cast Vote Record is stored.
5. Print the opening zero tape. Witnesses compare the ML-DSA-65 fingerprint
   on the tape with the kiosk status strip.

No printer or scanner setup wizard is required. The kiosk stays tap-only.

## How USB and IPP-USB work offline

Two local paths cover almost every precinct device:

| Path | Used for | Network needed? |
| --- | --- | --- |
| Native USB SANE backends, including `hpaio` for HP multifunction scanners | Flatbed and ADF ballot scanners | No |
| Native USB CUPS backends plus the PPD and raster drivers listed below | Laser, inkjet, and thermal audit printers | No |
| `ipp-usb` on `127.0.0.1` | Modern driverless IPP Everywhere printers and eSCL scanners on USB MFPs | No |

`ipp-usb` takes a USB printer or multifunction device and exposes it as a
localhost HTTP service. CUPS prints to `ipp://localhost:<port>/ipp/print`.
`sane-airscan` scans `http://127.0.0.1:<port>/eSCL`. Ports stay in the
60000–65535 range and are bound to loopback only.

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
- CUPS listens on `localhost:631` and `/run/cups/cups.sock`. Browsing is
  off. SNMP LAN discovery is disabled.
- `ipp-usb` sets `interface = loopback` and `dns-sd = disable`.
- `sane-airscan` sets `discovery = disable` and `ws-discovery = off`.
- Compilers, `wget`, and full `hplip` stay off the live image.

Auditors can confirm the policy on the source tree with
`os-build/verify-image.sh --policy`.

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

CUPS prints opening, batch, and closing audit tapes. The live image keeps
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
