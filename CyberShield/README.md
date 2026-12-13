# CyberShield — USB Device Security Monitor

Operating Systems Lab — Final Project (Semester 5)
Language: **C (C11)** · Platform: **Ubuntu Linux** · Dashboard: **GTK 3 (C)**

CyberShield is a host-based USB security monitor. It receives hot-plug events directly
from the Linux kernel, identifies every connected device, blocks untrusted and BadUSB
devices at the kernel level, remounts trusted storage read-only, scans its files for
suspicious content and records every decision in an audit log and a live dashboard.

---

## 1. Features

| # | Feature | Description |
|---|---|---|
| F1 | Instant detection | Kernel uevents through a netlink socket, with no polling |
| F2 | Device information | Vendor, product, serial, manufacturer, speed and class, read from sysfs |
| F3 | Background service | Daemon mode with PID file, graceful shutdown and live reload |
| F4 | Whitelist enforcement | Untrusted devices are de-authorized through `/sys/.../authorized` |
| F5 | BadUSB detection | Storage + keyboard combinations, programmable boards, misleading names |
| F6 | Read-only mode | Trusted storage remounted `ro,noexec,nosuid,nodev` |
| F7 | Live dashboard | Native GTK 3 application: device list, full device details, statistics, activity log |
| F8 | Logging and reports | Structured audit log and activity report |
| F9 | Suspicious file scan | Autorun files, launchable and hidden programs, double extensions, disguised binaries, ClamAV; live progress; one alert per device |
| — | Authentication | SHA-256-protected administrator password for privileged operations |

---

## 2. Quick start

```bash
cd CyberShield
./scripts/install.sh                      # dependencies + build (one time)
make test                                 # verify every module
sudo ./build/cybershield -W               # trust the devices connected now
./scripts/run.sh                          # dashboard + monitor + read-only protection
./build/cybershield -R today              # today's activity report
```

The default administrator password is **`sherryacha`**. Change it after installation:

```bash
sudo ./build/cybershield -P
```

---

## 3. Command reference

| Option | Purpose |
|---|---|
| *(none)* | Start monitoring in the foreground |
| `-n` | Dry run: report decisions without blocking or remounting |
| `-r` | Remount trusted USB storage read-only |
| `-s` | Additionally scan trusted storage with ClamAV |
| `-d` / `-k` | Start in the background / stop the running instance |
| `-L` | List connected devices and their whitelist rules |
| `-W` | Add every connected device to the whitelist |
| `-u PORT` | Re-authorize a blocked device, e.g. `-u 1-2` |
| `-S DIR` | Scan a directory for suspicious files |
| `-R PERIOD` | Activity report: `today`, `all` or `YYYY-MM-DD` |
| `-P` | Change the administrator password |
| `-c` / `-a` / `-l FILE` | Whitelist / password file / log file |
| `-f FIFO` | Dashboard pipe (default `/tmp/cybershield.fifo`) |
| `-F DIR`, `-E EVENT` | Simulated sysfs tree and events (testing); never shown on the live dashboard |
| `-M DIR` | With `-F`: use a folder as the contents of simulated storage devices |

Authentication is required for monitoring, `-W`, `-u` and `-P`.
`-L`, `-S`, `-R` and the automated tests do not require it.

Reload the whitelist without restarting: `sudo kill -HUP $(cat /tmp/cybershield.pid)`

Dashboard: `./build/cybershield-gui` (live) or `./build/cybershield-gui --demo`.
Always start the dashboard **without** `sudo`. Only one live dashboard can run at a time,
and it resets automatically whenever a new monitor session starts.

When a device is connected it is selected automatically and the **Device Details** panel
shows its identification (name, manufacturer, port, vendor and product ID, serial number,
class, interfaces, USB speed, connection time, security decision), its storage information
(device node, mount point, file system, capacity, free space, read-only protection) and the
scan results (files, folders, total data, suspicious files, ClamAV result). Click any device
in the list to inspect it.

---

## 4. Project structure

```
CyberShield/
├── Makefile
├── README.md
├── config/
│   ├── whitelist.conf          trusted devices
│   └── auth.conf               SHA-256 digest of the administrator password
├── docs/
│   └── ARCHITECTURE.md         system design and execution flow
├── gui/                        Module 5 - dashboard (GTK 3)
│   ├── dashboard.c
│   ├── event_parser.c
│   └── event_parser.h
├── scripts/
│   ├── install.sh
│   └── run.sh
├── src/
│   ├── core/                   Module 1 - entry point, daemon, authentication
│   ├── detection/              Module 2 - netlink listener, sysfs reader
│   ├── security/               Module 3 - whitelist, BadUSB, read-only
│   ├── scanning/               Module 4 - suspicious file scanner
│   └── logging/                Module 5 - logger, IPC, report
├── tests/                      unit and integration tests (C)
└── logs/                       runtime log files
```

---

## 5. Team workflow

| Module | Directory | Features | Test |
|---|---|---|---|
| 1. Core | `src/core/` | F3, authentication | `make test-core` |
| 2. Detection | `src/detection/` | F1, F2 | `make test-detection` |
| 3. Security | `src/security/` | F4, F5, F6 | `make test-security` |
| 4. Scanning | `src/scanning/` | F9 | `make test-scanning` |
| 5. Logging and UI | `src/logging/`, `gui/` | F7, F8 | `make test-logging`, `make test-gui` |

Rules for parallel development:

1. Every member works on the same code base and edits only their own module directory.
2. Header files are interface contracts. Changing a function signature or the
   `usb_device_t` structure requires agreement from the whole team.
3. Verify your module with `make <module>` and `make test-<module>`.
4. After merging, run `make clean && make && make test`. The final line must be
   `ALL TESTS PASSED`.

---

## 6. Requirements and notes

- Ubuntu 22.04 or later, `build-essential`, `pkg-config`, `libgtk-3-dev`; `clamav` is optional.
- **Virtual machines:** attach the USB device to the guest (VMware: *VM → Removable Devices*;
  VirtualBox: *Devices → USB*).
- Devices connected before start-up are recorded but never blocked. Reconnect them to apply the policy.
- Read-only mode relies on the desktop auto-mounter.
- See `docs/ARCHITECTURE.md` for the design, the execution flow and the operating-system concepts used.
