# CyberShield — Architecture and Execution Flow

## 1. System overview

CyberShield consists of two cooperating processes:

| Process | Privileges | Responsibility |
|---|---|---|
| `cybershield` (monitor) | root | Receives kernel events, enforces the security policy, logs |
| `cybershield-gui` (dashboard) | normal user | Displays the live state received through a FIFO |

```
                 ┌──────────────────────────── Linux kernel ─────────────────────────────┐
                 │  USB core ── uevent (netlink) ──┐        sysfs /sys/bus/usb/devices   │
                 └─────────────────────────────────┼──────────────▲───────────▲──────────┘
                                                   │       read    │   write   │ authorized=0
┌──────────────────────── cybershield (root) ──────▼──────────────┼───────────┼──────────────┐
│  core/main.c ── event loop ── detection/detector.c ── detection/device_info.c              │
│        │                                                                    │              │
│        ├─► security/badusb.c ─► security/policy.c ─► ALLOW ─► worker thread ─► readonly.c  │
│        │                                 │                         └─► scanning/file_scan.c│
│        │                                 └─► BLOCK (authorized = 0)                         │
│        └─► logging/logger.c ─► logs/cybershield.log        logging/ipc.c ─┐                 │
└────────────────────────────────────────────────────────────────────────────┼────────────────┘
                                                                FIFO /tmp/cybershield.fifo
┌──────────────────────── cybershield-gui (user) ────────────────────────────▼────────────────┐
│  GLib main loop ─► event_parser.c ─► device list, device details, statistics, log, banner  │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

## 2. Module responsibilities

| Module | Files | Responsibility | Depends on |
|---|---|---|---|
| 1. Core | `main.c`, `daemon.c`, `auth.c` | Command line, authentication, orchestration, worker threads, daemon, signals | all modules |
| 2. Detection | `detector.c`, `device_info.c` | Kernel event reception, device attribute collection | none |
| 3. Security | `policy.c`, `badusb.c`, `readonly.c` | Whitelist, de-authorization, BadUSB heuristics, read-only remount | `device_info.h` |
| 4. Scanning | `file_scan.c` | Suspicious file detection, ClamAV integration | none |
| 5. Logging and UI | `logger.c`, `ipc.c`, `report.c`, `gui/*` | Audit log, IPC publisher, reports, dashboard | none |

Only `main.c` knows every module. All other modules are independent, which allows
each one to be compiled and tested on its own.

## 3. Execution flow

### 3.1 Start-up

```
main()
 ├─ parse options (getopt)
 ├─ tool commands without privileges: -S scan, -R report, -L list ──► exit
 ├─ load whitelist (policy_load)
 ├─ authenticate operator (auth_login, 3 attempts, SHA-256 comparison)
 ├─ privileged commands: -P, -W, -u ──► exit
 ├─ root check (geteuid) ── not root ──► dry-run mode
 ├─ single-instance check (PID file)
 ├─ optional daemonisation (double fork, setsid)
 ├─ install signal handlers (SIGINT, SIGTERM, SIGHUP, SIGPIPE)
 ├─ open log file and FIFO
 ├─ record devices already connected (never blocked)
 └─ open netlink socket ──► event loop
```

### 3.2 Event loop

```
while (running)
    poll(netlink socket, 1 s)
      ├─ event received ──► on_usb_event(ADD | REMOVE, port)
      └─ SIGHUP received ──► reload whitelist
```

### 3.3 Device connection (ADD)

```
1. device_info_read()     read sysfs attributes + parse descriptors
                          (root hubs and hubs are ignored)
2. log ADD, publish ADD
3. badusb_check()         DANGER ──► log + publish BADUSB alert
4. policy_is_trusted()
      ├─ trusted   ──► log + publish ALLOW
      │                 └─ mass storage ──► start worker thread:
      │                       wait for mount (/proc/mounts, up to 20 s)
      │                       remount ro,noexec,nosuid,nodev (option -r)
      │                       file_scan_run() ──► FILE_ALERT for each finding
      │                         (all logged; at most 10 per scan sent to the dashboard)
      │                       log + publish SCAN summary
      │                       findings present ──► one SUSPICIOUS incident per device
      └─ untrusted ──► write "0" to /sys/bus/usb/devices/<port>/authorized
                        (dry run: decision logged only) ──► log + publish BLOCK
```

### 3.4 Shutdown

```
SIGINT / SIGTERM ──► running = 0 ──► loop exits
  ──► wait for worker threads (up to 5 s) ──► log statistics ──► publish STOP
  ──► close FIFO and log ──► remove PID file
```

## 4. Data formats

**Log record** — `logs/cybershield.log`
```
2026-11-21 10:30:00 | ALERT | BLOCK | 1-2 abcd:1234 "Flash Disk" - not in whitelist
timestamp           | level | event | message
```
Levels: `INFO`, `WARN`, `ALERT`, `ERROR`.
Events: `START`, `AUTH`, `CONFIG`, `EXISTING`, `ADD`, `HID`, `BADUSB`, `ALLOW`, `BLOCK`,
`MOUNT`, `READONLY`, `SCAN`, `FILE_ALERT`, `REMOVE`, `STOP`.
The dashboard additionally receives structured events whose detail field uses
`key=value;key=value` pairs:

| Event | Detail keys |
|---|---|
| `INFO` | `manufacturer`, `serial`, `class`, `speed`, `interfaces`, `authorized` |
| `MOUNT` | `node`, `fs`, `size`, `free`, `mount` (or `error`) |
| `SCAN_PROGRESS` | `files`, `dirs` (at most once per second while scanning) |
| `SCAN_RESULT` | `files`, `dirs`, `bytes`, `suspicious`, `malware`, `clamav`, `limit` |
| `READONLY_OFF` | reason read-only protection is not active |
| `SUSPICIOUS` | one summary per scanned device |

**IPC message** — `/tmp/cybershield.fifo`
```
BLOCK|1-2|abcd:1234|Flash Disk|not in whitelist
event|port|vid:pid |name      |detail
```

**Whitelist rule** — `config/whitelist.conf`
```
0781:5581:4C530001234567   # vendor:product:serial, "*" matches any value
```

## 5. Operating-system concepts

| Concept | Where | How it is used |
|---|---|---|
| Kernel/user communication | `detector.c` | `socket(AF_NETLINK, NETLINK_KOBJECT_UEVENT)`, `bind`, `poll`, `recvfrom` |
| Virtual file systems | `device_info.c`, `policy.c`, `readonly.c` | sysfs attributes, `/proc/mounts`, `/sys/block` |
| File I/O system calls | all modules | `open`, `read`, `write`, `close`, `lstat` |
| Directory traversal | `file_scan.c`, `device_info.c` | `opendir`, `readdir`, `closedir` |
| Process creation | `file_scan.c`, `readonly.c` | `fork`, `execlp`, `waitpid` |
| Inter-process communication | `file_scan.c`, `ipc.c`, `dashboard.c` | anonymous pipe, named pipe (FIFO) |
| Threads and synchronisation | `main.c`, `logger.c`, `ipc.c` | `pthread_create`, detached workers, mutexes |
| Signals | `daemon.c` | `sigaction` for `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGPIPE` |
| Daemon processes | `daemon.c` | double `fork`, `setsid`, `umask`, `chdir`, `dup2` |
| Privileges and protection | `main.c`, `policy.c` | `geteuid`, root-only sysfs writes, file mode 0600 |
| File system mounting | `readonly.c` | `mount(MS_REMOUNT | MS_RDONLY | MS_NOEXEC ...)`, `statvfs` |
| Authentication | `auth.c` | SHA-256 digest, constant-time comparison, `termios` echo control |
| Event-driven I/O | `dashboard.c` | non-blocking FIFO watched by the GLib main loop |

## 6. Design decisions

| Decision | Rationale |
|---|---|
| Netlink instead of polling `lsusb` | Immediate notification, near-zero CPU usage |
| Default-deny whitelist | An unknown device is blocked before it can do harm, regardless of its content |
| Serial number in rules | Trust one physical device, not every device of the same model |
| Descriptor parsing at connection time | Interface classes are known before drivers bind |
| Worker thread per storage device | Mounting and scanning never delay new hot-plug events |
| Devices present at start-up are not blocked | Prevents locking out the operator's own keyboard and mouse |
| FIFO opened `O_RDWR | O_NONBLOCK` | The monitor never blocks on the dashboard, and early events are buffered |
| Scanner reports through a callback | Module 4 has no dependency on logging and is testable in isolation |
| Data files are not opened during the scan | Photos, videos and documents cannot run by name; skipping their content makes large drives scan in seconds instead of minutes |
| Alerts counted per device, not per file | A software project with hundreds of build files is one incident, not hundreds |
| Libraries and project scripts not flagged by name | `.dll`, `.js` and non-executable `.sh` files are normal developer content and cannot run from a drive by themselves |
| Input sanitisation | Device strings may contain escape sequences or separators crafted by an attacker |
| SHA-256 password digest | The password is never stored in clear text |

## 7. Security model and limitations

- The kernel enumerates a device before CyberShield can de-authorize it. A BadUSB device
  therefore has a sub-second window before it is blocked.
- File scanning relies on names and signatures. Detecting known malware requires ClamAV (`-s`).
- Read-only enforcement depends on the desktop auto-mounter. The first mounted partition is processed.
- The monitor must run as root. The dashboard deliberately runs without privileges.

## 8. Testing strategy

| Level | Test | Technique |
|---|---|---|
| Unit | `test_core`, `test_detection`, `test_security`, `test_scanning`, `test_logging`, `test_gui` | Simulated sysfs tree, temporary files, FIPS 180-4 test vectors |
| Integration | `test_integration` | Real executable, simulated hot-plug events (`-F`, `-E`), sysfs side effects |
| Hardware | `./build/tests/test_detection --live` | Real devices connected during the test |
