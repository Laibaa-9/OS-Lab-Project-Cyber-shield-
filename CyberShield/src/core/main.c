/*
 * CyberShield - Module 1: Core / Control
 * File   : main.c
 * Purpose: Program entry point. Parses the command line, authenticates the
 *          operator and wires every module together:
 *
 *   USB event -> [Detection] -> [Security: BadUSB check + whitelist] -> ALLOW / BLOCK
 *                                     ALLOW + storage -> worker thread:
 *                                        [Read-only remount] -> [File scan]
 *   Every step -> [Logging: log file + dashboard FIFO]
 *
 * OS concepts: POSIX threads (storage workers), mutexes, signals, daemon,
 *              privilege check (geteuid), authentication.
 */
#include "core/auth.h"
#include "core/daemon.h"
#include "detection/detector.h"
#include "detection/device_info.h"
#include "logging/ipc.h"
#include "logging/logger.h"
#include "logging/report.h"
#include "scanning/file_scan.h"
#include "security/badusb.h"
#include "security/policy.h"
#include "security/readonly.h"

#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define CS_VERSION   "2.6"
#define MAX_TRACKED  64
#define MAX_SIM      16
#define PATH_LEN     1024
#define MAX_FILE_EVENTS 10   /* suspicious files listed on the dashboard per scan */

/* ------------------------------------------------------------------ options */
typedef struct {
    char config[PATH_LEN];
    char logfile[PATH_LEN];
    char authfile[PATH_LEN];
    char fifo[256];
    char sysfs_root[256];          /* -F: simulated sysfs tree (testing)   */
    char sim_mount[512];           /* -M: folder used as a simulated drive */
    int  daemon;
    int  dry_run;
    int  readonly;
    int  clamav;
    int  mount_timeout;
    int  nsim;
    char sim[MAX_SIM][80];         /* -E add:1-1 (simulated events)        */
} options_t;

static options_t g_opt;

/* --------------------------------------------------------------- statistics */
static struct {
    int seen, allowed, blocked, alerts;
} g_stats;
static pthread_mutex_t g_stats_lock = PTHREAD_MUTEX_INITIALIZER;

static void stat_add(int *field, int n)
{
    pthread_mutex_lock(&g_stats_lock);
    *field += n;
    pthread_mutex_unlock(&g_stats_lock);
}

/* ------------------------------------ connected devices (main thread only) */
typedef struct {
    int used;
    int blocked;
    usb_device_t dev;
} tracked_t;

static tracked_t g_table[MAX_TRACKED];

static tracked_t *track_find(const char *sysname)
{
    for (int i = 0; i < MAX_TRACKED; i++)
        if (g_table[i].used && strcmp(g_table[i].dev.sysname, sysname) == 0)
            return &g_table[i];
    return NULL;
}

static void track_add(const usb_device_t *dev, int blocked)
{
    tracked_t *t = track_find(dev->sysname);
    for (int i = 0; !t && i < MAX_TRACKED; i++)
        if (!g_table[i].used)
            t = &g_table[i];
    if (!t)
        return; /* table full: removal events will only show the port */
    t->used = 1;
    t->blocked = blocked;
    t->dev = *dev;
}

/* ----------------------------------------------------------- worker threads */
static int g_workers = 0;
static pthread_mutex_t g_worker_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    usb_device_t dev;
    int published;           /* FILE_ALERT events already sent to the dashboard */
    time_t last_progress;    /* last SCAN_PROGRESS event (rate limited to 1/s) */
} worker_arg_t;

static void vidpid(const usb_device_t *d, char *out, size_t n)
{
    snprintf(out, n, "%s:%s", d->vendor, d->product);
}

/* Copies a value for a "key=value;key=value" detail field: ';' is reserved. */
static void kv_clean(char *dst, size_t n, const char *src)
{
    size_t i = 0;
    if (!src || !src[0])
        src = "-";
    for (; src[i] && i + 1 < n; i++)
        dst[i] = (src[i] == ';') ? ',' : src[i];
    dst[i] = '\0';
}

/* Publishes the complete identification of a device to the dashboard. */
static void publish_info(const usb_device_t *d)
{
    char vp[16], man[128], ser[128], cls[64], det[512];
    vidpid(d, vp, sizeof vp);
    kv_clean(man, sizeof man, d->manufacturer);
    kv_clean(ser, sizeof ser, d->serial);
    kv_clean(cls, sizeof cls, device_info_type(d));
    snprintf(det, sizeof det, "manufacturer=%s;serial=%s;class=%s;speed=%s;interfaces=%d;authorized=%s",
             man, ser, cls, d->speed[0] ? d->speed : "-", d->num_interfaces,
             d->authorized ? "yes" : "no");
    ipc_send("INFO", d->sysname, vp, device_info_display_name(d), det);
}

/* Called by the scanning module for every suspicious file. Every finding is
 * written to the audit log; the dashboard receives at most MAX_FILE_EVENTS per
 * scan so that a large drive cannot flood the user interface. */
static void on_scan_alert(const char *reason, const char *path, void *ctx)
{
    worker_arg_t *a = ctx;
    const usb_device_t *d = &a->dev;
    char vp[16];
    vidpid(d, vp, sizeof vp);
    log_event(CS_ALERT, "FILE_ALERT", "%s %s - %s", d->sysname, path, reason);
    if (a->published < MAX_FILE_EVENTS) {
        ipc_send("FILE_ALERT", d->sysname, vp, path, reason);
        a->published++;
    }
}

/* Called by the scanning module while it walks the drive. */
static void on_scan_progress(int files, int dirs, void *ctx)
{
    worker_arg_t *a = ctx;
    time_t now = time(NULL);
    if (now - a->last_progress < 1)
        return;
    a->last_progress = now;
    char vp[16], det[64];
    vidpid(&a->dev, vp, sizeof vp);
    snprintf(det, sizeof det, "files=%d;dirs=%d", files, dirs);
    ipc_send("SCAN_PROGRESS", a->dev.sysname, vp, device_info_display_name(&a->dev), det);
}

/* One worker thread per trusted storage device: wait for the mount,
 * remount read-only, then scan. Running it in a separate thread keeps the
 * main thread responsive to new hot-plug events. */
static void *storage_worker(void *p)
{
    worker_arg_t *a = p;
    usb_device_t *d = &a->dev;
    char vp[16], devnode[64], mp[512];
    vidpid(d, vp, sizeof vp);

    int inspection = 0;   /* 1 = mounted by CyberShield itself (read-only) */
    if (g_opt.sim_mount[0]) {
        /* Simulation (-F with -M): the folder stands in for the mounted drive. */
        snprintf(devnode, sizeof devnode, "/dev/simulated");
        snprintf(mp, sizeof mp, "%s", g_opt.sim_mount);
    } else if (readonly_wait_mount(d->sysname, g_opt.mount_timeout, devnode, sizeof devnode,
                                   mp, sizeof mp) < 0) {
        /* The desktop did not mount the drive: mount it ourselves, read-only. */
        char fs[32];
        const char *err = NULL;
        if (g_opt.sysfs_root[0])
            err = "No block device in simulation mode";
        else if (readonly_wait_device(d->sysname, 5, devnode, sizeof devnode) < 0)
            err = "No storage partition found on the device";
        else if (readonly_inspection_mount(devnode, d->sysname, mp, sizeof mp, fs, sizeof fs) < 0)
            err = "The file system could not be mounted (unsupported or damaged)";
        if (err) {
            log_event(CS_WARN, "MOUNT", "%s not mounted: %s - scan skipped", d->sysname, err);
            char det[128];
            snprintf(det, sizeof det, "error=%s", err);
            ipc_send("MOUNT", d->sysname, vp, device_info_display_name(d), det);
            goto done;
        }
        inspection = 1;
        log_event(CS_INFO, "MOUNT", "%s not mounted by the desktop: inspection mount %s at %s (read-only)",
                  d->sysname, devnode, mp);
    }
    {
        char fstype[32], mpc[400], minfo[700];
        unsigned long long total = 0, avail = 0;
        readonly_mount_info(mp, fstype, sizeof fstype, &total, &avail);
        kv_clean(mpc, sizeof mpc, mp);
        log_event(CS_INFO, "MOUNT", "%s %s mounted at %s (%s, %llu bytes, %llu free)",
                  d->sysname, devnode, mp, fstype, total, avail);
        /* The mount point goes last: a very long path can then only truncate itself. */
        snprintf(minfo, sizeof minfo, "node=%s;fs=%s;size=%llu;free=%llu;mount=%s",
                 devnode, fstype, total, avail, mpc);
        ipc_send("MOUNT", d->sysname, vp, device_info_display_name(d), minfo);
    }

    if (inspection) {
        log_event(CS_INFO, "READONLY", "%s mounted read-only for inspection", mp);
        ipc_send("READONLY", d->sysname, vp, device_info_display_name(d), mp);
    } else if (g_opt.readonly && g_opt.sim_mount[0]) {
        ipc_send("READONLY_OFF", d->sysname, vp, device_info_display_name(d),
                 "Simulation - not applied");
    } else if (g_opt.readonly) {
        if (g_opt.dry_run) {
            log_event(CS_INFO, "READONLY", "(DRY-RUN) %s would be remounted read-only", mp);
            ipc_send("READONLY_OFF", d->sysname, vp, device_info_display_name(d),
                     "Dry run - not applied");
        } else if (readonly_remount(mp) == 0) {
            log_event(CS_INFO, "READONLY", "%s remounted read-only (noexec, nosuid, nodev)", mp);
            ipc_send("READONLY", d->sysname, vp, device_info_display_name(d), mp);
        } else {
            log_event(CS_WARN, "READONLY", "%s could not be remounted read-only", mp);
            ipc_send("READONLY_OFF", d->sysname, vp, device_info_display_name(d), "Remount failed");
        }
    } else {
        ipc_send("READONLY_OFF", d->sysname, vp, device_info_display_name(d),
                 "Disabled (start the monitor with -r)");
    }

    ipc_send("SCAN", d->sysname, vp, device_info_display_name(d), "Scan started");
    scan_result_t r;
    if (file_scan_run_ex(mp, g_opt.clamav, &r, on_scan_alert, on_scan_progress, a) == 0) {
        log_event(r.alerts ? CS_WARN : CS_INFO, "SCAN",
                  "%s completed: files=%d directories=%d alerts=%d malware=%d%s",
                  d->sysname, r.files, r.dirs, r.alerts, r.viruses,
                  r.limit_hit ? " (file limit reached)" : "");
        if (g_opt.clamav && r.clam_status == CLAM_NOT_INSTALLED)
            log_event(CS_WARN, "SCAN", "clamscan is not installed (sudo apt install clamav)");
        char det[256];
        snprintf(det, sizeof det, "Scan completed: %d files, %d suspicious", r.files, r.alerts);
        ipc_send("SCAN", d->sysname, vp, device_info_display_name(d), det);
        const char *clam = !g_opt.clamav ? "not requested"
                         : r.clam_status == CLAM_CLEAN ? "clean"
                         : r.clam_status == CLAM_VIRUS ? "malware found"
                         : r.clam_status == CLAM_NOT_INSTALLED ? "not installed" : "error";
        snprintf(det, sizeof det, "files=%d;dirs=%d;bytes=%llu;suspicious=%d;malware=%d;clamav=%s;limit=%d",
                 r.files, r.dirs, r.bytes, r.alerts, r.viruses, clam, r.limit_hit);
        ipc_send("SCAN_RESULT", d->sysname, vp, device_info_display_name(d), det);
        if (r.alerts > 0) {
            /* One security incident per device, however many files were found. */
            stat_add(&g_stats.alerts, 1);
            if (r.alerts > MAX_FILE_EVENTS)
                snprintf(det, sizeof det, "%d suspicious file(s) found (first %d shown, "
                         "full list in the log)", r.alerts, MAX_FILE_EVENTS);
            else
                snprintf(det, sizeof det, "%d suspicious file(s) found", r.alerts);
            ipc_send("SUSPICIOUS", d->sysname, vp, device_info_display_name(d), det);
        }
    } else {
        log_event(CS_WARN, "SCAN", "%s could not be opened", mp);
    }
    if (inspection) {
        readonly_inspection_unmount(mp);
        log_event(CS_INFO, "MOUNT", "%s inspection mount released", d->sysname);
    }

done:
    free(a);
    pthread_mutex_lock(&g_worker_lock);
    g_workers--;
    pthread_mutex_unlock(&g_worker_lock);
    return NULL;
}

static void start_storage_worker(const usb_device_t *dev)
{
    worker_arg_t *a = malloc(sizeof *a);
    if (!a)
        return;
    a->dev = *dev;
    a->published = 0;
    a->last_progress = 0;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t tid;

    pthread_mutex_lock(&g_worker_lock);
    g_workers++;
    pthread_mutex_unlock(&g_worker_lock);

    if (pthread_create(&tid, &attr, storage_worker, a) != 0) {
        log_event(CS_ERROR, "THREAD", "Could not create the storage worker thread");
        free(a);
        pthread_mutex_lock(&g_worker_lock);
        g_workers--;
        pthread_mutex_unlock(&g_worker_lock);
    }
    pthread_attr_destroy(&attr);
}

static void wait_workers(int max_sec)
{
    for (int i = 0; i < max_sec * 10; i++) {
        pthread_mutex_lock(&g_worker_lock);
        int n = g_workers;
        pthread_mutex_unlock(&g_worker_lock);
        if (n <= 0)
            return;
        usleep(100000);
    }
}

/* --------------------------------------------------------------- USB events */
static void handle_add(const char *sysname)
{
    if (device_info_is_root_hub(sysname))
        return;

    usb_device_t dev;
    if (device_info_read(sysname, &dev) < 0) {
        log_event(CS_WARN, "ADD", "%s: device attributes unavailable", sysname);
        return;
    }
    if (dev.is_hub) {
        log_event(CS_INFO, "ADD", "%s USB hub ignored", sysname);
        return;
    }

    char vp[16];
    vidpid(&dev, vp, sizeof vp);
    const char *name = device_info_display_name(&dev);
    const char *type = device_info_type(&dev);
    stat_add(&g_stats.seen, 1);

    log_event(CS_INFO, "ADD", "%s %s \"%s\" manufacturer=%s serial=%s class=%s speed=%sMbps",
              sysname, vp, name, dev.manufacturer[0] ? dev.manufacturer : "-",
              dev.serial[0] ? dev.serial : "-", type, dev.speed[0] ? dev.speed : "?");
    ipc_send("ADD", sysname, vp, name, type);
    publish_info(&dev);

    /* Step 1: BadUSB analysis */
    char reason[256];
    badusb_level_t bl = badusb_check(&dev, reason, sizeof reason);
    if (bl == BADUSB_DANGER) {
        stat_add(&g_stats.alerts, 1);
        log_event(CS_ALERT, "BADUSB", "%s %s \"%s\" - %s", sysname, vp, name, reason);
        ipc_send("BADUSB", sysname, vp, name, reason);
    } else if (bl == BADUSB_WARN) {
        log_event(CS_WARN, "HID", "%s %s \"%s\" - %s", sysname, vp, name, reason);
    }

    /* Step 2: whitelist decision */
    if (policy_is_trusted(&dev)) {
        if (bl == BADUSB_DANGER)
            log_event(CS_WARN, "ALLOW", "%s is whitelisted despite BadUSB indicators - verify it",
                      sysname);
        stat_add(&g_stats.allowed, 1);
        log_event(CS_INFO, "ALLOW", "%s %s \"%s\" - trusted device (whitelist match)",
                  sysname, vp, name);
        ipc_send("ALLOW", sysname, vp, name, "Trusted device (whitelist match)");
        track_add(&dev, 0);
        if (dev.is_storage)
            start_storage_worker(&dev);
        return;
    }

    /* Step 3: block */
    const char *why = (bl == BADUSB_DANGER) ? "suspected BadUSB, not in whitelist"
                                            : "not in whitelist";
    stat_add(&g_stats.blocked, 1);
    if (g_opt.dry_run) {
        char det[128];
        snprintf(det, sizeof det, "Dry run: %s", why);
        log_event(CS_ALERT, "BLOCK", "(DRY-RUN) %s %s \"%s\" - %s", sysname, vp, name, why);
        ipc_send("BLOCK", sysname, vp, name, det);
    } else if (policy_set_authorized(&dev, 0) == 0) {
        log_event(CS_ALERT, "BLOCK", "%s %s \"%s\" - %s", sysname, vp, name, why);
        ipc_send("BLOCK", sysname, vp, name, why);
    } else {
        log_event(CS_ERROR, "BLOCK", "%s could not be blocked (root privileges required): %s",
                  sysname, strerror(errno));
        ipc_send("BLOCK", sysname, vp, name, "Block failed: root privileges required");
    }
    track_add(&dev, 1);
}

static void handle_remove(const char *sysname)
{
    if (device_info_is_root_hub(sysname))
        return;
    tracked_t *t = track_find(sysname);
    if (t) {
        char vp[16];
        vidpid(&t->dev, vp, sizeof vp);
        log_event(CS_INFO, "REMOVE", "%s %s \"%s\" disconnected", sysname, vp,
                  device_info_display_name(&t->dev));
        ipc_send("REMOVE", sysname, vp, device_info_display_name(&t->dev), "Disconnected");
        t->used = 0;
    } else {
        log_event(CS_INFO, "REMOVE", "%s disconnected", sysname);
        ipc_send("REMOVE", sysname, "-", "-", "Disconnected");
    }
}

static void on_usb_event(usb_action_t action, const char *sysname)
{
    if (action == USB_EVENT_ADD)
        handle_add(sysname);
    else if (action == USB_EVENT_REMOVE)
        handle_remove(sysname);
}

/* Devices present before start-up are recorded but never blocked (safety). */
static void report_existing(void)
{
    char names[64][64];
    int n = device_info_list(names, 64);
    for (int i = 0; i < n; i++) {
        if (device_info_is_root_hub(names[i]))
            continue;
        usb_device_t d;
        if (device_info_read(names[i], &d) < 0 || d.is_hub)
            continue;
        char vp[16];
        vidpid(&d, vp, sizeof vp);
        int trusted = policy_is_trusted(&d);
        log_event(CS_INFO, "EXISTING", "%s %s \"%s\" present at start-up (%s)", d.sysname, vp,
                  device_info_display_name(&d), trusted ? "trusted" : "untrusted");
        ipc_send("EXISTING", d.sysname, vp, device_info_display_name(&d),
                 trusted ? "Trusted" : "Untrusted");
        publish_info(&d);
        track_add(&d, 0);
        if (trusted && d.is_storage && d.authorized)
            start_storage_worker(&d);   /* trusted drives present at start-up are scanned too */
    }
}

/* ------------------------------------------------------------------ commands */
static int cmd_list(void)
{
    char names[64][64];
    int n = device_info_list(names, 64);
    if (n < 0) {
        fprintf(stderr, "Cannot open %s\n", device_info_get_root());
        return 1;
    }
    int shown = 0;
    printf("Connected USB devices\n\n");
    for (int i = 0; i < n; i++) {
        usb_device_t d;
        if (device_info_is_root_hub(names[i]) || device_info_read(names[i], &d) < 0 || d.is_hub)
            continue;
        device_info_print(&d);
        printf("  Rule         : ");
        policy_print_entry(&d);
        printf("\n");
        shown++;
    }
    if (!shown)
        printf("No USB devices found.\n");
    else
        printf("To trust a device, add its rule to config/whitelist.conf (or use -W).\n");
    return 0;
}

/* Appends the rules of all currently connected devices to the whitelist. */
static int cmd_whitelist_connected(void)
{
    FILE *f = fopen(g_opt.config, "a");
    if (!f) {
        fprintf(stderr, "Cannot write %s: %s\n", g_opt.config, strerror(errno));
        return 1;
    }
    char names[64][64];
    int n = device_info_list(names, 64), added = 0;
    for (int i = 0; i < n; i++) {
        usb_device_t d;
        if (device_info_is_root_hub(names[i]) || device_info_read(names[i], &d) < 0 || d.is_hub)
            continue;
        if (policy_is_trusted(&d)) {
            printf("  already trusted : %s:%s  %s\n", d.vendor, d.product, device_info_display_name(&d));
            continue;
        }
        fprintf(f, "%s:%s:%s   # %s\n", d.vendor, d.product, d.serial[0] ? d.serial : "*",
                device_info_display_name(&d));
        printf("  added           : %s:%s  %s\n", d.vendor, d.product, device_info_display_name(&d));
        added++;
    }
    fclose(f);
    printf("%d device(s) added to %s\n", added, g_opt.config);
    return 0;
}

static int cmd_unblock(const char *sysname)
{
    usb_device_t d;
    if (device_info_read(sysname, &d) < 0) {
        fprintf(stderr, "Device %s not found\n", sysname);
        return 1;
    }
    if (policy_set_authorized(&d, 1) < 0) {
        fprintf(stderr, "Unblock failed: %s (run with sudo)\n", strerror(errno));
        return 1;
    }
    printf("Device %s (%s) has been re-authorized.\n", sysname, device_info_display_name(&d));
    return 0;
}

static void print_alert_cb(const char *reason, const char *path, void *ctx)
{
    (void)ctx;
    printf("  [ALERT] %-42s %s\n", reason, path);
}

static int cmd_scan(const char *path)
{
    printf("CyberShield file scan\nTarget: %s\n\n", path);
    scan_result_t r;
    if (file_scan_run(path, g_opt.clamav, &r, print_alert_cb, NULL) < 0) {
        fprintf(stderr, "Cannot open directory: %s\n", path);
        return 1;
    }
    printf("\nFiles: %d   Directories: %d   Alerts: %d   Malware: %d\n", r.files, r.dirs,
           r.alerts, r.viruses);
    if (g_opt.clamav && r.clam_status == CLAM_NOT_INSTALLED)
        printf("Note: clamscan is not installed (sudo apt install clamav)\n");
    printf("Result: %s\n", r.alerts ? "SUSPICIOUS" : "CLEAN");
    return r.alerts ? 2 : 0;
}

static int cmd_set_password(void)
{
    char a[256], b[256];
    if (auth_prompt("New password: ", a, sizeof a) < 0 ||
        auth_prompt("Confirm new password: ", b, sizeof b) < 0)
        return 1;
    if (strlen(a) < 6) {
        fprintf(stderr, "The password must contain at least 6 characters.\n");
        return 1;
    }
    if (strcmp(a, b) != 0) {
        fprintf(stderr, "The passwords do not match.\n");
        return 1;
    }
    int rc = auth_save_password(g_opt.authfile, a);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    if (rc < 0) {
        fprintf(stderr, "Cannot write %s: %s\n", g_opt.authfile, strerror(errno));
        return 1;
    }
    printf("Password updated.\n");
    return 0;
}

/* ------------------------------------------------------------------- helpers */
static void make_abs(const char *in, char *out, size_t len)
{
    char cwd[PATH_LEN];
    if (in[0] == '/' || !getcwd(cwd, sizeof cwd)) {
        snprintf(out, len, "%s", in);
        return;
    }
    size_t cl = strlen(cwd), il = strlen(in);
    if (cl + 1 + il >= len) {
        snprintf(out, len, "%s", in);
        return;
    }
    memcpy(out, cwd, cl);
    out[cl] = '/';
    memcpy(out + cl + 1, in, il + 1);
}

static void ensure_parent_dir(const char *file)
{
    char dir[PATH_LEN];
    snprintf(dir, sizeof dir, "%s", file);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir)
        return;
    *slash = '\0';
    mkdir(dir, 0755); /* EEXIST is fine */
}

/* Writes a single audit record to the log file outside of the monitor session. */
static void audit(log_level_t level, const char *message)
{
    ensure_parent_dir(g_opt.logfile);
    if (logger_init(g_opt.logfile, 0) == 0) {
        log_event(level, "AUTH", "%s", message);
        logger_close();
    }
}

static void usage(const char *prog)
{
    printf("CyberShield %s - USB Device Security Monitor\n\n"
           "Usage: sudo %s [options]\n\n"
           "Monitoring\n"
           "  -n          dry run: report decisions without blocking or remounting\n"
           "  -r          remount trusted USB storage read-only (noexec, nosuid, nodev)\n"
           "  -s          additionally scan trusted storage with ClamAV\n"
           "  -d          run in the background (daemon)\n"
           "  -k          stop the running instance\n\n"
           "Device management\n"
           "  -L          list connected devices and their whitelist rules\n"
           "  -W          add every connected device to the whitelist\n"
           "  -u PORT     re-authorize a blocked device (e.g. -u 1-2)\n\n"
           "Tools\n"
           "  -S DIR      scan a directory for suspicious files\n"
           "  -R PERIOD   activity report: today | all | YYYY-MM-DD\n"
           "  -P          change the administrator password\n\n"
           "Files\n"
           "  -c FILE     whitelist      (default: config/whitelist.conf)\n"
           "  -a FILE     password file  (default: config/auth.conf)\n"
           "  -l FILE     log file       (default: logs/cybershield.log)\n"
           "  -f FIFO     dashboard pipe (default: /tmp/cybershield.fifo)\n\n"
           "Testing\n"
           "  -F DIR      use a simulated sysfs tree\n"
           "  -E EVENT    simulate an event, e.g. -E add:1-1 -E remove:1-1\n"
           "              (simulation never reaches the live dashboard unless -f is given)\n"
           "  -M DIR      with -F: use DIR as the contents of simulated storage devices\n\n"
           "  -v          print the version\n"
           "  -h          print this help\n\n"
           "Reload the whitelist at run time: sudo kill -HUP $(cat %s)\n",
           CS_VERSION, prog, CS_PID_FILE);
}

/* ---------------------------------------------------------------------- main */
int main(int argc, char *argv[])
{
    const char *config = "config/whitelist.conf";
    const char *logfile = "logs/cybershield.log";
    const char *authfile = CS_AUTH_FILE_DEFAULT;
    const char *unblock = NULL, *scan_dir = NULL, *report_day = NULL;
    int list_mode = 0, whitelist_mode = 0, passwd_mode = 0;

    memset(&g_opt, 0, sizeof g_opt);
    snprintf(g_opt.fifo, sizeof g_opt.fifo, "%s", CS_FIFO_DEFAULT);
    g_opt.mount_timeout = 8;   /* seconds to wait for the desktop auto-mounter */

    const char *fifo_opt = NULL;
    int c;
    while ((c = getopt(argc, argv, "c:l:a:f:dknrsLWu:S:R:PF:E:M:vh")) != -1) {
        switch (c) {
        case 'c': config = optarg; break;
        case 'l': logfile = optarg; break;
        case 'a': authfile = optarg; break;
        case 'f': fifo_opt = optarg; break;
        case 'd': g_opt.daemon = 1; break;
        case 'k':
            if (daemon_stop(CS_PID_FILE) == 0) {
                printf("CyberShield stopped.\n");
                return 0;
            }
            fprintf(stderr, "No running CyberShield instance found.\n");
            return 1;
        case 'n': g_opt.dry_run = 1; break;
        case 'r': g_opt.readonly = 1; break;
        case 's': g_opt.clamav = 1; break;
        case 'L': list_mode = 1; break;
        case 'W': whitelist_mode = 1; break;
        case 'u': unblock = optarg; break;
        case 'S': scan_dir = optarg; break;
        case 'R': report_day = optarg; break;
        case 'P': passwd_mode = 1; break;
        case 'F': snprintf(g_opt.sysfs_root, sizeof g_opt.sysfs_root, "%s", optarg); break;
        case 'M': snprintf(g_opt.sim_mount, sizeof g_opt.sim_mount, "%s", optarg); break;
        case 'E':
            if (g_opt.nsim < MAX_SIM)
                snprintf(g_opt.sim[g_opt.nsim++], sizeof g_opt.sim[0], "%s", optarg);
            break;
        case 'v': printf("CyberShield %s\n", CS_VERSION); return 0;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 1;
        }
    }

    if (g_opt.sysfs_root[0])
        device_info_set_root(g_opt.sysfs_root);
    if (g_opt.sim_mount[0] && !g_opt.sysfs_root[0]) {
        fprintf(stderr, "-M is only valid together with -F (simulation mode)\n");
        return 1;
    }

    /* The dashboard FIFO: simulation mode (-F) never publishes to the live
     * dashboard unless a FIFO is requested explicitly with -f. */
    if (fifo_opt)
        snprintf(g_opt.fifo, sizeof g_opt.fifo, "%s", fifo_opt);
    else if (g_opt.sysfs_root[0])
        g_opt.fifo[0] = '\0';
    make_abs(config, g_opt.config, sizeof g_opt.config);
    make_abs(logfile, g_opt.logfile, sizeof g_opt.logfile);
    make_abs(authfile, g_opt.authfile, sizeof g_opt.authfile);

    /* Read-only tools: no authentication required. */
    if (scan_dir)
        return cmd_scan(scan_dir);
    if (report_day) {
        if (report_generate(g_opt.logfile, report_day, stdout, NULL) < 0) {
            fprintf(stderr, "Cannot open log file: %s\n", g_opt.logfile);
            return 1;
        }
        return 0;
    }
    int nrules = policy_load(g_opt.config);
    if (list_mode)
        return cmd_list();

    /* Authentication: required for monitoring and every privileged command.
     * Simulation mode (-F) is used by the automated tests and is exempt. */
    int failed_logins = 0, authenticated = 0;
    if (!g_opt.sysfs_root[0]) {
        char hash[65];
        if (auth_load_hash(g_opt.authfile, hash) < 0) {
            fprintf(stderr, "[WARN] %s not found - authentication disabled. "
                            "Set a password with: sudo %s -P\n", g_opt.authfile, argv[0]);
        } else if (auth_login(hash, &failed_logins) < 0) {
            fprintf(stderr, "Access denied.\n");
            char msg[96];
            snprintf(msg, sizeof msg, "Access denied after %d failed attempts", failed_logins);
            audit(CS_ALERT, msg);
            return 1;
        } else {
            authenticated = 1;
        }
    }

    if (passwd_mode)
        return cmd_set_password();
    if (whitelist_mode)
        return cmd_whitelist_connected();
    if (unblock) {
        int rc = cmd_unblock(unblock);
        if (rc == 0) {
            char msg[160];
            snprintf(msg, sizeof msg, "Device %.64s re-authorized by the operator", unblock);
            audit(CS_INFO, msg);
        }
        return rc;
    }

    /* Root check: blocking and remounting require root (not in simulation). */
    if (geteuid() != 0 && !g_opt.sysfs_root[0] && !g_opt.dry_run) {
        fprintf(stderr, "[WARN] Not running as root - switching to dry-run mode (use sudo)\n");
        g_opt.dry_run = 1;
    }
    if (g_opt.nsim > 0)
        g_opt.mount_timeout = 2;

    int other = daemon_is_running(CS_PID_FILE);
    if (other > 0 && other != (int)getpid() && g_opt.nsim == 0) {
        fprintf(stderr, "CyberShield is already running (PID %d). Stop it with: sudo %s -k\n",
                other, argv[0]);
        return 1;
    }

    ensure_parent_dir(g_opt.logfile);

    if (g_opt.daemon) {
        printf("CyberShield is running in the background. Log: %s\nStop it with: sudo %s -k\n",
               g_opt.logfile, argv[0]);
        fflush(stdout);
        if (daemon_start(CS_PID_FILE) < 0) {
            perror("daemon");
            return 1;
        }
    } else if (g_opt.nsim == 0) {
        daemon_write_pidfile(CS_PID_FILE); /* allows "-k" for foreground sessions */
    }

    if (daemon_setup_signals() < 0) {
        perror("signals");
        return 1;
    }
    if (logger_init(g_opt.logfile, !g_opt.daemon) < 0)
        fprintf(stderr, "[WARN] Cannot open log file %s (console only)\n", g_opt.logfile);
    if (g_opt.fifo[0] && ipc_init(g_opt.fifo) < 0)
        log_event(CS_WARN, "IPC", "Cannot create FIFO %s - dashboard disabled", g_opt.fifo);

    log_event(CS_INFO, "START", "CyberShield %s started (dry-run=%d, read-only=%d, clamav=%d)",
              CS_VERSION, g_opt.dry_run, g_opt.readonly, g_opt.clamav);
    if (authenticated)
        log_event(failed_logins ? CS_WARN : CS_INFO, "AUTH",
                  "Operator authenticated (%d failed attempt(s) before success)", failed_logins);
    if (nrules < 0)
        log_event(CS_WARN, "CONFIG", "Whitelist %s not found - every new device will be blocked",
                  g_opt.config);
    else
        log_event(CS_INFO, "CONFIG", "%d trusted device rule(s) loaded", nrules);
    ipc_send("START", "-", "-", "CyberShield", CS_VERSION);

    int rc = 0;
    if (g_opt.nsim > 0) {
        /* Simulation mode: runs the complete pipeline without hardware. */
        for (int i = 0; i < g_opt.nsim && g_running; i++) {
            char *colon = strchr(g_opt.sim[i], ':');
            if (!colon) {
                log_event(CS_WARN, "SIM", "Invalid event '%s' (expected add:PORT or remove:PORT)",
                          g_opt.sim[i]);
                continue;
            }
            *colon = '\0';
            if (strcmp(g_opt.sim[i], "add") == 0)
                on_usb_event(USB_EVENT_ADD, colon + 1);
            else if (strcmp(g_opt.sim[i], "remove") == 0)
                on_usb_event(USB_EVENT_REMOVE, colon + 1);
            else
                log_event(CS_WARN, "SIM", "Invalid action '%s'", g_opt.sim[i]);
        }
    } else {
        report_existing();
        if (detector_init() < 0) {
            log_event(CS_ERROR, "START", "Cannot open the netlink socket: %s", strerror(errno));
            rc = 1;
        } else {
            log_event(CS_INFO, "START", "Monitoring USB events (press Ctrl+C to stop)");
            while (g_running) {
                if (detector_poll(on_usb_event, 1000) < 0) {
                    log_event(CS_ERROR, "DETECT", "Netlink error: %s", strerror(errno));
                    rc = 1;
                    break;
                }
                if (g_reload) {
                    g_reload = 0;
                    int n = policy_load(g_opt.config);
                    log_event(CS_INFO, "CONFIG", "Whitelist reloaded: %d rule(s)", n);
                }
            }
            detector_close();
        }
    }

    wait_workers(5);
    pthread_mutex_lock(&g_stats_lock);
    log_event(CS_INFO, "STOP", "CyberShield stopped. devices=%d allowed=%d blocked=%d alerts=%d",
              g_stats.seen, g_stats.allowed, g_stats.blocked, g_stats.alerts);
    pthread_mutex_unlock(&g_stats_lock);
    ipc_send("STOP", "-", "-", "CyberShield", "Stopped");
    ipc_close();
    logger_close();
    if (g_opt.nsim == 0)
        daemon_remove_pidfile(CS_PID_FILE);
    return rc;
}
