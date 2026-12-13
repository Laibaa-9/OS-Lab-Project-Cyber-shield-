/*
 * Integration test: all modules together.
 *   make test-integration
 * Runs the real executable against a simulated sysfs tree with simulated
 * hot-plug events and verifies the log, the kernel attributes and the tools.
 */
#include "test_helpers.h"

#include <sys/wait.h>

static int log_has(const char *logf, const char *needle)
{
    FILE *f = fopen(logf, "r");
    if (!f)
        return 0;
    char line[2048];
    int found = 0;
    while (fgets(line, sizeof line, f))
        if (strstr(line, needle)) {
            found = 1;
            break;
        }
    fclose(f);
    return found;
}

int main(int argc, char **argv)
{
    const char *bin = argc > 1 ? argv[1] : "./build/cybershield";
    printf("=== Integration (%s) ===\n", bin);

    char root[128], wl[200], logf[200], cmd[2048], auth[300];
    snprintf(root, sizeof root, "/tmp/cs_int_%d", (int)getpid());
    snprintf(wl, sizeof wl, "%s/whitelist.conf", root);
    snprintf(logf, sizeof logf, "%s/test.log", root);

    int storage[] = { 0x08 }, combo[] = { 0x08, 0x03 }, hub[] = { 0x09 };
    make_fake_device(root, "1-1", "0781", "5581", "AA11", "SanDisk", "Ultra", 0, storage, 1);
    make_fake_device(root, "1-2", "abcd", "1234", NULL, "Generic", "Flash Disk", 0, combo, 2);
    make_fake_device(root, "1-3", "1111", "2222", "ZZ", "Kingston", "DataTraveler", 0, storage, 1);
    make_fake_device(root, "1-4", "05e3", "0608", NULL, "Genesys", "Hub", 0x09, hub, 1);
    write_text(wl, NULL, "0781:5581:AA11  # trusted SanDisk drive\n");

    snprintf(cmd, sizeof cmd,
             "%s -F %s -c %s -l %s -E add:1-1 -E add:1-2 -E add:1-3 -E add:1-4 "
             "-E add:usb1 -E add:9-9 -E remove:1-2 -E remove:1-1 -E bogus > %s/out.txt 2>&1",
             bin, root, wl, logf, root);
    int rc = system(cmd);
    CHECK(rc == 0, "monitor ran and exited with status 0");

    struct stat fst;
    CHECK(stat("/tmp/cs_never_created.fifo", &fst) != 0, "simulation does not publish to a dashboard");
    char fifo[200];
    snprintf(fifo, sizeof fifo, "%s/sim.fifo", root);
    snprintf(cmd, sizeof cmd, "%s -F %s -c %s -l %s -f %s -E add:1-1 > /dev/null 2>&1",
             bin, root, wl, logf, fifo);
    CHECK(system(cmd) == 0 && stat(fifo, &fst) == 0 && S_ISFIFO(fst.st_mode),
          "-f publishes simulation events to an explicit FIFO only");
    CHECK(log_has(logf, "| START |"), "START recorded");
    CHECK(log_has(logf, "1 trusted device rule(s) loaded"), "whitelist loaded");
    CHECK(log_has(logf, "| ALLOW | 1-1 0781:5581"), "trusted drive allowed");
    CHECK(log_has(logf, "| BADUSB | 1-2 abcd:1234"), "BadUSB device detected");
    CHECK(log_has(logf, "| BLOCK | 1-2 abcd:1234"), "BadUSB device blocked");
    CHECK(log_has(logf, "| BLOCK | 1-3 1111:2222"), "unknown drive blocked");
    CHECK(log_has(logf, "1-4 USB hub ignored"), "hub ignored");
    CHECK(log_has(logf, "9-9: device attributes unavailable"), "missing device handled");
    CHECK(log_has(logf, "| REMOVE | 1-2 abcd:1234 \"Flash Disk\" disconnected"),
          "removal reported with the device name");
    CHECK(log_has(logf, "Invalid event 'bogus'"), "invalid simulated event rejected");
    CHECK(log_has(logf, "| MOUNT | 1-1 not mounted: "), "storage worker thread executed");
    CHECK(log_has(logf, "blocked=2 alerts=1"), "shutdown statistics: 2 blocked, 1 alert");

    snprintf(auth, sizeof auth, "%s/1-1/authorized", root);
    CHECK(read_first_char(auth) == '1', "trusted device remains authorized");
    snprintf(auth, sizeof auth, "%s/1-2/authorized", root);
    CHECK(read_first_char(auth) == '0', "BadUSB device de-authorized in sysfs");
    snprintf(auth, sizeof auth, "%s/1-3/authorized", root);
    CHECK(read_first_char(auth) == '0', "unknown drive de-authorized in sysfs");

    snprintf(cmd, sizeof cmd, "%s -F %s -l %s -u 1-3 > /dev/null 2>&1", bin, root, logf);
    CHECK(system(cmd) == 0 && read_first_char(auth) == '1', "-u re-authorizes a device");

    snprintf(cmd, sizeof cmd, "%s -F %s -c %s -L 2>&1 | grep -q '0781:5581:AA11'", bin, root, wl);
    CHECK(system(cmd) == 0, "-L prints whitelist rules");

    char wl2[200];
    snprintf(wl2, sizeof wl2, "%s/wl2.conf", root);
    write_text(wl2, NULL, "0781:5581:AA11\n");
    snprintf(cmd, sizeof cmd, "%s -F %s -c %s -W > /dev/null 2>&1 && "
                              "grep -c '^[0-9a-f]' %s | grep -qx 3", bin, root, wl2, wl2);
    CHECK(system(cmd) == 0, "-W adds every untrusted device exactly once");

    char usb[200];
    snprintf(usb, sizeof usb, "%s/usbfiles", root);
    mkdir_p(usb);
    write_text(usb, "autorun.inf", "[autorun]");
    write_text(usb, "readme.txt", "hello");
    snprintf(cmd, sizeof cmd, "%s -S %s > /dev/null 2>&1", bin, usb);
    rc = system(cmd);
    CHECK(WIFEXITED(rc) && WEXITSTATUS(rc) == 2, "-S returns 2 for a suspicious directory");

    snprintf(cmd, sizeof cmd, "%s -l %s -R all 2>&1 | grep -q 'Devices blocked ................ 2'",
             bin, logf);
    CHECK(system(cmd) == 0, "-R report reflects the session");

    /* Complete storage pipeline with a simulated drive (-M) and a dashboard FIFO. */
    char drive[200], fifo2[200], ipcout[200];
    snprintf(drive, sizeof drive, "%s/drive", root);
    snprintf(cmd, sizeof cmd, "%s/drive/docs", root);
    mkdir_p(cmd);
    write_text(drive, "autorun.inf", "[autorun]");
    write_text(drive, "report.pdf", "%PDF-1.4");
    write_text(drive, "docs/notes.txt", "notes");
    snprintf(fifo2, sizeof fifo2, "%s/pipeline.fifo", root);
    snprintf(ipcout, sizeof ipcout, "%s/pipeline.txt", root);
    mkfifo(fifo2, 0666);
    int pfd = open(fifo2, O_RDWR | O_NONBLOCK);
    snprintf(cmd, sizeof cmd, "%s -F %s -c %s -l %s -f %s -M %s -r -E add:1-1 > /dev/null 2>&1",
             bin, root, wl, logf, fifo2, drive);
    CHECK(system(cmd) == 0, "simulated drive pipeline ran");
    char pbuf[8192] = { 0 };
    ssize_t pn = pfd >= 0 ? read(pfd, pbuf, sizeof pbuf - 1) : -1;
    if (pfd >= 0)
        close(pfd);
    write_text(ipcout, NULL, pn > 0 ? pbuf : "");
    CHECK(pn > 0 && strstr(pbuf, "INFO|1-1|0781:5581|Ultra|manufacturer=SanDisk;serial=AA11;class=Mass storage"),
          "INFO event carries the device identification");
    CHECK(strstr(pbuf, "MOUNT|1-1|0781:5581|Ultra|node=/dev/simulated;fs=") &&
              strstr(pbuf, ";mount=") && strstr(pbuf, ";size="),
          "MOUNT event carries node, file system, capacity and mount point");
    CHECK(strstr(pbuf, "SCAN_RESULT|1-1|0781:5581|Ultra|files=3;dirs=1;bytes=") &&
              strstr(pbuf, ";suspicious=1;malware=0;clamav=not requested"),
          "SCAN_RESULT event carries files, folders, size and findings");
    CHECK(strstr(pbuf, "SUSPICIOUS|1-1") != NULL, "one SUSPICIOUS incident published");
    CHECK(strstr(pbuf, "READONLY_OFF|1-1|0781:5581|Ultra|Simulation - not applied") != NULL,
          "read-only is never applied to a simulated drive");
    CHECK(log_has(logf, "| FILE_ALERT | 1-1 ") && log_has(logf, "autorun.inf - Autorun file"),
          "suspicious file recorded in the audit log");

    snprintf(auth, sizeof auth, "%s/1-2/authorized", root);
    write_text(auth, NULL, "1\n");
    snprintf(cmd, sizeof cmd, "%s -n -F %s -c %s -l %s -E add:1-2 > /dev/null 2>&1",
             bin, root, wl, logf);
    CHECK(system(cmd) == 0 && read_first_char(auth) == '1' && log_has(logf, "(DRY-RUN) 1-2"),
          "dry run records the decision without blocking");

    rm_rf(root);
    return test_summary("Integration");
}
