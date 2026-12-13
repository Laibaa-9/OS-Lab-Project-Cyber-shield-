/*
 * Module 5 test: Logging and IPC (logger.c + ipc.c + report.c)
 *   make test-logging
 */
#include "logging/ipc.h"
#include "logging/logger.h"
#include "logging/report.h"
#include "test_helpers.h"

#include <pthread.h>
#include <signal.h>

#define THREADS 4
#define LINES 200

static void *writer(void *arg)
{
    int id = *(int *)arg;
    for (int i = 0; i < LINES; i++)
        log_event(CS_INFO, "TEST", "thread=%d line=%d | separator and\nnewline", id, i);
    return NULL;
}

int main(void)
{
    printf("=== Module 5: Logging and IPC ===\n");
    signal(SIGPIPE, SIG_IGN); /* main.c installs the same disposition */

    char logf[128], fifo[128];
    snprintf(logf, sizeof logf, "/tmp/cs_log_%d.log", (int)getpid());
    snprintf(fifo, sizeof fifo, "/tmp/cs_fifo_%d", (int)getpid());
    unlink(logf);

    /* ---- logger under concurrency ---- */
    CHECK(logger_init(logf, 0) == 0, "log file opened");
    pthread_t t[THREADS];
    int ids[THREADS];
    for (int i = 0; i < THREADS; i++) {
        ids[i] = i;
        pthread_create(&t[i], NULL, writer, &ids[i]);
    }
    for (int i = 0; i < THREADS; i++)
        pthread_join(t[i], NULL);
    log_event(CS_ALERT, "BLOCK", "1-2 abcd:1234 \"Flash Disk\" - not in whitelist");
    logger_close();

    FILE *f = fopen(logf, "r");
    int lines = 0, good = 0, alert_ok = 0;
    char line[2048];
    while (f && fgets(line, sizeof line, f)) {
        lines++;
        int seps = 0;
        for (char *p = line; *p; p++)
            if (*p == '|')
                seps++;
        if (seps == 3 && line[4] == '-' && line[strlen(line) - 1] == '\n')
            good++;
        if (strstr(line, "| ALERT | BLOCK | 1-2 abcd:1234"))
            alert_ok = 1;
    }
    if (f)
        fclose(f);
    CHECK(lines == THREADS * LINES + 1, "801 records written, none lost");
    CHECK(good == lines, "every record has exactly four fields (no interleaving)");
    CHECK(alert_ok, "ALERT record uses the documented format");
    CHECK(logger_init("/nonexistent_dir/x/a.log", 0) == -1, "invalid path returns -1");
    log_event(CS_INFO, "TEST", "logging without a file does not crash");
    logger_close();

    /* ---- report ---- */
    char rlog[128];
    snprintf(rlog, sizeof rlog, "/tmp/cs_report_%d.log", (int)getpid());
    write_text(rlog, NULL,
        "2026-11-20 09:00:00 | INFO | ADD | 1-1 0781:5581 \"Ultra\" manufacturer=SanDisk\n"
        "2026-11-21 10:00:00 | INFO | ADD | 1-1 0781:5581 \"Ultra\" manufacturer=SanDisk\n"
        "2026-11-21 10:00:00 | INFO | ALLOW | 1-1 0781:5581 \"Ultra\" - trusted device\n"
        "2026-11-21 10:00:05 | INFO | READONLY | /media/u/ULTRA remounted read-only\n"
        "2026-11-21 10:00:06 | ALERT | FILE_ALERT | 1-1 /media/u/ULTRA/autorun.inf - Autorun file\n"
        "2026-11-21 10:01:00 | INFO | ADD | 1-2 abcd:1234 \"Flash Disk\" manufacturer=Generic\n"
        "2026-11-21 10:01:00 | ALERT | BADUSB | 1-2 abcd:1234 \"Flash Disk\" - storage and HID\n"
        "2026-11-21 10:01:00 | ALERT | BLOCK | (DRY-RUN) 1-2 abcd:1234 \"Flash Disk\" - not in whitelist\n"
        "2026-11-21 10:02:00 | ALERT | BLOCK | 1-2 abcd:1234 \"Flash Disk\" - not in whitelist\n"
        "2026-11-21 10:03:00 | ALERT | BLOCK | 1-3 0951:1666 \"DataTraveler\" - not in whitelist\n"
        "2026-11-21 10:04:00 | ERROR | BLOCK | 1-4 could not be blocked\n"
        "2026-11-21 10:05:00 | INFO | REMOVE | 1-2 abcd:1234 \"Flash Disk\" disconnected\n"
        "2026-11-21 10:06:00 | ALERT | AUTH | Access denied after 3 failed attempts\n"
        "malformed line without separators\n");
    char rout[128];
    snprintf(rout, sizeof rout, "/tmp/cs_report_%d.txt", (int)getpid());
    FILE *out = fopen(rout, "w");
    report_stats_t s;
    CHECK(out && report_generate(rlog, "all", out, &s) == 0, "full-history report generated");
    if (out)
        fclose(out);
    CHECK(s.added == 3 && s.allowed == 1 && s.blocked == 3, "totals: 3 added, 1 allowed, 3 blocked");
    CHECK(s.badusb == 1 && s.file_alerts == 1 && s.readonly == 1 && s.removed == 1,
          "totals: BadUSB, file alert, read-only and removal counted");
    CHECK(s.auth_failed == 1, "failed login counted");
    FILE *devnull = fopen("/dev/null", "w");
    CHECK(devnull && report_generate(rlog, "2026-11-20", devnull, &s) == 0 && s.added == 1,
          "date filter restricts the period");
    if (devnull)
        fclose(devnull);

    char content[4096] = { 0 };
    f = fopen(rout, "r");
    if (f) {
        size_t n = fread(content, 1, sizeof content - 1, f);
        content[n] = '\0';
        fclose(f);
    }
    char *top = strstr(content, "abcd:1234");
    CHECK(top && strstr(top, "Flash Disk") && strstr(content, "0951:1666"),
          "blocked devices ranked (dry-run marker handled)");
    CHECK(top && top < strstr(content, "0951:1666"), "most frequently blocked device listed first");
    CHECK(report_generate("/tmp/cs_no_such.log", "all", NULL, NULL) == -1, "missing log returns -1");
    unlink(rlog);
    unlink(rout);

    /* ---- IPC ---- */
    unlink(fifo);
    CHECK(ipc_init(fifo) == 0, "FIFO created");
    ipc_send("ADD", "1-1", "0781:5581", "Ultra", "Mass storage"); /* dashboard not running yet */
    CHECK(1, "sending without a reader does not block");

    int rfd = open(fifo, O_RDONLY | O_NONBLOCK);
    CHECK(rfd >= 0, "reader (dashboard) opened the FIFO");
    ipc_send("BLOCK", "1-2", "abcd:1234", "Flash|Disk", "line1\nline2");
    usleep(50000);
    char buf[512] = { 0 };
    ssize_t n = rfd >= 0 ? read(rfd, buf, sizeof buf - 1) : -1;
    CHECK(n > 0 && strncmp(buf, "ADD|1-1|0781:5581|Ultra|Mass storage\n", 37) == 0,
          "event sent before the dashboard started is delivered");
    CHECK(n > 0 && strstr(buf, "BLOCK|1-2|abcd:1234|Flash Disk|line1 line2\n") != NULL,
          "separator and newline characters sanitised");

    ipc_send(NULL, NULL, NULL, NULL, NULL);
    usleep(50000);
    memset(buf, 0, sizeof buf);
    n = rfd >= 0 ? read(rfd, buf, sizeof buf - 1) : -1;
    CHECK(n > 0 && strcmp(buf, "-|-|-|-|-\n") == 0, "NULL fields encoded as '-'");

    if (rfd >= 0)
        close(rfd);
    ipc_send("ADD", "1-1", "x", "y", "z");
    CHECK(1, "reader closed: no crash");
    ipc_close();

    unlink(fifo);
    unlink(logf);
    return test_summary("Logging and IPC");
}
