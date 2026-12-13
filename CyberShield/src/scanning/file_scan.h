/*
 * CyberShield - Module 4: Scanning
 * File   : file_scan.h
 * Purpose: Inspects the files on a USB drive for suspicious content.
 * OS     : opendir()/readdir()/lstat(), open()/read(), fork()+exec()+waitpid(), pipe().
 *
 * The module does not log by itself: every finding is reported through a
 * callback, so it has no dependency on other modules and can be tested alone.
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_FILE_SCAN_H
#define CS_FILE_SCAN_H

#define SCAN_MAX_DEPTH 8
#define SCAN_MAX_FILES 50000

/* Values of scan_result_t.clam_status */
#define CLAM_NOT_RUN        0
#define CLAM_CLEAN          1
#define CLAM_VIRUS          2
#define CLAM_ERROR         -1
#define CLAM_NOT_INSTALLED -2

typedef struct {
    int files;
    int dirs;
    unsigned long long bytes;   /* total size of the regular files scanned */
    int alerts;
    int viruses;
    int limit_hit;     /* 1 if SCAN_MAX_FILES was reached */
    int clam_status;
} scan_result_t;

typedef void (*scan_alert_cb)(const char *reason, const char *path, void *ctx);

/* Progress notification, called every SCAN_PROGRESS_STEP files. */
typedef void (*scan_progress_cb)(int files, int dirs, void *ctx);
#define SCAN_PROGRESS_STEP 100

/* Scans 'path' recursively. use_clamav != 0 additionally runs clamscan.
 * Returns 0 on success, -1 if 'path' is not an accessible directory. */
int file_scan_run(const char *path, int use_clamav, scan_result_t *res,
                  scan_alert_cb cb, void *ctx);

/* Same as file_scan_run(), with an optional progress callback. */
int file_scan_run_ex(const char *path, int use_clamav, scan_result_t *res,
                     scan_alert_cb cb, scan_progress_cb progress, void *ctx);

#endif /* CS_FILE_SCAN_H */
