/*
 * CyberShield - Module 5: Logging and IPC
 * File   : report.h
 * Purpose: Builds an activity summary from the log file (Feature 8).
 * OS     : file processing with standard I/O.
 *
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_REPORT_H
#define CS_REPORT_H

#include <stdio.h>

typedef struct {
    int added, allowed, blocked, badusb, file_alerts, readonly, removed, auth_failed;
} report_stats_t;

/* Writes a formatted report to 'out'.
 * day: NULL, "" or "all" = full history, "today" = current date,
 *      otherwise a date prefix in the form YYYY-MM-DD.
 * stats (optional) receives the counters.
 * Returns 0 on success, -1 if the log file cannot be opened. */
int report_generate(const char *log_path, const char *day, FILE *out, report_stats_t *stats);

#endif /* CS_REPORT_H */
