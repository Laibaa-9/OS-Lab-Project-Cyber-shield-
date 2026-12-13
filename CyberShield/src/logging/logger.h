/*
 * CyberShield - Module 5: Logging and IPC
 * File   : logger.h
 * Purpose: Thread-safe event logging to a persistent log file and the console.
 * OS     : File I/O (fopen/fprintf/fflush), POSIX threads mutual exclusion.
 *
 * Log record format (consumed by the report module):
 *   YYYY-MM-DD HH:MM:SS | LEVEL | EVENT | message
 *   2026-11-21 10:30:00 | ALERT | BLOCK | 1-2 abcd:1234 "Flash Disk" - not in whitelist
 *
 * Interface contract: do not change function names or signatures without
 * informing every module owner.
 */
#ifndef CS_LOGGER_H
#define CS_LOGGER_H

typedef enum {
    CS_INFO  = 0,
    CS_WARN  = 1,
    CS_ALERT = 2,
    CS_ERROR = 3
} log_level_t;

/* Opens the log file in append mode. path == NULL logs to the console only.
 * echo_console != 0 also prints every record to standard output.
 * Returns 0 on success, -1 if the log file could not be opened. */
int  logger_init(const char *path, int echo_console);

/* Writes one record. 'event' is a short uppercase tag (ADD, BLOCK, SCAN ...). */
void log_event(log_level_t level, const char *event, const char *fmt, ...)
     __attribute__((format(printf, 3, 4)));

void logger_close(void);

#endif /* CS_LOGGER_H */
