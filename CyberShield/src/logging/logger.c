/*
 * CyberShield - Module 5: Logging and IPC
 * File   : logger.c
 * Purpose: Thread-safe logger. The main thread and the storage worker threads
 *          may log concurrently; a mutex serialises access so that records are
 *          never interleaved.
 */
#include "logging/logger.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static FILE *g_log = NULL;
static int g_echo = 0;
static int g_color = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static const char *const level_name[]  = { "INFO", "WARN", "ALERT", "ERROR" };
static const char *const level_color[] = { "\033[0;32m", "\033[0;33m", "\033[1;31m", "\033[1;35m" };

int logger_init(const char *path, int echo_console)
{
    int rc = 0;

    pthread_mutex_lock(&g_lock);
    g_echo = echo_console;
    g_color = isatty(STDOUT_FILENO);
    if (path && path[0]) {
        g_log = fopen(path, "a");
        if (!g_log)
            rc = -1;
    }
    pthread_mutex_unlock(&g_lock);
    return rc;
}

void log_event(log_level_t level, const char *event, const char *fmt, ...)
{
    if ((int)level < CS_INFO || level > CS_ERROR)
        level = CS_INFO;
    if (!event)
        event = "-";

    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tmv);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    /* '|' is the field separator of the log format; keep records parseable. */
    for (char *p = msg; *p; p++)
        if (*p == '|' || *p == '\n' || *p == '\r')
            *p = '/';

    pthread_mutex_lock(&g_lock);
    if (g_log) {
        fprintf(g_log, "%s | %s | %s | %s\n", ts, level_name[level], event, msg);
        fflush(g_log);
    }
    if (g_echo) {
        if (g_color)
            printf("%s %s%-5s\033[0m %-10s %s\n", ts + 11, level_color[level],
                   level_name[level], event, msg);
        else
            printf("%s %-5s %-10s %s\n", ts + 11, level_name[level], event, msg);
        fflush(stdout);
    }
    pthread_mutex_unlock(&g_lock);
}

void logger_close(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_log) {
        fclose(g_log);
        g_log = NULL;
    }
    pthread_mutex_unlock(&g_lock);
}
