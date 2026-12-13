/*
 * CyberShield - Module 5: Logging and IPC
 * File   : ipc.c
 * Purpose: Creates the FIFO and writes event lines into it.
 *
 * Design: the FIFO is opened with O_RDWR | O_NONBLOCK.
 *   - open() never fails or blocks, even when no reader exists yet.
 *   - Events produced before the dashboard starts (START, EXISTING ...) stay in
 *     the pipe buffer and are delivered as soon as the dashboard connects.
 *   - If the buffer is full, write() returns EAGAIN and the event is dropped,
 *     so the monitor can never stall because of the user interface.
 * Every message is shorter than PIPE_BUF, so each write() is atomic.
 */
#include "logging/ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static char g_path[256] = "";
static int g_fd = -1;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

int ipc_init(const char *fifo_path)
{
    if (!fifo_path || !fifo_path[0])
        fifo_path = CS_FIFO_DEFAULT;

    struct stat st;
    if (lstat(fifo_path, &st) == 0 && !S_ISFIFO(st.st_mode)) {
        /* A non-FIFO file occupies the path: replace it. */
        if (unlink(fifo_path) < 0)
            return -1;
    }
    if (mkfifo(fifo_path, 0666) < 0 && errno != EEXIST)
        return -1;
    chmod(fifo_path, 0666); /* the dashboard runs as an unprivileged user */

    pthread_mutex_lock(&g_lock);
    snprintf(g_path, sizeof g_path, "%s", fifo_path);
    if (g_fd < 0)
        g_fd = open(g_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    pthread_mutex_unlock(&g_lock);
    return 0;
}

/* Replaces characters that would break the line-based message format. */
static void clean_field(char *dst, size_t n, const char *src)
{
    if (!src || !src[0])
        src = "-";
    size_t i = 0;
    for (; src[i] && i + 1 < n; i++) {
        char c = src[i];
        dst[i] = (c == '|' || c == '\n' || c == '\r') ? ' ' : c;
    }
    dst[i] = '\0';
}

void ipc_send(const char *event, const char *sysname, const char *vidpid,
              const char *name, const char *detail)
{
    char e[32], s[64], v[16], nm[256], d[512];
    clean_field(e, sizeof e, event);
    clean_field(s, sizeof s, sysname);
    clean_field(v, sizeof v, vidpid);
    clean_field(nm, sizeof nm, name);
    clean_field(d, sizeof d, detail);

    char line[1024];
    int len = snprintf(line, sizeof line, "%s|%s|%s|%s|%s\n", e, s, v, nm, d);
    if (len < 0)
        return;
    if ((size_t)len >= sizeof line)
        len = (int)sizeof line - 1;

    pthread_mutex_lock(&g_lock);
    if (g_path[0]) {
        if (g_fd < 0)
            g_fd = open(g_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (g_fd >= 0) {
            ssize_t w = write(g_fd, line, (size_t)len);
            if (w < 0 && errno != EAGAIN) { /* unexpected error: reopen next time */
                close(g_fd);
                g_fd = -1;
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
}

void ipc_close(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_fd >= 0) {
        close(g_fd);
        g_fd = -1;
    }
    g_path[0] = '\0';
    pthread_mutex_unlock(&g_lock);
}
