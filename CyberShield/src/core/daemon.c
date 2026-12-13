/*
 * CyberShield - Module 1: Core / Control
 * File   : daemon.c
 * Purpose: Classic double-fork daemonisation:
 *   fork -> parent exits -> setsid (new session, no controlling terminal)
 *   -> fork again -> umask, chdir("/"), stdin/stdout/stderr -> /dev/null
 */
#include "core/daemon.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

volatile sig_atomic_t g_running = 1;
volatile sig_atomic_t g_reload = 0;

static void on_signal(int sig)
{
    if (sig == SIGHUP)
        g_reload = 1;
    else
        g_running = 0;
}

int daemon_setup_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: poll() must return immediately on a signal */

    if (sigaction(SIGINT, &sa, NULL) < 0 || sigaction(SIGTERM, &sa, NULL) < 0 ||
        sigaction(SIGHUP, &sa, NULL) < 0)
        return -1;

    struct sigaction ign;
    memset(&ign, 0, sizeof ign);
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    sigaction(SIGPIPE, &ign, NULL);
    return 0;
}

int daemon_start(const char *pid_file)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid > 0)
        _exit(0);           /* original parent exits */

    if (setsid() < 0)
        return -1;

    pid = fork();
    if (pid < 0)
        return -1;
    if (pid > 0)
        _exit(0);           /* session leader exits; daemon can never reacquire a tty */

    umask(022);
    if (chdir("/") < 0)
        return -1;

    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
        dup2(fd, STDIN_FILENO);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO)
            close(fd);
    }

    daemon_write_pidfile(pid_file);
    return 0;
}

int daemon_write_pidfile(const char *pid_file)
{
    if (!pid_file)
        return -1;
    FILE *f = fopen(pid_file, "w");
    if (!f)
        return -1;
    fprintf(f, "%d\n", (int)getpid());
    fclose(f);
    return 0;
}

int daemon_is_running(const char *pid_file)
{
    if (!pid_file)
        return 0;
    FILE *f = fopen(pid_file, "r");
    if (!f)
        return 0;
    int pid = 0;
    if (fscanf(f, "%d", &pid) != 1)
        pid = 0;
    fclose(f);
    if (pid <= 0)
        return 0;
    if (kill((pid_t)pid, 0) == 0 || errno == EPERM)
        return pid;
    return 0;
}

int daemon_stop(const char *pid_file)
{
    int pid = daemon_is_running(pid_file);
    if (pid <= 0)
        return -1;
    return kill((pid_t)pid, SIGTERM);
}

void daemon_remove_pidfile(const char *pid_file)
{
    if (pid_file)
        unlink(pid_file);
}
