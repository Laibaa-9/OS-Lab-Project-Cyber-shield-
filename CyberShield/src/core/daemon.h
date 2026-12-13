/*
 * CyberShield - Module 1: Core / Control
 * File   : daemon.h
 * Purpose: Background (daemon) execution, signal handling and PID file control.
 * OS     : fork(), setsid(), umask(), dup2(), sigaction(), kill().
 *
 * Signals:
 *   SIGINT / SIGTERM -> graceful shutdown (log file closed cleanly)
 *   SIGHUP           -> reload config/whitelist.conf without restarting
 *   SIGPIPE          -> ignored
 *
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_DAEMON_H
#define CS_DAEMON_H

#include <signal.h>

#define CS_PID_FILE "/tmp/cybershield.pid"

extern volatile sig_atomic_t g_running;
extern volatile sig_atomic_t g_reload;

int  daemon_setup_signals(void);
int  daemon_start(const char *pid_file);         /* detach into the background   */
int  daemon_is_running(const char *pid_file);    /* > 0: PID of a live instance  */
int  daemon_stop(const char *pid_file);          /* send SIGTERM to the instance */
int  daemon_write_pidfile(const char *pid_file);
void daemon_remove_pidfile(const char *pid_file);

#endif /* CS_DAEMON_H */
