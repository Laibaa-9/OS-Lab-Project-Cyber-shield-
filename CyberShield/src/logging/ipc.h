/*
 * CyberShield - Module 5: Logging and IPC
 * File   : ipc.h
 * Purpose: Publishes live events to the dashboard through a named pipe (FIFO).
 * OS     : mkfifo(), open(), write(), inter-process communication.
 *
 * Message format (one event per line, parsed by gui/event_parser.c):
 *   EVENT|sysname|vid:pid|device name|detail\n
 *   BLOCK|1-2|abcd:1234|Flash Disk|not in whitelist
 *
 * The monitor never blocks on the dashboard: if the dashboard is not running,
 * messages are buffered by the kernel (up to the pipe capacity) and dropped
 * once the buffer is full.
 *
 * Interface contract: do not change the functions or the message format
 * without informing every module owner.
 */
#ifndef CS_IPC_H
#define CS_IPC_H

#define CS_FIFO_DEFAULT "/tmp/cybershield.fifo"

int  ipc_init(const char *fifo_path);
void ipc_send(const char *event, const char *sysname, const char *vidpid,
              const char *name, const char *detail);
void ipc_close(void);

#endif /* CS_IPC_H */
