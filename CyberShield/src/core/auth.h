/*
 * CyberShield - Module 1: Core / Control
 * File   : auth.h
 * Purpose: Operator authentication. The administrator password is never stored
 *          in clear text: config/auth.conf holds its SHA-256 digest.
 * OS     : terminal I/O control (termios: echo disabled while typing),
 *          file permissions (auth.conf is written with mode 0600).
 *
 * auth.conf format:
 *   # comment
 *   sha256=<64 hexadecimal characters>
 *
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_AUTH_H
#define CS_AUTH_H

#include <stddef.h>

#define CS_AUTH_FILE_DEFAULT "config/auth.conf"
#define CS_AUTH_MAX_TRIES    3

/* SHA-256 of 'data' as 64 lowercase hex characters plus the terminator. */
void sha256_hex(const void *data, size_t len, char out[65]);

/* Reads the stored digest. Returns 0 on success, -1 if missing or malformed. */
int  auth_load_hash(const char *path, char out[65]);

/* Writes the digest of 'password' (mode 0600). Returns 0 on success. */
int  auth_save_password(const char *path, const char *password);

/* Returns 1 if sha256(password) equals hash_hex (constant-time comparison). */
int  auth_verify(const char *password, const char *hash_hex);

/* Prints 'prompt' and reads a line from the terminal without echo. */
int  auth_prompt(const char *prompt, char *buf, size_t len);

/* Interactive login with CS_AUTH_MAX_TRIES attempts.
 * Returns 0 when access is granted, -1 when denied.
 * *failed receives the number of failed attempts. */
int  auth_login(const char *hash_hex, int *failed);

#endif /* CS_AUTH_H */
