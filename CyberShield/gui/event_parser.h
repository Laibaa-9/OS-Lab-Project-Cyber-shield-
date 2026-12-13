/*
 * CyberShield - Module 5: Dashboard
 * File   : event_parser.h
 * Purpose: Parses the line-based IPC messages produced by src/logging/ipc.c:
 *            EVENT|sysname|vid:pid|device name|detail
 *          Kept independent of GTK so that it can be unit-tested headless.
 */
#ifndef CS_EVENT_PARSER_H
#define CS_EVENT_PARSER_H

#include <stddef.h>

typedef struct {
    char event[32];      /* uppercase, e.g. "BLOCK"           */
    char sysname[64];    /* kernel port, e.g. "1-2"           */
    char vidpid[32];     /* e.g. "abcd:1234"                  */
    char name[256];      /* product name or file path         */
    char detail[512];    /* free text; may itself contain '|' */
} cs_event_t;

/* Returns 0 on success, -1 for an empty or blank line.
 * Missing fields are set to "-". */
int cs_event_parse(const char *line, cs_event_t *ev);

/* Extracts 'key' from a detail field of the form "key=value;key=value".
 * Returns 0 and writes the trimmed value, or -1 (out = "") if absent. */
int cs_kv_get(const char *detail, const char *key, char *out, size_t n);

/* Formats a byte count for display, e.g. "14.6 GB". */
void cs_format_bytes(unsigned long long bytes, char *out, size_t n);

#endif /* CS_EVENT_PARSER_H */
