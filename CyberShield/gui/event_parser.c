/*
 * CyberShield - Module 5: Dashboard
 * File   : event_parser.c
 */
#include "event_parser.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* Copies [start, start+len) into dst with surrounding whitespace removed. */
static void copy_trimmed(char *dst, size_t dsize, const char *start, size_t len)
{
    while (len > 0 && isspace((unsigned char)*start)) {
        start++;
        len--;
    }
    while (len > 0 && isspace((unsigned char)start[len - 1]))
        len--;
    if (len == 0) {
        snprintf(dst, dsize, "-");
        return;
    }
    if (len >= dsize)
        len = dsize - 1;
    memcpy(dst, start, len);
    dst[len] = '\0';
}

int cs_event_parse(const char *line, cs_event_t *ev)
{
    if (!line || !ev)
        return -1;
    const char *p = line;
    while (*p && isspace((unsigned char)*p))
        p++;
    if (!*p)
        return -1;

    char *fields[5] = { ev->event, ev->sysname, ev->vidpid, ev->name, ev->detail };
    size_t sizes[5] = { sizeof ev->event, sizeof ev->sysname, sizeof ev->vidpid,
                        sizeof ev->name, sizeof ev->detail };

    for (int i = 0; i < 5; i++) {
        if (!*p) {                         /* fewer than five fields */
            snprintf(fields[i], sizes[i], "-");
            continue;
        }
        const char *end = (i < 4) ? strchr(p, '|') : NULL; /* last field takes the rest */
        size_t len = end ? (size_t)(end - p) : strcspn(p, "\r\n");
        copy_trimmed(fields[i], sizes[i], p, len);
        p = end ? end + 1 : p + len;
    }

    for (char *c = ev->event; *c; c++)
        *c = (char)toupper((unsigned char)*c);
    return 0;
}

int cs_kv_get(const char *detail, const char *key, char *out, size_t n)
{
    if (!out || n == 0)
        return -1;
    out[0] = '\0';
    if (!detail || !key || !key[0])
        return -1;
    size_t kl = strlen(key);
    const char *p = detail;
    while (*p) {
        const char *end = strchr(p, ';');
        size_t seg = end ? (size_t)(end - p) : strlen(p);
        while (seg > 0 && isspace((unsigned char)*p)) {
            p++;
            seg--;
        }
        if (seg > kl && strncmp(p, key, kl) == 0 && p[kl] == '=') {
            copy_trimmed(out, n, p + kl + 1, seg - kl - 1); /* empty value -> "-" */
            return 0;
        }
        if (!end)
            break;
        p = end + 1;
    }
    return -1;
}

void cs_format_bytes(unsigned long long bytes, char *out, size_t n)
{
    static const char *const units[] = { "bytes", "KB", "MB", "GB", "TB" };
    double v = (double)bytes;
    int u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
        snprintf(out, n, "%llu bytes", bytes);
    else
        snprintf(out, n, "%.1f %s", v, units[u]);
}
