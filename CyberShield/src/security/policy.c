/*
 * CyberShield - Module 3: Security
 * File   : policy.c
 * Purpose: Whitelist evaluation and blocking. A device is blocked by writing
 *          "0" to /sys/bus/usb/devices/<id>/authorized; the kernel immediately
 *          unbinds every driver of that device, making it unusable.
 */
#include "security/policy.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define MAX_RULES 128

typedef struct {
    char vendor[8];
    char product[8];
    char serial[128];
} rule_t;

static rule_t g_rules[MAX_RULES];
static int g_nrules = 0;

static char *trim(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1]))
        *--e = '\0';
    return s;
}

/* Accepts exactly four hexadecimal digits or the wildcard "*". */
static int valid_id(const char *s)
{
    if (strcmp(s, "*") == 0)
        return 1;
    if (strlen(s) != 4)
        return 0;
    for (int i = 0; i < 4; i++)
        if (!isxdigit((unsigned char)s[i]))
            return 0;
    return 1;
}

static void copy_lower(char *dst, size_t n, const char *src)
{
    size_t i = 0;
    for (; src[i] && i + 1 < n; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
}

int policy_load(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;

    g_nrules = 0;
    char line[512];
    while (fgets(line, sizeof line, f) && g_nrules < MAX_RULES) {
        char *hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        char *s = trim(line);
        if (!*s)
            continue;

        char *v = strtok(s, ":");
        char *p = strtok(NULL, ":");
        char *ser = strtok(NULL, "");      /* the remainder is the serial */
        if (!v || !p)
            continue;
        v = trim(v);
        p = trim(p);
        const char *serial = ser ? trim(ser) : "*";
        if (!serial[0])
            serial = "*";
        if (!valid_id(v) || !valid_id(p))
            continue;

        rule_t *r = &g_rules[g_nrules++];
        copy_lower(r->vendor, sizeof r->vendor, v);
        copy_lower(r->product, sizeof r->product, p);
        snprintf(r->serial, sizeof r->serial, "%s", serial);
    }
    fclose(f);
    return g_nrules;
}

int policy_count(void)
{
    return g_nrules;
}

static int field_match(const char *rule, const char *value)
{
    return strcmp(rule, "*") == 0 || strcasecmp(rule, value) == 0;
}

int policy_is_trusted(const usb_device_t *dev)
{
    if (!dev)
        return 0;
    for (int i = 0; i < g_nrules; i++) {
        if (field_match(g_rules[i].vendor, dev->vendor) &&
            field_match(g_rules[i].product, dev->product) &&
            field_match(g_rules[i].serial, dev->serial))
            return 1;
    }
    return 0;
}

int policy_set_authorized(const usb_device_t *dev, int value)
{
    if (!dev || !dev->syspath[0])
        return -1;
    char path[600];
    snprintf(path, sizeof path, "%s/authorized", dev->syspath);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t w = write(fd, value ? "1" : "0", 1);
    close(fd);
    return (w == 1) ? 0 : -1;
}

void policy_print_entry(const usb_device_t *dev)
{
    if (!dev)
        return;
    printf("%s:%s:%s   # %s\n", dev->vendor, dev->product,
           dev->serial[0] ? dev->serial : "*", device_info_display_name(dev));
}
