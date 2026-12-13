/*
 * CyberShield - Module 5: Logging and IPC
 * File   : report.c
 * Purpose: Parses "timestamp | LEVEL | EVENT | message" records and prints
 *          totals, the most frequently blocked devices and the latest alerts.
 */
#include "logging/report.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_DEVICES   64
#define RECENT_ALERTS 5

typedef struct {
    char key[16];
    char name[96];
    int count;
} dev_count_t;

/* Splits one record into its four fields (modifies 'line' in place). */
static int split_record(char *line, char **ts, char **level, char **event, char **msg)
{
    char *p[4] = { line, NULL, NULL, NULL };
    for (int i = 1; i < 4; i++) {
        char *sep = strstr(p[i - 1], " | ");
        if (!sep)
            return -1;
        *sep = '\0';
        p[i] = sep + 3;
    }
    p[3][strcspn(p[3], "\r\n")] = '\0';
    *ts = p[0];
    *level = p[1];
    *event = p[2];
    *msg = p[3];
    return 0;
}

/* Extracts "vid:pid" and the quoted product name from a BLOCK message:
 *   [(DRY-RUN)] <port> <vid:pid> "<name>" - <reason> */
static void parse_block(const char *msg, char *key, size_t klen, char *name, size_t nlen)
{
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", msg);
    char *save = NULL;
    char *tok = strtok_r(tmp, " ", &save);
    if (tok && strcmp(tok, "(DRY-RUN)") == 0)
        tok = strtok_r(NULL, " ", &save);      /* skip the marker  */
    tok = tok ? strtok_r(NULL, " ", &save) : NULL; /* skip the port    */
    snprintf(key, klen, "%s", tok ? tok : "unknown");

    name[0] = '\0';
    const char *q1 = strchr(msg, '"');
    const char *q2 = q1 ? strchr(q1 + 1, '"') : NULL;
    if (q1 && q2) {
        size_t n = (size_t)(q2 - q1 - 1);
        if (n >= nlen)
            n = nlen - 1;
        memcpy(name, q1 + 1, n);
        name[n] = '\0';
    }
}

static int cmp_dev(const void *a, const void *b)
{
    const dev_count_t *x = a, *y = b;
    if (y->count != x->count)
        return y->count - x->count;
    return strcmp(x->key, y->key);
}

int report_generate(const char *log_path, const char *day, FILE *out, report_stats_t *stats)
{
    FILE *f = fopen(log_path, "r");
    if (!f)
        return -1;

    char date[16] = "";
    if (day && strcmp(day, "today") == 0) {
        time_t now = time(NULL);
        struct tm tmv;
        localtime_r(&now, &tmv);
        strftime(date, sizeof date, "%Y-%m-%d", &tmv);
    } else if (day && day[0] && strcmp(day, "all") != 0) {
        snprintf(date, sizeof date, "%s", day);
    }

    report_stats_t s;
    memset(&s, 0, sizeof s);
    dev_count_t devs[MAX_DEVICES];
    int ndev = 0;
    char recent[RECENT_ALERTS][512];
    int nrecent = 0, total_alerts = 0;

    char line[2048];
    while (fgets(line, sizeof line, f)) {
        if (date[0] && strncmp(line, date, strlen(date)) != 0)
            continue;
        char *ts, *level, *event, *msg;
        if (split_record(line, &ts, &level, &event, &msg) < 0)
            continue;

        if (strcmp(event, "ADD") == 0)              s.added++;
        else if (strcmp(event, "ALLOW") == 0)       s.allowed++;
        else if (strcmp(event, "BADUSB") == 0)      s.badusb++;
        else if (strcmp(event, "FILE_ALERT") == 0)  s.file_alerts++;
        else if (strcmp(event, "READONLY") == 0 && strcmp(level, "INFO") == 0) s.readonly++;
        else if (strcmp(event, "REMOVE") == 0)      s.removed++;
        else if (strcmp(event, "AUTH") == 0 && strcmp(level, "INFO") != 0) s.auth_failed++;
        else if (strcmp(event, "BLOCK") == 0 && strcmp(level, "ALERT") == 0) {
            s.blocked++;
            char key[16], name[96];
            parse_block(msg, key, sizeof key, name, sizeof name);
            int i;
            for (i = 0; i < ndev; i++)
                if (strcmp(devs[i].key, key) == 0)
                    break;
            if (i == ndev && ndev < MAX_DEVICES) {
                snprintf(devs[i].key, sizeof devs[i].key, "%s", key);
                snprintf(devs[i].name, sizeof devs[i].name, "%s", name[0] ? name : "-");
                devs[i].count = 0;
                ndev++;
            }
            if (i < ndev)
                devs[i].count++;
        }

        if (strcmp(level, "ALERT") == 0) {
            snprintf(recent[total_alerts % RECENT_ALERTS], sizeof recent[0], "%.19s  %-10.10s %.400s",
                     ts, event, msg);
            total_alerts++;
            if (nrecent < RECENT_ALERTS)
                nrecent++;
        }
    }
    fclose(f);
    qsort(devs, (size_t)ndev, sizeof devs[0], cmp_dev);

    const char *rule = "==============================================================";
    const char *thin = "--------------------------------------------------------------";
    fprintf(out, "%s\n CyberShield Activity Report\n", rule);
    fprintf(out, " Period : %s\n Source : %s\n%s\n", date[0] ? date : "Full history", log_path, rule);
    fprintf(out, " Devices connected .............. %d\n", s.added);
    fprintf(out, " Devices allowed ................ %d\n", s.allowed);
    fprintf(out, " Devices blocked ................ %d\n", s.blocked);
    fprintf(out, " BadUSB detections .............. %d\n", s.badusb);
    fprintf(out, " Suspicious files ............... %d\n", s.file_alerts);
    fprintf(out, " Read-only remounts ............. %d\n", s.readonly);
    fprintf(out, " Devices removed ................ %d\n", s.removed);
    fprintf(out, " Failed login attempts .......... %d\n", s.auth_failed);
    fprintf(out, "%s\n Most frequently blocked devices\n", thin);
    if (ndev == 0)
        fprintf(out, "   none\n");
    for (int i = 0; i < ndev && i < 10; i++)
        fprintf(out, "   %-10s %-30.30s %4d\n", devs[i].key, devs[i].name, devs[i].count);
    fprintf(out, "%s\n Recent alerts (latest %d)\n", thin, RECENT_ALERTS);
    if (nrecent == 0)
        fprintf(out, "   none\n");
    int start = total_alerts - nrecent;
    for (int i = start; i < total_alerts; i++)
        fprintf(out, "   %s\n", recent[i % RECENT_ALERTS]);
    fprintf(out, "%s\n", rule);

    if (stats)
        *stats = s;
    return 0;
}
