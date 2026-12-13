/*
 * CyberShield - tests/test_helpers.h
 * Minimal test framework and helpers that build a simulated sysfs tree, so
 * every module can be tested on any machine without USB hardware.
 */
#ifndef CS_TEST_HELPERS_H
#define CS_TEST_HELPERS_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (cond) {                                                        \
            printf("  [PASS] %s\n", msg);                                  \
            g_pass++;                                                      \
        } else {                                                           \
            printf("  [FAIL] %s   (%s:%d)\n", msg, __FILE__, __LINE__);    \
            g_fail++;                                                      \
        }                                                                  \
    } while (0)

static inline int test_summary(const char *name)
{
    printf("\n>>> %s: %d passed, %d failed\n\n", name, g_pass, g_fail);
    return g_fail ? 1 : 0;
}

static inline int mkdir_p(const char *path)
{
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) < 0 && errno != EEXIST) ? -1 : 0;
}

static inline int write_file(const char *dir, const char *name, const void *data, size_t len)
{
    char path[1024];
    if (name)
        snprintf(path, sizeof path, "%s/%s", dir, name);
    else
        snprintf(path, sizeof path, "%s", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    ssize_t w = write(fd, data, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static inline int write_text(const char *dir, const char *name, const char *text)
{
    return write_file(dir, name, text, strlen(text));
}

static inline int read_first_char(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    char c = 0;
    ssize_t n = read(fd, &c, 1);
    close(fd);
    return n == 1 ? c : -1;
}

/* Creates root/sysname with the attributes the kernel exports for a USB device
 * (idVendor, idProduct, ..., authorized) and a binary "descriptors" file.
 * classes: interface classes (0x08 storage, 0x03 HID, 0x09 hub ...). */
static inline int make_fake_device(const char *root, const char *sysname, const char *vid,
                                   const char *pid, const char *serial, const char *maker,
                                   const char *product, int dev_class,
                                   const int *classes, int nclasses)
{
    char dir[1024], line[160];
    snprintf(dir, sizeof dir, "%s/%s", root, sysname);
    if (mkdir_p(dir) < 0)
        return -1;
    snprintf(line, sizeof line, "%s\n", vid);    write_text(dir, "idVendor", line);
    snprintf(line, sizeof line, "%s\n", pid);    write_text(dir, "idProduct", line);
    if (serial) { snprintf(line, sizeof line, "%s\n", serial); write_text(dir, "serial", line); }
    if (maker)  { snprintf(line, sizeof line, "%s\n", maker);  write_text(dir, "manufacturer", line); }
    if (product){ snprintf(line, sizeof line, "%s\n", product);write_text(dir, "product", line); }
    write_text(dir, "speed", "480\n");
    snprintf(line, sizeof line, "%02x\n", dev_class); write_text(dir, "bDeviceClass", line);
    write_text(dir, "authorized", "1\n");

    unsigned char d[512];
    size_t n = 0;
    unsigned v = (unsigned)strtoul(vid, NULL, 16), p = (unsigned)strtoul(pid, NULL, 16);
    unsigned char dev[18] = { 18, 1, 0x00, 0x02, (unsigned char)dev_class, 0, 0, 64,
                              (unsigned char)(v & 0xff), (unsigned char)(v >> 8),
                              (unsigned char)(p & 0xff), (unsigned char)(p >> 8),
                              0, 1, 1, 2, 3, 1 };
    memcpy(d + n, dev, 18); n += 18;
    size_t total = 9 + 9 * (size_t)nclasses;
    unsigned char cfg[9] = { 9, 2, (unsigned char)(total & 0xff), (unsigned char)(total >> 8),
                             (unsigned char)nclasses, 1, 0, 0x80, 50 };
    memcpy(d + n, cfg, 9); n += 9;
    for (int i = 0; i < nclasses && n + 9 <= sizeof d; i++) {
        unsigned char itf[9] = { 9, 4, (unsigned char)i, 0, 0, (unsigned char)classes[i], 0, 0, 0 };
        memcpy(d + n, itf, 9); n += 9;
    }
    return write_file(dir, "descriptors", d, n);
}

/* Removes a test directory (restricted to /tmp/cs_* for safety). */
static inline void rm_rf(const char *path)
{
    char cmd[1200];
    if (strncmp(path, "/tmp/cs_", 8) != 0)
        return;
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", path);
    if (system(cmd) != 0) { /* best effort */ }
}

#endif /* CS_TEST_HELPERS_H */
