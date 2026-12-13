/*
 * CyberShield - Module 2: Detection
 * File   : device_info.c
 * Purpose: Collects device details directly from kernel-exported sysfs
 *          attributes instead of spawning external tools such as lsusb.
 */
#include "detection/device_info.h"

#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static char g_root[256] = CS_SYSFS_USB_DEFAULT;

void device_info_set_root(const char *root)
{
    if (root && root[0])
        snprintf(g_root, sizeof g_root, "%s", root);
}

const char *device_info_get_root(void)
{
    return g_root;
}

/* Reads one sysfs attribute. Control characters are replaced with '?' because
 * a malicious device can embed terminal escape sequences in its descriptors. */
static int read_attr(const char *dir, const char *name, char *buf, size_t len)
{
    char path[700];
    buf[0] = '\0';
    snprintf(path, sizeof path, "%s/%s", dir, name);

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, len - 1);
    close(fd);
    if (n < 0) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' '))
        buf[--n] = '\0';
    for (ssize_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20 || c == 0x7f || c == '|')
            buf[i] = '?';
    }
    return 0;
}

static void mark_class(usb_device_t *d, int cls)
{
    if (cls == USB_CLASS_HID)
        d->is_hid = 1;
    else if (cls == USB_CLASS_STORAGE)
        d->is_storage = 1;
    else if (cls == USB_CLASS_HUB)
        d->is_hub = 1;
}

/* Parses the raw "descriptors" attribute (device + configuration descriptors).
 * It is available as soon as the device is enumerated, so the interface
 * classes are known without waiting for interface directories to appear. */
static void parse_descriptors(usb_device_t *d)
{
    char path[600];
    snprintf(path, sizeof path, "%s/descriptors", d->syspath);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return;
    unsigned char buf[4096];
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    if (n <= 0)
        return;

    size_t i = 0, len = (size_t)n;
    while (i + 1 < len) {
        size_t dlen = buf[i];
        unsigned type = buf[i + 1];
        if (dlen < 2 || i + dlen > len)
            break;
        if (type == 1 && dlen >= 5) {                 /* device descriptor    */
            d->device_class = buf[i + 4];
        } else if (type == 4 && dlen >= 9) {          /* interface descriptor */
            if (buf[i + 3] == 0) {                    /* alternate setting 0  */
                d->num_interfaces++;
                mark_class(d, buf[i + 5]);
            }
        }
        i += dlen;
    }
}

/* Fallback: read bInterfaceClass from interface directories such as "1-1:1.0". */
static void scan_interface_dirs(usb_device_t *d)
{
    DIR *dir = opendir(g_root);
    if (!dir)
        return;
    size_t sl = strlen(d->sysname);
    struct dirent *e;
    while ((e = readdir(dir)) != NULL) {
        if (strncmp(e->d_name, d->sysname, sl) != 0 || e->d_name[sl] != ':')
            continue;
        char ipath[600], cls[8];
        snprintf(ipath, sizeof ipath, "%s/%s", g_root, e->d_name);
        if (read_attr(ipath, "bInterfaceClass", cls, sizeof cls) == 0) {
            d->num_interfaces++;
            mark_class(d, (int)strtol(cls, NULL, 16));
        }
    }
    closedir(dir);
}

static void to_lower(char *s)
{
    for (; *s; s++)
        *s = (char)tolower((unsigned char)*s);
}

int device_info_read(const char *sysname, usb_device_t *d)
{
    if (!sysname || !sysname[0] || !d || strlen(sysname) >= sizeof d->sysname)
        return -1;
    memset(d, 0, sizeof *d);
    snprintf(d->sysname, sizeof d->sysname, "%s", sysname);
    snprintf(d->syspath, sizeof d->syspath, "%s/%s", g_root, d->sysname);

    if (read_attr(d->syspath, "idVendor", d->vendor, sizeof d->vendor) < 0 || !d->vendor[0])
        return -1;
    read_attr(d->syspath, "idProduct", d->product, sizeof d->product);
    read_attr(d->syspath, "serial", d->serial, sizeof d->serial);
    read_attr(d->syspath, "manufacturer", d->manufacturer, sizeof d->manufacturer);
    read_attr(d->syspath, "product", d->product_name, sizeof d->product_name);
    read_attr(d->syspath, "speed", d->speed, sizeof d->speed);
    to_lower(d->vendor);
    to_lower(d->product);

    char tmp[16];
    if (read_attr(d->syspath, "bDeviceClass", tmp, sizeof tmp) == 0)
        d->device_class = (int)strtol(tmp, NULL, 16);
    d->authorized = 1;
    if (read_attr(d->syspath, "authorized", tmp, sizeof tmp) == 0)
        d->authorized = atoi(tmp);

    parse_descriptors(d);
    if (d->num_interfaces == 0)
        scan_interface_dirs(d);
    mark_class(d, d->device_class);
    return 0;
}

int device_info_is_root_hub(const char *sysname)
{
    return sysname && strncmp(sysname, "usb", 3) == 0;
}

const char *device_info_display_name(const usb_device_t *d)
{
    if (d && d->product_name[0])
        return d->product_name;
    return "Unknown device";
}

const char *device_info_type(const usb_device_t *d)
{
    if (!d)
        return "Other";
    if (d->is_hid && d->is_storage)
        return "Storage + HID";
    if (d->is_storage)
        return "Mass storage";
    if (d->is_hid)
        return "HID (keyboard/mouse)";
    if (d->is_hub)
        return "Hub";
    return "Other";
}

void device_info_print(const usb_device_t *d)
{
    if (!d)
        return;
    printf("  Port         : %s\n", d->sysname);
    printf("  Product      : %s\n", device_info_display_name(d));
    printf("  Manufacturer : %s\n", d->manufacturer[0] ? d->manufacturer : "-");
    printf("  VID:PID      : %s:%s\n", d->vendor, d->product);
    printf("  Serial       : %s\n", d->serial[0] ? d->serial : "-");
    printf("  Speed        : %s Mbps\n", d->speed[0] ? d->speed : "?");
    printf("  Class        : %s\n", device_info_type(d));
    printf("  Authorized   : %s\n", d->authorized ? "yes" : "no (blocked)");
}

static int cmp_names(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

int device_info_list(char names[][64], int max)
{
    DIR *dir = opendir(g_root);
    if (!dir)
        return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(dir)) != NULL && n < max) {
        if (e->d_name[0] == '.' || strchr(e->d_name, ':') || strlen(e->d_name) >= 64)
            continue;
        char p[600], v[8];
        snprintf(p, sizeof p, "%s/%s", g_root, e->d_name);
        if (read_attr(p, "idVendor", v, sizeof v) < 0)
            continue;
        memcpy(names[n], e->d_name, strlen(e->d_name) + 1);
        n++;
    }
    closedir(dir);
    qsort(names, (size_t)n, sizeof names[0], cmp_names);
    return n;
}
