/*
 * CyberShield - Module 2: Detection
 * File   : detector.c
 * Purpose: NETLINK_KOBJECT_UEVENT listener. Whenever a device is added or
 *          removed, the kernel broadcasts a message such as:
 *   "add@/devices/.../usb1/1-1\0ACTION=add\0DEVPATH=...\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0"
 */
#include "detection/detector.h"

#include <errno.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_sock = -1;

int detector_init(void)
{
    struct sockaddr_nl addr;
    memset(&addr, 0, sizeof addr);
    addr.nl_family = AF_NETLINK;
    addr.nl_pid = 0;        /* let the kernel assign the port id */
    addr.nl_groups = 1;     /* multicast group 1 = kernel uevents */

    g_sock = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (g_sock < 0)
        return -1;

    int rcvbuf = 1 << 20;   /* 1 MiB receive buffer to absorb event bursts */
    setsockopt(g_sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);

    if (bind(g_sock, (struct sockaddr *)&addr, sizeof addr) < 0) {
        close(g_sock);
        g_sock = -1;
        return -1;
    }
    return 0;
}

int detector_parse_uevent(const char *buf, size_t len, usb_action_t *action,
                          char *sysname, size_t sn_len)
{
    if (!buf || !action || !sysname || sn_len == 0)
        return 0;

    char tmp[8192];
    if (len >= sizeof tmp)
        len = sizeof tmp - 1;
    memcpy(tmp, buf, len);
    tmp[len] = '\0';

    const char *act = NULL, *devpath = NULL, *subsys = NULL, *devtype = NULL;
    size_t i = 0;
    while (i < len) {
        const char *s = tmp + i;
        size_t sl = strlen(s);
        if (strncmp(s, "ACTION=", 7) == 0)
            act = s + 7;
        else if (strncmp(s, "DEVPATH=", 8) == 0)
            devpath = s + 8;
        else if (strncmp(s, "SUBSYSTEM=", 10) == 0)
            subsys = s + 10;
        else if (strncmp(s, "DEVTYPE=", 8) == 0)
            devtype = s + 8;
        i += sl + 1;
    }

    if (!act || !devpath || !subsys || !devtype)
        return 0;
    if (strcmp(subsys, "usb") != 0 || strcmp(devtype, "usb_device") != 0)
        return 0; /* interfaces and other subsystems are ignored */

    if (strcmp(act, "add") == 0)
        *action = USB_EVENT_ADD;
    else if (strcmp(act, "remove") == 0)
        *action = USB_EVENT_REMOVE;
    else
        return 0;

    const char *base = strrchr(devpath, '/');
    base = base ? base + 1 : devpath;
    if (!base[0] || strlen(base) >= sn_len)
        return 0;
    snprintf(sysname, sn_len, "%s", base);
    return 1;
}

int detector_poll(usb_event_cb cb, int timeout_ms)
{
    if (g_sock < 0)
        return -1;

    struct pollfd pfd = { .fd = g_sock, .events = POLLIN, .revents = 0 };
    int r = poll(&pfd, 1, timeout_ms);
    if (r < 0)
        return (errno == EINTR) ? 0 : -1;
    if (r == 0)
        return 0;

    int handled = 0;
    for (;;) {
        char buf[8192];
        struct sockaddr_nl src;
        socklen_t slen = sizeof src;
        ssize_t n = recvfrom(g_sock, buf, sizeof buf - 1, MSG_DONTWAIT,
                             (struct sockaddr *)&src, &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            if (errno == ENOBUFS) /* receive queue overflowed; continue reading */
                continue;
            return handled ? handled : -1;
        }
        if (n == 0)
            break;
        if (src.nl_pid != 0) /* accept messages from the kernel only */
            continue;
        buf[n] = '\0';

        usb_action_t action;
        char sysname[64];
        if (detector_parse_uevent(buf, (size_t)n, &action, sysname, sizeof sysname)) {
            if (cb)
                cb(action, sysname);
            handled++;
        }
    }
    return handled;
}

void detector_close(void)
{
    if (g_sock >= 0) {
        close(g_sock);
        g_sock = -1;
    }
}
