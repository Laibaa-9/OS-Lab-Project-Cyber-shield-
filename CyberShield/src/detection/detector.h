/*
 * CyberShield - Module 2: Detection
 * File   : detector.h
 * Purpose: Receives USB hot-plug events directly from the kernel.
 * OS     : socket(AF_NETLINK, NETLINK_KOBJECT_UEVENT), bind(), poll(),
 *          recvfrom() - kernel to user-space communication.
 *
 * The detector is event driven: no polling of lsusb, near-zero CPU usage and
 * immediate notification.
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_DETECTOR_H
#define CS_DETECTOR_H

#include <stddef.h>

typedef enum {
    USB_EVENT_ADD    = 1,
    USB_EVENT_REMOVE = 2
} usb_action_t;

/* Invoked once for every USB device add/remove event. */
typedef void (*usb_event_cb)(usb_action_t action, const char *sysname);

int  detector_init(void);

/* Waits up to timeout_ms for events and dispatches them to 'cb'.
 * Returns the number of handled events, 0 on timeout, -1 on a fatal error. */
int  detector_poll(usb_event_cb cb, int timeout_ms);

void detector_close(void);

/* Parses one kernel uevent message (public for unit testing).
 * Returns 1 for a USB device add/remove event, 0 for anything else. */
int detector_parse_uevent(const char *buf, size_t len, usb_action_t *action,
                          char *sysname, size_t sn_len);

#endif /* CS_DETECTOR_H */
