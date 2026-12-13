/*
 * CyberShield - Module 3: Security
 * File   : badusb.h
 * Purpose: Detects BadUSB-style devices: hardware that looks like a flash drive
 *          but registers as a keyboard (HID) to inject keystrokes.
 * OS     : USB interface classes reported by the kernel descriptors.
 *
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_BADUSB_H
#define CS_BADUSB_H

#include <stddef.h>
#include "detection/device_info.h"

typedef enum {
    BADUSB_NONE   = 0,  /* no indication                        */
    BADUSB_WARN   = 1,  /* new HID device, informational only   */
    BADUSB_DANGER = 2   /* strong indication of a BadUSB attack  */
} badusb_level_t;

/* Classifies the device and writes a human-readable reason into 'reason'. */
badusb_level_t badusb_check(const usb_device_t *dev, char *reason, size_t len);

#endif /* CS_BADUSB_H */
