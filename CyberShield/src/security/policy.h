/*
 * CyberShield - Module 3: Security
 * File   : policy.h
 * Purpose: Whitelist management and kernel-level device authorization.
 * OS     : File handling, sysfs writes (/sys/bus/usb/devices/<id>/authorized),
 *          root privileges.
 *
 * Whitelist format (config/whitelist.conf):
 *   vendor:product:serial      # optional comment
 *   0781:5581:4C530001234567   # specific SanDisk drive
 *   046d:c077:*                # any Logitech mouse of this model
 * A field value of "*" matches any value.
 *
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_POLICY_H
#define CS_POLICY_H

#include "detection/device_info.h"

/* Loads the whitelist. Returns the number of valid rules, or -1 if the file
 * cannot be opened (previously loaded rules are kept in that case). */
int  policy_load(const char *path);
int  policy_count(void);

/* Returns 1 if the device matches a whitelist rule, 0 otherwise. */
int  policy_is_trusted(const usb_device_t *dev);

/* value 0 = block, 1 = allow. Returns 0 on success, -1 on failure
 * (typically missing root privileges). */
int  policy_set_authorized(const usb_device_t *dev, int value);

/* Prints the whitelist rule that would trust this exact device. */
void policy_print_entry(const usb_device_t *dev);

#endif /* CS_POLICY_H */
