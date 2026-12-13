/*
 * CyberShield - Module 2: Detection
 * File   : device_info.h
 * Purpose: Reads USB device attributes from sysfs (/sys/bus/usb/devices/<id>).
 * OS     : sysfs virtual file system, open()/read(), directory system calls.
 *
 * usb_device_t is the shared data structure of the whole project; the security
 * and core modules depend on it.
 * Interface contract: do not remove or rename fields without informing every
 * module owner.
 */
#ifndef CS_DEVICE_INFO_H
#define CS_DEVICE_INFO_H

#include <stddef.h>

#define CS_SYSFS_USB_DEFAULT "/sys/bus/usb/devices"

/* USB class codes (USB-IF) */
#define USB_CLASS_HID      0x03
#define USB_CLASS_STORAGE  0x08
#define USB_CLASS_HUB      0x09

typedef struct {
    char sysname[64];        /* kernel device name, e.g. "1-1" or "2-1.3"  */
    char syspath[512];       /* e.g. /sys/bus/usb/devices/1-1              */
    char vendor[8];          /* idVendor  (lowercase hex), e.g. "0781"     */
    char product[8];         /* idProduct (lowercase hex), e.g. "5581"     */
    char serial[128];
    char manufacturer[128];
    char product_name[128];
    char speed[16];          /* link speed in Mbps                         */
    int  device_class;       /* bDeviceClass                               */
    int  is_hub;
    int  is_hid;             /* keyboard, mouse or other human interface   */
    int  is_storage;         /* mass-storage interface present             */
    int  num_interfaces;
    int  authorized;         /* 1 = enabled, 0 = blocked by the kernel     */
} usb_device_t;

/* Overrides the sysfs root (used by the test suite with a simulated tree). */
void        device_info_set_root(const char *root);
const char *device_info_get_root(void);

/* Fills 'dev' for the given kernel name. Returns 0 on success, -1 otherwise. */
int  device_info_read(const char *sysname, usb_device_t *dev);
void device_info_print(const usb_device_t *dev);

int         device_info_is_root_hub(const char *sysname);
const char *device_info_display_name(const usb_device_t *dev);
const char *device_info_type(const usb_device_t *dev);

/* Lists connected USB devices (sorted). Returns the count, or -1 on error. */
int device_info_list(char names[][64], int max);

#endif /* CS_DEVICE_INFO_H */
