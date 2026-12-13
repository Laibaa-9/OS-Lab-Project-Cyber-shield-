/*
 * CyberShield - Module 3: Security
 * File   : badusb.c
 * Detection rules (evaluated in order):
 *   1. Known programmable boards that can emulate a keyboard     -> DANGER
 *   2. One device exposing both mass-storage and HID interfaces  -> DANGER
 *   3. Storage-like product name but registered as HID           -> DANGER
 *   4. Any other new HID device                                  -> WARN
 */
#include "security/badusb.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

static const struct {
    const char *vid, *pid, *desc;
} known_boards[] = {
    { "2341", "8036", "Arduino Leonardo" },
    { "2341", "8037", "Arduino Micro" },
    { "16c0", "27db", "V-USB keyboard (Digispark)" },
    { "1b4f", "9205", "SparkFun Pro Micro" },
    { "1b4f", "9206", "SparkFun Pro Micro" },
    { NULL, NULL, NULL }
};

static const char *const storage_words[] = {
    "flash", "disk", "storage", "pendrive", "pen drive", "usb stick", "thumb", NULL
};

static int contains_word(const char *text, const char *word)
{
    return text && text[0] && strcasestr(text, word) != NULL;
}

badusb_level_t badusb_check(const usb_device_t *dev, char *reason, size_t len)
{
    char dummy[8];
    if (!reason || len == 0) {
        reason = dummy;
        len = sizeof dummy;
    }
    reason[0] = '\0';

    if (!dev || !dev->is_hid)
        return BADUSB_NONE;

    for (int i = 0; known_boards[i].vid; i++) {
        if (strcasecmp(dev->vendor, known_boards[i].vid) == 0 &&
            strcasecmp(dev->product, known_boards[i].pid) == 0) {
            snprintf(reason, len, "Programmable board (%s) can emulate a keyboard",
                     known_boards[i].desc);
            return BADUSB_DANGER;
        }
    }

    if (dev->is_storage) {
        snprintf(reason, len, "Device exposes both mass-storage and keyboard (HID) interfaces");
        return BADUSB_DANGER;
    }

    for (int i = 0; storage_words[i]; i++) {
        if (contains_word(dev->product_name, storage_words[i]) ||
            contains_word(dev->manufacturer, storage_words[i])) {
            snprintf(reason, len, "Storage-like name (\"%s\") but registers as a keyboard (HID)",
                     storage_words[i]);
            return BADUSB_DANGER;
        }
    }

    snprintf(reason, len, "New keyboard/mouse (HID) device");
    return BADUSB_WARN;
}
