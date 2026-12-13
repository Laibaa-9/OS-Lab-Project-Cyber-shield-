/*
 * Module 2 test: Detection (detector.c + device_info.c)
 *   make test-detection
 *   ./build/tests/test_detection --live    (connect real devices for 30 seconds)
 */
#include "detection/detector.h"
#include "detection/device_info.h"
#include "test_helpers.h"

static int g_events = 0;

static void live_cb(usb_action_t a, const char *sysname)
{
    g_events++;
    printf("  EVENT: %s %s\n", a == USB_EVENT_ADD ? "ADD   " : "REMOVE", sysname);
    if (a == USB_EVENT_ADD) {
        usb_device_t d;
        if (device_info_read(sysname, &d) == 0)
            device_info_print(&d);
    }
}

static int live_mode(void)
{
    if (detector_init() < 0) {
        perror("detector_init");
        return 1;
    }
    printf("Connect or disconnect USB devices within 30 seconds...\n");
    for (int i = 0; i < 30; i++)
        detector_poll(live_cb, 1000);
    detector_close();
    printf("Events received: %d\n", g_events);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--live") == 0)
        return live_mode();

    printf("=== Module 2: Detection ===\n");

    /* ---- uevent parsing ---- */
    usb_action_t a;
    char sn[64];
    const char add_msg[] = "add@/devices/pci0000:00/0000:00:14.0/usb1/1-1\0ACTION=add\0"
                           "DEVPATH=/devices/pci0000:00/0000:00:14.0/usb1/1-1\0"
                           "SUBSYSTEM=usb\0DEVTYPE=usb_device\0SEQNUM=1234\0";
    CHECK(detector_parse_uevent(add_msg, sizeof add_msg, &a, sn, sizeof sn) == 1 &&
              a == USB_EVENT_ADD && strcmp(sn, "1-1") == 0,
          "add uevent parsed as ADD 1-1");

    const char rm_msg[] = "remove@/devices/x/usb2/2-1.3\0ACTION=remove\0DEVPATH=/devices/x/usb2/2-1.3\0"
                          "SUBSYSTEM=usb\0DEVTYPE=usb_device\0";
    CHECK(detector_parse_uevent(rm_msg, sizeof rm_msg, &a, sn, sizeof sn) == 1 &&
              a == USB_EVENT_REMOVE && strcmp(sn, "2-1.3") == 0,
          "remove uevent parsed as REMOVE 2-1.3");

    const char itf_msg[] = "add@/devices/x/1-1/1-1:1.0\0ACTION=add\0DEVPATH=/devices/x/1-1/1-1:1.0\0"
                           "SUBSYSTEM=usb\0DEVTYPE=usb_interface\0";
    CHECK(detector_parse_uevent(itf_msg, sizeof itf_msg, &a, sn, sizeof sn) == 0,
          "usb_interface events are ignored");

    const char blk_msg[] = "add@/devices/x/block/sdb\0ACTION=add\0DEVPATH=/devices/x/block/sdb\0"
                           "SUBSYSTEM=block\0DEVTYPE=disk\0";
    CHECK(detector_parse_uevent(blk_msg, sizeof blk_msg, &a, sn, sizeof sn) == 0,
          "other subsystems are ignored");

    const char bad_msg[] = "garbage-without-fields";
    CHECK(detector_parse_uevent(bad_msg, sizeof bad_msg, &a, sn, sizeof sn) == 0,
          "malformed message handled safely");
    CHECK(detector_parse_uevent(NULL, 0, &a, sn, sizeof sn) == 0, "NULL buffer handled safely");

    /* ---- device_info on a simulated sysfs tree ---- */
    char root[128];
    snprintf(root, sizeof root, "/tmp/cs_det_%d", (int)getpid());
    int storage[] = { 0x08 }, combo[] = { 0x08, 0x03 }, hub[] = { 0x09 };
    make_fake_device(root, "1-1", "0781", "5581", "4C5300", "SanDisk", "Ultra", 0, storage, 1);
    make_fake_device(root, "1-2", "ABCD", "1234", NULL, "Evil\x1b[31m", "Flash Disk", 0, combo, 2);
    make_fake_device(root, "1-3", "05e3", "0608", NULL, "Genesys", "USB2.0 Hub", 0x09, hub, 1);
    make_fake_device(root, "usb1", "1d6b", "0002", NULL, "Linux", "xHCI Host", 0x09, hub, 1);
    char itf[256];
    snprintf(itf, sizeof itf, "%s/1-1:1.0", root);
    mkdir_p(itf);
    write_text(itf, "bInterfaceClass", "08\n");

    device_info_set_root(root);
    usb_device_t d;
    CHECK(device_info_read("1-1", &d) == 0, "device 1-1 read");
    CHECK(strcmp(d.vendor, "0781") == 0 && strcmp(d.product, "5581") == 0, "vendor and product IDs");
    CHECK(strcmp(d.serial, "4C5300") == 0 && strcmp(d.product_name, "Ultra") == 0,
          "serial number and product name");
    CHECK(d.is_storage == 1 && d.is_hid == 0 && d.num_interfaces == 1, "mass-storage class detected");
    CHECK(strcmp(device_info_type(&d), "Mass storage") == 0, "class label is \"Mass storage\"");

    CHECK(device_info_read("1-2", &d) == 0, "device 1-2 read");
    CHECK(strcmp(d.vendor, "abcd") == 0, "vendor ID normalised to lowercase");
    CHECK(d.is_storage && d.is_hid, "storage and HID interfaces both detected");
    CHECK(strchr(d.manufacturer, 0x1b) == NULL, "terminal escape sequence sanitised");
    CHECK(d.serial[0] == '\0' && d.authorized == 1, "missing serial, authorized=1");

    CHECK(device_info_read("1-3", &d) == 0 && d.is_hub, "hub detected");
    CHECK(device_info_is_root_hub("usb1") && !device_info_is_root_hub("1-1"), "root hub detection");
    CHECK(device_info_read("9-9", &d) == -1, "unknown device returns -1");
    CHECK(device_info_read(NULL, &d) == -1, "NULL name handled safely");

    char names[16][64];
    int n = device_info_list(names, 16);
    CHECK(n == 4 && strcmp(names[0], "1-1") == 0 && strcmp(names[3], "usb1") == 0,
          "device list sorted, interface directories skipped");

    printf("\n  Sample output:\n");
    device_info_read("1-1", &d);
    device_info_print(&d);

    /* ---- netlink socket ---- */
    int ok = detector_init();
    CHECK(ok == 0, "netlink socket opened");
    if (ok == 0) {
        CHECK(detector_poll(NULL, 10) >= 0, "poll with 10 ms timeout");
        detector_close();
    }

    rm_rf(root);
    return test_summary("Detection");
}
