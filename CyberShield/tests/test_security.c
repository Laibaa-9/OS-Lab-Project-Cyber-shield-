/*
 * Module 3 test: Security (policy.c + badusb.c + readonly.c)
 *   make test-security
 */
#include "detection/device_info.h"
#include "security/badusb.h"
#include "security/policy.h"
#include "security/readonly.h"
#include "test_helpers.h"

int main(void)
{
    printf("=== Module 3: Security ===\n");

    char root[128], wl[160], path[300];
    snprintf(root, sizeof root, "/tmp/cs_sec_%d", (int)getpid());
    int storage[] = { 0x08 }, combo[] = { 0x08, 0x03 }, hid[] = { 0x03 };
    make_fake_device(root, "1-1", "0781", "5581", "4C5300", "SanDisk", "Ultra", 0, storage, 1);
    make_fake_device(root, "1-2", "abcd", "1234", NULL, "Generic", "Flash Disk", 0, combo, 2);
    make_fake_device(root, "1-3", "046d", "c077", "X1", "Logitech", "USB Optical Mouse", 0, hid, 1);
    make_fake_device(root, "1-4", "2341", "8036", NULL, "Arduino LLC", "Leonardo", 0, hid, 1);
    make_fake_device(root, "1-5", "1234", "5678", NULL, "NoName", "Flash Drive", 0, hid, 1);
    make_fake_device(root, "1-6", "0781", "5581", "OTHER", "SanDisk", "Ultra", 0, storage, 1);
    device_info_set_root(root);

    /* ---- whitelist ---- */
    snprintf(wl, sizeof wl, "%s/whitelist.conf", root);
    write_text(wl, NULL,
               "# comment line\n"
               "\n"
               "0781:5581:4C5300   # specific SanDisk drive\n"
               "  046D : C077 : *    # mouse (spaces and uppercase)\n"
               "zzzz:1234:*        # invalid vendor (ignored)\n"
               "1111\n");
    CHECK(policy_load(wl) == 2, "two valid rules loaded, invalid lines ignored");
    CHECK(policy_count() == 2, "policy_count() == 2");
    CHECK(policy_load("/tmp/cs_missing.conf") == -1, "missing file returns -1");
    CHECK(policy_count() == 2, "existing rules are kept when the file is missing");

    usb_device_t d1, d2, d3, d4, d5, d6;
    device_info_read("1-1", &d1);
    device_info_read("1-2", &d2);
    device_info_read("1-3", &d3);
    device_info_read("1-4", &d4);
    device_info_read("1-5", &d5);
    device_info_read("1-6", &d6);

    CHECK(policy_is_trusted(&d1) == 1, "exact serial match is trusted");
    CHECK(policy_is_trusted(&d6) == 0, "same model with a different serial is not trusted");
    CHECK(policy_is_trusted(&d3) == 1, "wildcard serial rule is trusted");
    CHECK(policy_is_trusted(&d2) == 0, "unknown device is not trusted");
    CHECK(policy_is_trusted(NULL) == 0, "NULL device handled safely");

    /* ---- block / unblock through the authorized attribute ---- */
    snprintf(path, sizeof path, "%s/1-2/authorized", root);
    CHECK(policy_set_authorized(&d2, 0) == 0 && read_first_char(path) == '0', "block writes authorized=0");
    CHECK(policy_set_authorized(&d2, 1) == 0 && read_first_char(path) == '1', "unblock writes authorized=1");
    usb_device_t ghost;
    memset(&ghost, 0, sizeof ghost);
    snprintf(ghost.syspath, sizeof ghost.syspath, "%s/missing", root);
    CHECK(policy_set_authorized(&ghost, 0) == -1, "blocking a missing device returns -1");

    printf("  Rule: ");
    policy_print_entry(&d1);

    /* ---- BadUSB ---- */
    char reason[256];
    CHECK(badusb_check(&d1, reason, sizeof reason) == BADUSB_NONE, "flash drive: no indication");
    CHECK(badusb_check(&d2, reason, sizeof reason) == BADUSB_DANGER, "storage + HID: danger");
    printf("         reason: %s\n", reason);
    CHECK(badusb_check(&d3, reason, sizeof reason) == BADUSB_WARN, "mouse: warning only");
    CHECK(badusb_check(&d4, reason, sizeof reason) == BADUSB_DANGER, "Arduino Leonardo: danger");
    printf("         reason: %s\n", reason);
    CHECK(badusb_check(&d5, reason, sizeof reason) == BADUSB_DANGER,
          "HID device named \"Flash Drive\": danger");
    CHECK(badusb_check(NULL, NULL, 0) == BADUSB_NONE, "NULL arguments handled safely");

    /* ---- read-only: mount table parsing ---- */
    char mounts[160], mp[512];
    snprintf(mounts, sizeof mounts, "%s/mounts", root);
    write_text(mounts, NULL,
               "/dev/sda2 / ext4 rw,relatime 0 0\n"
               "/dev/sdb1 /media/alice/MY\\040USB vfat rw,nosuid,nodev 0 0\n"
               "tmpfs /tmp tmpfs rw 0 0\n");
    CHECK(readonly_lookup_mount(mounts, "/dev/sdb1", mp, sizeof mp) == 0 &&
              strcmp(mp, "/media/alice/MY USB") == 0,
          "mount point found and \\040 decoded to a space");
    CHECK(readonly_lookup_mount(mounts, "/dev/sdc1", mp, sizeof mp) == -1, "unmounted device returns -1");
    char nodes[4][64];
    CHECK(readonly_find_block_devices("99-99", nodes, 4) == 0, "no block device for a simulated port");
    CHECK(readonly_remount("") == -1, "empty mount point rejected");

    rm_rf(root);
    return test_summary("Security");
}
