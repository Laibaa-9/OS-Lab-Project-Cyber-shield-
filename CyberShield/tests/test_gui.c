/*
 * Module 5 test: Dashboard event parser (gui/event_parser.c)
 *   make test-gui
 * The parser is independent of GTK, so this test runs without a display.
 */
#include "event_parser.h"
#include "test_helpers.h"

int main(void)
{
    printf("=== Module 5: Dashboard event parser ===\n");
    cs_event_t e;

    CHECK(cs_event_parse("BLOCK|1-2|abcd:1234|Flash Disk|not in whitelist\n", &e) == 0 &&
              strcmp(e.event, "BLOCK") == 0 && strcmp(e.sysname, "1-2") == 0 &&
              strcmp(e.vidpid, "abcd:1234") == 0 && strcmp(e.name, "Flash Disk") == 0 &&
              strcmp(e.detail, "not in whitelist") == 0,
          "complete message parsed");
    CHECK(cs_event_parse("", &e) == -1 && cs_event_parse("   \n", &e) == -1, "blank line rejected");
    CHECK(cs_event_parse(NULL, &e) == -1, "NULL line rejected");
    CHECK(cs_event_parse("start|-|-", &e) == 0 && strcmp(e.event, "START") == 0 &&
              strcmp(e.name, "-") == 0 && strcmp(e.detail, "-") == 0,
          "short message padded with '-' and event uppercased");
    CHECK(cs_event_parse("SCAN|1-1|x|y|a|b", &e) == 0 && strcmp(e.detail, "a|b") == 0,
          "detail keeps additional separators");
    CHECK(cs_event_parse("  ADD | 1-1 | 0781:5581 | Ultra | Mass storage \r\n", &e) == 0 &&
              strcmp(e.sysname, "1-1") == 0 && strcmp(e.detail, "Mass storage") == 0,
          "whitespace and CRLF trimmed");
    CHECK(cs_event_parse("ADD||||", &e) == 0 && strcmp(e.sysname, "-") == 0, "empty fields become '-'");

    char longname[600];
    memset(longname, 'A', sizeof longname - 1);
    longname[sizeof longname - 1] = '\0';
    char line[800];
    snprintf(line, sizeof line, "ADD|1-1|x|%s|y", longname);
    CHECK(cs_event_parse(line, &e) == 0 && strlen(e.name) == sizeof e.name - 1,
          "oversized field truncated safely");

    /* key=value detail fields */
    char v[128];
    const char *d = "manufacturer=SanDisk; serial=4C53;class=Mass storage;speed=480;empty=";
    CHECK(cs_kv_get(d, "manufacturer", v, sizeof v) == 0 && strcmp(v, "SanDisk") == 0, "kv: first key");
    CHECK(cs_kv_get(d, "serial", v, sizeof v) == 0 && strcmp(v, "4C53") == 0, "kv: key after a space");
    CHECK(cs_kv_get(d, "class", v, sizeof v) == 0 && strcmp(v, "Mass storage") == 0, "kv: value with a space");
    CHECK(cs_kv_get(d, "speed", v, sizeof v) == 0 && strcmp(v, "480") == 0, "kv: middle key");
    CHECK(cs_kv_get(d, "empty", v, sizeof v) == 0 && strcmp(v, "-") == 0, "kv: empty value becomes '-'");
    CHECK(cs_kv_get(d, "missing", v, sizeof v) == -1 && v[0] == '\0', "kv: missing key");
    CHECK(cs_kv_get(d, "seria", v, sizeof v) == -1, "kv: key prefix does not match");
    CHECK(cs_kv_get("node=/dev/sdb1;mount=/media/u/MY USB", "mount", v, sizeof v) == 0 &&
              strcmp(v, "/media/u/MY USB") == 0, "kv: last key with a path");
    CHECK(cs_kv_get(NULL, "x", v, sizeof v) == -1, "kv: NULL detail handled safely");

    /* byte formatting */
    cs_format_bytes(512, v, sizeof v);
    CHECK(strcmp(v, "512 bytes") == 0, "bytes below 1 KB");
    cs_format_bytes(15938355200ULL, v, sizeof v);
    CHECK(strcmp(v, "14.8 GB") == 0, "16 GB drive shown as 14.8 GB");
    cs_format_bytes(1536, v, sizeof v);
    CHECK(strcmp(v, "1.5 KB") == 0, "1536 bytes shown as 1.5 KB");

    return test_summary("Dashboard parser");
}
