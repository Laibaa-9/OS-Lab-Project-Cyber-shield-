/*
 * CyberShield - Module 3: Security
 * File   : readonly.c
 * Flow   : device connected -> the desktop auto-mounts it under /media/<user>/...
 *          -> the mount point is located in /proc/mounts
 *          -> mount(MS_REMOUNT | MS_RDONLY | MS_NOEXEC | ...) makes it read-only.
 */
#include "security/readonly.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int add_node(char devnodes[][64], int n, const char *name)
{
    if (strlen(name) > 50)
        return n;
    snprintf(devnodes[n], 64, "/dev/%s", name);
    return n + 1;
}

int readonly_find_block_devices(const char *sysname, char devnodes[][64], int max)
{
    if (!sysname || strlen(sysname) > 60)
        return 0;
    DIR *d = opendir("/sys/block");
    if (!d)
        return 0;

    char pat[80];
    snprintf(pat, sizeof pat, "/%s/", sysname);

    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL && n < max) {
        if (e->d_name[0] == '.')
            continue;
        char lp[300], link[1024];
        snprintf(lp, sizeof lp, "/sys/block/%s", e->d_name);
        ssize_t l = readlink(lp, link, sizeof link - 1);
        if (l < 0)
            continue;
        link[l] = '\0';
        if (!strstr(link, pat))   /* this disk does not belong to the device */
            continue;

        /* Partitions appear as sub-directories: sdb -> sdb1, sdb2 ... */
        int found = 0;
        size_t bl = strlen(e->d_name);
        DIR *pd = opendir(lp);
        if (pd) {
            struct dirent *pe;
            while ((pe = readdir(pd)) != NULL && n < max) {
                if (strncmp(pe->d_name, e->d_name, bl) == 0 && pe->d_name[bl] != '\0') {
                    n = add_node(devnodes, n, pe->d_name);
                    found = 1;
                }
            }
            closedir(pd);
        }
        if (!found && n < max)
            n = add_node(devnodes, n, e->d_name);
    }
    closedir(d);
    return n;
}

/* /proc/mounts encodes spaces and other characters as octal escapes ("\040"). */
static void unescape_mount(char *s)
{
    char *r = s, *w = s;
    while (*r) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '7' && r[2] >= '0' && r[2] <= '7' &&
            r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 4;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
}

int readonly_lookup_mount(const char *mounts_file, const char *devnode,
                          char *mountpoint, size_t len)
{
    if (!devnode || !mountpoint || len == 0)
        return -1;
    FILE *f = fopen(mounts_file ? mounts_file : "/proc/mounts", "r");
    if (!f)
        return -1;

    char line[1200], src[512], dst[512];
    int rc = -1;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%511s %511s", src, dst) != 2)
            continue;
        if (strcmp(src, devnode) == 0) {
            unescape_mount(dst);
            snprintf(mountpoint, len, "%s", dst);
            rc = 0;
            break;
        }
    }
    fclose(f);
    return rc;
}

int readonly_wait_mount(const char *sysname, int timeout_sec,
                        char *devnode, size_t dn_len, char *mountpoint, size_t mp_len)
{
    int tries = timeout_sec * 2;
    if (tries < 1)
        tries = 1;
    for (int t = 0; t < tries; t++) {
        char nodes[16][64];
        int n = readonly_find_block_devices(sysname, nodes, 16);
        for (int i = 0; i < n; i++) {
            if (readonly_lookup_mount(NULL, nodes[i], mountpoint, mp_len) == 0) {
                snprintf(devnode, dn_len, "%s", nodes[i]);
                return 0;
            }
        }
        usleep(500000); /* 0.5 s between checks */
    }
    return -1;
}

int readonly_wait_device(const char *sysname, int timeout_sec, char *devnode, size_t dn_len)
{
    int tries = timeout_sec * 2;
    if (tries < 1)
        tries = 1;
    for (int t = 0; t < tries; t++) {
        char nodes[16][64];
        int n = readonly_find_block_devices(sysname, nodes, 16);
        for (int i = 0; i < n; i++) {
            if (access(nodes[i], F_OK) == 0) {
                snprintf(devnode, dn_len, "%s", nodes[i]);
                return 0;
            }
        }
        usleep(500000);
    }
    return -1;
}

int readonly_inspection_mount(const char *devnode, const char *sysname,
                              char *mountpoint, size_t mp_len, char *fstype, size_t fs_len)
{
    static const char *const types[] = { "vfat", "exfat", "ntfs3", "ntfs", "ext4", "ext3",
                                         "ext2", "btrfs", "xfs", "iso9660", "udf", "hfsplus",
                                         NULL };
    if (!devnode || !sysname || strlen(sysname) > 60)
        return -1;
    mkdir("/run/cybershield", 0700);
    snprintf(mountpoint, mp_len, "/run/cybershield/%s", sysname);
    if (mkdir(mountpoint, 0700) < 0 && errno != EEXIST)
        return -1;

    unsigned long flags = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;
    for (int i = 0; types[i]; i++) {
        if (mount(devnode, mountpoint, types[i], flags, NULL) == 0) {
            snprintf(fstype, fs_len, "%s", types[i]);
            return 0;
        }
    }
    rmdir(mountpoint);
    return -1;
}

void readonly_inspection_unmount(const char *mountpoint)
{
    if (!mountpoint || strncmp(mountpoint, "/run/cybershield/", 17) != 0)
        return;                       /* only mounts created by CyberShield */
    umount2(mountpoint, MNT_DETACH);
    rmdir(mountpoint);
}

int readonly_mount_info(const char *mountpoint, char *fstype, size_t flen,
                        unsigned long long *total_bytes, unsigned long long *free_bytes)
{
    if (!mountpoint || !mountpoint[0])
        return -1;
    if (fstype && flen) {
        snprintf(fstype, flen, "unknown");
        FILE *f = fopen("/proc/mounts", "r");
        if (f) {
            char line[1200], src[512], dst[512], type[64];
            while (fgets(line, sizeof line, f)) {
                if (sscanf(line, "%511s %511s %63s", src, dst, type) != 3)
                    continue;
                unescape_mount(dst);
                if (strcmp(dst, mountpoint) == 0) {
                    snprintf(fstype, flen, "%s", type);
                    break;
                }
            }
            fclose(f);
        }
    }
    struct statvfs sv;
    if (statvfs(mountpoint, &sv) != 0)
        return -1;
    if (total_bytes)
        *total_bytes = (unsigned long long)sv.f_blocks * sv.f_frsize;
    if (free_bytes)
        *free_bytes = (unsigned long long)sv.f_bavail * sv.f_frsize;
    return 0;
}

int readonly_remount(const char *mountpoint)
{
    if (!mountpoint || !mountpoint[0])
        return -1;

    unsigned long flags = MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;
    if (mount("none", mountpoint, NULL, flags, NULL) != 0) {
        /* Fallback: run mount(8) in a child process. */
        pid_t pid = fork();
        if (pid < 0)
            return -1;
        if (pid == 0) {
            int fd = open("/dev/null", O_WRONLY);
            if (fd >= 0) {
                dup2(fd, STDOUT_FILENO);
                dup2(fd, STDERR_FILENO);
            }
            execlp("mount", "mount", "-o", "remount,ro,nosuid,nodev,noexec",
                   mountpoint, (char *)NULL);
            _exit(127);
        }
        int status;
        if (waitpid(pid, &status, 0) < 0)
            return -1;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            return -1;
    }

    struct statvfs sv; /* verify that the file system is now read-only */
    if (statvfs(mountpoint, &sv) == 0 && (sv.f_flag & ST_RDONLY))
        return 0;
    return -1;
}
