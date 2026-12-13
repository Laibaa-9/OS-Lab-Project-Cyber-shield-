/*
 * CyberShield - Module 3: Security
 * File   : readonly.h
 * Purpose: Remounts trusted USB storage read-only (plus noexec, nosuid, nodev)
 *          to prevent data exfiltration and execution of programs from the drive.
 * OS     : mount() system call, /proc/mounts, /sys/block, fork()+exec() fallback.
 *
 * Interface contract: do not change these functions without informing every
 * module owner.
 */
#ifndef CS_READONLY_H
#define CS_READONLY_H

#include <stddef.h>

/* Finds block device nodes ("/dev/sdb1") that belong to a USB device ("1-1").
 * Returns the number of nodes written into 'devnodes'. */
int readonly_find_block_devices(const char *sysname, char devnodes[][64], int max);

/* Looks up the mount point of 'devnode' in a mounts table
 * (mounts_file == NULL uses /proc/mounts). Returns 0 if found. */
int readonly_lookup_mount(const char *mounts_file, const char *devnode,
                          char *mountpoint, size_t len);

/* Waits up to timeout_sec for the desktop auto-mounter. Returns 0 if mounted. */
int readonly_wait_mount(const char *sysname, int timeout_sec,
                        char *devnode, size_t dn_len, char *mountpoint, size_t mp_len);

/* Reports the file system type (from /proc/mounts) and the capacity and free
 * space (from statvfs) of a mount point. Returns 0 on success. */
int readonly_mount_info(const char *mountpoint, char *fstype, size_t flen,
                        unsigned long long *total_bytes, unsigned long long *free_bytes);

/* Waits up to timeout_sec for the block device node of a USB device to appear.
 * Returns 0 and writes the first partition (e.g. "/dev/sdb1") into devnode. */
int readonly_wait_device(const char *sysname, int timeout_sec, char *devnode, size_t dn_len);

/* Mounts devnode read-only (ro, noexec, nosuid, nodev) under
 * /run/cybershield/<sysname> for inspection, trying the common file systems.
 * Returns 0 and writes the mount point and file system type on success. */
int readonly_inspection_mount(const char *devnode, const char *sysname,
                              char *mountpoint, size_t mp_len, char *fstype, size_t fs_len);

/* Releases an inspection mount created by readonly_inspection_mount(). */
void readonly_inspection_unmount(const char *mountpoint);

/* Remounts read-only and verifies the result with statvfs(). 0 = success. */
int readonly_remount(const char *mountpoint);

#endif /* CS_READONLY_H */
