/*
 * CyberShield - Module 4: Scanning
 * File   : file_scan.c
 * Detects:
 *   - autorun.inf (classic auto-run malware vector)
 *   - directly launchable programs by extension (.exe .bat .vbs .ps1 .scr ...)
 *   - double extensions such as "invoice.pdf.exe" (social engineering)
 *   - disguised executables by content signature (PE "MZ" or ELF header) in
 *     files whose type is not identified by a known data extension
 *
 * Performance: the content of photos, videos, music and documents is never
 * opened. Such files cannot be executed by name, so only the directory listing
 * is read for them; this keeps large media drives fast to scan.
 *   - hidden programs (a program or script whose name starts with '.')
 *   - optionally, known malware through ClamAV (results read through a pipe)
 * Symbolic links are never followed, preventing loops and path tricks.
 */
#include "scanning/file_scan.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    scan_result_t *res;
    scan_alert_cb cb;
    scan_progress_cb progress;
    void *ctx;
} scan_state_t;

/* Directly launchable program and script types. Libraries (.dll), web scripts
 * (.js) and shell scripts (.sh) are common in software projects and cannot run
 * on their own from a drive, so they are not reported by name; executable
 * scripts are still detected through their shebang and permission bits. */
static const char *const danger_ext[] = {
    ".exe", ".bat", ".cmd", ".com", ".vbs", ".vbe", ".jse", ".wsf", ".ps1",
    ".scr", ".pif", ".lnk", ".jar", ".msi", ".hta", ".run", ".elf", NULL
};

/* Data formats that the operating system never executes by name. Their content
 * is not opened during the scan (one disk read saved per file). */
static const char *const data_ext[] = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".heif", ".tif", ".tiff",
    ".raw", ".cr2", ".nef", ".arw", ".dng", ".svg", ".ico",
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".3gp", ".mpg", ".mpeg",
    ".mp3", ".wav", ".aac", ".flac", ".ogg", ".m4a", ".wma", ".opus",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp",
    ".txt", ".rtf", ".csv", ".md", ".json", ".xml", ".log", ".epub",
    ".srt", ".vtt", ".thm", ".lrv", NULL
};

/* Legitimate extensions for files that carry a PE ("MZ") header, such as
 * libraries and drivers. A PE header under any other name is a disguise. */
static const char *const pe_ext[] = {
    ".dll", ".sys", ".ocx", ".drv", ".efi", ".mui", ".winmd", ".pyd", ".node", ".cpl",
    ".mun", ".ax", ".acm", NULL
};

/* Document and media extensions used as bait in "double extension" tricks
 * (e.g. "invoice.pdf.exe", "photo.jpg.scr"). */
static const char *const bait_ext[] = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv", ".wav",
    ".zip", ".rar", ".htm", ".html", NULL
};


static void alert(scan_state_t *st, const char *reason, const char *path)
{
    st->res->alerts++;
    if (st->cb)
        st->cb(reason, path, st->ctx);
}

static const char *dangerous_ext(const char *name)
{
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name)
        return NULL;
    for (int i = 0; danger_ext[i]; i++)
        if (strcasecmp(dot, danger_ext[i]) == 0)
            return danger_ext[i];
    return NULL;
}

/* True if the extension directly before the final one is a bait extension.
 * Version numbers such as "setup-17.6.4.exe" are therefore not reported. */
static int has_bait_extension(const char *name)
{
    const char *last = strrchr(name, '.');
    if (!last || last == name)
        return 0;
    const char *prev = NULL;
    for (const char *p = name; p < last; p++)
        if (*p == '.')
            prev = p;
    if (!prev || prev == name)
        return 0;
    size_t len = (size_t)(last - prev);
    for (int i = 0; bait_ext[i]; i++)
        if (strlen(bait_ext[i]) == len && strncasecmp(prev, bait_ext[i], len) == 0)
            return 1;
    return 0;
}

static int has_data_extension(const char *name)
{
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name)
        return 0;
    for (int i = 0; data_ext[i]; i++)
        if (strcasecmp(dot, data_ext[i]) == 0)
            return 1;
    return 0;
}

static int has_pe_extension(const char *name)
{
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name)
        return 0;
    for (int i = 0; pe_ext[i]; i++)
        if (strcasecmp(dot, pe_ext[i]) == 0)
            return 1;
    return 0;
}

/* Reads the first four bytes (file signature, independent of the file name). */
static int read_magic(const char *path, unsigned char m[4])
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, m, 4);
    close(fd);
    return n > 0 ? (int)n : 0;
}

/* Reports a finding; a program hidden behind a leading '.' is flagged as such.
 * Ordinary hidden files (thumbnail caches, .nomedia, settings) are not reported. */
static void report(scan_state_t *st, const char *reason, const char *full, const char *name)
{
    if (name[0] == '.') {
        char r[160];
        snprintf(r, sizeof r, "Hidden program - %s", reason);
        alert(st, r, full);
    } else {
        alert(st, reason, full);
    }
}

static void check_file(scan_state_t *st, const char *full, const char *name,
                       const struct stat *sb)
{
    const char *ext = dangerous_ext(name);
    unsigned char m[4] = { 0, 0, 0, 0 };
    /* The signature is only read when the name does not already settle the
     * question: launchable types are reported by name, data types are skipped. */
    int mn = (ext || has_data_extension(name) || strcasecmp(name, "autorun.inf") == 0)
                 ? 0 : read_magic(full, m);

    if (strcasecmp(name, "autorun.inf") == 0) {
        alert(st, "Autorun file", full);
    } else if (ext) {
        if (has_bait_extension(name))
            report(st, "Double extension (disguised executable)", full, name);
        else
            report(st, "Executable or script file", full, name);
    } else if (mn >= 2 && m[0] == 'M' && m[1] == 'Z' && !has_pe_extension(name)) {
        report(st, "Disguised Windows executable (PE header)", full, name);
    } else if (mn >= 4 && m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F') {
        report(st, "Linux executable (ELF header)", full, name);
    } else if (mn >= 2 && m[0] == '#' && m[1] == '!' && (sb->st_mode & S_IXUSR)) {
        report(st, "Executable script (shebang)", full, name);
    }
}

static void scan_dir(scan_state_t *st, const char *path, int depth)
{
    if (depth > SCAN_MAX_DEPTH || st->res->limit_hit)
        return;
    DIR *dir = opendir(path);
    if (!dir)
        return;

    struct dirent *e;
    while ((e = readdir(dir)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (st->res->files >= SCAN_MAX_FILES) {
            st->res->limit_hit = 1;
            break;
        }

        char full[4096];
        int fl = snprintf(full, sizeof full, "%s/%s", path, e->d_name);
        if (fl < 0 || (size_t)fl >= sizeof full)
            continue;

        struct stat sb;
        if (lstat(full, &sb) < 0 || S_ISLNK(sb.st_mode))
            continue;

        if (S_ISDIR(sb.st_mode)) {
            st->res->dirs++;
            scan_dir(st, full, depth + 1);
        } else if (S_ISREG(sb.st_mode)) {
            st->res->files++;
            st->res->bytes += (unsigned long long)sb.st_size;
            check_file(st, full, e->d_name, &sb);
            if (st->progress && st->res->files % SCAN_PROGRESS_STEP == 0)
                st->progress(st->res->files, st->res->dirs, st->ctx);
        }
    }
    closedir(dir);
}

/* Runs clamscan in a child process and reads its findings through a pipe. */
static int run_clamav(scan_state_t *st, const char *path)
{
    int fds[2];
    if (pipe(fds) < 0)
        return CLAM_ERROR;

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return CLAM_ERROR;
    }
    if (pid == 0) { /* child */
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0)
            dup2(dn, STDERR_FILENO);
        close(fds[1]);
        execlp("clamscan", "clamscan", "-r", "--infected", "--no-summary", path, (char *)NULL);
        _exit(127);
    }

    close(fds[1]); /* parent */
    FILE *f = fdopen(fds[0], "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            char *nl = strchr(line, '\n');
            if (nl)
                *nl = '\0';
            char *found = strstr(line, " FOUND");
            if (!found)
                continue;
            *found = '\0';
            char *sep = strrchr(line, ':');
            if (!sep)
                continue;
            *sep = '\0';
            char *sig = sep + 1;
            while (*sig == ' ')
                sig++;
            char reason[300];
            snprintf(reason, sizeof reason, "Malware detected: %s", sig);
            st->res->viruses++;
            alert(st, reason, line);
        }
        fclose(f);
    } else {
        close(fds[0]);
    }

    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status))
        return CLAM_ERROR;
    switch (WEXITSTATUS(status)) {
    case 0:   return CLAM_CLEAN;
    case 1:   return CLAM_VIRUS;
    case 127: return CLAM_NOT_INSTALLED;
    default:  return CLAM_ERROR;
    }
}

int file_scan_run(const char *path, int use_clamav, scan_result_t *res,
                  scan_alert_cb cb, void *ctx)
{
    return file_scan_run_ex(path, use_clamav, res, cb, NULL, ctx);
}

int file_scan_run_ex(const char *path, int use_clamav, scan_result_t *res,
                     scan_alert_cb cb, scan_progress_cb progress, void *ctx)
{
    scan_result_t local;
    if (!res)
        res = &local;
    memset(res, 0, sizeof *res);

    struct stat sb;
    if (!path || stat(path, &sb) < 0 || !S_ISDIR(sb.st_mode))
        return -1;

    scan_state_t st = { res, cb, progress, ctx };
    scan_dir(&st, path, 0);

    if (use_clamav)
        res->clam_status = run_clamav(&st, path);
    return 0;
}
