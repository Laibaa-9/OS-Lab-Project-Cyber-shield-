/*
 * Module 4 test: Scanning (file_scan.c)
 *   make test-scanning
 *   ./build/tests/test_scanning --clam    (additionally runs ClamAV if installed)
 */
#include "scanning/file_scan.h"
#include "test_helpers.h"

static int g_seen_autorun, g_seen_double, g_seen_pe, g_seen_elf;
static int g_seen_hidden, g_seen_trash, g_seen_txt, g_version_double, g_version_exec;
static int g_seen_dll, g_seen_js, g_seen_buildsh, g_seen_runsh;
static int g_seen_hidden_prog, g_seen_hidden_dir, g_progress_calls, g_seen_media;

static void progress(int files, int dirs, void *ctx)
{
    (void)files;
    (void)dirs;
    (void)ctx;
    g_progress_calls++;
}

static void cb(const char *reason, const char *path, void *ctx)
{
    int *counter = ctx;
    (*counter)++;
    printf("    alert: %-42s %s\n", reason, path);
    if (strstr(path, "autorun.inf")) g_seen_autorun = 1;
    if (strstr(path, "photo.jpg.exe") && strstr(reason, "Double")) g_seen_double = 1;
    if (strstr(path, "song.dat") && strstr(reason, "Windows")) g_seen_pe = 1;
    if (strstr(path, "movie.mp4")) g_seen_media = 1;
    if (strstr(path, "tool.bin") && strstr(reason, "ELF")) g_seen_elf = 1;
    if (strstr(path, ".secret")) g_seen_hidden = 1;
    if (strstr(path, ".svc.exe") && strstr(reason, "Hidden program")) g_seen_hidden_prog = 1;
    if (strstr(path, ".hidden_dir")) g_seen_hidden_dir = 1;
    if (strstr(path, ".Trash-1000")) g_seen_trash = 1;
    if (strstr(path, "notes.txt")) g_seen_txt = 1;
    if (strstr(path, "17.6.4") && strstr(reason, "Double")) g_version_double = 1;
    if (strstr(path, "17.6.4") && strstr(reason, "Executable or script")) g_version_exec = 1;
    if (strstr(path, "library.dll")) g_seen_dll = 1;
    if (strstr(path, "app.js")) g_seen_js = 1;
    if (strstr(path, "build.sh")) g_seen_buildsh = 1;
    if (strstr(path, "run.sh") && strstr(reason, "shebang")) g_seen_runsh = 1;
}

int main(int argc, char **argv)
{
    int use_clam = (argc > 1 && strcmp(argv[1], "--clam") == 0);
    printf("=== Module 4: Scanning ===\n");

    char root[128], sub[200];
    snprintf(root, sizeof root, "/tmp/cs_scan_%d", (int)getpid());
    snprintf(sub, sizeof sub, "%s/docs/deep", root);
    mkdir_p(sub);
    snprintf(sub, sizeof sub, "%s/.Trash-1000", root);
    mkdir_p(sub);
    snprintf(sub, sizeof sub, "%s/.hidden_dir", root);
    mkdir_p(sub);

    write_text(root, "autorun.inf", "[autorun]\nopen=malware.exe\n");
    write_text(root, "setup.EXE", "MZ sample");
    write_text(root, "photo.jpg.exe", "MZ sample");
    write_text(root, "song.dat", "MZ\x90\x00 disguised executable");   /* unknown type: content checked */
    write_text(root, "movie.mp4", "MZ\x90\x00 renamed program");      /* media type: content not opened */
    write_text(root, "tool.bin", "\x7f" "ELF sample binary");
    write_text(root, ".secret", "hidden");                  /* ordinary hidden file: ignored */
    write_text(root, ".svc.exe", "MZ hidden program");     /* hidden program: reported */
    write_text(root, "docs/notes.txt", "regular document");
    write_text(root, "docs/deep/run.sh", "#!/bin/sh\necho test\n");
    snprintf(sub, sizeof sub, "%s/docs/deep/run.sh", root);
    chmod(sub, 0755);                          /* executable script: reported */
    write_text(root, "docs/build.sh", "#!/bin/sh\nmake\n");   /* not executable: ignored */
    write_text(root, "docs/library.dll", "MZ library");      /* library: ignored */
    write_text(root, "docs/app.js", "console.log(1);");       /* web script: ignored */
    write_text(root, "image.png", "\x89PNG regular image");
    write_text(root, "VMware-workstation-full-17.6.4-24832109.exe", "MZ installer");

    int counter = 0;
    scan_result_t r;
    int rc = file_scan_run(root, use_clam, &r, cb, &counter);
    CHECK(rc == 0, "scan completed");
    CHECK(r.files == 15, "15 files counted");
    CHECK(r.dirs == 4, "4 directories counted");
    CHECK(r.alerts == 8 && counter == 8,
          "8 alerts reported (libraries, web scripts, ordinary hidden files ignored)");
    CHECK(r.bytes > 0, "total data size measured");
    CHECK(g_seen_autorun, "autorun.inf detected");
    CHECK(g_seen_double, "double extension detected");
    CHECK(g_seen_pe, "Windows executable with an unknown extension detected by signature");
    CHECK(!g_seen_media, "media files are not opened (fast scan of photo and video drives)");
    CHECK(g_seen_elf, "Linux ELF binary detected by signature");
    CHECK(!g_seen_hidden && !g_seen_hidden_dir, "ordinary hidden files and folders are not reported");
    CHECK(g_seen_hidden_prog, "program hidden behind a leading dot is reported");
    CHECK(!g_seen_trash, "operating-system trash directory not reported");
    CHECK(!g_seen_txt, "regular text file not reported");
    CHECK(!g_seen_dll && !g_seen_js && !g_seen_buildsh,
          "developer files (.dll, .js, non-executable .sh) are not reported");
    CHECK(g_seen_runsh, "executable script detected through its shebang");
    CHECK(g_version_exec && !g_version_double,
          "version numbers in a file name are not reported as a double extension");
    CHECK(use_clam || r.clam_status == CLAM_NOT_RUN, "ClamAV not run unless requested");

    char link[200];
    snprintf(link, sizeof link, "%s/docs/loop", root);
    if (symlink(root, link) == 0) {
        rc = file_scan_run(root, 0, &r, NULL, NULL);
        CHECK(rc == 0 && r.files == 15, "symbolic link loop not followed");
    }

    char many[200];
    snprintf(many, sizeof many, "%s/many", root);
    mkdir_p(many);
    for (int i = 0; i < 250; i++) {
        char fname[32];
        snprintf(fname, sizeof fname, "photo_%d.jpg", i);
        write_text(many, fname, "\xff\xd8 jpeg");
    }
    file_scan_run_ex(many, 0, &r, NULL, progress, NULL);
    CHECK(g_progress_calls == 2 && r.files == 250, "progress reported every 100 files");

    CHECK(file_scan_run("/tmp/cs_missing_directory", 0, &r, NULL, NULL) == -1,
          "missing directory returns -1");
    CHECK(file_scan_run(NULL, 0, NULL, NULL, NULL) == -1, "NULL arguments handled safely");

    if (use_clam)
        printf("  ClamAV status: %d (1 = clean, 2 = malware, -2 = not installed)\n", r.clam_status);

    rm_rf(root);
    return test_summary("Scanning");
}
