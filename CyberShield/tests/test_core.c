/*
 * Module 1 test: Core (daemon.c - signals and PID file, auth.c - SHA-256 and passwords)
 *   make test-core
 */
#include "core/auth.h"
#include "core/daemon.h"
#include "test_helpers.h"

#include <signal.h>
#include <sys/wait.h>

int main(void)
{
    printf("=== Module 1: Core ===\n");

    /* ---- signals ---- */
    CHECK(daemon_setup_signals() == 0, "signal handlers installed");
    CHECK(g_running == 1 && g_reload == 0, "initial state running=1 reload=0");
    raise(SIGHUP);
    CHECK(g_reload == 1 && g_running == 1, "SIGHUP requests a reload without stopping");
    g_reload = 0;
    raise(SIGPIPE);
    CHECK(g_running == 1, "SIGPIPE is ignored");
    raise(SIGTERM);
    CHECK(g_running == 0, "SIGTERM requests a graceful shutdown");
    g_running = 1;
    raise(SIGINT);
    CHECK(g_running == 0, "SIGINT (Ctrl+C) requests a graceful shutdown");

    /* ---- PID file and stop ---- */
    char pidf[128];
    snprintf(pidf, sizeof pidf, "/tmp/cs_pid_%d", (int)getpid());
    CHECK(daemon_is_running(pidf) == 0, "no PID file means not running");
    CHECK(daemon_write_pidfile(pidf) == 0, "PID file written");
    CHECK(daemon_is_running(pidf) == (int)getpid(), "PID file contains our PID");

    g_running = 1;
    pid_t child = fork();
    if (child == 0) {
        daemon_write_pidfile(pidf);
        while (g_running)
            pause();
        _exit(42);  /* 42 = clean shutdown through the signal handler */
    }
    usleep(200000);
    CHECK(daemon_is_running(pidf) == (int)child, "child instance detected");
    CHECK(daemon_stop(pidf) == 0, "daemon_stop sends SIGTERM");
    int st = 0;
    waitpid(child, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 42, "child shut down gracefully");
    CHECK(daemon_is_running(pidf) == 0, "terminated process is not reported as running");
    daemon_remove_pidfile(pidf);
    CHECK(access(pidf, F_OK) != 0, "PID file removed");

    /* ---- SHA-256 (FIPS 180-4 test vectors) ---- */
    char h[65];
    sha256_hex("", 0, h);
    CHECK(strcmp(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "SHA-256 of the empty string");
    sha256_hex("abc", 3, h);
    CHECK(strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0,
          "SHA-256 of \"abc\"");
    const char *two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256_hex(two, strlen(two), h);
    CHECK(strcmp(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0,
          "SHA-256 of the 448-bit test vector (two blocks)");
    char million[1000];
    memset(million, 'a', sizeof million);
    sha256_hex(million, sizeof million, h);
    CHECK(strcmp(h, "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3") == 0,
          "SHA-256 of 1000 x 'a' (multiple blocks)");

    /* ---- password file ---- */
    char authf[128], stored[65];
    snprintf(authf, sizeof authf, "/tmp/cs_auth_%d.conf", (int)getpid());
    CHECK(auth_load_hash(authf, stored) == -1, "missing password file is reported");
    CHECK(auth_save_password(authf, "Secret#2026") == 0, "password digest saved");
    struct stat sb;
    CHECK(stat(authf, &sb) == 0 && (sb.st_mode & 0777) == 0600, "password file mode is 0600");
    CHECK(auth_load_hash(authf, stored) == 0 && strlen(stored) == 64, "digest loaded");
    CHECK(auth_verify("Secret#2026", stored) == 1, "correct password accepted");
    CHECK(auth_verify("secret#2026", stored) == 0, "wrong password rejected (case-sensitive)");
    CHECK(auth_verify("", stored) == 0, "empty password rejected");
    CHECK(auth_save_password(authf, "") == -1, "empty password cannot be saved");
    FILE *f = fopen(authf, "r");
    char content[512] = { 0 };
    if (f) {
        size_t n = fread(content, 1, sizeof content - 1, f);
        content[n] = '\0';
        fclose(f);
    }
    CHECK(strstr(content, "Secret#2026") == NULL, "clear-text password never written to disk");
    write_text(authf, NULL, "sha256=xyz\n");
    CHECK(auth_load_hash(authf, stored) == -1, "malformed digest rejected");
    unlink(authf);

    return test_summary("Core");
}
