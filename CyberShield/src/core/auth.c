/*
 * CyberShield - Module 1: Core / Control
 * File   : auth.c
 * Purpose: SHA-256 (FIPS 180-4) implementation and password verification.
 */
#include "core/auth.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

/* ------------------------------------------------------------------ SHA-256 */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  block[64];
    size_t   used;
} sha256_ctx;

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_transform(sha256_ctx *c, const uint8_t b[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR(w[i - 15], 7) ^ ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROTR(w[i - 2], 17) ^ ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = c->state[0], bb = c->state[1], cc = c->state[2], d = c->state[3];
    uint32_t e = c->state[4], f = c->state[5], g = c->state[6], h = c->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR(e, 6) ^ ROTR(e, 11) ^ ROTR(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = ROTR(a, 2) ^ ROTR(a, 13) ^ ROTR(a, 22);
        uint32_t mj = (a & bb) ^ (a & cc) ^ (bb & cc);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = bb; bb = a; a = t1 + t2;
    }
    c->state[0] += a; c->state[1] += bb; c->state[2] += cc; c->state[3] += d;
    c->state[4] += e; c->state[5] += f;  c->state[6] += g;  c->state[7] += h;
}

static void sha256_init(sha256_ctx *c)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(c->state, iv, sizeof iv);
    c->bitlen = 0;
    c->used = 0;
}

static void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        c->block[c->used++] = data[i];
        if (c->used == 64) {
            sha256_transform(c, c->block);
            c->bitlen += 512;
            c->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint64_t total = c->bitlen + (uint64_t)c->used * 8;
    c->block[c->used++] = 0x80;
    if (c->used > 56) {
        while (c->used < 64)
            c->block[c->used++] = 0;
        sha256_transform(c, c->block);
        c->used = 0;
    }
    while (c->used < 56)
        c->block[c->used++] = 0;
    for (int i = 7; i >= 0; i--)
        c->block[c->used++] = (uint8_t)(total >> (i * 8));
    sha256_transform(c, c->block);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(c->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->state[i]);
    }
}

void sha256_hex(const void *data, size_t len, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    sha256_ctx c;
    uint8_t dig[32];
    sha256_init(&c);
    sha256_update(&c, (const uint8_t *)data, len);
    sha256_final(&c, dig);
    for (int i = 0; i < 32; i++) {
        out[i * 2] = hex[dig[i] >> 4];
        out[i * 2 + 1] = hex[dig[i] & 0x0f];
    }
    out[64] = '\0';
}

/* ------------------------------------------------------------- password file */
static int is_hex64(const char *s)
{
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return s[64] == '\0' || s[64] == '\n' || s[64] == '\r' || s[64] == ' ';
}

int auth_load_hash(const char *path, char out[65])
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    char line[256];
    int rc = -1;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "sha256=", 7) == 0 && strlen(line + 7) >= 64 && is_hex64(line + 7)) {
            memcpy(out, line + 7, 64);
            out[64] = '\0';
            rc = 0;
            break;
        }
    }
    fclose(f);
    return rc;
}

int auth_save_password(const char *path, const char *password)
{
    if (!password || !password[0])
        return -1;
    char hash[65];
    sha256_hex(password, strlen(password), hash);

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    fchmod(fd, 0600);
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        return -1;
    }
    fprintf(f, "# CyberShield administrator password (SHA-256 digest).\n"
               "# Change it with: sudo ./build/cybershield -P\n"
               "sha256=%s\n", hash);
    return fclose(f) == 0 ? 0 : -1;
}

int auth_verify(const char *password, const char *hash_hex)
{
    if (!password || !hash_hex)
        return 0;
    char cand[65];
    sha256_hex(password, strlen(password), cand);
    unsigned diff = 0;                      /* constant-time comparison */
    for (int i = 0; i < 64; i++)
        diff |= (unsigned)(cand[i] ^ hash_hex[i]);
    memset(cand, 0, sizeof cand);
    return diff == 0;
}

/* ------------------------------------------------------------ terminal input */
int auth_prompt(const char *prompt, char *buf, size_t len)
{
    FILE *tty = fopen("/dev/tty", "r+");
    FILE *in = tty ? tty : stdin;
    FILE *out = tty ? tty : stderr;
    struct termios old, quiet;
    int have_term = (tcgetattr(fileno(in), &old) == 0);

    fprintf(out, "%s", prompt);
    fflush(out);
    if (have_term) {
        quiet = old;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(fileno(in), TCSAFLUSH, &quiet);
    }
    char *r = fgets(buf, (int)len, in);
    if (have_term)
        tcsetattr(fileno(in), TCSAFLUSH, &old);
    fprintf(out, "\n");
    if (tty)
        fclose(tty);
    if (!r)
        return -1;
    buf[strcspn(buf, "\r\n")] = '\0';
    return 0;
}

int auth_login(const char *hash_hex, int *failed)
{
    int fails = 0;
    char pw[256];
    for (int i = 1; i <= CS_AUTH_MAX_TRIES; i++) {
        if (auth_prompt("CyberShield password: ", pw, sizeof pw) < 0)
            break;
        int ok = auth_verify(pw, hash_hex);
        memset(pw, 0, sizeof pw);
        if (ok) {
            if (failed)
                *failed = fails;
            return 0;
        }
        fails++;
        fprintf(stderr, "Incorrect password (%d/%d)\n", i, CS_AUTH_MAX_TRIES);
        sleep(1); /* slows down brute-force attempts */
    }
    if (failed)
        *failed = fails;
    return -1;
}
