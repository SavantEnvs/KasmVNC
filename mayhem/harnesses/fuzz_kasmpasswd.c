/* Fuzz the .kasmpasswd file parser (unix/kasmvncpasswd/kasmpasswd.c: readkasmpasswd),
 * which both the web server (BasicAuth, owner API) and kasmvncpasswd read. The input is
 * written to a scratch file under $TMPDIR, parsed, and written back out (the round trip
 * kasmvncpasswd does when it edits a user). */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kasmpasswd.h"

static char path[512];
static char outpath[600];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!path[0]) {
        const char *tmp = getenv("TMPDIR");
        if (!tmp || !*tmp) tmp = "/tmp";
        snprintf(path, sizeof(path), "%s/kasmpasswd-fuzz.XXXXXX", tmp);
        int fd = mkstemp(path);
        if (fd < 0) { perror("mkstemp"); abort(); }
        close(fd);
        snprintf(outpath, sizeof(outpath), "%s.out", path);
    }
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); abort(); }
    fwrite(data, 1, size, f);
    fclose(f);

    struct kasmpasswd_t *set = readkasmpasswd(path);
    if (set) {
        if (set->num)
            write_kasm_passwd(outpath, set);
        free(set->entries);
        free(set);
    }
    return 0;
}
