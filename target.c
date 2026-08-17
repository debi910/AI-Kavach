/*
 * target.c - Synthetic "device config packet parser"
 * Representative of a small embedded/config-parsing utility.
 * NOT real defence software - a stand-in target to demonstrate
 * the find -> patch -> verify pipeline on a realistic bug class.
 *
 * Packet format (text, newline-separated):
 *   Line 1: device ID (string)
 *   Line 2: field count (integer)
 *   Line 3..N: "key=value" pairs
 *
 * Intentional bug: parse_field copies the value into a fixed-size
 * stack buffer using strcpy with no length check -> classic stack
 * buffer overflow (CWE-121), the single most common memory-safety
 * bug class in embedded/legacy C code.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FIELD_VALUE 32

typedef struct {
    char key[16];
    char value[MAX_FIELD_VALUE];
} Field;

void parse_field(const char *line, Field *out) {
    const char *eq = strchr(line, '=');
    if (!eq) {
        out->key[0] = '\0';
        out->value[0] = '\0';
        return;
    }
    size_t klen = eq - line;
    if (klen >= sizeof(out->key)) klen = sizeof(out->key) - 1;
    memcpy(out->key, line, klen);
    out->key[klen] = '\0';

    /* FIX: bound the copy to the destination buffer size, mirroring
     * the same truncate-safely pattern already used for out->key above. */
    strncpy(out->value, eq + 1, sizeof(out->value) - 1);
    out->value[sizeof(out->value) - 1] = '\0';
}

int parse_packet(const char *buf, size_t len) {
    char device_id[64];
    char line[256];
    size_t pos = 0, line_i = 0;
    int field_count = -1;
    int fields_seen = 0;
    int stage = 0; /* 0=device_id, 1=field_count, 2=fields */

    for (pos = 0; pos <= len; pos++) {
        char c = (pos < len) ? buf[pos] : '\n';
        if (c == '\n') {
            line[line_i] = '\0';
            if (stage == 0) {
                strncpy(device_id, line, sizeof(device_id) - 1);
                device_id[sizeof(device_id) - 1] = '\0';
                stage = 1;
            } else if (stage == 1) {
                field_count = atoi(line);
                stage = 2;
            } else if (stage == 2 && fields_seen < field_count) {
                Field f;
                parse_field(line, &f);
                fields_seen++;
            }
            line_i = 0;
        } else {
            if (line_i < sizeof(line) - 1) line[line_i++] = c;
        }
        if (pos == len) break;
    }
    return fields_seen;
}

#ifdef FUZZ_HARNESS
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {
    if (size == 0) return 0;
    parse_packet((const char *)data, size);
    return 0;
}
#else
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <packet-file>\n", argv[0]);
        return 1;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }
    char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    int fc = parse_packet(buf, n);
    printf("parsed %d fields\n", fc);
    return 0;
}
#endif
