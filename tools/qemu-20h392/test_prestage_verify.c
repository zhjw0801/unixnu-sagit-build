#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "prestage_verify.h"

static int read_file(const char *path, unsigned char *data, size_t limit,
                     size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (!file) {
        return 0;
    }
    *length = fread(data, 1, limit, file);
    /* A full buffer may hold only a prefix. Never report it as a whole file. */
    int ok = fgetc(file) == EOF && !ferror(file);
    fclose(file);
    return ok;
}

static void print_hex(const unsigned char *data, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        printf("%02x", data[i]);
    }
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "sha384") == 0) {
        unsigned char data[2 * 1024 * 1024];
        size_t length;
        if (!read_file(argv[2], data, sizeof(data), &length)) {
            return 2;
        }
        unsigned char digest[48];
        sha384_hash(data, length, digest);
        print_hex(digest, sizeof(digest));
        putchar('\n');
        return 0;
    }
    if (argc == 3) {
        unsigned char manifest[SBM_MANIFEST_BYTES];
        unsigned char modulus[SBM_MODULUS_BYTES];
        size_t manifest_length, modulus_length;
        if (!read_file(argv[1], manifest, sizeof(manifest), &manifest_length) ||
            !read_file(argv[2], modulus, sizeof(modulus), &modulus_length) ||
            modulus_length != sizeof(modulus)) {
            return 2;
        }
        struct boot_manifest_info info;
        int result = boot_manifest_verify(manifest, manifest_length, modulus, &info);
        if (result) {
            printf("FAIL %d\n", result);
            return 1;
        }
        printf("OK ");
        print_hex(info.manifest_sha384, sizeof(info.manifest_sha384));
        putchar('\n');
        return 0;
    }
    return 2;
}
