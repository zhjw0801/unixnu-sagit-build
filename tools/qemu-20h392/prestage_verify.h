#ifndef SAGIT_PRESTAGE_VERIFY_H
#define SAGIT_PRESTAGE_VERIFY_H

#include <stdint.h>

#define SBM_MAGIC "SBMAN002"
#define SBM_VERSION 2u
#define SBM_BODY_BYTES 360u
#define SBM_SIGNATURE_BYTES 384u
#define SBM_MANIFEST_BYTES (SBM_BODY_BYTES + SBM_SIGNATURE_BYTES)
#define SBM_MODULUS_BYTES 384u
#define SBM_SHA384_BYTES 48u
#define SBM_BOOT_ARGS_BYTES 0x480u

struct boot_manifest_info {
    uint64_t kernel_size;
    uint64_t tree_length;
    uint64_t trust_size;
    uint64_t boot_args_size;
    uint64_t kernel_entry;
    uint64_t boot_args_pa;
    uint64_t ramdisk_pa;
    uint64_t ramdisk_size;
    uint8_t kernel_sha384[SBM_SHA384_BYTES];
    uint8_t tree_sha384[SBM_SHA384_BYTES];
    uint8_t trust_sha384[SBM_SHA384_BYTES];
    uint8_t boot_args_sha384[SBM_SHA384_BYTES];
    uint8_t ramdisk_sha384[SBM_SHA384_BYTES];
    uint8_t manifest_sha384[SBM_SHA384_BYTES];
};

void sha384_hash(const uint8_t *data, uint64_t length, uint8_t out[48]);
int boot_manifest_verify(const uint8_t *manifest, uint64_t length,
                         const uint8_t modulus[384],
                         struct boot_manifest_info *info);

#endif
