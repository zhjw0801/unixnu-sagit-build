/*
 * QEMU-only owner pre-stage. It runs at EL1 with the MMU off before the
 * original XNU entry, verifies an owner-signed manifest over the final staged
 * memory, and publishes SHA-384 of that manifest into the reserved
 * /chosen/boot-manifest-hash property. It never modifies AppleImage4, AMFI or
 * the original XNU image.
 */
#include "prestage_verify.h"

extern const uint8_t prestage_modulus[384];

#define UART0 ((volatile uint32_t *)0x09000000u)

struct prestage_result {
    uint64_t boot_args_pa;
    uint64_t kernel_entry;
};

struct prestage_result prestage_result;

static uint16_t rd16le(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32le(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *p)
{
    return (uint64_t)rd32le(p) | ((uint64_t)rd32le(p + 4) << 32);
}

static void uart_putc(char c)
{
    while (UART0[0x18 / 4] & (1u << 5)) {
    }
    UART0[0] = (uint32_t)(uint8_t)c;
}

static void uart_puts(const char *text)
{
    while (*text) {
        uart_putc(*text++);
    }
}

static void uart_hex(uint64_t value, unsigned digits)
{
    static const char hex[] = "0123456789abcdef";
    for (unsigned i = digits; i > 0; --i) {
        unsigned shift = (i - 1) * 4;
        uart_putc(hex[(value >> shift) & 0xf]);
    }
}

static int same_bytes(const uint8_t *a, const uint8_t *b, uint64_t n)
{
    uint8_t diff = 0;
    for (uint64_t i = 0; i < n; ++i) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

static int ranges_overlap(uint64_t a, uint64_t a_size,
                          uint64_t b, uint64_t b_size)
{
    if (!a_size || !b_size) {
        return 0;
    }
    if (a > ~(uint64_t)0 - a_size || b > ~(uint64_t)0 - b_size) {
        return 1;
    }
    return a < b + b_size && b < a + a_size;
}

static void copy_bytes(uint8_t *dst, const uint8_t *src, uint64_t n)
{
    for (uint64_t i = 0; i < n; ++i) {
        dst[i] = src[i];
    }
}

struct node_view {
    uint32_t properties;
    uint32_t children;
    uint64_t properties_at;
    uint64_t children_at;
};

static int node_view(const uint8_t *base, uint64_t size, uint64_t offset,
                     struct node_view *out)
{
    if (offset > size || size - offset < 8) {
        return 0;
    }
    uint32_t properties = rd32le(base + offset);
    uint32_t children = rd32le(base + offset + 4);
    if (properties > 4096 || children > 4096) {
        return 0;
    }
    uint64_t at = offset + 8;
    for (uint32_t i = 0; i < properties; ++i) {
        if (at > size || size - at < 36) {
            return 0;
        }
        uint32_t raw_length = rd32le(base + at + 32);
        uint32_t length = raw_length & 0x7fffffffu;
        uint64_t padding = (0u - length) & 3u;
        if ((uint64_t)length + padding > size - at - 36) {
            return 0;
        }
        at += 36 + (uint64_t)length + padding;
    }
    out->properties = properties;
    out->children = children;
    out->properties_at = offset + 8;
    out->children_at = at;
    return 1;
}

static int name_matches(const uint8_t *raw, const char *name)
{
    for (unsigned i = 0; i < 32; ++i) {
        if (name[i] == 0) {
            for (unsigned j = i; j < 32; ++j) {
                if (raw[j] != 0) {
                    return 0;
                }
            }
            return 1;
        }
        if (raw[i] != (uint8_t)name[i]) {
            return 0;
        }
    }
    return 0;
}

static int find_property_unique(const uint8_t *base, uint64_t size,
                                const struct node_view *node,
                                const char *name, uint32_t *data_at,
                                uint32_t *data_length)
{
    uint64_t at = node->properties_at;
    int found = 0;
    uint32_t found_at = 0;
    uint32_t found_length = 0;
    for (uint32_t i = 0; i < node->properties; ++i) {
        if (at > size || size - at < 36) {
            return 0;
        }
        uint32_t raw_length = rd32le(base + at + 32);
        uint32_t length = raw_length & 0x7fffffffu;
        uint64_t padding = (0u - length) & 3u;
        if ((uint64_t)length + padding > size - at - 36) {
            return 0;
        }
        if (name_matches(base + at, name)) {
            if (found) {
                return 0;
            }
            found = 1;
            found_at = (uint32_t)(at + 36);
            found_length = length;
        }
        at += 36 + (uint64_t)length + padding;
    }
    if (!found) {
        return 0;
    }
    *data_at = found_at;
    *data_length = found_length;
    return 1;
}

static int node_extent(const uint8_t *base, uint64_t size, uint64_t offset,
                       unsigned depth, uint64_t *end)
{
    if (depth > 16) {
        return 0;
    }
    struct node_view node;
    if (!node_view(base, size, offset, &node)) {
        return 0;
    }
    uint64_t at = node.children_at;
    for (uint32_t i = 0; i < node.children; ++i) {
        uint64_t child_end;
        if (!node_extent(base, size, at, depth + 1, &child_end)) {
            return 0;
        }
        at = child_end;
    }
    *end = at;
    return 1;
}

static int child_name_matches(const uint8_t *base, uint64_t size,
                              uint64_t child_offset, const char *name,
                              int *matches)
{
    struct node_view child;
    uint32_t name_at, name_length;
    if (!node_view(base, size, child_offset, &child) ||
        !find_property_unique(base, size, &child, "name",
                              &name_at, &name_length)) {
        return 0;
    }
    uint64_t expected = 0;
    while (name[expected]) {
        ++expected;
    }
    if (name_length == 0) {
        return 0;
    }
    if (name_length != expected + 1) {
        *matches = 0;
        return 1;
    }
    if (base[name_at + name_length - 1] != 0) {
        return 0;
    }
    uint8_t diff = 0;
    for (uint64_t i = 0; i < expected; ++i) {
        diff |= base[name_at + i] ^ (uint8_t)name[i];
    }
    *matches = diff == 0;
    return 1;
}

static int find_child_unique(const uint8_t *base, uint64_t size,
                             const struct node_view *node, const char *name,
                             uint64_t *child_offset)
{
    uint64_t at = node->children_at;
    int found = 0;
    uint64_t found_at = 0;
    for (uint32_t i = 0; i < node->children; ++i) {
        int matches;
        if (!child_name_matches(base, size, at, name, &matches)) {
            return 0;
        }
        if (matches) {
            if (found) {
                return 0;
            }
            found = 1;
            found_at = at;
        }
        uint64_t next;
        if (!node_extent(base, size, at, 0, &next)) {
            return 0;
        }
        at = next;
    }
    if (!found) {
        return 0;
    }
    *child_offset = found_at;
    return 1;
}

static int verify_and_publish(const struct boot_manifest_info *info)
{
    uint64_t args_pa = info->boot_args_pa;
    const uint8_t *args = (const uint8_t *)(uintptr_t)args_pa;
    if (rd16le(args) != 2 || rd16le(args + 2) != 2) {
        return 10;
    }
    uint64_t virt_base = rd64le(args + 0x08);
    uint64_t phys_base = rd64le(args + 0x10);
    uint64_t mem_size = rd64le(args + 0x18);
    uint64_t top = rd64le(args + 0x20);
    if (!phys_base || !mem_size || mem_size > (1ULL << 40) ||
        phys_base > ~(uint64_t)0 - mem_size) {
        return 11;
    }
    if (top < phys_base || top - phys_base > mem_size) {
        return 12;
    }
    if (args_pa < phys_base || args_pa - phys_base != info->kernel_size) {
        return 13;
    }
    if (info->boot_args_size != SBM_BOOT_ARGS_BYTES ||
        top < args_pa || top - args_pa < SBM_BOOT_ARGS_BYTES) {
        return 14;
    }
    uint64_t tree_va = rd64le(args + 0x60);
    uint32_t tree_length = rd32le(args + 0x68);
    if (tree_length != info->tree_length || tree_va < virt_base) {
        return 15;
    }
    uint64_t tree_offset = tree_va - virt_base;
    if (tree_offset > mem_size || phys_base > ~(uint64_t)0 - tree_offset) {
        return 16;
    }
    uint64_t tree_pa = phys_base + tree_offset;
    if (tree_pa < args_pa + SBM_BOOT_ARGS_BYTES || tree_pa > top ||
        tree_length > top - tree_pa) {
        return 17;
    }
    if (info->kernel_entry < phys_base || info->kernel_entry >= args_pa) {
        return 18;
    }

    uint8_t digest[48];
    sha384_hash((const uint8_t *)(uintptr_t)phys_base, info->kernel_size, digest);
    if (!same_bytes(digest, info->kernel_sha384, 48)) {
        return 19;
    }
    sha384_hash(args, SBM_BOOT_ARGS_BYTES, digest);
    if (!same_bytes(digest, info->boot_args_sha384, 48)) {
        return 20;
    }
    const uint8_t *tree = (const uint8_t *)(uintptr_t)tree_pa;
    sha384_hash(tree, tree_length, digest);
    if (!same_bytes(digest, info->tree_sha384, 48)) {
        return 21;
    }

    struct node_view root, chosen, memory_map;
    uint64_t chosen_at, memory_map_at;
    uint32_t manifest_at, manifest_length;
    uint32_t trust_at, trust_length;
    uint32_t ramdisk_at, ramdisk_length;
    if (!node_view(tree, tree_length, 0, &root) ||
        !find_child_unique(tree, tree_length, &root, "chosen", &chosen_at) ||
        !node_view(tree, tree_length, chosen_at, &chosen) ||
        !find_property_unique(tree, tree_length, &chosen,
                              "boot-manifest-hash",
                              &manifest_at, &manifest_length) ||
        manifest_length != 48) {
        return 22;
    }
    for (uint32_t i = 0; i < 48; ++i) {
        if (tree[manifest_at + i] != 0) {
            return 23;
        }
    }
    if (!find_child_unique(tree, tree_length, &chosen,
                           "memory-map", &memory_map_at) ||
        !node_view(tree, tree_length, memory_map_at, &memory_map) ||
        !find_property_unique(tree, tree_length, &memory_map,
                              "TrustCache", &trust_at, &trust_length) ||
        trust_length != 16 ||
        !find_property_unique(tree, tree_length, &memory_map,
                              "RAMDisk", &ramdisk_at, &ramdisk_length) ||
        ramdisk_length != 16) {
        return 24;
    }
    uint64_t trust_address = rd64le(tree + trust_at);
    uint64_t trust_size = rd64le(tree + trust_at + 8);
    if (trust_size != info->trust_size ||
        trust_address < phys_base || trust_address > top ||
        trust_size > top - trust_address) {
        return 25;
    }
    if (ranges_overlap(trust_address, trust_size,
                       phys_base, args_pa - phys_base) ||
        ranges_overlap(trust_address, trust_size,
                       args_pa, SBM_BOOT_ARGS_BYTES) ||
        ranges_overlap(trust_address, trust_size, tree_pa, tree_length)) {
        return 30;
    }
    sha384_hash((const uint8_t *)(uintptr_t)trust_address,
                trust_size, digest);
    if (!same_bytes(digest, info->trust_sha384, 48)) {
        return 26;
    }
    uint64_t ramdisk_address = rd64le(tree + ramdisk_at);
    uint64_t ramdisk_size = rd64le(tree + ramdisk_at + 8);
    if (ramdisk_address != info->ramdisk_pa ||
        ramdisk_size != info->ramdisk_size ||
        ramdisk_address < phys_base || ramdisk_address > top ||
        ramdisk_size > top - ramdisk_address) {
        return 27;
    }
    if (ranges_overlap(ramdisk_address, ramdisk_size,
                       phys_base, args_pa - phys_base) ||
        ranges_overlap(ramdisk_address, ramdisk_size,
                       args_pa, SBM_BOOT_ARGS_BYTES) ||
        ranges_overlap(ramdisk_address, ramdisk_size,
                       tree_pa, tree_length) ||
        ranges_overlap(ramdisk_address, ramdisk_size,
                       trust_address, trust_size)) {
        return 31;
    }
    sha384_hash((const uint8_t *)(uintptr_t)ramdisk_address,
                ramdisk_size, digest);
    if (!same_bytes(digest, info->ramdisk_sha384, 48)) {
        return 28;
    }

    uint8_t *slot = (uint8_t *)(uintptr_t)(tree_pa + manifest_at);
    copy_bytes(slot, info->manifest_sha384, 48);
    __asm__ volatile("dsb sy" ::: "memory");
    __asm__ volatile("isb");
    if (!same_bytes(slot, info->manifest_sha384, 48)) {
        return 29;
    }
    return 0;
}

int prestage_main(uint64_t manifest_pa)
{
    struct boot_manifest_info info;
    const uint8_t *manifest = (const uint8_t *)(uintptr_t)manifest_pa;
    int result = boot_manifest_verify(manifest, SBM_MANIFEST_BYTES,
                                      prestage_modulus, &info);
    if (result) {
        uart_puts("PRESTAGE: manifest rejected code ");
        uart_hex((uint64_t)result, 2);
        uart_puts("\r\n");
        return result;
    }
    result = verify_and_publish(&info);
    if (result) {
        uart_puts("PRESTAGE: staged memory rejected code ");
        uart_hex((uint64_t)result, 2);
        uart_puts("\r\n");
        return result;
    }
    prestage_result.boot_args_pa = info.boot_args_pa;
    prestage_result.kernel_entry = info.kernel_entry;
    uart_puts("PRESTAGE: accepted manifest ");
    for (unsigned i = 0; i < 8; ++i) {
        uart_hex(info.manifest_sha384[i], 2);
    }
    uart_puts("\r\n");
    return 0;
}
