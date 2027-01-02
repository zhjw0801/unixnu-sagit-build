// Read only the existing CodeDirectory. Compare its ordinary code slots to
// the bytes mapped from the data volume. This probe never registers a cs_blob.
struct CodePages {
    const uint8_t *hashes;
    uint32_t limit;
    uint32_t page;
    uint32_t slots;
    uint32_t checked;
    uint32_t signatureBytes;
    unsigned char cdhash[32];
};

static uint8_t signatureBytes[2 * 1024 * 1024] __attribute__((aligned(16)));

static uint32_t little32(const unsigned char *p)
{
    uint32_t number;
    __builtin_memcpy(&number, p, sizeof(number));
    return number;
}

struct SignatureRange {
    uint64_t offset;
    uint64_t size;
};

static int signatureRange(const unsigned char *data, size_t bytes, unsigned volume,
                          struct SignatureRange *out)
{
    if (bytes < 56)
        return 0;
    if (volume == 1) {
        const char magic[] = "dyld_v1   arm64";
        for (unsigned i = 0; i < sizeof(magic); ++i) {
            if (data[i] != (unsigned char)magic[i])
                return 0;
        }
        __builtin_memcpy(&out->offset, data + 40, 8);
        __builtin_memcpy(&out->size, data + 48, 8);
        return 1;
    }
    if (little32(data) != 0xfeedfacf || little32(data + 4) != 0x0100000c)
        return 0;
    uint32_t commands = little32(data + 16);
    uint32_t length = little32(data + 20);
    if (length > bytes - 32 || commands > length / 8)
        return 0;
    const unsigned char *p = data + 32;
    for (unsigned i = 0; i < commands; ++i) {
        if (length < 8)
            return 0;
        uint32_t size = little32(p + 4);
        if (size < 8 || size > length || size % 8)
            return 0;
        if (little32(p) == 0x1d) { // LC_CODE_SIGNATURE
            if (size != 16 || out->offset)
                return 0;
            out->offset = little32(p + 8);
            out->size = little32(p + 12);
        }
        length -= size;
        p += size;
    }
    return !length && out->offset;
}

static uint32_t big32(const uint8_t *p)
{
    return __builtin_bswap32(little32(p));
}

static void digestBytes(const uint8_t *data, size_t size, uint8_t *result)
{
    FileDigest hash;
    file_digest_init(&hash);
    file_digest_update(&hash, data, size);
    file_digest_final(&hash, result);
}

static int findDirectory(struct CodePages *pages, uint32_t limit, uint32_t size)
{
    if (size < 12 || big32(signatureBytes) != 0xfade0cc0)
        return 0;
    uint32_t length = big32(signatureBytes + 4);
    uint32_t count = big32(signatureBytes + 8);
    if (length < 12 || length > size || count > (length - 12) / 8)
        return 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *item = signatureBytes + 12 + 8 * i;
        uint32_t type = big32(item);
        uint32_t offset = big32(item + 4);
        if (type != 0 && type != 4096)
            continue;
        if (offset < 12 + 8 * count || offset > length || length - offset < 48)
            return 0;
        const uint8_t *cd = signatureBytes + offset;
        uint32_t n = big32(cd + 4);
        if (big32(cd) != 0xfade0c02 || n < 48 || n > length - offset)
            return 0;
        if (cd[37] != 2)
            continue;
        if (pages->hashes || cd[36] != 32 || (cd[39] != 12 && cd[39] != 14) ||
            big32(cd + 44) || big32(cd + 32) != limit)
            return 0;
        uint32_t hashes = big32(cd + 16);
        uint32_t slots = big32(cd + 28);
        uint32_t page = 1u << cd[39];
        if (hashes < 48 || hashes > n || slots > (n - hashes) / 32 ||
            slots != (limit + page - 1) / page)
            return 0;
        pages->hashes = cd + hashes;
        pages->limit = limit;
        pages->page = page;
        pages->slots = slots;
        pages->signatureBytes = size;
        digestBytes(cd, n, pages->cdhash);
    }
    return pages->hashes != 0;
}

static int preparePages(struct CodePages *pages, unsigned volume, long fd, long size)
{
    pages->hashes = 0;
    pages->checked = 0;
    long n = call(SysPread, fd, (long)buffer, sizeof(buffer), 0);
    if (n < 8 || size <= 0 || size > (1L << 30))
        return 0;
    if (!volume && big32(buffer) == 0xfade0cc0)
        return 1; // Detached signature itself is covered by the full-file audit.
    if (!volume && little32(buffer) == 0x696c7062 && little32(buffer + 4) == 0x30307473) {
        long sig = call(SysOpen, (long)"/OS/System/Library/xpc/launchd.plist.sig", 0, 0, 0);
        if (sig < 0)
            return 0;
        long bytes = call(SysPread, sig, (long)signatureBytes, sizeof(signatureBytes), 0);
        if (call(SysClose, sig, 0, 0, 0) || bytes <= 0 || bytes == (long)sizeof(signatureBytes))
            return 0;
        return findDirectory(pages, (uint32_t)size, (uint32_t)bytes);
    }
    struct SignatureRange range = {0, 0};
    if (!signatureRange(buffer, (size_t)n, volume, &range) || !range.offset ||
        range.offset >= (uint64_t)size || range.size != (uint64_t)size - range.offset ||
        range.size > sizeof(signatureBytes))
        return 0;
    n = call(SysPread, fd, (long)signatureBytes, (long)range.size, (long)range.offset);
    return n == (long)range.size && findDirectory(pages, (uint32_t)range.offset, (uint32_t)range.size);
}

static int verifyPages(struct CodePages *pages, const uint8_t *bytes, long offset, long size)
{
    if (!pages->hashes)
        return 1;
    while (size && offset < pages->limit) {
        uint32_t count = pages->limit - (uint32_t)offset;
        if (count > pages->page)
            count = pages->page;
        if (count > size || pages->checked >= pages->slots || offset != pages->checked * pages->page)
            return 0;
        unsigned char actual[32];
        digestBytes(bytes, count, actual);
        const uint8_t *expected = pages->hashes + 32 * pages->checked;
        for (unsigned i = 0; i < sizeof(actual); ++i) {
            if (actual[i] != expected[i])
                return 0;
        }
        ++pages->checked;
        offset += count;
        size -= count;
        bytes += count;
    }
    return 1;
}

static void reportPages(struct CodePages *pages, unsigned volume, unsigned index)
{
    if (!pages->hashes)
        return;
    if (pages->checked != pages->slots)
        fail(volume, index, -1012);
    // Receipt: 20-byte CDHash, then page size, code limit and signature size.
    __builtin_memcpy(pages->cdhash + 20, &pages->page, 4);
    __builtin_memcpy(pages->cdhash + 24, &pages->limit, 4);
    __builtin_memcpy(pages->cdhash + 28, &pages->signatureBytes, 4);
    send(Directory, volume, index, pages->checked, pages->cdhash);
}
