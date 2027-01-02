// Read the fixed 20H392 cache set through the data mounts. All addresses
// below are unslid cache coordinates used only to locate file bytes.
#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))
enum {
    CacheFiles = 44, IndexSize = 393216, MaxImages = 3072, MaxRegions = 64,
    MaxEdges = 65536, MaxWeak = 16, NameBuckets = 8192
};

struct Region {
    uint64_t first, end, offset;
    unsigned file;
};

struct Image {
    uint64_t address;
    const uint8_t *name;
    unsigned firstEdge, edgeCount;
    unsigned seen;
    uint8_t headerHash[32];
};

static uint8_t cacheIndex[IndexSize];
static struct Region regions[MaxRegions];
static struct Image images[MaxImages];
static uint16_t names[NameBuckets], edges[MaxEdges], queue[MaxImages];
static uint8_t missing[MaxWeak][192];
static unsigned regionCount, imageCount, edgeCount, missingCount, reads;
static long cacheFD[CacheFiles], cacheLength[CacheFiles];

static uint64_t little64(const uint8_t *data)
{
    uint64_t value;
    __builtin_memcpy(&value, data, sizeof(value));
    return value;
}

static void requireCache(int valid, long reason)
{
    if (!valid)
        fail(2, reads, reason);
}

static void readAt(long fd, uint64_t offset, unsigned length, uint8_t *dest)
{
    while (length) {
        unsigned take = length < sizeof(buffer) ? length : sizeof(buffer);
        long count = call(SysPread, fd, (long)dest, take, (long)offset);
        requireCache(count == (long)take, count < 0 ? count : -2001);
        ++reads;
        length -= take;
        offset += take;
        dest += take;
    }
}

static int compareNames(const uint8_t *a, const uint8_t *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return (int)*a - (int)*b;
}

static unsigned nameSize(const uint8_t *s, unsigned available)
{
    for (unsigned i = 0; i < available; ++i) {
        if (!s[i])
            return i + 1;
    }
    return 0;
}

static void hashName(FileDigest *hash, const uint8_t *s)
{
    unsigned bytes = nameSize(s, 192);
    requireCache(bytes > 1, -2002);
    file_digest_update(hash, s, bytes);
}

static unsigned nameBucket(const uint8_t *s)
{
    uint32_t hash = 0;
    for (const uint8_t *p = s; *p; ++p)
        hash = (hash << 5) - hash + *p;
    unsigned bucket = hash % NameBuckets;
    while (names[bucket] && compareNames(images[names[bucket] - 1].name, s))
        bucket = (bucket + 1) % NameBuckets;
    return bucket;
}

static long openPath(const char *mount, const char *name)
{
    char path[128];
    unsigned i = 0;
    while (*mount)
        path[i++] = *mount++;
    while (*name && i + 1 < sizeof(path))
        path[i++] = *name++;
    requireCache(!*name, -2003);
    path[i] = 0;
    long fd = call(SysOpen, (long)path, 0, 0, 0);
    requireCache(fd >= 0, fd);
    return fd;
}

static unsigned tableOffset(unsigned offset, unsigned count, unsigned stride, unsigned length)
{
    requireCache(offset <= length && count <= (length - offset) / stride, -2004);
    return offset;
}

static void readCache(void)
{
    FileDigest hash;
    file_digest_init(&hash);
    requireCache(ARRAY_COUNT(pathsSystemOS) == CacheFiles, -2005);
    cacheFD[0] = openPath("/SystemOS", pathsSystemOS[0]);
    requireCache(cacheLength[0] == IndexSize, -2006);
    readAt(cacheFD[0], 0, IndexSize, cacheIndex);
    unsigned subcount = little32(cacheIndex + 0x18c);
    requireCache(subcount == CacheFiles - 2, -2007);
    unsigned subs = tableOffset(little32(cacheIndex + 0x188), subcount, 56, IndexSize);
    uint64_t base = little64(cacheIndex + 512);
    const uint8_t *mainName = (const uint8_t *)pathsSystemOS[0];
    unsigned prefix = nameSize(mainName, 112) - 1;
    requireCache(prefix < 112, -2008);
    for (unsigned i = 0; i < CacheFiles; ++i) {
        const uint8_t *name = (const uint8_t *)pathsSystemOS[i];
        const uint8_t *header = cacheIndex;
        const uint8_t *uuid = cacheIndex + 88;
        uint64_t delta = 0;
        if (i) {
            cacheFD[i] = openPath("/SystemOS", pathsSystemOS[i]);
            requireCache(cacheLength[i] >= 4096, -2009);
            readAt(cacheFD[i], 0, 4096, buffer);
            header = buffer;
            for (unsigned j = 0; j < prefix; ++j)
                requireCache(name[j] == mainName[j], -2010);
            const uint8_t *suffix = (const uint8_t *)".symbols";
            uuid = cacheIndex + 0x190;
            if (i <= subcount) {
                uuid = cacheIndex + subs + (i - 1) * 56;
                delta = little64(uuid + 16);
                suffix = uuid + 24;
                requireCache(nameSize(suffix, 32) > 1, -2011);
            }
            requireCache(!compareNames(name + prefix, suffix), -2012);
        }
        const uint8_t *magic = (const uint8_t *)"dyld_v1   arm64";
        for (unsigned j = 0; j < 16; ++j)
            requireCache(header[j] == magic[j] && header[88 + j] == uuid[j], -2013);
        hashName(&hash, name);
        file_digest_update(&hash, uuid, 16);
        if (i == CacheFiles - 1)
            continue; // The symbols file has an identity but no runtime mapping.
        unsigned count = little32(header + 20);
        unsigned start = tableOffset(little32(header + 16), count, 32, 4096);
        requireCache(count && count <= MaxRegions - regionCount && delta <= UINT64_MAX - base, -2014);
        for (unsigned j = 0; j < count; ++j) {
            const uint8_t *record = header + start + 32 * j;
            uint64_t va = little64(record), size = little64(record + 8), offset = little64(record + 16);
            uint64_t bytes = (uint64_t)cacheLength[i];
            requireCache(size && size <= UINT64_MAX - va && offset < bytes && size <= bytes - offset, -2015);
            requireCache(j || va == base + delta, -2016);
            requireCache(!regionCount || regions[regionCount - 1].end <= va, -2017);
            regions[regionCount++] = (struct Region){va, va + size, offset, i};
            file_digest_update(&hash, record, 24);
        }
    }
    imageCount = little32(cacheIndex + 0x1c4);
    unsigned start = tableOffset(little32(cacheIndex + 0x1c0), imageCount, 32, IndexSize);
    requireCache(imageCount && imageCount <= MaxImages, -2018);
    for (unsigned i = 0; i < imageCount; ++i) {
        const uint8_t *record = cacheIndex + start + 32 * i;
        unsigned offset = little32(record + 24);
        requireCache(offset < IndexSize, -2019);
        const uint8_t *name = cacheIndex + offset;
        unsigned length = nameSize(name, IndexSize - offset);
        requireCache(length > 1 && length <= 192, -2020);
        unsigned bucket = nameBucket(name);
        requireCache(!names[bucket], -2021);
        names[bucket] = (uint16_t)(i + 1);
        images[i].address = little64(record);
        images[i].name = name;
        hashName(&hash, name);
        file_digest_update(&hash, record, 8);
    }
    uint8_t result[32];
    file_digest_final(&hash, result);
    send(CacheLayout, CacheFiles, regionCount, imageCount, result);
}

// An absent library is admissible only for an explicit weak dependency.
// Reserve edge numbers above the image-ID range for distinct weak names.
static uint16_t dependency(const uint8_t *name, unsigned length, int weak)
{
    uint16_t hit = names[nameBucket(name)];
    if (hit)
        return hit - 1;
    requireCache(weak && length <= sizeof(missing[0]), -2022);
    unsigned i = 0;
    while (i < missingCount && compareNames(missing[i], name))
        ++i;
    if (i == missingCount) {
        requireCache(missingCount < MaxWeak, -2023);
        for (unsigned j = 0; j < length; ++j)
            missing[i][j] = name[j];
        ++missingCount;
    }
    return (uint16_t)(MaxImages + i);
}

static void parseCommands(struct Image *image, long fd, uint64_t offset, uint64_t available, unsigned kind)
{
    unsigned length = available < sizeof(buffer) ? (unsigned)available : sizeof(buffer);
    requireCache(length >= 32, -2024);
    readAt(fd, offset, length, buffer);
    requireCache(little32(buffer) == 0xfeedfacf && little32(buffer + 4) == 0x0100000c &&
                 little32(buffer + 12) == kind, -2025);
    unsigned commands = little32(buffer + 16);
    unsigned bytes = little32(buffer + 20);
    requireCache(bytes <= length - 32 && commands <= bytes / 8, -2026);
    digestBytes(buffer, 32 + bytes, image->headerHash);
    image->firstEdge = edgeCount;
    const uint8_t *p = buffer + 32;
    unsigned identifiers = 0, interpreters = 0;
    for (unsigned i = 0; i < commands; ++i) {
        requireCache(bytes >= 8, -2027);
        unsigned cmd = little32(p) & 0x7fffffff;
        unsigned size = little32(p + 4);
        requireCache(size >= 8 && size <= bytes && size % 8 == 0, -2028);
        // LC_LOAD_DYLIB, ID_DYLIB, LOAD_DYLINKER, LOAD_WEAK_DYLIB,
        // REEXPORT_DYLIB, LAZY_LOAD_DYLIB and LOAD_UPWARD_DYLIB.
        if (cmd == 12 || cmd == 13 || cmd == 14 || cmd == 24 || cmd == 31 || cmd == 32 || cmd == 35) {
            unsigned minimum = cmd == 14 ? 12 : 24;
            requireCache(size >= minimum, -2029);
            unsigned pos = little32(p + 8);
            requireCache(pos >= minimum && pos < size, -2030);
            const uint8_t *name = p + pos;
            unsigned n = nameSize(name, size - pos);
            requireCache(n > 1, -2031);
            if (cmd == 13) {
                requireCache(kind == 6 && !compareNames(name, image->name), -2032);
                ++identifiers;
            } else if (cmd == 14) {
                requireCache(kind == 2 && !compareNames(name, (const uint8_t *)"/usr/lib/dyld"), -2033);
                ++interpreters;
            } else {
                requireCache(edgeCount < MaxEdges, -2034);
                edges[edgeCount++] = dependency(name, n, cmd == 24);
            }
        }
        p += size;
        bytes -= size;
    }
    requireCache(!bytes && identifiers == (kind == 6) && interpreters == (kind == 2), -2035);
    image->edgeCount = edgeCount - image->firstEdge;
}

static void readImage(struct Image *image)
{
    for (unsigned i = 0; i < regionCount; ++i) {
        const struct Region *r = &regions[i];
        if (r->first <= image->address && image->address < r->end) {
            uint64_t offset = r->offset + (image->address - r->first);
            parseCommands(image, cacheFD[r->file], offset, r->end - image->address, 6);
            return;
        }
    }
    fail(2, reads, -2036);
}

static void includeImage(FileDigest *hash, const struct Image *image)
{
    hashName(hash, image->name);
    file_digest_update(hash, image->headerHash, sizeof(image->headerHash));
}

static void reportWeak(unsigned root, unsigned direct, unsigned mask)
{
    FileDigest hash;
    file_digest_init(&hash);
    unsigned count = 0;
    while (mask) {
        unsigned first = MaxWeak;
        for (unsigned i = 0; i < missingCount; ++i) {
            if ((mask & (1u << i)) &&
                (first == MaxWeak || compareNames(missing[i], missing[first]) < 0))
                first = i;
        }
        requireCache(first < MaxWeak, -2037);
        hashName(&hash, missing[first]);
        mask &= ~(1u << first);
        ++count;
    }
    uint8_t digest[32];
    file_digest_final(&hash, digest);
    send(WeakNames, root, direct, count, digest);
}

static void checkRoot(unsigned root, long length)
{
    const char *path = pathsOS[root];
    struct Image program;
    program.name = (const uint8_t *)path;
    long fd = openPath("/OS", path);
    unsigned kind = compareNames(program.name, (const uint8_t *)"/usr/lib/dyld") ? 2 : 7;
    parseCommands(&program, fd, 0, (uint64_t)length, kind);
    requireCache(!call(SysClose, fd, 0, 0, 0), -2038);

    unsigned bit = 1u << root;
    unsigned head = 0, tail = 0, weak = 0, traversed = 0;
    const struct Image *source = &program;
    for (;;) {
        traversed += source->edgeCount;
        for (unsigned i = 0; i < source->edgeCount; ++i) {
            unsigned id = edges[source->firstEdge + i];
            if (id >= MaxImages) {
                weak |= 1u << (id - MaxImages);
                continue;
            }
            if (images[id].seen & bit)
                continue;
            if (!images[id].seen)
                readImage(&images[id]);
            images[id].seen |= bit;
            queue[tail++] = (uint16_t)id;
        }
        if (head == tail)
            break;
        source = &images[queue[head++]];
    }
    // Bind the closure to actual load commands in main-index order, so
    // traversal order does not affect the digest.
    FileDigest hash;
    file_digest_init(&hash);
    includeImage(&hash, &program);
    for (unsigned i = 0; i < imageCount; ++i) {
        if (images[i].seen & bit)
            includeImage(&hash, &images[i]);
    }
    uint8_t result[32];
    file_digest_final(&hash, result);
    send(RootGraph, root, tail, traversed, result);
    reportWeak(root, program.edgeCount, weak);
}

static long osLength[ARRAY_COUNT(pathsOS)];

static void verifyClosure(void)
{
    send(BeginClosure, 2, 0, 0, 0);
    readCache();
    unsigned programs = 0;
    for (unsigned i = 0; i < ARRAY_COUNT(pathsOS); ++i) {
        const uint8_t *path = (const uint8_t *)pathsOS[i];
        if (!compareNames(path, (const uint8_t *)"/System/Library/xpc/launchd.plist") ||
            !compareNames(path, (const uint8_t *)"/System/Library/xpc/launchd.plist.sig"))
            continue;
        checkRoot(i, osLength[i]);
        ++programs;
    }
    for (unsigned i = 0; i < CacheFiles; ++i)
        requireCache(!call(SysClose, cacheFD[i], 0, 0, 0), -2039);
    unsigned visited = 0;
    FileDigest hash;
    file_digest_init(&hash);
    for (unsigned i = 0; i < imageCount; ++i) {
        if (images[i].seen) {
            includeImage(&hash, &images[i]);
            ++visited;
        }
    }
    uint8_t result[32];
    file_digest_final(&hash, result);
    send(UnionGraph, programs, reads, visited, result);
}
