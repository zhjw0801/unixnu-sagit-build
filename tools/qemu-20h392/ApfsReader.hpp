// Read-only file lookup for two pinned 20H392 APFS containers. The caller
// supplies sector-aligned reads, SHA256_* and zlib. Keep Reader on the heap.
#pragma once

#include "ZBitmap.hpp"

namespace apfs {

constexpr unsigned blockBytes = 4096;
constexpr unsigned unitBytes = 65536;
constexpr unsigned maxDepth = 5;
constexpr uint64_t objectMask = 0x0fffffffffffffffULL;

static inline uint16_t le16(const uint8_t *p)
{
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static inline uint32_t le32(const uint8_t *p)
{
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static inline uint64_t le64(const uint8_t *p)
{
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static bool checksum(const uint8_t *block)
{
    constexpr uint64_t mod = 0xffffffff;
    uint64_t a = 0, b = 0;
    for (unsigned i = 8; i < blockBytes; i += 4) {
        a += le32(block + i);
        b += a;
    }
    uint64_t low = mod - (a + b) % mod;
    uint64_t high = mod - (a + low) % mod;
    return le64(block) == (low | (high << 32));
}

static bool matchesHash(const uint8_t *block, const uint8_t *expected)
{
    SHA256_CTX ctx;
    uint8_t digest[32];
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, block, blockBytes);
    SHA256_Final(digest, &ctx);
    return !memcmp(digest, expected, sizeof(digest));
}

struct Record {
    const uint8_t *key;
    const uint8_t *value;
    unsigned keySize;
    unsigned valueSize;
};

struct Node {
    uint8_t data[blockBytes];
    unsigned flags, level, count, keyBase, valueEnd, step;

    bool parse(bool fixed)
    {
        flags = le16(data + 32);
        level = le16(data + 34);
        count = le32(data + 36);
        keyBase = 56 + le16(data + 42);
        valueEnd = blockBytes - ((flags & 1) ? 40 : 0);
        step = fixed ? 4 : 8;
        return le16(data + 40) == 0 && level < maxDepth && count && keyBase <= valueEnd &&
               count <= (keyBase - 56) / step && bool(flags & 4) == fixed && bool(flags & 2) == !level;
    }

    bool record(unsigned index, Record &r) const
    {
        if (index >= count)
            return false;
        auto toc = data + 56 + step * index;
        unsigned keyOffset = keyBase + le16(toc);
        unsigned valueBack = le16(toc + step / 2);
        r.keySize = step == 4 ? 16 : le16(toc + 2);
        r.valueSize = step == 4 ? (level ? 8 : 16) : le16(toc + 6);
        if (r.keySize < 8 || valueBack < r.valueSize || keyOffset + r.keySize + valueBack > valueEnd)
            return false;
        r.key = data + keyOffset;
        r.value = data + valueEnd - valueBack;
        return true;
    }
};

struct Extent {
    uint64_t logical;
    uint64_t length;
    uint64_t block;
};

struct File {
    uint64_t inode, stream, logicalSize, storedSize;
    uint64_t compression, extentCount, rawUnits, bytesHashed;
    Extent extents[4];
    uint8_t digest[32];

    bool readInode(const Record &r)
    {
        auto v = r.value;
        if (stream || r.valueSize < 96 || (le16(v + 80) & 0xf000) != 0x8000)
            return false;
        stream = le64(v + 8);
        if (le32(v + 68) & 0x20) {
            logicalSize = le64(v + 84);
            return logicalSize != 0;
        }
        unsigned count = le16(v + 92);
        unsigned offset = 96 + 4 * count;
        if (offset > r.valueSize)
            return false;
        for (unsigned i = 0; i < count; ++i) {
            auto field = v + 96 + 4 * i;
            unsigned size = le16(field + 2);
            if (offset + size > r.valueSize)
                return false;
            if (*field == 8) {
                if (size != 40 || storedSize)
                    return false;
                storedSize = logicalSize = le64(v + offset);
            }
            offset += (size + 7) & ~7u;
        }
        return storedSize != 0;
    }

    bool readAttribute(const Record &r)
    {
        auto v = r.value;
        if (r.keySize < 11 || le16(r.key + 8) != r.keySize - 10 || r.key[r.keySize - 1])
            return false;
        auto name = reinterpret_cast<const char *>(r.key + 10);
        if (!strcmp(name, "com.apple.decmpfs")) {
            if (compression || r.valueSize != 20 || le16(v) != 2 || le16(v + 2) != 16 ||
                memcmp(v + 4, "fpmc", 4) || le64(v + 12) != logicalSize)
                return false;
            compression = le32(v + 8);
            return compression == 4 || compression == 14;
        }
        if (!strcmp(name, "com.apple.ResourceFork")) {
            if (storedSize || r.valueSize != 52 || le16(v) != 1 || le16(v + 2) != 48)
                return false;
            stream = le64(v + 4);
            storedSize = le64(v + 12);
        }
        return true;
    }

    bool addExtent(const Record &r, uint64_t blocks)
    {
        if (extentCount == 4 || r.keySize != 16 || r.valueSize < 16)
            return false;
        uint64_t next = 0;
        if (extentCount) {
            const auto &last = extents[extentCount - 1];
            next = last.logical + last.length;
        }
        uint64_t length = le64(r.value), block = le64(r.value + 8);
        if (le64(r.key + 8) != next || !length || length % blockBytes || !block || block >= blocks ||
            length > (blocks - block) * blockBytes || next >= storedSize)
            return false;
        extents[extentCount++] = {next, length, block};
        return true;
    }
};

enum Kind : unsigned { Inode = 3, Attribute = 4, DataExtent = 8, Directory = 9, SealedExtent = 31 };

struct InodeInfo {
    uint64_t id, parent;
    uint32_t uid, gid, links;
    uint16_t mode;
};

struct Query {
    uint64_t oid;
    Kind kind;
    File *file;
    const char *component;
    unsigned length;
    uint64_t found;
    InodeInfo *info = nullptr;

    int compare(const Record &r) const
    {
        auto header = le64(r.key);
        auto id = kind == SealedExtent ? header : header & objectMask;
        if (id != oid)
            return id < oid ? -1 : 1;
        return kind == SealedExtent ? 0 : int(header >> 60) - int(kind);
    }

    bool consume(const Record &r, uint64_t blocks)
    {
        switch (kind) {
        case Directory:
            if (r.keySize < 13 || (le32(r.key + 8) & 1023) != r.keySize - 12 ||
                r.key[r.keySize - 1] || r.valueSize < 18)
                return false;
            if (r.keySize == length + 13 && !memcmp(r.key + 12, component, length)) {
                if (found)
                    return false;
                found = le64(r.value);
            }
            return true;
        case Inode:
            if (info) {
                if (info->id || r.valueSize < 92)
                    return false;
                info->id = oid;
                info->parent = le64(r.value);
                info->uid = le32(r.value + 72);
                info->gid = le32(r.value + 76);
                info->mode = le16(r.value + 80);
                info->links = (info->mode & 0xf000) == 0x4000 ? 1 : le32(r.value + 56);
                return true;
            }
            return file->readInode(r);
        case Attribute:
            return file->readAttribute(r);
        case DataExtent:
        case SealedExtent:
            return file->addExtent(r, blocks);
        default:
            return false;
        }
    }
};

// XNU builds zlib with NO_ZCFUNCS. Give each inflate operation its own
// bounded arena, retaining the state and window until inflateEnd returns.
struct InflateArena {
    uint8_t data[unitBytes];
    unsigned used;

    static void *allocate(void *context, unsigned items, unsigned size)
    {
        auto &arena = *static_cast<InflateArena *>(context);
        auto address = reinterpret_cast<uintptr_t>(arena.data + arena.used);
        unsigned padding = (32 - (address & 31)) & 31;
        if (padding > unitBytes - arena.used || !size || items > (unitBytes - arena.used - padding) / size)
            return nullptr;
        void *result = arena.data + arena.used + padding;
        arena.used += padding + items * size;
        memset(result, 0, items * size);
        return result;
    }

    static void release(void *, void *) {}

    bool decode(uint8_t *src, unsigned size, uint8_t *dest, unsigned expected)
    {
        used = 0;
        z_stream stream = {};
        stream.zalloc = allocate;
        stream.zfree = release;
        stream.opaque = this;
        stream.next_in = src;
        stream.avail_in = size;
        stream.next_out = dest;
        stream.avail_out = expected;
        if (inflateInit(&stream) != Z_OK)
            return false;
        int status = inflate(&stream, Z_FINISH);
        // Type 4 records include padding beyond the end of each zlib stream.
        bool complete = status == Z_STREAM_END && stream.total_out == expected;
        return inflateEnd(&stream) == Z_OK && complete;
    }
};

struct Reader {
    void *context;
    bool (*read)(void *, uint64_t, uint8_t *, unsigned);
    uint64_t base, blocks, xid, volumeBlock, objectMap, root, fext;
    uint8_t rootDigest[32];
    Node mapping;
    Node tree[maxDepth];
    InflateArena arena;
    uint8_t table[unitBytes];
    uint8_t packed[unitBytes + 1];
    uint8_t plain[unitBytes];
    uint8_t buffer[unitBytes];

    bool block(uint64_t p, uint8_t *data) const
    {
        return p < blocks && read(context, base + p * blockBytes, data, blockBytes);
    }

    bool object(uint64_t p, uint8_t *data, unsigned type) const
    {
        return p && block(p, data) && checksum(data) && (le32(data + 24) & 0xffff) == type &&
               le64(data + 16) <= xid;
    }

    bool mapRoot(uint64_t p, uint64_t &mapped)
    {
        if (!object(p, mapping.data, 11) || le64(mapping.data + 8) != p)
            return false;
        mapped = le64(mapping.data + 48);
        return mapped != 0;
    }

    // Follow the greatest (object ID, transaction) key at or before this NXSB.
    bool lookup(uint64_t map, uint64_t oid, uint64_t &physical)
    {
        for (unsigned depth = 0; depth < maxDepth; ++depth) {
            if (!object(map, mapping.data, depth ? 3 : 2) || le64(mapping.data + 8) != map ||
                le32(mapping.data + 28) != 11 || !mapping.parse(true))
                return false;
            Record hit = {};
            for (unsigned i = 0; i < mapping.count; ++i) {
                Record entry;
                if (!mapping.record(i, entry))
                    return false;
                auto id = le64(entry.key);
                if (id > oid || (id == oid && le64(entry.key + 8) > xid))
                    break;
                hit = entry;
            }
            if (!hit.key)
                return false;
            if (!mapping.level) {
                if (le64(hit.key) != oid || (le32(hit.value) & 1) || le32(hit.value + 4) != blockBytes)
                    return false;
                physical = le64(hit.value + 8);
                return physical && physical < blocks;
            }
            map = le64(hit.value);
        }
        return false;
    }

    bool open(uint64_t offset, uint64_t size, const uint8_t *uuid)
    {
        if (offset >= size)
            return false;
        base = offset;
        blocks = (size - offset) / blockBytes;
        auto data = tree[0].data;
        if (!block(0, data) || !checksum(data) || memcmp(data + 32, "NXSB", 4) ||
            le32(data + 36) != blockBytes || le64(data + 40) > blocks)
            return false;
        blocks = le64(data + 40);
        xid = le64(data + 16);
        uint64_t containerMap, volume = le64(data + 184);
        if (!mapRoot(le64(data + 160), containerMap) || !lookup(containerMap, volume, volumeBlock) ||
            !object(volumeBlock, data, 13) || le64(data + 8) != volume || le64(data + 16) != xid ||
            memcmp(data + 32, "APSB", 4) || memcmp(data + 240, uuid, 16))
            return false;
        root = le64(data + 136);
        fext = le64(data + 1032);
        auto integrity = le64(data + 1024);
        if (!root || !mapRoot(le64(data + 128), objectMap) || bool(integrity) != bool(fext))
            return false;
        if (integrity) {
            uint64_t p;
            if (!lookup(objectMap, integrity, p) || !object(p, data, 30) || le64(data + 8) != integrity ||
                le32(data + 36) || le32(data + 40) != 1 || le32(data + 44) > blockBytes - 32)
                return false;
            memcpy(rootDigest, data + le32(data + 44), 32);
        }
        return true;
    }

    // File-tree references are virtual. Sealed children are relative to the
    // root OID and carry a hash. The separate file-extent tree is physical.
    bool walk(Query &query, uint64_t id, unsigned depth, const uint8_t *expected)
    {
        if (depth >= maxDepth)
            return false;
        Node &node = tree[depth];
        bool physical = query.kind == SealedExtent;
        uint64_t p = id;
        if (!physical && !lookup(objectMap, id, p))
            return false;
        if (expected) {
            if (!block(p, node.data) || !matchesHash(node.data, expected))
                return false;
        } else if (!object(p, node.data, depth ? 3 : 2) || le64(node.data + 8) != id ||
                   le32(node.data + 28) != (physical ? 31u : 14u)) {
            return false;
        }
        if (!node.parse(physical) || bool(node.flags & 8) != bool(expected) ||
            (depth && node.level + 1 != tree[depth - 1].level))
            return false;
        for (unsigned i = 0; i < node.count; ++i) {
            Record entry;
            if (!node.record(i, entry))
                return false;
            int order = query.compare(entry);
            if (order > 0)
                break;
            if (!node.level) {
                if (order == 0 && !query.consume(entry, blocks))
                    return false;
                continue;
            }
            // Prefix queries can span multiple leaf nodes.
            if (i + 1 < node.count) {
                Record next;
                if (!node.record(i + 1, next))
                    return false;
                if (query.compare(next) < 0)
                    continue;
            }
            if (entry.valueSize != (expected ? 40u : 8u))
                return false;
            auto child = le64(entry.value);
            if (expected) {
                if (child > objectMask - root)
                    return false;
                child += root;
            }
            if (!walk(query, child, depth + 1, expected ? entry.value + 8 : nullptr))
                return false;
        }
        return true;
    }

    bool queryFile(File &file, Kind kind, uint64_t id)
    {
        Query q = {id, kind, &file, nullptr, 0, 0};
        if (kind == SealedExtent)
            return walk(q, fext, 0, nullptr);
        return walk(q, root, 0, fext ? rootDigest : nullptr);
    }

    bool inodeInfo(uint64_t id, InodeInfo &info)
    {
        info = {};
        Query q = {id, Inode, nullptr, nullptr, 0, 0, &info};
        return walk(q, root, 0, fext ? rootDigest : nullptr) && info.id == id;
    }

    bool findEntry(uint64_t parent, const char *name, unsigned length, uint64_t &id)
    {
        Query q = {parent, Directory, nullptr, name, length, 0};
        if (!length || !walk(q, root, 0, fext ? rootDigest : nullptr) || !q.found)
            return false;
        id = q.found;
        return true;
    }

    bool resolve(const char *path, File &file)
    {
        uint64_t id = 2;
        while (*path == '/') {
            auto name = ++path;
            while (*path && *path != '/')
                ++path;
            unsigned length = static_cast<unsigned>(path - name);
            if (!findEntry(id, name, length, id))
                return false;
        }
        return !*path && openFile(id, file);
    }

    bool openFile(uint64_t id, File &file)
    {
        file = {};
        file.inode = id;
        if (!queryFile(file, Inode, id) || !file.stream)
            return false;
        if (!file.storedSize && (!queryFile(file, Attribute, id) || !file.compression))
            return false;
        if (!file.logicalSize || !file.storedSize || file.logicalSize > (1u << 30) ||
            file.storedSize > (1u << 30) || !queryFile(file, fext ? SealedExtent : DataExtent, file.stream) ||
            !file.extentCount)
            return false;
        const auto &last = file.extents[file.extentCount - 1];
        return last.logical + last.length == ((file.storedSize + blockBytes - 1) & ~uint64_t(blockBytes - 1));
    }

    struct Cursor {
        unsigned extent;
        unsigned offset;
        unsigned available;
        uint64_t position;
    };

    // Consume the fork sequentially. A unit can cross both a transfer boundary
    // and a physical extent boundary. Never include allocation slack in a hash.
    bool copy(const File &file, Cursor &cursor, uint8_t *dest, unsigned bytes)
    {
        if (cursor.position > file.storedSize || bytes > file.storedSize - cursor.position)
            return false;
        while (bytes) {
            if (!cursor.available) {
                if (cursor.extent >= file.extentCount)
                    return false;
                const auto &extent = file.extents[cursor.extent];
                auto within = cursor.position - extent.logical;
                if (within >= extent.length)
                    return false;
                auto left = extent.length - within;
                unsigned count = left > unitBytes ? unitBytes : static_cast<unsigned>(left);
                if (!read(context, base + extent.block * blockBytes + within, buffer, count))
                    return false;
                if (left == count)
                    ++cursor.extent;
                cursor.available = count;
                cursor.offset = 0;
            }
            unsigned take = bytes < cursor.available ? bytes : cursor.available;
            memcpy(dest, buffer + cursor.offset, take);
            cursor.available -= take;
            cursor.offset += take;
            cursor.position += take;
            dest += take;
            bytes -= take;
        }
        return true;
    }

    bool prepare(const File &file, Cursor &cursor)
    {
        cursor = {};
        unsigned units = static_cast<unsigned>((file.logicalSize + unitBytes - 1) / unitBytes);
        if (file.compression == 4) {
            unsigned length = 264 + 8 * units;
            if (length > sizeof(table) || !copy(file, cursor, table, length) ||
                __builtin_bswap32(le32(table)) != 256 || le32(table + 260) != units ||
                __builtin_bswap32(le32(table + 4)) + uint64_t(50) != file.storedSize)
                return false;
        } else if (file.compression == 14) {
            unsigned length = 4 * (units + 1);
            if (length > sizeof(table) || !copy(file, cursor, table, length) ||
                le32(table) != length || le32(table + 4 * units) != file.storedSize)
                return false;
        }

        if (file.compression == 4) {
            uint64_t next = cursor.position;
            for (unsigned i = 0; i < units; ++i) {
                auto entry = table + 264 + 8 * i;
                if (uint64_t(260) + le32(entry) != next)
                    return false;
                next += le32(entry + 4);
            }
            return next + 50 == file.storedSize;
        }
        return true;
    }

    // Reposition on a block boundary for pread. Sequential reads retain the
    // unread part of the transfer, including across compressed unit boundaries.
    bool seek(const File &file, Cursor &cursor, uint64_t position)
    {
        if (position == cursor.position)
            return true;
        if (position >= file.storedSize)
            return false;
        cursor = {};
        cursor.position = position & ~uint64_t(blockBytes - 1);
        while (cursor.extent + 1 < file.extentCount && file.extents[cursor.extent + 1].logical <= cursor.position)
            ++cursor.extent;
        return copy(file, cursor, packed, static_cast<unsigned>(position - cursor.position));
    }

    bool readUnit(File &file, Cursor &cursor, unsigned index, unsigned count)
    {
        uint64_t position = uint64_t(index) * unitBytes;
        if (!count || count > unitBytes || position + count > file.logicalSize)
            return false;
        if (!file.compression)
            return seek(file, cursor, position) && copy(file, cursor, plain, count);
        unsigned length;
        if (file.compression == 4) {
            auto entry = table + 264 + 8 * index;
            position = uint64_t(260) + le32(entry);
            length = le32(entry + 4);
        } else {
            auto entry = table + 4 * index;
            position = le32(entry);
            if (le32(entry + 4) <= position)
                return false;
            length = le32(entry + 4) - le32(entry);
        }
        if (!length || length > sizeof(packed) || !seek(file, cursor, position) ||
            !copy(file, cursor, packed, length))
            return false;
        if (packed[0] == 0xff) {
            if (length != count + 1)
                return false;
            memcpy(plain, packed + 1, count);
            ++file.rawUnits;
            return true;
        }
        if (file.compression == 4)
            return arena.decode(packed, length, plain, count);
        return zbitmap::decode(packed, length, plain, count);
    }

    bool hash(File &file)
    {
        Cursor cursor;
        if (!prepare(file, cursor))
            return false;
        SHA256_CTX ctx;
        SHA256_Init(&ctx);
        for (unsigned i = 0; file.bytesHashed < file.logicalSize; ++i) {
            uint64_t left = file.logicalSize - file.bytesHashed;
            unsigned count = left < unitBytes ? static_cast<unsigned>(left) : unitBytes;
            if (!readUnit(file, cursor, i, count))
                return false;
            SHA256_Update(&ctx, plain, count);
            file.bytesHashed += count;
        }
        SHA256_Final(file.digest, &ctx);
        return file.bytesHashed == file.logicalSize &&
               cursor.position + (file.compression == 4 ? 50 : 0) == file.storedSize;
    }
};

} // namespace apfs
