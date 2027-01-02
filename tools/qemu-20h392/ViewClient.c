// Freestanding ARM64 test client for the QEMU RAM root. The guest knows
// names and UUIDs only. The host compares each completed read with the IPSW.
#include "FileDigest.h"
#include "FileTargets.hpp"

enum {
    SysExit = 1, SysRead = 3, SysWrite = 4, SysOpen = 5, SysClose = 6, SysGetpid = 20,
    SysSetuid = 23, SysGetuid = 24, SysGeteuid = 25, SysMunmap = 73, SysPread = 153,
    SysMount = 167, SysMmap = 197
};

enum {
    Mount = 1, Access = 2, File = 3, Complete = 4, Progress = 5, Failure = 6, Drop = 7,
    Mapped = 8, MapProgress = 9, Directory = 10, CacheLayout = 11,
    RootGraph = 12, WeakNames = 13, UnionGraph = 14, BeginClosure = 15
};

static long call(long number, long a, long b, long c, long d)
{
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x16 __asm__("x16") = number;
    __asm__ volatile("svc #0x80\n b.cc 1f\n neg x0, x0\n1:"
                     : "+r"(x0), "+r"(x1) : "r"(x2), "r"(x3), "r"(x16) : "cc", "memory");
    return x0;
}

static long console;
static unsigned char buffer[65536] __attribute__((aligned(16)));
static unsigned char previous[16];
static long pid;

static void send(unsigned kind, unsigned volume, unsigned index, long result, const unsigned char *digest)
{
    // Text also survives a normal tty. A fixed length lets the observer look
    // only at this process's diagnostic writes, never at user address space.
    static const char hex[] = "0123456789abcdef";
    char line[117];
    line[0] = 'S';
    line[1] = 'V';
    line[2] = 'F';
    line[3] = '1';
    unsigned fields[] = {kind, volume, index, (unsigned)pid};
    unsigned position = 4;
    for (unsigned i = 0; i < 4; ++i) {
        for (int bit = 28; bit >= 0; bit -= 4)
            line[position++] = hex[(fields[i] >> bit) & 15];
    }
    for (int bit = 60; bit >= 0; bit -= 4)
        line[position++] = hex[((uint64_t)result >> bit) & 15];
    for (unsigned i = 0; i < 32; ++i) {
        unsigned char value = digest ? digest[i] : 0;
        line[position++] = hex[value >> 4];
        line[position++] = hex[value & 15];
    }
    line[position++] = '\n';
    if (call(SysWrite, console, (long)line, position, 0) != position)
        call(SysExit, 4, 0, 0, 0);
}

static void fail(unsigned volume, unsigned index, long error)
{
    send(Failure, volume, index, error, 0);
    call(SysExit, 1, 0, 0, 0);
    __builtin_unreachable();
}

static void mountView(unsigned volume, const char *path, const uint8_t *uuid)
{
    struct {
        const char *device;
        uint8_t uuid[16];
    } options;
    for (unsigned i = 0; i < 16; ++i)
        options.uuid[i] = uuid[i];
    long result = -1;
    for (unsigned disk = 0; disk < 2; ++disk) {
        options.device = disk ? "/dev/disk1" : "/dev/disk0";
        // MNT_RDONLY | MNT_NOEXEC | MNT_NOSUID | MNT_NODEV
        result = call(SysMount, (long)"sagitapfs", (long)path, 0x1d, (long)&options);
        send(Mount, volume, disk, result, 0);
        if (!result)
            return;
    }
    fail(volume, 0, result);
}

#ifdef SAGIT_CODE_PAGES
#include "CodePages.h"
#endif
#ifdef SAGIT_DYLD_CLOSURE
#include "DyldClosure.h"
#endif

#ifdef SAGIT_MAPPED_FILES
static long mapReadOnly(long fd, long length, long offset)
{
    register long x0 __asm__("x0") = 0;
    register long x1 __asm__("x1") = length;
    register long x2 __asm__("x2") = 1; // PROT_READ
    register long x3 __asm__("x3") = 2; // MAP_PRIVATE
    register long x4 __asm__("x4") = fd;
    register long x5 __asm__("x5") = offset;
    register long x16 __asm__("x16") = SysMmap;
    __asm__ volatile("svc #0x80\n b.cc 1f\n neg x0, x0\n1:"
                     : "+r"(x0), "+r"(x1)
                     : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16) : "cc", "memory");
    return x0;
}

static void mapFile(unsigned volume, unsigned index, long fd, long size)
{
#ifdef SAGIT_CODE_PAGES
    struct CodePages pages;
    if (!preparePages(&pages, volume, fd, size))
        fail(volume, index, -1009);
#endif
    FileDigest digest;
    unsigned char output[32];
    const long window = 16 * 1024 * 1024;
    file_digest_init(&digest);
    for (long offset = 0; offset < size; offset += window) {
        long count = size - offset < window ? size - offset : window;
        long length = (count + 4095) & ~4095L;
        long address = mapReadOnly(fd, length, offset);
        if (address < 0)
            fail(volume, index, address);
        const unsigned char *bytes = (const unsigned char *)address;
        file_digest_update(&digest, bytes, (size_t)count);
#ifdef SAGIT_CODE_PAGES
        if (!verifyPages(&pages, bytes, offset, count))
            fail(volume, index, -1010);
#endif
        for (long i = count; i < length; ++i) {
            if (bytes[i])
                fail(volume, index, -1006);
        }
        if (call(SysMunmap, address, length, 0, 0))
            fail(volume, index, -1007);
        if (offset + count < size)
            send(MapProgress, volume, index, offset + count, 0);
    }
    file_digest_final(&digest, output);
#ifdef SAGIT_CODE_PAGES
    reportPages(&pages, volume, index);
#endif
    send(Mapped, volume, index, size, output);
}
#endif

static void readFile(unsigned volume, unsigned index, const char *path)
{
    long fd = call(SysOpen, (long)path, 0, 0, 0);
    if (fd < 0)
        fail(volume, index, fd);
    FileDigest digest;
    unsigned char output[32];
    file_digest_init(&digest);
    long total = 0;
    long progress = 16 * 1024 * 1024;
    for (;;) {
        long n = call(SysRead, fd, (long)buffer, sizeof(buffer), 0);
        if (n < 0 || n > (long)sizeof(buffer))
            fail(volume, index, n);
        if (!n)
            break;
        file_digest_update(&digest, buffer, (size_t)n);
        // Save bytes spanning a unit boundary for a backwards pread after EOF.
        for (long p = 65528; p < 65544 && p < total + n; ++p) {
            if (p >= total)
                previous[p - 65528] = buffer[p - total];
        }
        total += n;
        if (total >= progress) {
            send(Progress, volume, index, total, 0);
            progress += 16 * 1024 * 1024;
        }
    }
    if (total >= 65544) {
        if (call(SysPread, fd, (long)buffer, 16, 65528) != 16)
            fail(volume, index, -1001);
        for (unsigned i = 0; i < 16; ++i) {
            if (buffer[i] != previous[i])
                fail(volume, index, -1002);
        }
    }
#ifdef SAGIT_MAPPED_FILES
    mapFile(volume, index, fd, total);
#endif
    if (call(SysPread, fd, (long)buffer, 1, total) != 0 || call(SysClose, fd, 0, 0, 0))
        fail(volume, index, -1003);
#ifdef SAGIT_DYLD_CLOSURE
    if (volume)
        cacheLength[index] = total;
    else
        osLength[index] = total;
#endif
    file_digest_final(&digest, output);
    send(File, volume, index, total, output);
}

static void scan(unsigned volume, const char *root, const char paths[][112], unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        char path[128];
        unsigned pos = 0;
        for (unsigned j = 0; root[j]; ++j)
            path[pos++] = root[j];
        for (unsigned j = 0; paths[i][j]; ++j)
            path[pos++] = paths[i][j];
        path[pos] = 0;
        if (!i) {
            long result = call(SysOpen, (long)path, 1, 0, 0);
            send(Access, volume, i, result, 0);
            if (result >= 0) {
                call(SysClose, result, 0, 0, 0);
                fail(volume, i, -1004);
            }
        }
        readFile(volume, i, path);
    }
}

void main_user(void)
{
    pid = call(SysGetpid, 0, 0, 0, 0);
    console = call(SysOpen, (long)"/dev/console", 6, 0, 0);
    if (console < 0)
        call(SysExit, 2, 0, 0, 0);
    mountView(0, "/OS", uuidOS);
    mountView(1, "/SystemOS", uuidSystemOS);
    long rc = call(SysSetuid, 501, 0, 0, 0);
    if (rc || call(SysGetuid, 0, 0, 0, 0) != 501 || call(SysGeteuid, 0, 0, 0, 0) != 501)
        fail(2, 0, rc ? rc : -1005);
    send(Drop, 2, 0, 501, 0);
    scan(0, "/OS", pathsOS, sizeof(pathsOS) / sizeof(pathsOS[0]));
    scan(1, "/SystemOS", pathsSystemOS, sizeof(pathsSystemOS) / sizeof(pathsSystemOS[0]));
#ifdef SAGIT_DYLD_CLOSURE
    verifyClosure();
#endif
    send(Complete, 2, 0, 0, 0);
    call(SysClose, console, 0, 0, 0);
    call(SysExit, 0, 0, 0, 0);
    __builtin_unreachable();
}
