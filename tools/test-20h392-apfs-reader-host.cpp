#include <CommonCrypto/CommonDigest.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

using SHA256_CTX = CC_SHA256_CTX;
#define SHA256_Init CC_SHA256_Init
#define SHA256_Update CC_SHA256_Update
#define SHA256_Final CC_SHA256_Final
#include "qemu-20h392/ApfsReader.hpp"
#undef SHA256_Init
#undef SHA256_Update
#undef SHA256_Final

namespace {

constexpr unsigned block = apfs::blockBytes;

struct Volume {
    const char *name;
    uint64_t offset, length, nxsb;
    const char *uuidText;
    uint8_t uuid[16];
};

// verify-storage.py gets the window offsets and lengths from the offline
// closure report. Its NXSB offsets agree with SagitApfsView.cpp.
constexpr Volume os{
    "OS", 1048576, 5488281088, 17408, "CA538815-24C1-4EB7-9295-4D7B0F5BB9EE",
    {0xca, 0x53, 0x88, 0x15, 0x24, 0xc1, 0x4e, 0xb7, 0x92, 0x95, 0x4d, 0x7b, 0x0f, 0x5b, 0xb9, 0xee}};
constexpr Volume systemOS{
    "SystemOS", 5490343936, 2743074816, 0, "50A2C063-4499-4960-A8ED-EEB276A2B550",
    {0x50, 0xa2, 0xc0, 0x63, 0x44, 0x99, 0x49, 0x60, 0xa8, 0xed, 0xee, 0xb2, 0x76, 0xa2, 0xb5, 0x50}};

constexpr char launchd[] = "/sbin/launchd";
constexpr char springBoard[] = "/System/Library/CoreServices/SpringBoard.app/SpringBoard";
constexpr char dyldCache[] = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64";
constexpr char zbitmapFile[] =
    "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.28.dyldlinkedit";
constexpr char missingPath[] = "/nonexistent/mi6-m7b-probe";

struct Window {
    int fd;
    uint64_t offset, length;
    uint64_t bytesRead = 0;
    unsigned calls = 0, faultHits = 0, ioErrors = 0;
    bool failFirstRead = false;
    uint64_t flipAt = UINT64_MAX;

    static bool read(void *context, uint64_t relative, uint8_t *out, unsigned size)
    {
        auto &window = *static_cast<Window *>(context);
        ++window.calls;
        if (window.failFirstRead && window.calls == 1) {
            ++window.faultHits;
            return false;
        }
        if (!size || size > apfs::unitBytes || (relative | size) % 512 ||
            relative > window.length || size > window.length - relative) {
            ++window.ioErrors;
            return false;
        }
        unsigned done = 0;
        while (done < size) {
            auto count = pread(window.fd, out + done, size - done, window.offset + relative + done);
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0) {
                ++window.ioErrors;
                return false;
            }
            done += static_cast<unsigned>(count);
            window.bytesRead += static_cast<unsigned>(count);
        }
        if (window.flipAt >= relative && window.flipAt - relative < size) {
            out[window.flipAt - relative] ^= 1;
            ++window.faultHits;
        }
        return true;
    }
};

struct Test {
    const char *id;
    const Volume &volume;
    Window window;
    std::unique_ptr<apfs::Reader> reader = std::make_unique<apfs::Reader>();
    std::ostringstream fields;

    Test(const char *id, int fd, const Volume &volume, uint64_t length)
        : id(id), volume(volume), window{fd, volume.offset, length}
    {
        reader->context = &window;
        reader->read = Window::read;
        fields << std::boolalpha;
    }

    template<typename Value>
    void field(const char *name, Value value)
    {
        fields << ",\"" << name << "\":" << value;
    }

    bool open(const Volume &identity)
    {
        const bool opened = reader->open(volume.nxsb, window.length, identity.uuid);
        field("requested_uuid", std::quoted(identity.uuidText));
        field("open_returned", opened);
        return opened;
    }

    bool finish(bool passed) const
    {
        passed = passed && window.ioErrors == 0;
        std::cout << std::boolalpha
                  << "{\"id\":" << std::quoted(id) << ",\"volume\":" << std::quoted(volume.name)
                  << ",\"passed\":" << passed << ",\"window_offset\":" << volume.offset
                  << ",\"window_length\":" << window.length
                  << ",\"primary_nxsb_image_offset\":" << volume.offset + volume.nxsb
                  << ",\"read_calls\":" << window.calls << ",\"bytes_read\":" << window.bytesRead
                  << ",\"fault_hits\":" << window.faultHits << ",\"unexpected_io_errors\":" << window.ioErrors
                  << fields.str() << "}\n";
        return passed;
    }
};

bool lookupFile(Test &test, bool opened, const char *path, uint64_t expectedSize, apfs::File &file)
{
    const bool found = opened && test.reader->resolve(path, file);
    test.field("path", std::quoted(path));
    test.field("lookup_returned", found);
    test.field("expected_logical_bytes", expectedSize);
    test.field("logical_bytes", file.logicalSize);
    return found && file.logicalSize == expectedSize;
}

bool rootAndFiles(int fd, const Volume &volume)
{
    const bool isOS = &volume == &os;
    Test test(isOS ? "os_open_root_and_files" : "systemos_open_root_and_file", fd, volume, volume.length);
    const bool opened = test.open(volume);
    apfs::InodeInfo root{};
    const bool rootFound = opened && test.reader->inodeInfo(2, root);
    test.field("root_inode_found", rootFound);
    test.field("root_mode", root.mode);
    test.field("apfs_container_bytes", test.reader->blocks * block);
    apfs::File file{};
    const bool filePassed = isOS ? lookupFile(test, opened, launchd, 541600, file)
                                 : lookupFile(test, opened, dyldCache, 393216, file);
    bool springPassed = true;
    if (isOS) {
        apfs::File spring{};
        const bool springFound = opened && test.reader->resolve(springBoard, spring);
        springPassed = springFound && spring.logicalSize == 112960;
        test.field("springboard_path", std::quoted(springBoard));
        test.field("springboard_lookup_returned", springFound);
        test.field("springboard_expected_logical_bytes", 112960);
        test.field("springboard_logical_bytes", spring.logicalSize);
    }
    return test.finish(rootFound && S_ISDIR(root.mode) && filePassed && springPassed);
}

bool cryptex(int fd)
{
    Test test("os_cryptex_entry", fd, os, os.length);
    const bool opened = test.open(os);
    uint64_t system = 0, cryptexes = 0, entry = 0;
    const bool hasSystem = opened && test.reader->findEntry(2, "System", 6, system);
    const bool hasCryptexes = hasSystem && test.reader->findEntry(system, "Cryptexes", 8, cryptexes);
    const bool found = hasCryptexes && test.reader->findEntry(cryptexes, "OS", 2, entry);
    apfs::InodeInfo info{};
    const bool hasInode = found && test.reader->inodeInfo(entry, info);
    test.field("path", std::quoted("/System/Cryptexes/OS"));
    test.field("cryptexes_entry_found", hasCryptexes);
    test.field("lookup_returned", found);
    test.field("inode_info_returned", hasInode);
    if (hasInode)
        test.field("inode_mode", info.mode);
    else
        test.field("inode_mode", "null");
    const char *outcome = "lookup_failed";
    if (opened && hasSystem && !found)
        outcome = "entry_absent";
    if (hasInode && S_ISLNK(info.mode))
        outcome = "symlink";
    if (hasInode && S_ISDIR(info.mode))
        outcome = "directory";
    test.field("outcome", std::quoted(outcome));
    return test.finish(hasSystem && (!found || (hasInode && (S_ISLNK(info.mode) || S_ISDIR(info.mode)))));
}

bool hashFile(int fd, const Volume &volume, const char *id, const char *path, uint64_t size,
              const char *expectedHash, unsigned compression)
{
    Test test(id, fd, volume, volume.length);
    apfs::File file{};
    const bool opened = test.open(volume);
    const bool found = lookupFile(test, opened, path, size, file);
    const bool hashed = found && test.reader->hash(file);
    std::ostringstream digest;
    if (hashed) {
        digest << std::hex << std::setfill('0');
        for (uint8_t byte : file.digest)
            digest << std::setw(2) << unsigned(byte);
    }
    test.field("hash_returned", hashed);
    test.field("bytes_hashed", file.bytesHashed);
    test.field("compression_type", file.compression);
    test.field("raw_units", file.rawUnits);
    test.field("expected_sha256", std::quoted(expectedHash));
    test.field("sha256", std::quoted(digest.str()));
    const auto units = (size + apfs::unitBytes - 1) / apfs::unitBytes;
    return test.finish(hashed && file.bytesHashed == size && digest.str() == expectedHash &&
                       file.compression == compression && file.rawUnits < units);
}

bool rejectOpen(int fd, const char *id, const Volume &volume, const Volume &identity, uint64_t length,
                uint64_t flipAt = UINT64_MAX, bool failFirstRead = false)
{
    Test test(id, fd, volume, length);
    test.window.flipAt = flipAt;
    test.window.failFirstRead = failFirstRead;
    if (flipAt != UINT64_MAX)
        test.field("flipped_image_byte_offset", volume.offset + flipAt);
    if (failFirstRead)
        test.field("injected_read_failure_at_call", 1);
    const bool opened = test.open(identity);
    test.field("expected_open_returned", false);
    const unsigned expectedHits = (flipAt != UINT64_MAX || failFirstRead) ? 1 : 0;
    return test.finish(!opened && test.window.faultHits == expectedHits);
}

bool missing(int fd, const char *id, const Volume &volume)
{
    Test test(id, fd, volume, volume.length);
    apfs::File file{};
    const bool opened = test.open(volume);
    const bool found = opened && test.reader->resolve(missingPath, file);
    test.field("path", std::quoted(missingPath));
    test.field("lookup_returned", found);
    return test.finish(opened && !found);
}

bool rejectCorruptMetadata(int fd)
{
    Test test("systemos_corrupt_lookup_metadata", fd, systemOS, systemOS.length);
    auto &reader = *test.reader;
    uint64_t physical = 0;
    uint8_t original[block];
    const bool opened = test.open(systemOS);
    const bool cleanRootVerified = opened && reader.fext && reader.lookup(reader.objectMap, reader.root, physical) &&
                                   reader.block(physical, original) && apfs::matchesHash(original, reader.rootDigest);
    test.field("clean_file_tree_root_sha256_verified", cleanRootVerified);
    test.field("metadata_block", physical);
    if (cleanRootVerified) {
        test.window.flipAt = systemOS.nxsb + physical * block + block - 1;
        test.field("flipped_image_byte_offset", systemOS.offset + test.window.flipAt);
    }
    apfs::File file{};
    const bool found = cleanRootVerified && reader.resolve(dyldCache, file);
    test.field("path", std::quoted(dyldCache));
    test.field("lookup_returned", found);
    return test.finish(cleanRootVerified && physical != 0 && test.window.faultHits == 1 && !found);
}

} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    const int fd = std::stoi(argv[1]);
    const int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDONLY) {
        std::cerr << "Expected an inherited O_RDONLY image descriptor\n";
        return 2;
    }
    std::cout << "{\"disk_image_opened_rdonly\":true}\n";

    // Each expression runs even if an earlier test fails.
    bool passed = rootAndFiles(fd, os);
    passed &= rootAndFiles(fd, systemOS);
    passed &= cryptex(fd);
    passed &= hashFile(fd, os, "os_launchd_full_hash", launchd, 541600,
                       "12370e5ee35bf28ae479b6c4b4455f4f4693ab803e37c5eb3032537c18cac61c", 4);
    passed &= hashFile(fd, systemOS, "systemos_zbitmap_full_hash", zbitmapFile, 19906560,
                       "138224533df04a03d40e32fdb2de054451a0cb1c00a357f0383a27149a01a557", 14);
    passed &= rejectOpen(fd, "os_wrong_uuid", os, systemOS, os.length);
    passed &= rejectOpen(fd, "systemos_wrong_uuid", systemOS, os, systemOS.length);
    passed &= rejectOpen(fd, "os_corrupt_primary_nxsb", os, os, os.length, os.nxsb + 8);
    passed &= rejectOpen(fd, "systemos_corrupt_primary_nxsb", systemOS, systemOS,
                         systemOS.length, systemOS.nxsb + 8);
    passed &= rejectOpen(fd, "os_window_minus_4096", os, os, os.length - block);
    passed &= rejectOpen(fd, "systemos_window_minus_4096", systemOS, systemOS, systemOS.length - block);
    // The OS NXSB declares 1,339,904 blocks. This cuts the container itself.
    passed &= rejectOpen(fd, "os_apfs_container_minus_4096", os, os, os.nxsb + 1339903ULL * block);
    passed &= rejectOpen(fd, "os_zero_length", os, os, 0);
    passed &= rejectOpen(fd, "systemos_zero_length", systemOS, systemOS, 0);
    passed &= rejectOpen(fd, "os_first_read_io_error", os, os, os.length, UINT64_MAX, true);
    passed &= missing(fd, "os_missing_path", os);
    passed &= missing(fd, "systemos_missing_path", systemOS);
    passed &= rejectCorruptMetadata(fd);
    return passed ? 0 : 1;
}
