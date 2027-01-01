#include <AdrenoFirmware.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <vector>

namespace {
using Adreno::MDTImage;
using Adreno::ZapArchive;
using Bytes = std::vector<uint8_t>;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            std::exit(1);                                                       \
        }                                                                       \
    } while (false)

constexpr uint32_t MDT = UINT32_MAX;
constexpr size_t ArchiveHeader = 32, EntryBytes = 16;
constexpr size_t ElfHeader = 52, ProgramHeader = 32;
constexpr uint32_t LinkedOffset = 0x5000, FixedBase = 0x8a005000;
constexpr uint32_t RelocatedBase = 0x90000000, Megabyte = 0x100000;
constexpr uint32_t FixedFileOffset = 0x1000, LoadMemory = 0x1010, ImageBytes = 0x2000;
const Bytes Segment{0x3c, 0x72, 0x00, 0xf1, 0x88};
const Bytes Hash{0xe5, 0x19, 0x61, 0x23, 0x73, 0xa4, 0x82, 0x2d};

void pass(const char *name) {
    std::printf("PASS %s\n", name);
}

void put(Bytes &bytes, size_t offset, uint32_t value, unsigned width = 4) {
    for (unsigned i = 0; i < width; ++i)
        bytes.at(offset + i) = uint8_t(value >> (8 * i));
}

struct Entry {
    uint32_t id;
    const Bytes &data;
};

Bytes archiveBytes(std::initializer_list<Entry> entries) {
    Bytes archive(ArchiveHeader + EntryBytes * entries.size());
    put(archive, 0, 0x50415a51);  // QZAP
    put(archive, 4, 1);
    put(archive, 8, entries.size());
    put(archive, 16, EntryBytes);
    size_t entryOffset = ArchiveHeader;
    for (const auto &entry : entries) {
        archive.resize((archive.size() + 15) & ~size_t{15});
        put(archive, entryOffset, entry.id);
        put(archive, entryOffset + 4, archive.size());
        put(archive, entryOffset + 8, entry.data.size());
        archive.insert(archive.end(), entry.data.begin(), entry.data.end());
        entryOffset += EntryBytes;
    }
    put(archive, 12, archive.size());
    return archive;
}

void programHeader(Bytes &mdt, unsigned index, uint32_t type, uint32_t offset, uint32_t physical,
                   uint32_t fileSize, uint32_t memorySize, uint32_t flags, uint32_t alignment) {
    const size_t start = ElfHeader + index * ProgramHeader;
    put(mdt, start, type);
    put(mdt, start + 4, offset);
    put(mdt, start + 8, physical);
    put(mdt, start + 12, physical);
    put(mdt, start + 16, fileSize);
    put(mdt, start + 20, memorySize);
    put(mdt, start + 24, flags);
    put(mdt, start + 28, alignment);
}

Bytes elf32(bool relocatable, bool secondLoad = false) {
    const unsigned count = secondLoad ? 4 : 3;
    const size_t headerSize = ElfHeader + count * ProgramHeader;
    const uint32_t physical = relocatable ? LinkedOffset : FixedBase;
    Bytes mdt(headerSize);
    put(mdt, 0, 0x464c457f);  // ELF, 32-bit, little-endian, version 1.
    mdt[4] = mdt[5] = mdt[6] = 1;
    put(mdt, 16, 2, 2);   // ET_EXEC
    put(mdt, 18, 40, 2);  // EM_ARM
    put(mdt, 20, 1);
    put(mdt, 24, physical);
    put(mdt, 28, ElfHeader);
    put(mdt, 40, ElfHeader, 2);
    put(mdt, 42, ProgramHeader, 2);
    put(mdt, 44, count, 2);

    // Keep p_offset and p_vaddr congruent modulo p_align for each ELF.
    const uint32_t offset = relocatable ? LinkedOffset : FixedFileOffset;
    programHeader(mdt, 0, 0, 0, 0, headerSize, headerSize, 0, 0);
    programHeader(mdt, 1, 1, offset, physical, Segment.size(), LoadMemory,
                  relocatable ? (1u << 27) | 5u : 5u, relocatable ? Megabyte : 0x1000);
    programHeader(mdt, 2, 0, headerSize, 0, Hash.size(), Hash.size(), 2u << 24, 0);
    if (secondLoad)
        programHeader(mdt, 3, 1, 0, physical + ImageBytes, 0, 0x100, 6, 0x1000);
    mdt.insert(mdt.end(), Hash.begin(), Hash.end());
    if (!relocatable) {
        mdt.resize(offset);
        mdt.insert(mdt.end(), Segment.begin(), Segment.end());
    }
    return mdt;
}

void rejectArchive(const char *name, const Bytes &good, const Bytes &bad) {
    ZapArchive archive;
    CHECK(archive.open(good.data(), good.size()));
    CHECK(!archive.open(bad.data(), bad.size()));
    CHECK(archive.file(MDT).data == nullptr && archive.file(1).bytes == 0);
    pass(name);
}

void testArchive() {
    const auto mdt = elf32(true);
    const auto good = archiveBytes({{MDT, mdt}, {1, Segment}});
    ZapArchive archive;
    CHECK(archive.open(good.data(), good.size()));
    const auto header = archive.file(MDT);
    const auto segment = archive.file(1);
    CHECK(header.data == good.data() + 64 && header.bytes == mdt.size());
    CHECK(segment.data == good.data() + good.size() - Segment.size());
    CHECK(segment.bytes == Segment.size());
    CHECK(std::equal(mdt.begin(), mdt.end(), header.data));
    CHECK(std::equal(Segment.begin(), Segment.end(), segment.data));
    CHECK(archive.file(2).data == nullptr && archive.file(2).bytes == 0);
    pass("qzap_accepts_mdt_and_seg1");

    auto bad = good;
    bad[0] ^= 1;
    rejectArchive("qzap_rejects_bad_magic", good, bad);
    bad = good;
    put(bad, 4, 2);
    rejectArchive("qzap_rejects_bad_version", good, bad);
    bad = good;
    bad.push_back(0);
    put(bad, 12, bad.size());
    rejectArchive("qzap_rejects_trailing_byte", good, bad);
    bad = good;
    constexpr size_t segmentEntry = ArchiveHeader + EntryBytes;
    put(bad, segmentEntry + 4, good.size() - Segment.size() + 1);
    put(bad, segmentEntry + 8, Segment.size() - 1);
    rejectArchive("qzap_rejects_unaligned_offset", good, bad);
    const auto ordered = archiveBytes({{MDT, mdt}, {1, Segment}, {2, Hash}});
    bad = ordered;
    put(bad, ArchiveHeader + 2 * EntryBytes, 0);
    rejectArchive("qzap_rejects_non_monotonic_ids", ordered, bad);
    bad = good;
    bad.pop_back();
    rejectArchive("qzap_rejects_truncated_archive", good, bad);
    put(bad, 12, bad.size());
    rejectArchive("qzap_rejects_truncated_segment", good, bad);
    bad = good;
    put(bad, ArchiveHeader, 0);
    rejectArchive("qzap_rejects_missing_mdt", good, bad);
}

void testImage(bool relocatable) {
    const auto mdt = elf32(relocatable);
    const auto blob = relocatable ? archiveBytes({{MDT, mdt}, {1, Segment}})
                                  : archiveBytes({{MDT, mdt}});
    ZapArchive archive;
    CHECK(archive.open(blob.data(), blob.size()));
    MDTImage image;
    CHECK(image.parse(archive));
    CHECK(image.relocatable() == relocatable);
    CHECK(image.physicalBase() == (relocatable ? LinkedOffset : FixedBase));
    CHECK(image.imageAlignment() == (relocatable ? Megabyte : 0x1000));
    CHECK(image.imageBytes() == ImageBytes);
    const size_t metadataSize = ElfHeader + 3 * ProgramHeader + Hash.size();
    CHECK(image.metadataBytes() == metadataSize);

    constexpr uint8_t sentinel = 0xa5;
    Bytes metadata(metadataSize + 1, sentinel);
    CHECK(image.metadataInto(metadata.data(), metadata.size()));
    CHECK(std::equal(metadata.begin(), metadata.end() - 1, mdt.begin()));
    CHECK(metadata.back() == sentinel);

    const uint32_t destination = relocatable ? RelocatedBase : FixedBase;
    Bytes output(ImageBytes + 1, sentinel);
    Bytes expected(ImageBytes + 1, 0);
    std::copy(Segment.begin(), Segment.end(), expected.begin());
    expected.back() = sentinel;
    CHECK(image.imageInto(output.data(), output.size(), destination));
    CHECK(output == expected);  // Exact payload, zeroed BSS and tail padding.
    pass(relocatable ? "mdt_loads_a540_style_relocatable_image" : "mdt_loads_fixed_address_image");

    output.assign(output.size(), sentinel);
    const Bytes untouched = output;
    // The relocatable destination is page-aligned but fails the 1 MiB alignment.
    CHECK(!image.imageInto(output.data(), output.size(), destination + 0x1000));
    CHECK(output == untouched);
    pass(relocatable ? "mdt_rejects_misaligned_relocation" : "mdt_rejects_wrong_fixed_base");
    if (relocatable) {
        CHECK(!image.imageInto(output.data(), output.size(), destination + 1));
        CHECK(output == untouched);
        pass("mdt_rejects_unaligned_physical_address");
        CHECK(!image.imageInto(output.data(), ImageBytes - 1, destination));
        CHECK(output == untouched);
        pass("mdt_rejects_insufficient_image_capacity");
        metadata.assign(metadata.size(), sentinel);
        const Bytes untouchedMetadata = metadata;
        CHECK(!image.metadataInto(metadata.data(), metadataSize - 1));
        CHECK(metadata == untouchedMetadata);
        pass("mdt_rejects_insufficient_metadata_capacity");
    }
}

void rejectMDT(const char *name, const Bytes &good, const Bytes &bad) {
    const auto goodBlob = archiveBytes({{MDT, good}, {1, Segment}});
    const auto badBlob = archiveBytes({{MDT, bad}, {1, Segment}});
    ZapArchive archive;
    MDTImage image;
    CHECK(archive.open(goodBlob.data(), goodBlob.size()));
    CHECK(image.parse(archive));
    CHECK(archive.open(badBlob.data(), badBlob.size()));
    CHECK(!image.parse(archive));
    CHECK(image.imageBytes() == 0 && image.metadataBytes() == 0);
    pass(name);
}

void testInvalidImages() {
    const auto good = elf32(true);
    auto bad = good;
    bad[0] = 0;
    rejectMDT("mdt_rejects_bad_elf_magic", good, bad);
    bad = good;
    put(bad, ElfHeader + 2 * ProgramHeader + 24, 0);
    rejectMDT("mdt_rejects_missing_hash", good, bad);
    const auto nonOverlapping = elf32(true, true);
    bad = nonOverlapping;
    put(bad, ElfHeader + 3 * ProgramHeader + 8, LinkedOffset + 0x1000);
    put(bad, ElfHeader + 3 * ProgramHeader + 12, LinkedOffset + 0x1000);
    rejectMDT("mdt_rejects_overlapping_load_segments", nonOverlapping, bad);
}
}  // namespace

int main() {
    testArchive();
    testImage(true);
    testImage(false);
    testInvalidImages();
    return 0;
}
