// SPDX-License-Identifier: BSD-2-Clause
#include <AdrenoMMU.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <map>
#include <utility>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace Adreno;

constexpr uint64_t Page = 4096;
constexpr uint64_t Root = 0x1000;
constexpr uint64_t First = 0x1000000;
constexpr uint64_t Span = 0x800000;
constexpr uint64_t Data = 0x40000000;
constexpr uint64_t AddressMask = 0x0000fffffffff000ULL;
constexpr uint64_t RWLeaf = 3 | (1ULL << 6) | (2ULL << 8) | (1ULL << 10) |
                            (1ULL << 11) | (3ULL << 53);
constexpr uint64_t ROLeaf = RWLeaf | (1ULL << 7);

SMMUContract contract() {
    return {1, SMMUContract::Required, 0, 7, 32, 32, 2, 0,
            (7ULL << 48) | Root, First, First + Span, {{0, 17}, {127, 32767}}};
}

struct TableIO {
    using Entries = std::array<uint64_t, 512>;
    std::map<uint64_t, Entries> pages{{Root, {}}};
    std::vector<std::pair<uint64_t, bool>> releases;
    std::vector<uint64_t> publications;
    uint64_t next = 0x10000;
    unsigned borrows = 0, allocations = 0, barriers = 0, syncs = 0;
    unsigned isolationChecks = 0, liveChecks = 0;
    Status syncResult = OK;
    Status ownershipResult = OK;

    Status isolated() { ++isolationChecks; return ownershipResult; }
    Status liveOwnership() { ++liveChecks; return ownershipResult; }
    void barrier() { ++barriers; }
    Status sync() { ++syncs; return syncResult; }

    Status borrow(uint64_t pa, MMUTablePage &page) {
        ++borrows;
        const auto found = pages.find(pa);
        if (found == pages.end()) return NotReady;
        page = {&found->second, found->second.data(), pa};
        return OK;
    }

    Status allocate(MMUTablePage &page) {
        auto [found, inserted] = pages.try_emplace(next);
        CHECK(inserted);
        found->second.fill(UINT64_MAX);
        page = {&found->second, found->second.data(), next};
        next += Page;
        ++allocations;
        return OK;
    }

    void release(MMUTablePage &page, bool owned) {
        releases.emplace_back(page.physical, owned);
        if (owned) CHECK(pages.erase(page.physical) == 1);
    }

    Status publish(MMUTablePage &page) { publications.push_back(page.physical); return OK; }

    uint64_t &leaf(uint64_t va, unsigned inputBits = 32) {
        uint64_t pa = Root;
        for (unsigned shift = inputBits > 39 ? 39 : 30; shift > 12; shift -= 9) {
            auto descriptor = pages.at(pa)[(va >> shift) & 511];
            CHECK((descriptor & 3) == 3);
            pa = descriptor & AddressMask;
        }
        return pages.at(pa)[(va >> 12) & 511];
    }
};

struct Source {
    uint64_t base = Data;
    uint64_t stride = 2 * Page;
    unsigned failAt = UINT32_MAX;
    unsigned reads = 0;

    Status page(unsigned index, uint64_t &pa) {
        ++reads;
        if (index == failAt) return Denied;
        pa = base + index * stride;
        return OK;
    }
};

using Tables = RetainedPageTables<TableIO>;

void handoffContractBoundaries() {
    CHECK(contract().valid());
    auto high = contract();
    high.asid = 65535;
    high.inputBits = high.outputBits = 40;
    high.ttbr = (65535ULL << 48) | ((1ULL << 40) - Page);
    high.end = 1ULL << 40;
    high.first = high.end - 0x20000000;
    high.streamCount = 8;
    for (unsigned i = 2; i < high.streamCount; ++i)
        high.streams[i] = {i, i};
    CHECK(high.valid());
    high = contract();
    high.outputBits = 36;
    high.streamCount = 1;
    high.streams[1] = {};
    CHECK(high.valid());

    auto reject = [](auto change) {
        auto candidate = contract();
        change(candidate);
        TableIO io;
        Tables tables(io);
        CHECK(!candidate.valid());
        CHECK(tables.adopt(candidate) == Invalid && io.isolationChecks == 0 && io.borrows == 0);
    };
    reject([](auto &c) { c.version = 2; });
    reject([](auto &c) { c.flags &= ~SMMUContract::TablesPublished; });
    reject([](auto &c) { c.flags |= 32; });
    reject([](auto &c) { c.bank = 1; });
    reject([](auto &c) { c.asid = 65536; });
    reject([](auto &c) { c.asid = 8; });
    reject([](auto &c) { c.inputBits = 31; });
    reject([](auto &c) { c.inputBits = 41; });
    reject([](auto &c) { c.outputBits = 39; });
    reject([](auto &c) { c.streamCount = 0; });
    reject([](auto &c) { c.streamCount = 9; });
    reject([](auto &c) { c.reserved = 1; });
    reject([](auto &c) { c.ttbr |= 1; });
    reject([](auto &c) { c.ttbr = 7ULL << 48; });
    reject([](auto &c) { c.ttbr |= 1ULL << 32; });
    reject([](auto &c) { c.first -= Page; });
    reject([](auto &c) { ++c.first; });
    reject([](auto &c) { --c.end; });
    reject([](auto &c) { c.end = c.first; });
    reject([](auto &c) { c.end -= Page; });
    reject([](auto &c) { c.end = c.first + 0x20000000 + Page; });
    reject([](auto &c) { c.end = (1ULL << 32) + Page; c.first = c.end - Span; });
    reject([](auto &c) { c.streams[1].slot = c.streams[0].slot; });
    reject([](auto &c) { c.streams[1].id = c.streams[0].id; });
    reject([](auto &c) { c.streams[1].slot = 128; });
    reject([](auto &c) { c.streams[1].id = 32768; });
    reject([](auto &c) { c.streams[2].slot = 1; });
    reject([](auto &c) { c.streams[2].id = 1; });
}

void retainedAdoptionAndOccupiedAperture() {
    auto c = contract();
    TableIO io;
    Tables tables(io);
    uint64_t pa = 1;
    CHECK(tables.translate(c.first, pa) == NotReady && pa == 0);
    io.ownershipResult = Denied;
    CHECK(tables.adopt(c) == Denied && io.borrows == 0);
    CHECK(tables.adoptLive(c) == Denied && io.borrows == 0);
    io.ownershipResult = OK;

    // Seed one firmware leaf outside the allocation aperture and one inside.
    io.pages.try_emplace(0x2000);
    io.pages.try_emplace(0x3000);
    io.pages.at(Root)[0] = 0x2003;
    io.pages.at(0x2000)[7] = 0x3003;
    constexpr auto BootVA = First - Page;
    io.leaf(BootVA) = Data | ROLeaf;
    io.pages.at(0x2000)[8] = 0x4003;
    io.pages.try_emplace(0x4000);
    io.leaf(First + Page) = (Data + Page) | ROLeaf;
    CHECK(tables.adopt(c) == Busy);
    CHECK(io.leaf(First + Page) == ((Data + Page) | ROLeaf) && io.allocations == 0);
    CHECK(tables.destroy() == OK && io.pages.size() == 4);
    io.leaf(First + Page) = 0;
    CHECK(tables.adoptLive(c) == OK && io.liveChecks == 3);
    CHECK(tables.adopt(c) == Busy && tables.adoptLive(c) == Busy);
    CHECK(tables.translate(BootVA + 13, pa) == OK && pa == Data + 13);
    uint64_t descriptor = 0;
    CHECK(tables.readOnlyBootLeaf(BootVA, descriptor) == OK && descriptor == (Data | ROLeaf));
    CHECK(tables.readOnlyBootLeaf(BootVA + 1, descriptor) == Invalid && descriptor == 0);
    CHECK(tables.destroy() == OK && io.leaf(BootVA) == (Data | ROLeaf));
    CHECK(io.pages.size() == 4 && io.syncs == 0);
}

void mapPermissionsAndLifecycle() {
    TableIO io;
    Tables tables(io);
    auto c = contract();
    CHECK(tables.adopt(c) == OK && tables.tableCount() == 1);
    Source source;
    CHECK(tables.map(First, 2, source, 1) == OK);
    CHECK(tables.mappedPages() == 2 && tables.tableCount() == 3);
    CHECK(io.allocations == 2 && io.syncs == 1 && io.barriers == 3);
    CHECK(io.leaf(First) == (Data | ROLeaf));
    CHECK(io.leaf(First + Page) == ((Data + 2 * Page) | ROLeaf));
    Tables::TranslationCursor cursor;
    uint64_t pa = 0;
    CHECK(tables.translate(First + 17, pa) == OK && pa == Data + 17);
    CHECK(tables.translate(First + Page + 4095, pa, cursor) == OK && pa == Data + 3 * Page - 1);
    CHECK(tables.destroy() == Busy);
    CHECK(tables.publishOwned() == OK && io.publications.size() == 2);
    CHECK(tables.publishOwned() == OK && io.publications.size() == 2);
    CHECK(tables.unmap(First, 2) == OK && tables.mappedPages() == 0);
    CHECK(io.leaf(First) == 0 && io.leaf(First + Page) == 0);
    CHECK(tables.translate(First + Page, pa, cursor) == NotReady && pa == 0);

    for (const unsigned access : {2u, 3u}) {
        CHECK(tables.map(First + Page, 1, source, access) == OK);
        CHECK(io.leaf(First + Page) == (Data | RWLeaf));
        CHECK(tables.translate(First + Page + 39, pa, cursor) == OK && pa == Data + 39);
        CHECK(tables.unmap(First + Page, 1) == OK);
    }
    CHECK(tables.destroy() == OK && tables.tableCount() == 0 && io.pages.size() == 1);
    CHECK(io.pages.at(Root)[0] == 0);
    CHECK((io.releases == std::vector<std::pair<uint64_t, bool>>{{0x11000, true}, {0x10000, true}, {Root, false}}));
}

void mappingBoundsAndCollisions() {
    TableIO io;
    Tables tables(io);
    auto c = contract();
    c.inputBits = 40;
    c.end = 1ULL << 40;
    c.first = c.end - Span;
    CHECK(tables.adopt(c) == OK);
    Source source;
    for (const uint64_t va : {c.first - Page, c.first + 1, c.end, UINT64_MAX}) {
        CHECK(tables.map(va, 1, source, 1) == Invalid);
        CHECK(tables.mapBatched(va, 1, source, 1) == Invalid);
        CHECK(tables.unmap(va, 1) == Invalid && tables.unmapBatched(va, 1) == Invalid);
    }
    for (const unsigned n : {0u, 4097u, UINT32_MAX}) {
        CHECK(tables.map(c.first, n, source, 1) == Invalid);
        CHECK(tables.unmapBatched(c.first, n) == Invalid);
    }
    for (const unsigned access : {0u, 4u, 5u, UINT32_MAX}) {
        CHECK(tables.map(c.first, 1, source, access) == Invalid);
        CHECK(tables.mapBatched(c.first, 1, source, access) == Invalid);
    }
    const auto last = c.end - Page;
    CHECK(tables.map(last, 2, source, 1) == Invalid && tables.unmap(last, 2) == Invalid);
    CHECK(source.reads == 0 && io.allocations == 0 && io.syncs == 0);
    CHECK(tables.map(last, 1, source, 1) == OK && io.leaf(last, 40) == (Data | ROLeaf));
    CHECK(tables.map(last, 1, source, 1) == Busy);
    CHECK(tables.mapBatched(last - Page, 2, source, 3) == Busy);
    CHECK(tables.unmap(last - Page, 2) == Invalid);
    CHECK(tables.unmapBatched(last - Page, 2) == Invalid);
    CHECK(source.reads == 1 && io.syncs == 1 && tables.mappedPages() == 1);
    uint64_t pa = 0;
    CHECK(tables.translate(c.end - 1, pa) == OK && pa == Data + Page - 1);
    CHECK(tables.translate(c.end, pa) == Invalid && pa == 0);
    CHECK(tables.unmap(last, 1) == OK && tables.unmap(last, 1) == Invalid);
    CHECK(tables.destroy() == OK);
}

void batchedBoundaryAndVerification() {
    TableIO io;
    Tables tables(io);
    auto c = contract();
    c.end = First + 4096 * Page;
    CHECK(tables.adopt(c) == OK);
    Source source;
    CHECK(tables.mapBatched(First, 4096, source, 3) == OK);
    CHECK(tables.mappedPages() == 4096 && tables.tableCount() == 10 && io.syncs == 1);
    CHECK(tables.verifyMapping(First, 4096, source) == OK);
    Source wrong{Data + Page};
    CHECK(tables.verifyMapping(First, 4096, wrong) == Stale && !tables.faulted());
    const auto boundary = First + 512 * Page;
    CHECK(io.leaf(boundary - Page) == ((Data + 511 * 2 * Page) | RWLeaf));
    CHECK(io.leaf(boundary) == ((Data + 512 * 2 * Page) | RWLeaf));
    CHECK(tables.unmapBatched(boundary - Page, 2) == OK);
    CHECK(tables.unmapBatched(First, 4096) == Invalid && tables.mappedPages() == 4094);
    CHECK(tables.verifyMapping(First, 4096, source) == Stale);
    CHECK(tables.unmapBatched(First, 511) == OK);
    CHECK(tables.unmapBatched(boundary + Page, 4096 - 513) == OK);
    CHECK(tables.mappedPages() == 0 && tables.destroy() == OK);
}

void partialFailureRollsBackLeaves() {
    TableIO io;
    Tables tables(io);
    CHECK(tables.adopt(contract()) == OK);
    for (uint64_t badPA : {UINT64_C(0), Data + 1, UINT64_C(1) << 32}) {
        Source bad{badPA};
        CHECK(tables.map(First, 1, bad, 1) == Invalid);
        CHECK(tables.mappedPages() == 0 && io.allocations == 0);
    }
    const auto start = First + 511 * Page;
    Source fails{Data, 2 * Page, 1};
    CHECK(tables.map(start, 2, fails, 3) == Denied);
    CHECK(tables.mappedPages() == 0 && io.leaf(start) == 0);
    CHECK(tables.mapBatched(start, 2, fails, 3) == Denied);
    CHECK(tables.mappedPages() == 0 && io.leaf(start) == 0);
    CHECK(io.allocations == 2 && io.syncs == 5 && !tables.faulted());
    Source good;
    CHECK(tables.mapBatched(start, 2, good, 3) == OK);
    CHECK(tables.unmapBatched(start, 2) == OK && tables.destroy() == OK);
}

void tableRestrictionsAndSyncFailure() {
    TableIO io;
    Tables tables(io);
    io.pages.try_emplace(0x2000);
    io.pages.at(Root)[0] = 0x2003 | (1ULL << 61);
    CHECK(tables.adopt(contract()) == OK);
    Source source;
    CHECK(tables.map(First, 1, source, 3) == Unsupported);
    CHECK(tables.mappedPages() == 0 && io.allocations == 0 && !tables.faulted());
    io.pages.at(Root)[0] = 0x2003;
    io.syncResult = TimedOut;
    CHECK(tables.map(First, 1, source, 3) == TimedOut && tables.faulted());
    CHECK(tables.unmap(First, 1) == Stale);
    CHECK(tables.mapBatched(First + Page, 1, source, 1) == Stale);
    uint64_t pa = 1;
    CHECK(tables.translate(First, pa) == NotReady && pa == 0);
    CHECK(tables.destroy() == Busy && io.releases.empty());
}

void translationControlSettles() {
    struct Registers {
        std::vector<uint32_t> values;
        unsigned reads = 0, delays = 0;
        uint32_t read(uint32_t address) {
            CHECK(address == 0x30 && reads < values.size());
            return values[reads++];
        }
        void delay(unsigned usec) { CHECK(usec == 1); ++delays; }
    };
    constexpr uint32_t TCR = 0x01020304;
    constexpr uint32_t Inhibited = TCR | (1u << 7);
    auto check = [](Registers io, uint32_t expected, bool success, unsigned delays) {
        uint32_t observed = 0;
        CHECK(settledTranslationControl(io, 0x30, expected, observed) == success);
        CHECK(io.reads == io.values.size() && io.delays == delays && observed == io.values.back());
    };
    check({{TCR}}, TCR, true, 0);
    check({{Inhibited, Inhibited, TCR}}, TCR, true, 2);
    check({std::vector<uint32_t>(8, Inhibited)}, TCR, false, 7);
    check({{Inhibited, TCR ^ 1}}, TCR, false, 1);
    check({{TCR}}, Inhibited, false, 0);
}
}

int main() {
    struct Case { const char *name; void (*run)(); };
    for (const auto &test : {
             Case{"handoff_contract_boundaries", handoffContractBoundaries},
             Case{"retained_adoption_and_occupied_aperture", retainedAdoptionAndOccupiedAperture},
             Case{"map_permissions_and_lifecycle", mapPermissionsAndLifecycle},
             Case{"mapping_bounds_and_collisions", mappingBoundsAndCollisions},
             Case{"batched_boundary_and_verification", batchedBoundaryAndVerification},
             Case{"partial_failure_rolls_back_leaves", partialFailureRollsBackLeaves},
             Case{"table_restrictions_and_sync_failure", tableRestrictionsAndSyncFailure},
             Case{"translation_control_settles", translationControlSettles},
         }) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
