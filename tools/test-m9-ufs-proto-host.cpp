// SPDX-License-Identifier: BSD-2-Clause
#include <UFSProtocol.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace UFS;
using Frame = std::array<uint8_t, 512>;
using CDB = std::array<uint8_t, 16>;
constexpr uint8_t Tag = 0xa5, LUN = MaxLUNs - 1;

void scsiUPIU() {
    const CDB cdb{0x28, 0x08, 0x12, 0x34, 0x56, 0x78, 0, 0, 2, 0};
    Frame wire;
    for (const uint8_t lun : {uint8_t(0), LUN, uint8_t(0xd0)}) {
        for (bool write : {false, true}) {
            wire.fill(0xcc);
            scsi(wire.data(), lun, Tag, cdb.data(), 1024, write, true);
            Frame expected{1, uint8_t(write ? 0x21 : 0x41), lun, Tag};
            expected[14] = 4;
            std::copy(cdb.begin(), cdb.end(), expected.begin() + 16);
            CHECK(wire == expected);
        }
    }
    scsi(wire.data(), 0, 0xff, cdb.data(), 0, true);
    CHECK(wire[1] == 0 && wire[3] == 0xff && be32(wire.data() + 12) == 0);
}

void queryUPIU() {
    for (const uint8_t opcode : {1, 2, 3, 4, 5, 6, 7, 8}) {
        Frame wire;
        wire.fill(0xcc);
        query(wire.data(), Tag, opcode, 0x9a, 0xbc, 0x0123);
        Frame expected{0x16, 0, 0, Tag, 0, uint8_t(opcode % 2 && opcode <= 5 ? 1 : 0x81)};
        expected[12] = opcode;
        expected[13] = 0x9a;
        expected[14] = 0xbc;
        expected[18] = 1;
        expected[19] = 0x23;
        CHECK(wire == expected);
    }
}

void cdbWidthAndFUA() {
    CDB cdb;
    uint32_t bytes = 0;
    const uint64_t last32 = UINT32_MAX;
    for (bool write : {false, true}) {
        cdb.fill(0xcc);
        CHECK(readWriteCDB(cdb.data(), last32, 1, 512, last32 + 2, write, true, bytes));
        const CDB ten{uint8_t(write ? 0x2a : 0x28), 8, 0xff, 0xff, 0xff, 0xff, 0, 0, 1};
        CHECK(cdb == ten && bytes == 512);

        CHECK(readWriteCDB(cdb.data(), last32, 2, 512, last32 + 2, write, false, bytes));
        const CDB crossing{uint8_t(write ? 0x8a : 0x88), 0, 0, 0, 0, 0,
                           0xff, 0xff, 0xff, 0xff, 0, 0, 0, 2};
        CHECK(cdb == crossing && bytes == 1024);

        CHECK(readWriteCDB(cdb.data(), 0x0123456789abcdefULL, 16, 65536,
                           UINT64_MAX, write, true, bytes));
        const CDB wide{uint8_t(write ? 0x8a : 0x88), 8, 1, 0x23, 0x45, 0x67,
                       0x89, 0xab, 0xcd, 0xef, 0, 0, 0, 16};
        CHECK(cdb == wide && bytes == 1048576);
    }
    CHECK(readWriteCDB(cdb.data(), 0, 2048, 512, 2048, false, false, bytes));
    const CDB maxTen{0x28, 0, 0, 0, 0, 0, 0, 8, 0};
    CHECK(cdb == maxTen && bytes == MaxTransfer);
    CHECK(readWriteCDB(cdb.data(), UINT64_MAX - 1, 1, 512, UINT64_MAX, false, false, bytes));
    CHECK(cdb[0] == 0x88 && be64(cdb.data() + 2) == UINT64_MAX - 1);
}

void cdbRejectsBounds() {
    CDB cdb;
    cdb.fill(0xcc);
    const CDB unchanged = cdb;
    uint32_t bytes = 0xdeadbeef;
    auto reject = [&](uint64_t lba, uint64_t blocks, uint32_t blockSize, uint64_t capacity) {
        CHECK(!readWriteCDB(cdb.data(), lba, blocks, blockSize, capacity, true, true, bytes));
        CHECK(cdb == unchanged && bytes == 0xdeadbeef);
    };
    reject(0, 0, 512, 1);
    reject(0, 1, 512, 0);
    reject(8, 1, 512, 8);
    reject(7, 2, 512, 8);
    reject(UINT64_MAX - 1, 2, 512, UINT64_MAX);
    reject(UINT64_MAX, 1, 512, UINT64_MAX);
    reject(0, UINT64_MAX, 512, UINT64_MAX);
    reject(0, uint64_t(UINT32_MAX) + 1, 512, UINT64_MAX);
    reject(0, 2049, 512, 4096);
    reject(0, 17, 65536, 17);
    for (uint32_t size : {0u, 511u, 513u, 1536u, 65537u, 131072u})
        reject(0, 1, size, 1);
}

Frame reply(uint8_t type = Response) {
    return Frame{type, 0, LUN, Tag};
}

Completion decode(const Frame &frame, uint8_t type = Response, uint32_t ocs = 0) {
    Transfer tr{};
    tr.ocs = ocs;
    return response(tr, frame.data(), type, Tag, LUN, 512);
}

void responseIdentityAndOCS() {
    const Frame good = reply();
    CHECK(decode(good, Response, 0xf0).result == Result::Good);
    for (uint32_t ocs = 1; ocs <= 0xf; ++ocs)
        CHECK(decode(Frame{}, Response, ocs).result == Result::Controller);

    const auto reject = [&](unsigned offset, uint8_t value) {
        auto wire = good;
        wire[offset] = value;
        CHECK(decode(wire).result == Result::Protocol);
    };
    reject(0, Command);
    reject(0, 0xff);
    reject(2, 0);
    reject(2, MaxLUNs);
    reject(3, Tag ^ 1);
    reject(4, 1);
    reject(8, 1);
    reject(9, 2);
    auto wire = good;
    wire[9] = 1;
    CHECK(decode(wire).result == Result::Good);
}

void responseTransferAndStatus() {
    auto wire = reply();
    auto result = decode(wire);
    CHECK(result.result == Result::Good && result.bytes == 512 && result.status == 0);
    wire[1] = 0x20;
    put32(wire.data() + 12, 1);
    result = decode(wire);
    CHECK(result.result == Result::ShortTransfer && result.bytes == 511);
    put32(wire.data() + 12, 512);
    result = decode(wire);
    CHECK(result.result == Result::ShortTransfer && result.bytes == 0);
    put32(wire.data() + 12, 513);
    CHECK(decode(wire).result == Result::Protocol);
    put32(wire.data() + 12, 1);
    wire[1] = 0;
    CHECK(decode(wire).result == Result::Protocol);
    wire = reply();
    wire[1] = 0x40;
    CHECK(decode(wire).result == Result::Protocol);
    wire = reply();
    wire[11] = 1;
    CHECK(decode(wire).result == Result::Protocol);
    wire = reply();
    for (uint8_t status : {0x08, 0x28, 0x04, 0xff}) {
        wire[7] = status;
        result = decode(wire);
        CHECK(result.status == status && result.bytes == 0);
        CHECK(result.result == (status == 8 || status == 0x28 ? Result::Busy : Result::Protocol));
    }
    wire[7] = 0;
    wire[6] = 1;
    CHECK(decode(wire).result == Result::Protocol);
}

void senseFormats() {
    auto wire = reply();
    wire[6] = 1;
    wire[7] = 2;
    wire[11] = 16;
    wire[33] = 14;
    wire[36] = 0xa6;
    wire[46] = 0x29;
    wire[47] = 1;
    for (uint8_t code : {0x70, 0xf1}) {
        wire[34] = code;
        const auto r = decode(wire);
        CHECK(r.result == Result::CheckCondition && r.status == 2 && r.bytes == 0);
        CHECK(r.senseKey == 6 && r.asc == 0x29 && r.ascq == 1);
    }

    wire[6] = 0;
    wire[11] = 6;
    wire[33] = 4;
    wire[35] = 0xf2;
    wire[36] = 4;
    wire[37] = 3;
    for (uint8_t code : {0x72, 0x73}) {
        wire[34] = code;
        const auto r = decode(wire);
        CHECK(r.result == Result::CheckCondition && r.senseKey == 2 && r.asc == 4 && r.ascq == 3);
    }
}

void senseDeclaredLengthBounds() {
    auto wire = reply();
    wire[7] = 2;
    wire[34] = 0x70;
    wire[36] = 6;
    wire[46] = 0x29;
    for (const auto lengths : {std::array<uint16_t, 2>{0, 0}, {1, 0}, {15, 14},
                               {5, 4}, {480, 479}, {481, 478}, {UINT16_MAX, UINT16_MAX}}) {
        put16(wire.data() + 10, lengths[0]);
        put16(wire.data() + 32, lengths[1]);
        CHECK(decode(wire).result == Result::Protocol);
    }
    for (const auto lengths : {std::array<uint16_t, 2>{2, 0}, {15, 13}, {480, 478}}) {
        put16(wire.data() + 10, lengths[0]);
        put16(wire.data() + 32, lengths[1]);
        const auto r = decode(wire);
        CHECK(r.result == Result::CheckCondition && r.ascq == 0);
        CHECK(r.senseKey == (lengths[1] == 478 ? 6 : 0));
        CHECK(r.asc == (lengths[1] == 478 ? 0x29 : 0));
    }
    wire[6] = 2;
    CHECK(decode(wire).result == Result::Protocol);
}

void managementResponses() {
    auto wire = reply(NOPIn);
    CHECK(decode(wire, NOPIn).result == Result::Good);
    for (unsigned field : {6u, 7u, 9u, 11u}) {
        auto bad = wire;
        bad[field] = 1;
        CHECK(decode(bad, NOPIn).result == Result::Protocol);
    }
    wire[0] = NOPOut;
    CHECK(decode(wire, NOPIn).result == Result::Protocol);
    wire = reply(QueryResponse);
    CHECK(decode(wire, QueryResponse).result == Result::Good);
    wire[11] = 255;
    CHECK(decode(wire, QueryResponse).result == Result::Good);
    wire[6] = 0xf6;
    CHECK(decode(wire, QueryResponse).result == Result::QueryRejected);
    wire[7] = 1;
    CHECK(decode(wire, QueryResponse).result == Result::Protocol);
    wire[7] = 0;
    put16(wire.data() + 10, 256);
    CHECK(decode(wire, QueryResponse).result == Result::Protocol);
    wire = reply(Query);
    CHECK(decode(wire, QueryResponse).result == Result::Protocol);
}

void descriptorsAndSlots() {
    Transfer tr{};
    initTransfer(tr, 0x0123456789abc000ULL, 4, 2);
    CHECK(tr.header == 0x15000000 && tr.ocs == 0xf && tr.reserved1 == 0 && tr.reserved3 == 0);
    CHECK(tr.commandAddress == 0x0123456789abc000ULL);
    CHECK(tr.responseLength == 128 && tr.responseOffset == 128);
    CHECK(tr.prdtOffset == 256 && tr.prdtLength == 4);
    CHECK(alignof(CommandDescriptor) == 128);
    CHECK(slotMask(0) == 0 && slotMask(1) == 1 && slotMask(31) == 0x7fffffff);
    CHECK(slotMask(MaxSlots) == UINT32_MAX && completedSlots(0x80000003, 0x80000001) == 2);
}

void prdBoundaries() {
    constexpr uint64_t limit40 = uint64_t(1) << 40;
    CHECK(addressFits(limit40 - 4, 4, 40) && !addressFits(limit40 - 4, 5, 40));
    CHECK(addressFits(UINT64_MAX, 1, 64) && !addressFits(UINT64_MAX, 2, 64));
    CHECK(!addressFits(0, 0, 32) && !addressFits(0, 1, 31) && !addressFits(0, 1, 65));

    std::array<PRD, MaxPRDs> entries{};
    unsigned n = 0;
    constexpr uint64_t start = 0x100004000ULL;
    CHECK(appendPRD(entries.data(), n, start, MaxPRDBytes + 4, 40));
    CHECK(n == 2 && entries[0].address == start && entries[0].reserved == 0);
    CHECK(entries[0].byteCount == 0x3ffff && entries[1].address == start + MaxPRDBytes);
    CHECK(entries[1].byteCount == 3 && entries[1].reserved == 0);
    CHECK(!appendPRD(entries.data(), n, start + 1, 4, 40));
    CHECK(!appendPRD(entries.data(), n, start, 7, 40));
    CHECK(!appendPRD(entries.data(), n, limit40 - 4, 8, 40) && n == 2);
    n = MaxPRDs - 1;
    CHECK(!appendPRD(entries.data(), n, start, MaxPRDBytes + 4, 40));
    CHECK(n == MaxPRDs && entries.back().byteCount == 0x3ffff);
    CHECK(!appendPRD(entries.data(), n, start, 4, 40) && n == MaxPRDs);
}

void lastLUNQueueDepth() {
    struct Request {
        Request *next;
        unsigned lun;
        bool ordered;
        uint8_t responseType;
    };
    struct LU { bool enabled; unsigned depth; };
    std::array<LU, MaxLUNs> luns{};
    luns.back() = {true, 1};
    Request running{nullptr, LUN, false, Response};
    Request next{nullptr, 0, true, Response};
    Request queued{&next, LUN, false, Response};
    std::array<Request *, 2> active{&running, nullptr};
    Request *head = &queued, *tail = &next, *out = nullptr;
    unsigned n = 2, tag = 99;
    auto select = [&](uint32_t mask) {
        return selectPending(head, tail, n, active.data(), active.size(), luns.data(), mask, tag, out);
    };
    CHECK(!select(1) && head == &queued && tail == &next && n == 2);
    running.lun = 0;
    CHECK(select(1) && out == &queued && out->next == nullptr && tag == 1 && n == 1);
    CHECK(!select(1) && head == &next && n == 1);
    active[0] = nullptr;
    CHECK(select(0) && out == &next && tag == 0 && !head && !tail && n == 0);
    CHECK(!select(0));
}
} // namespace

int main() {
    const struct { const char *name; void (*run)(); } cases[] = {
        {"scsi_upiu", scsiUPIU},
        {"query_upiu", queryUPIU},
        {"cdb_width_and_fua", cdbWidthAndFUA},
        {"cdb_rejects_bounds", cdbRejectsBounds},
        {"response_identity_and_ocs", responseIdentityAndOCS},
        {"response_transfer_and_status", responseTransferAndStatus},
        {"sense_formats", senseFormats},
        {"sense_declared_length_bounds", senseDeclaredLengthBounds},
        {"management_responses", managementResponses},
        {"descriptors_and_slots", descriptorsAndSlots},
        {"prd_boundaries", prdBoundaries},
        {"last_lun_queue_depth", lastLUNQueueDepth},
    };
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
