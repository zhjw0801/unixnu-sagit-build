// SPDX-License-Identifier: GPL-2.0-only
#include <SPMIArbiter.h>

#include <array>
#include <cstdio>
#include <cstdlib>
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
using namespace QcomPower;
using Bytes = std::array<uint8_t, 8>;
using Register = std::pair<unsigned, uint32_t>;

struct Write {
    unsigned bank;
    uint32_t offset;
    uint32_t value;

    bool operator==(const Write &other) const {
        return bank == other.bank && offset == other.offset && value == other.value;
    }
};

struct MMIO {
    std::map<Register, uint32_t> registers{{{0, 0}, 0x20010000}};
    std::vector<Register> reads;
    std::vector<Write> writes;
    std::vector<unsigned> delays;
    Register statusRegister{0, 0};
    uint32_t pendingStatus = 0;
    uint32_t doneStatus = 1;
    unsigned pendingReads = 0;
    unsigned pollCount = 0;

    IO access() {
        return {this,
            [](void *context, unsigned bank, uint32_t offset) -> uint32_t {
                auto &mmio = *static_cast<MMIO *>(context);
                const Register reg{bank, offset};
                mmio.reads.push_back(reg);
                if (bank != 0 && reg == mmio.statusRegister)
                    return mmio.pollCount++ < mmio.pendingReads ?
                        mmio.pendingStatus : mmio.doneStatus;
                const auto found = mmio.registers.find(reg);
                return found == mmio.registers.end() ? 0 : found->second;
            },
            [](void *context, unsigned bank, uint32_t offset, uint32_t value) {
                static_cast<MMIO *>(context)->writes.push_back({bank, offset, value});
            },
            [](void *context, unsigned usec) {
                static_cast<MMIO *>(context)->delays.push_back(usec);
            },
            [](void *) { CHECK(false); }};
    }

    void map(unsigned apid, unsigned sid, unsigned peripheral, unsigned owner) {
        registers[{0, 0x800 + 4 * apid}] = 0x01000000 | (sid << 16) | (peripheral << 8);
        registers[{4, 0x700 + 4 * apid}] = 0x80000000 | owner;
    }

    void transaction(unsigned bank, uint32_t offset, uint32_t status = 1,
                     unsigned delay = 0, uint32_t pending = 0) {
        reads.clear();
        writes.clear();
        delays.clear();
        statusRegister = {bank, offset + 8};
        pendingReads = delay;
        pendingStatus = pending;
        doneStatus = status;
        pollCount = 0;
    }
};

struct Fixture {
    static constexpr uint32_t Offset = 0x3d000; // APID 7, EE 5
    MMIO mmio;
    SPMIArbiter arbiter;

    Fixture() {
        mmio.map(7, 3, 0xc0, 5);
        CHECK(arbiter.initialize(mmio.access(), 5) == OK);
    }
};

void initialization() {
    MMIO mmio;
    SPMIArbiter arbiter;
    Bytes data{};
    uint16_t apid = 99;
    CHECK(arbiter.transfer(3, 0xc000, data.data(), 1, false) == NotReady);
    CHECK(!arbiter.irqChannel(3, 0xc0, apid));
    CHECK(apid == 99);

    CHECK(arbiter.initialize(mmio.access(), 6) == Invalid);
    CHECK(mmio.reads.empty());
    for (const uint32_t version : {0x2000ffffu, 0x40000000u}) {
        mmio.registers[{0, 0}] = version;
        CHECK(arbiter.initialize(mmio.access(), 0) == Unsupported);
    }
    mmio.registers[{0, 0}] = 0x3fffffff;
    CHECK(arbiter.initialize(mmio.access(), 0) == OK);
    CHECK(arbiter.initialize(mmio.access(), 0) == Invalid);
    CHECK(mmio.writes.empty());

    MMIO duplicate;
    duplicate.map(0, 2, 8, 0);
    duplicate.map(511, 2, 8, 0);
    SPMIArbiter duplicateArbiter;
    CHECK(duplicateArbiter.initialize(duplicate.access(), 0) == Invalid);
    CHECK(duplicateArbiter.transfer(2, 0x0800, data.data(), 1, false) == NotReady);
    CHECK(duplicate.writes.empty());
}

void channelsAndIrqs() {
    MMIO mmio;
    mmio.map(0, 0, 0, 2);
    mmio.map(511, 15, 0xff, 2);
    mmio.map(17, 3, 0xc0, 1);
    mmio.registers[{3, 0x1ff004}] = 0xabcd1234;
    SPMIArbiter arbiter;
    CHECK(arbiter.initialize(mmio.access(), 2) == OK);
    uint16_t apid = 99;
    CHECK(arbiter.irqChannel(0, 0, apid) && apid == 0);
    CHECK(arbiter.irqChannel(15, 0xff, apid) && apid == 511);
    CHECK(!arbiter.irqChannel(16, 0xff, apid));
    CHECK(!arbiter.irqChannel(15, 0xfe, apid));
    CHECK(!arbiter.irqChannel(3, 0xc0, apid));
    CHECK(apid == 511);

    mmio.reads.clear();
    CHECK(arbiter.irqStatus(511) == 0x34);
    CHECK(arbiter.irqStatus(512) == 0);
    arbiter.irqAccess(511, true);
    arbiter.irqAccess(0, false);
    arbiter.irqClear(511, 0xa5);
    arbiter.irqAccess(512, true);
    arbiter.irqClear(512, 0xff);
    CHECK((mmio.reads == std::vector<Register>{{3, 0x1ff004}}));
    CHECK((mmio.writes == std::vector<Write>{
        {3, 0x1ff000, 1}, {3, 0, 0}, {3, 0x1ff008, 0xa5}}));
}

void readTransactions() {
    Fixture f;
    f.mmio.transaction(2, f.Offset, 1, 1000);
    f.mmio.registers[{2, f.Offset + 0x18}] = 0x44332211;
    f.mmio.registers[{2, f.Offset + 0x1c}] = 0x88776655;
    std::array<uint8_t, 10> data{0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0xcc};
    CHECK(f.arbiter.transfer(3, 0xc0f8, data.data() + 1, 8, false) == OK);
    CHECK((data == std::array<uint8_t, 10>{0xcc, 0x11, 0x22, 0x33, 0x44,
                                           0x55, 0x66, 0x77, 0x88, 0xcc}));
    CHECK((f.mmio.writes == std::vector<Write>{{2, f.Offset, 0x08000f87}}));
    CHECK(f.mmio.pollCount == 1001 && f.mmio.delays == std::vector<unsigned>(1000, 1));

    f.mmio.transaction(2, f.Offset);
    CHECK(f.arbiter.transfer(3, 0xc0ff, data.data() + 1, 1, false) == OK);
    CHECK(data[0] == 0xcc && data[1] == 0x11 && data[2] == 0x22);
    CHECK((f.mmio.writes == std::vector<Write>{{2, f.Offset, 0x08000ff0}}));
    CHECK((f.mmio.reads == std::vector<Register>{{2, f.Offset + 8}, {2, f.Offset + 0x18}}));
    CHECK(f.mmio.delays.empty());
}

void writeTransactions() {
    Fixture f;
    Bytes data{1, 2, 3, 4, 5, 6, 7, 8};
    f.mmio.transaction(1, f.Offset);
    CHECK(f.arbiter.transfer(3, 0xc0f8, data.data(), 8, true) == OK);
    CHECK((f.mmio.writes == std::vector<Write>{
        {1, f.Offset + 0x10, 0x04030201}, {1, f.Offset + 0x14, 0x08070605},
        {1, f.Offset, 0xf87}}));
    CHECK((f.mmio.reads == std::vector<Register>{{1, f.Offset + 8}}));

    f.mmio.transaction(1, f.Offset);
    CHECK(f.arbiter.transfer(3, 0xc0fb, data.data(), 5, true) == OK);
    CHECK((f.mmio.writes == std::vector<Write>{
        {1, f.Offset + 0x10, 0x04030201}, {1, f.Offset + 0x14, 0x05},
        {1, f.Offset, 0xfb4}}));
    CHECK((data == Bytes{1, 2, 3, 4, 5, 6, 7, 8}));
}

void invalidTransfers() {
    Fixture f;
    f.mmio.transaction(2, f.Offset);
    Bytes data{0xa5};
    CHECK(f.arbiter.transfer(16, 0xc000, data.data(), 1, false) == Invalid);
    CHECK(f.arbiter.transfer(255, 0xc000, data.data(), 1, true) == Invalid);
    CHECK(f.arbiter.transfer(3, 0xc000, nullptr, 1, false) == Invalid);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 0, true) == Invalid);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 9, false) == Invalid);
    CHECK(f.arbiter.transfer(3, 0xc0f9, data.data(), 8, false) == Invalid);
    CHECK(f.arbiter.transfer(3, 0xc0ff, data.data(), 2, true) == Invalid);
    CHECK(f.arbiter.transfer(3, 0xc100, data.data(), 1, false) == Unsupported);
    CHECK(f.arbiter.transfer(4, 0xc000, data.data(), 1, true) == Unsupported);
    CHECK(f.mmio.writes.empty() && f.mmio.reads.empty() && f.mmio.delays.empty());
    CHECK((data == Bytes{0xa5}));
}

void ownership() {
    MMIO mmio;
    mmio.map(511, 15, 0xff, 0);
    SPMIArbiter arbiter;
    CHECK(arbiter.initialize(mmio.access(), 2) == OK);
    constexpr uint32_t offset = 0xffa000; // APID 511, EE 2
    mmio.transaction(2, offset);
    Bytes data{0x7c};
    uint16_t apid = 99;
    CHECK(!arbiter.irqChannel(15, 0xff, apid) && apid == 99);
    CHECK(arbiter.transfer(15, 0xffff, data.data(), 1, true) == Denied);
    CHECK(mmio.reads.empty() && mmio.writes.empty() && mmio.delays.empty());
    mmio.registers[{2, offset + 0x18}] = 0x42;
    CHECK(arbiter.transfer(15, 0xffff, data.data(), 1, false) == OK);
    CHECK(data[0] == 0x42);
    CHECK((mmio.writes == std::vector<Write>{{2, offset, 0x08000ff0}}));
}

void errorStatuses() {
    Fixture f;
    Bytes data{0x9a};
    for (const auto &error : std::array<std::pair<uint32_t, Status>, 4>{{
             {0x05, Denied}, {0x03, Failed}, {0x09, Failed}, {0x0f, Denied}}}) {
        f.mmio.transaction(2, f.Offset, error.first);
        CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 1, false) == error.second);
        CHECK((f.mmio.reads == std::vector<Register>{{2, f.Offset + 8}}));
        CHECK((data == Bytes{0x9a}));
    }
    f.mmio.transaction(1, f.Offset, 0x09);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 1, true) == Failed);
    f.mmio.transaction(1, f.Offset);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 1, true) == OK);
}

void timeoutAndStale() {
    Fixture f;
    Bytes data{0x9a};
    // Error bits without DONE leave the transaction pending.
    f.mmio.transaction(2, f.Offset, 1, 1001, 0x0e);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 1, false) == TimedOut);
    CHECK(f.mmio.pollCount == 1001 && f.mmio.delays == std::vector<unsigned>(1000, 1));
    CHECK((f.mmio.writes == std::vector<Write>{{2, f.Offset, 0x08000000}}));
    CHECK((data == Bytes{0x9a}));
    f.mmio.transaction(1, f.Offset);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 1, true) == Stale);
    CHECK(f.arbiter.transfer(3, 0xc000, data.data(), 1, false) == Stale);
    CHECK(f.mmio.reads.empty() && f.mmio.writes.empty() && f.mmio.delays.empty());
}
}

int main() {
    const std::pair<const char *, void (*)()> cases[] = {
        {"initialization", initialization},
        {"channels_and_irqs", channelsAndIrqs},
        {"read_transactions", readTransactions},
        {"write_transactions", writeTransactions},
        {"invalid_transfers", invalidTransfers},
        {"ownership", ownership},
        {"error_statuses", errorStatuses},
        {"timeout_and_stale", timeoutAndStale},
    };
    for (const auto &test : cases) {
        test.second();
        std::printf("PASS %s\n", test.first);
    }
}
