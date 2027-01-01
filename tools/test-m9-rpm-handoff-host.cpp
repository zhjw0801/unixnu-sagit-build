#include <RPMResourceHandoff.h>
#include <RPMClockHandoff.h>
#include <RPMRegulators.h>
#include <RPMTransport.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(1); \
    } \
} while (false)

namespace {
using namespace QcomPower;

constexpr uint32_t RamBytes = 0x7000, TOC = RamBytes - 256;
constexpr uint32_t Tx = 0, Rx = 0x400, PipeLength = 512, RemoteID = 7;
constexpr uint32_t ActiveKHz = 24000, SleepKHz = 12000, CapKHz = 48000;
constexpr uint32_t ActiveCX = 256, SleepCX = 64;
constexpr uint32_t ActiveBandwidth = 1000, SleepBandwidth = 500;
constexpr uint32_t RailUV = 800000;

struct Vote {
    uint32_t type, resource, set;
    std::vector<uint32_t> kvp;
};

// Host GLINK memory. The real RPMTransport publishes requests into TX and
// advances its own cursors. The simulated remote writes only its RX frames.
struct SharedMemory {
    std::array<uint32_t, RamBytes / 4> words{};
    std::vector<Vote> votes;
    size_t wrongAckFor = 0, malformedAckFor = 0;
    uint32_t writes = 0;

    uint32_t &at(uint32_t offset) {
        CHECK(!(offset & 3));
        return words.at(offset / 4);
    }

    SharedMemory() {
        at(TOC) = 0x67727430;
        at(TOC + 4) = 2;
        at(TOC + 8) = 0x61703272;
        at(TOC + 12) = Tx;
        at(TOC + 16) = PipeLength;
        at(TOC + 20) = 0x72326170;
        at(TOC + 24) = Rx;
        at(TOC + 28) = PipeLength;
    }

    void respond() {
        const uint32_t tail = at(Tx);
        const auto tx = [&](uint32_t offset) { return at(Tx + 8 + (tail + offset) % PipeLength); };
        CHECK(tx(0) == 0x10009 && tx(4) == 0 && tx(12) == 0 && tx(16) == 0x00716572);
        const uint32_t bytes = tx(40);
        CHECK((bytes == 12 || bytes == 16 || bytes == 24) && tx(8) == bytes + 28 && tx(20) == bytes + 20);
        CHECK(at(Tx + 4) == (tail + align8(44 + bytes)) % PipeLength);
        Vote vote{tx(32), tx(36), tx(28), {}};
        CHECK(vote.set <= 1);
        for (uint32_t offset = 0; offset < bytes; offset += 4) vote.kvp.push_back(tx(44 + offset));
        votes.push_back(vote);
        const uint32_t id = tx(24);
        at(Tx) = at(Tx + 4);

        const auto ackID = votes.size() == wrongAckFor ? id - 1 : id;
        const uint32_t idBytes = votes.size() == malformedAckFor ? 8 : 4;
        const uint32_t response[]{(RemoteID << 16) | 9, 0, 20, 0,
                                  0x00716572, 12, 0x2367736d, idBytes, ackID, 0};
        uint32_t head = at(Rx + 4);
        CHECK(head == at(Rx));
        for (const auto word : response) {
            at(Rx + 8 + head) = word;
            head = (head + 4) % PipeLength;
        }
        at(Rx + 4) = head;
    }

    IO access() {
        return {this,
                [](void *p, unsigned bank, uint32_t offset) {
                    CHECK(bank == 0);
                    return static_cast<SharedMemory *>(p)->at(offset);
                },
                [](void *p, unsigned bank, uint32_t offset, uint32_t value) {
                    CHECK(bank == 0);
                    auto &memory = *static_cast<SharedMemory *>(p);
                    memory.at(offset) = value;
                    ++memory.writes;
                },
                [](void *, unsigned) {},
                [](void *p) { static_cast<SharedMemory *>(p)->respond(); }};
    }
};

constexpr RPMTransportHandoff channel{1, RPMTransportHandoff::Required, Tx, PipeLength,
                                      Rx, PipeLength, 0, 0, 10, RemoteID, {}};

struct Resources {
    SharedMemory memory;
    RPMTransport transport;
    RPMRegulators regulators;
    RPMClockHandoff clocks;
    RPMInterconnect interconnect;

    void configure(uint32_t interconnectSleepKHz = SleepKHz, uint32_t busMaxKHz = CapKHz,
                   uint32_t cx = ActiveCX) {
        CHECK(transport.adopt(memory.access(), RamBytes, channel) == OK);
        CHECK(regulators.configure(1, 320000, 1352000, RailUV));
        for (uint32_t id = 0x1000; id < 0x1004; ++id)
            CHECK(regulators.configureDomain(id, id == 0x1000 ? cx : 128, SleepCX));
        for (unsigned index = 0; index < RPMHandoffClockCount; ++index) {
            const auto &clock = rpmHandoffClocks[index];
            const uint32_t active = clock.branch ? 1 : clock.maximum == 4 ? 2 : ActiveKHz;
            const uint32_t sleep = clock.branch ? 0 : clock.maximum == 4 ? 1 : SleepKHz;
            CHECK(clocks.configure(index, active, sleep));
            if (rpmClockHasLimit(index)) {
                const uint32_t cap = clock.branch ? 1 : clock.maximum == 4 ? 4 : CapKHz;
                CHECK(clocks.configureLimit(index, cap, cap));
            }
        }
        for (const auto &resource : rpmBusResources) {
            const auto maximum = resource.clock ? uint64_t(busMaxKHz) * 1000 : 1000000000u;
            const auto active = resource.clock ? ActiveKHz * 1000 : ActiveBandwidth;
            const auto sleep = resource.clock ? interconnectSleepKHz * 1000 : SleepBandwidth;
            CHECK(interconnect.configure(resource.id, maximum, active, sleep));
        }
    }

    Status initialize() { return initializeRPMResources(transport, regulators, clocks, interconnect, true); }
    Status prepareUSB(uint32_t hz) {
        return prepareUSBRPMResources(transport, regulators, clocks, interconnect, hz);
    }
};

void testAdmission() {
    Resources resources;
    resources.configure();
    auto &votes = resources.memory.votes;
    uint32_t level = 0;
    uint64_t floor = 0;
    CHECK(resources.regulators.get(0x1000, 0, level) == NotReady);
    CHECK(resources.regulators.get(0x1000, 1, level) == NotReady);
    CHECK(resources.interconnect.get(0x2002, 1, true, floor) == NotReady);
    CHECK(resources.prepareUSB(150000000) == OK);
    CHECK(resources.regulators.railFloorsReady() && resources.regulators.domainsReady());
    CHECK(resources.clocks.ready() && resources.interconnect.handoffReady());
    CHECK(votes.size() == 2 + 8 + 2 * RPMHandoffClockCount + 2 * RPMBusResourceCount + 2);
    CHECK(votes.at(0).type == rpmRails[0].type && votes.at(0).resource == rpmRails[0].resource);
    CHECK(votes.at(0).set == 0 && votes.at(1).set == 1);
    CHECK(votes.at(0).kvp.at(5) == RailUV && votes.at(1).kvp.at(5) == RailUV);
    CHECK(resources.regulators.get(0x1000, 0, level) == OK && level == ActiveCX);
    CHECK(resources.regulators.get(0x1000, 1, level) == OK && level == SleepCX);
    CHECK(resources.interconnect.get(0x2002, 0, true, floor) == OK && floor == ActiveKHz * 1000);
    CHECK(resources.interconnect.get(0x2002, 1, true, floor) == OK && floor == SleepKHz * 1000);
    CHECK(resources.interconnect.get(0x2104, 0, false, floor) == OK && floor == ActiveBandwidth);
    CHECK(resources.interconnect.get(0x2104, 1, false, floor) == OK && floor == SleepBandwidth);
    const auto &activeClock = votes.at(10);
    const auto &sleepClock = votes.at(11);
    CHECK(activeClock.type == rpmBusResources[0].type && activeClock.resource == rpmBusResources[0].resource);
    CHECK(activeClock.set == 0 && sleepClock.set == 1);
    CHECK((activeClock.kvp == std::vector<uint32_t>{0x007a484b, 4, ActiveKHz, 0x0078616d, 4, CapKHz}));
    CHECK((sleepClock.kvp == std::vector<uint32_t>{0x007a484b, 4, SleepKHz, 0x0078616d, 4, CapKHz}));
    for (size_t i = 0; i < votes.size() - 2; ++i)
        CHECK(votes[i].type != 0x306b6c63 || votes[i].resource != 2);
    for (size_t i = 0; i < 2; ++i) {
        const auto &scaling = votes.at(votes.size() - 2 + i);
        CHECK(scaling.type == 0x306b6c63 && scaling.resource == 2 && scaling.set == 1 - i);
        CHECK((scaling.kvp == std::vector<uint32_t>{0x62616e45, 4, 1}));
    }
    std::puts("PASS resource_baseline_active_and_sleep_acked_before_scaling");

    const auto count = votes.size();
    CHECK(resources.initialize() == OK && votes.size() == count);
    resources.memory.at(Rx + 8 + resources.memory.at(Rx + 4)) = RemoteID << 16 | 3;
    resources.memory.at(Rx + 4) = (resources.memory.at(Rx + 4) + 8) % PipeLength;
    CHECK(resources.initialize() == Stale && votes.size() == count);
    std::puts("PASS resource_baseline_cached_recheck_detects_close");
}

void testPreflight() {
    {
        Resources resources;
        resources.configure(SleepKHz + 1);
        CHECK(resources.initialize() == Invalid && resources.memory.votes.empty());
        std::puts("PASS resource_baseline_rejects_mismatched_sleep_floor");
    }
    {
        Resources resources;
        resources.configure(SleepKHz, CapKHz + 1);
        CHECK(resources.initialize() == Invalid && resources.memory.votes.empty());
        std::puts("PASS resource_baseline_rejects_clock_cap_mismatch");
    }
    {
        Resources resources;
        resources.configure(SleepKHz, CapKHz, 128);
        CHECK(validateUSBClockBaseline(resources.regulators, 120000000, 60000000) == OK);
        CHECK(validateUSBClockBaseline(resources.regulators, 120000000, 150000000) == Unsupported);
        CHECK(validateUSBClockBaseline(resources.regulators, 120000000, 0) == NotReady);
        CHECK(validateUSBClockBaseline(resources.regulators, 120000000, 90000000) == Unsupported);
        CHECK(resources.prepareUSB(150000000) == Unsupported);
        CHECK(resources.prepareUSB(100000000) == Invalid);
        CHECK(initializeRPMResources(resources.transport, resources.regulators, resources.clocks,
                                     resources.interconnect, true, [] { return Denied; }) == Denied);
        CHECK(resources.memory.votes.empty());
        std::puts("PASS usb_baseline_rejects_uncovered_rates_and_failed_preflight");
    }
}

void testAcknowledgementFailures() {
    {
        Resources resources;
        resources.configure();
        resources.memory.wrongAckFor = 4; // CX sleep, after rails and CX active.
        CHECK(resources.initialize() == TimedOut && resources.memory.votes.size() == 4);
        uint32_t level = 0;
        CHECK(resources.regulators.get(0x1000, 0, level) == OK && level == ActiveCX);
        CHECK(resources.regulators.get(0x1000, 1, level) == Stale);
        CHECK(!resources.regulators.domainsReady() && !resources.clocks.ready());
        CHECK(!resources.interconnect.handoffReady() && !resources.transport.ready());
        CHECK(resources.initialize() == NotReady && resources.memory.votes.size() == 4);
        std::puts("PASS resource_baseline_stale_ack_times_out_without_scaling_or_replay");
    }
    {
        Resources resources;
        resources.configure();
        const auto firstBusVote = 2 + 8 + 2 * RPMHandoffClockCount + 1;
        resources.memory.malformedAckFor = firstBusVote;
        CHECK(resources.initialize() == Stale && resources.memory.votes.size() == firstBusVote);
        CHECK(resources.regulators.domainsReady() && !resources.clocks.ready());
        CHECK(!resources.interconnect.handoffReady() && !resources.transport.ready());
        std::puts("PASS resource_baseline_malformed_ack_prevents_global_scaling");
    }
}

void testInvalidHandoffs() {
    for (uint32_t flags : {channel.flags & ~RPMTransportHandoff::Drained, channel.flags | 8}) {
        SharedMemory memory;
        RPMTransport transport;
        auto bad = channel;
        bad.flags = flags;
        CHECK(transport.adopt(memory.access(), RamBytes, bad) == Invalid && !memory.writes);
    }
    {
        SharedMemory memory;
        RPMTransport transport;
        auto bad = channel;
        bad.version = 2;
        CHECK(transport.adopt(memory.access(), RamBytes, bad) == Invalid && !memory.writes);
    }
    std::puts("PASS transport_handoff_rejects_version_and_flags");

    const struct { uint32_t offset, value; const char *name; } malformed[] = {
        {TOC + 24, Tx + PipeLength, "PASS transport_rejects_fifo_cursor_overlap"},
        {TOC + 20, 0x61703272, "PASS transport_rejects_duplicate_fifo"},
        {TOC + 24, TOC - PipeLength, "PASS transport_rejects_fifo_out_of_range"},
        {TOC + 28, PipeLength + 1, "PASS transport_rejects_malformed_fifo_length"},
    };
    for (const auto &test : malformed) {
        SharedMemory memory;
        RPMTransport transport;
        memory.at(test.offset) = test.value;
        CHECK(transport.adopt(memory.access(), RamBytes, channel) == Invalid);
        CHECK(!transport.ready() && !memory.writes && memory.votes.empty());
        std::puts(test.name);
    }

    RPMRegulators regulators;
    RPMClockHandoff clocks;
    RPMInterconnect interconnect;
    CHECK(regulators.configureDomain(0x1000, ActiveCX, SleepCX));
    CHECK(!regulators.configureDomain(0x1000, 128, 32));
    CHECK(!regulators.configureDomain(0x1004, ActiveCX, SleepCX));
    CHECK(clocks.configure(0, ActiveKHz, SleepKHz) && !clocks.configure(0, 1, 1));
    CHECK(!clocks.configure(RPMHandoffClockCount, ActiveKHz, SleepKHz));
    CHECK(interconnect.configure(0x2000, CapKHz * 1000, ActiveKHz * 1000, SleepKHz * 1000));
    CHECK(!interconnect.configure(0x2000, CapKHz * 1000, ActiveKHz * 1000, SleepKHz * 1000));
    CHECK(!interconnect.configure(0x2001, CapKHz * 1000, (CapKHz + 1) * 1000, SleepKHz * 1000));
    std::puts("PASS resource_policy_rejects_duplicate_and_out_of_range_entries");
}
}

int main() {
    testAdmission();
    testPreflight();
    testAcknowledgementFailures();
    testInvalidHandoffs();
}
