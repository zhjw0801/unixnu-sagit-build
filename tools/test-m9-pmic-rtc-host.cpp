// SPDX-License-Identifier: GPL-2.0-only
#include <PMICRTC.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace QcomPower;

constexpr uint32_t Base = 0x6000;
constexpr uint32_t Sentinel = 0xdeadbeef;
constexpr uint64_t Second = 1000000000;

struct Read {
    uint32_t address;
    unsigned size;
    std::array<uint8_t, 4> data{};
    Status status = OK;
};

constexpr Read Enabled{0x6046, 1, {0x80}};

struct Bus {
    explicit Bus(std::initializer_list<Read> script, uint32_t sid = 0)
        : script(script), sid(sid) {}

    Status transfer(uint32_t actualSID, uint32_t address, uint8_t *data,
                    unsigned size, bool write) {
        CHECK(!write && actualSID == sid && next < script.size());
        const auto &read = script[next++];
        CHECK(address == read.address && size == read.size);
        if (read.status == OK)
            std::copy_n(read.data.begin(), size, data);
        return read.status;
    }

    void expect(Status status, uint32_t expected = Sentinel) {
        uint32_t seconds = Sentinel;
        CHECK(readPMICRTC(*this, sid, Base, seconds) == status);
        CHECK(seconds == expected && next == script.size());
    }

    std::vector<Read> script;
    uint32_t sid;
    std::size_t next = 0;
};

void coherentCounter() {
    Bus stable({Enabled, {0x6048, 4, {0x12, 0x34, 0x56, 0x78}}, {0x6048, 1, {0x12}}});
    stable.expect(OK, 0x78563412);
    Bus advanced({Enabled, {0x6048, 4, {0x12, 0x34, 0x56, 0x78}}, {0x6048, 1, {0x13}}}, 15);
    advanced.expect(OK, 0x78563412);
    Bus maximum({Enabled, {0x6048, 4, {0xff, 0xff, 0xff, 0xff}}, {0x6048, 1, {0xff}}});
    maximum.expect(OK, UINT32_MAX);
}

void rolloverRetry() {
    constexpr Read Torn{0x6048, 4, {0xff, 0x34, 0x56, 0x78}};
    constexpr Read Wrapped{0x6048, 1, {0x00}};
    Bus lowByte({Enabled, Torn, Wrapped, {0x6048, 4, {0x00, 0x35, 0x56, 0x78}}, Wrapped});
    lowByte.expect(OK, 0x78563500);
    constexpr Read Max{0x6048, 4, {0xff, 0xff, 0xff, 0xff}};
    constexpr Read Zero{0x6048, 4, {}};
    Bus lastAttempt({Enabled, Max, Wrapped, Max, Wrapped, Zero, Wrapped});
    lastAttempt.expect(OK, 0);
    Bus exhausted({Enabled, Torn, Wrapped, Torn, Wrapped, Torn, Wrapped});
    exhausted.expect(Busy);
}

void invalidAndDisabled() {
    Bus unused({});
    uint32_t seconds = Sentinel;
    CHECK(readPMICRTC(unused, 16, Base, seconds) == Invalid);
    CHECK(readPMICRTC(unused, UINT32_MAX, Base, seconds) == Invalid);
    CHECK(readPMICRTC(unused, 0, Base - 1, seconds) == Invalid);
    CHECK(readPMICRTC(unused, 0, Base + 1, seconds) == Invalid);
    CHECK(seconds == Sentinel && unused.next == 0);
    Bus disabled({{0x6046, 1, {0x7f}}});
    disabled.expect(NotReady);
}

void readFailurePropagation() {
    Bus control({{0x6046, 1, {}, Denied}});
    control.expect(Denied);
    Bus bulk({Enabled, {0x6048, 4, {}, TimedOut}});
    bulk.expect(TimedOut);
    Bus low({Enabled, {0x6048, 4, {0xaa, 0xbb, 0xcc, 0xdd}}, {0x6048, 1, {}, Failed}});
    low.expect(Failed);
    Bus retry({Enabled, {0x6048, 4, {0xff}}, {0x6048, 1, {0x00}}, {0x6048, 4, {}, Stale}});
    retry.expect(Stale);
}

void expectTime(const RTCCalendar &clock, uint64_t uptime, uint64_t sec, uint32_t ns) {
    uint64_t actualSec = Sentinel;
    uint32_t actualNS = Sentinel;
    CHECK(clock.get(uptime, actualSec, actualNS));
    CHECK(actualSec == sec && actualNS == ns);
}

void calendarReanchorsAndCarries() {
    RTCCalendar clock;
    CHECK(clock.set(200, 999999999, 10 * Second));
    expectTime(clock, 10 * Second, 200, 999999999);
    expectTime(clock, 10 * Second + 1, 201, 0);
    expectTime(clock, 13 * Second + 20, 204, 19);
    CHECK(clock.set(350, 2, 14 * Second));
    expectTime(clock, 15 * Second, 351, 2);
    CHECK(clock.set(100, 0, 15 * Second));
    expectTime(clock, 15 * Second, 100, 0);
    expectTime(clock, 17 * Second + 3, 102, 3);
}

void calendarBoundsPreserveOutputs() {
    RTCCalendar clock;
    CHECK(clock.set(UINT64_MAX - 1, 999999999, 42));
    CHECK(!clock.set(10, 1000000000, 0));
    CHECK(!clock.set(10, UINT32_MAX, 0));
    expectTime(clock, 42, UINT64_MAX - 1, 999999999);
    expectTime(clock, 43, UINT64_MAX, 0);
    expectTime(clock, 42 + Second, UINT64_MAX, 999999999);
    for (const uint64_t uptime : {UINT64_C(41), 43 + Second, 42 + 2 * Second}) {
        uint64_t seconds = Sentinel;
        uint32_t ns = Sentinel;
        CHECK(!clock.get(uptime, seconds, ns));
        CHECK(seconds == Sentinel && ns == Sentinel);
    }
    CHECK(clock.set(0, 0, 0));
    expectTime(clock, UINT64_MAX, 18446744073ULL, 709551615);
}
}

int main() {
    struct Case { const char *name; void (*run)(); };
    for (const auto &test : {
             Case{"coherent_counter", coherentCounter},
             Case{"rollover_retry_and_exhaustion", rolloverRetry},
             Case{"invalid_address_and_disabled", invalidAndDisabled},
             Case{"read_failure_propagation", readFailurePropagation},
             Case{"calendar_reanchors_and_carries", calendarReanchorsAndCarries},
             Case{"calendar_bounds_preserve_outputs", calendarBoundsPreserveOutputs},
         }) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
