// SPDX-License-Identifier: GPL-2.0-only
#include <PMI8998HapticsHardware.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <utility>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace PMI8998Haptic;
constexpr uint64_t MS = 1000000;
constexpr uint64_t Start = 100 * MS;
constexpr uint8_t StatusReg = 0x0a, Enable = 0x46, Play = 0x70,
                  Voltage = 0x51, Unlock = 0xd0, Test2 = 0xe3;

struct Bus {
    std::array<uint8_t, 3> identity{1, 0x51, 0x15};
    std::array<uint8_t, 256> reg{};
    std::vector<std::pair<uint8_t, uint8_t>> writes;
    unsigned reads = 0;
    int failReadAt = -1, failWriteAt = -1, ignoreWriteAt = -1;
    bool identityReadable = true, unlocked = false;

    Bus() {
        reg[Enable] = 0x12;
        reg[Play] = 0x35;
        reg[Test2] = 0xaa;
        reg[Voltage] = 0xc1;
        reg[0x55] = 0xf0;
    }

    bool read(uint8_t sid, uint16_t address, uint8_t *data, unsigned count) {
        ++reads;
        unlocked = false;
        if (sid == 2) {
            CHECK(address == 0x0103 && count == 3);
            if (!identityReadable) return false;
            for (unsigned i = 0; i < identity.size(); ++i) data[i] = identity[i];
            return true;
        }
        CHECK(sid == 3 && address >= 0xc000 && address <= 0xc0ff && count == 1);
        const auto offset = uint8_t(address);
        if (offset == failReadAt) return false;
        *data = reg[offset];
        return true;
    }

    bool write(uint8_t sid, uint16_t address, uint8_t *data, unsigned count) {
        CHECK(sid == 3 && address >= 0xc000 && address <= 0xc0ff && count == 1);
        const auto offset = uint8_t(address);
        if (offset == Test2) CHECK(unlocked);
        unlocked = offset == Unlock && *data == 0xa5;
        writes.emplace_back(offset, *data);
        if (offset == failWriteAt) return false;
        if (offset != ignoreWriteAt) reg[offset] = *data;
        return true;
    }
};

Config ownedConfig() {
    Config config;
    config.flags = 1;
    return config;
}

struct Fixture {
    Bus bus;
    Config config;
    Hardware hardware;

    explicit Fixture(Config settings = ownedConfig()) : config(settings) {
        CHECK(hardware.initialize(bus, config, Start) == Result::Success);
    }

    void pulse(uint32_t duration = 50, uint32_t level = 1000) {
        CHECK(hardware.play(bus, Start, duration, level) == Result::Success);
        CHECK(hardware.currentState() == State::Playing && hardware.pending());
        CHECK((bus.reg[Play] & 0x80) && (bus.reg[Enable] & 0x80) && !hardware.knownOff());
    }

    void checkBlanked() const {
        CHECK(bus.reg[Play] == 0x35 && bus.reg[Enable] == 0);
        CHECK(hardware.knownOff() && !hardware.pending());
        CHECK(hardware.requestedStrength() == 0 && hardware.appliedMV() == 0);
        CHECK(hardware.remainingMS(Start) == 0);
    }
};

void configAndOwnership() {
    Bus bus;
    Hardware hardware;
    const Config unowned;
    CHECK(unowned.valid() && !unowned.owned());
    CHECK(hardware.initialize(bus, unowned, Start) == Result::Invalid);
    CHECK(hardware.play(bus, Start, 5, 1) == Result::NotReady);
    CHECK(hardware.stop(bus, Start) == Result::Success);
    CHECK(hardware.quiesce(bus, false) == Result::Success);
    CHECK(hardware.currentState() == State::Uninitialized && !hardware.isInitialized());

    struct Setting {
        uint32_t Config::*field;
        uint32_t value;
    };
    for (const auto &setting : std::array<Setting, 13>{{
             {&Config::version, 0}, {&Config::version, 2}, {&Config::flags, 2},
             {&Config::flags, 3}, {&Config::sid, 2}, {&Config::base, 0xc100},
             {&Config::periodUS, 4999}, {&Config::periodUS, 5001},
             {&Config::maximumMV, 115}, {&Config::maximumMV, 3249},
             {&Config::maximumMV, 117}, {&Config::currentMA, 600},
             {&Config::maximumMS, 4}}}) {
        Config invalid = ownedConfig();
        invalid.*setting.field = setting.value;
        CHECK(!invalid.valid() && !invalid.owned());
        CHECK(hardware.initialize(bus, invalid, Start) == Result::Invalid);
    }
    auto overlong = ownedConfig();
    overlong.maximumMS = 15001;
    CHECK(!overlong.valid());
    CHECK(hardware.initialize(bus, overlong, Start) == Result::Invalid);
    CHECK(bus.reads == 0 && bus.writes.empty());

    const auto high = ownedConfig();
    CHECK(high.valid() && high.owned());
    auto low = high;
    low.maximumMV = 116;
    low.currentMA = 400;
    low.maximumMS = 5;
    CHECK(low.valid() && low.owned());
    Fixture atMinimum(low);
    atMinimum.pulse(5, 1000);
    CHECK(atMinimum.hardware.appliedMV() == 116 && (atMinimum.bus.reg[0x52] & 1) == 0);
    CHECK(atMinimum.hardware.play(atMinimum.bus, Start, 6, 1000) == Result::Invalid);
}

void identityAndBusyBind() {
    for (const auto id : std::array<std::array<uint8_t, 3>, 4>{{
             {0, 0x51, 0x15}, {3, 0x51, 0x15}, {1, 0x50, 0x15}, {1, 0x51, 0x14}}}) {
        Bus bus;
        Hardware hardware;
        bus.identity = id;
        CHECK(hardware.initialize(bus, ownedConfig(), Start) == Result::WrongChip);
        CHECK(bus.writes.empty() && !hardware.isInitialized());
    }
    for (const uint8_t offset : {Enable, Play, StatusReg}) {
        Bus bus;
        Hardware hardware;
        bus.reg[offset] |= offset == StatusReg ? 2 : 0x80;
        CHECK(hardware.initialize(bus, ownedConfig(), Start) == Result::Busy);
        CHECK(hardware.quiesce(bus, false) == Result::Success);
        CHECK(bus.writes.empty() && !hardware.isInitialized());
    }
    Bus bus;
    Hardware hardware;
    bus.identityReadable = false;
    CHECK(hardware.initialize(bus, ownedConfig(), Start) == Result::IOFailure);
    CHECK(bus.writes.empty() && !hardware.isInitialized());
    bus.identityReadable = true;
    bus.identity[0] = 2;
    CHECK(hardware.initialize(bus, ownedConfig(), Start) == Result::Success);
}

void lraConfiguration() {
    Fixture f;
    CHECK(f.hardware.isInitialized() && f.hardware.knownOff());
    CHECK(f.hardware.currentState() == State::Idle && f.hardware.lastResult() == Result::Success);
    CHECK(!f.hardware.pending() && f.hardware.remainingMS(Start) == 0);
    CHECK((f.bus.writes.at(0) == std::make_pair(Unlock, uint8_t(0xa5))));
    CHECK((f.bus.writes.at(1) == std::make_pair(Test2, uint8_t(0x2a))));
    CHECK(f.bus.reg[0x54] == 0xe8 && f.bus.reg[0x55] == 0xf3); // 200 Hz, 5 us steps
    CHECK(f.bus.reg[Voltage] == 0xf9 && (f.bus.reg[0x52] & 1) == 1);
    CHECK((f.bus.reg[0x4c] & 1) == 0 && (f.bus.reg[0x48] & 1) == 1);
    CHECK(f.bus.reg[0x5c] == 0x0b && f.bus.reg[Enable] == 0x12 && f.bus.reg[Play] == 0x35);
}

void pulseBounds() {
    Fixture f;
    const auto writes = f.bus.writes.size();
    const auto reads = f.bus.reads;
    CHECK(f.hardware.play(f.bus, Start, 4, 1) == Result::Invalid);
    CHECK(f.hardware.play(f.bus, Start, 15001, 1) == Result::Invalid);
    CHECK(f.hardware.play(f.bus, Start, 5, 0) == Result::Invalid);
    CHECK(f.hardware.play(f.bus, Start, 5, 1001) == Result::Invalid);
    CHECK(f.hardware.play(f.bus, Start - 1, 5, 1) == Result::Invalid);
    CHECK(f.hardware.play(f.bus, UINT64_MAX - 30 * MS + 1, 5, 1) == Result::Invalid);
    CHECK(f.bus.writes.size() == writes && f.bus.reads == reads);

    f.pulse(5, 1);
    CHECK(f.hardware.requestedStrength() == 1 && f.hardware.appliedMV() == 116);
    CHECK(f.bus.reg[Voltage] == 0xc3);
    CHECK(f.hardware.remainingMS(Start) == 5 && f.hardware.remainingMS(Start + 5 * MS - 1) == 1);
    CHECK(f.hardware.remainingMS(Start + 5 * MS) == 0);
    const auto playingWrites = f.bus.writes.size();
    CHECK(f.hardware.initialize(f.bus, f.config, Start) == Result::Busy);
    CHECK(f.hardware.play(f.bus, Start, 5, 1000) == Result::Busy);
    CHECK(f.bus.writes.size() == playingWrites);

    Fixture maximum;
    maximum.pulse(15000, 1000);
    CHECK(maximum.hardware.requestedStrength() == 1000 && maximum.hardware.appliedMV() == 3248);
    CHECK(maximum.hardware.remainingMS(Start) == 15000);
}

void voltageCeilingAndQuantization() {
    auto config = ownedConfig();
    config.maximumMV = 928;
    config.maximumMS = 40;
    Fixture f(config);
    CHECK(f.hardware.play(f.bus, Start, 41, 1000) == Result::Invalid);
    f.pulse(40, 999);
    CHECK(f.hardware.appliedMV() == 812 && (f.bus.reg[Voltage] & 0x3e) == 0x0e);
    CHECK(f.hardware.quiesce(f.bus, false) == Result::Success);
    f.pulse(40, 1000);
    CHECK(f.hardware.appliedMV() == 928 && (f.bus.reg[Voltage] & 0x3e) == 0x10);
}

void stopAndBlank() {
    Fixture f;
    f.pulse();
    CHECK(f.hardware.stop(f.bus, Start + MS) == Result::Success);
    CHECK(f.hardware.currentState() == State::Braking && f.hardware.pending());
    CHECK(f.hardware.appliedMV() == 0 && f.hardware.requestedStrength() == 0);
    CHECK(f.bus.reg[Play] == 0x35 && (f.bus.reg[Enable] & 0x80));
    CHECK(!f.hardware.knownOff());
    CHECK(f.hardware.stop(f.bus, Start + 2 * MS) == Result::Success);
    CHECK(f.hardware.advance(f.bus, Start + 26 * MS - 1) == Result::Success);
    CHECK(f.hardware.currentState() == State::Braking);
    CHECK(f.hardware.advance(f.bus, Start + 26 * MS) == Result::Success);
    CHECK(f.hardware.currentState() == State::Idle);
    f.checkBlanked();
}

void naturalDeadlineAndResonance() {
    Fixture shortPulse;
    shortPulse.pulse(20, 1000);
    CHECK(shortPulse.hardware.advance(shortPulse.bus, Start + 20 * MS) == Result::Success);
    CHECK(shortPulse.hardware.currentState() == State::Braking && shortPulse.bus.reg[Test2] == 0x2a);
    CHECK(shortPulse.hardware.advance(shortPulse.bus, Start + 45 * MS) == Result::Success);
    shortPulse.checkBlanked();

    Fixture lateTick;
    lateTick.pulse(21, 1000);
    CHECK(lateTick.hardware.advance(lateTick.bus, Start + 21 * MS) == Result::Success);
    CHECK(lateTick.hardware.currentState() == State::Braking && lateTick.bus.reg[Test2] == 0x2a);

    Fixture f;
    f.pulse(21, 1000);
    CHECK(f.hardware.advance(f.bus, Start + 20 * MS - 1) == Result::Success);
    CHECK(f.bus.reg[Test2] == 0x2a);
    CHECK(f.hardware.advance(f.bus, Start + 20 * MS) == Result::Success);
    CHECK(f.hardware.currentState() == State::Playing && f.bus.reg[Test2] == 0xaa);
    f.bus.reg[StatusReg] = 0x10;
    CHECK(f.hardware.advance(f.bus, Start + 20 * MS + 1) == Result::ResonanceError);
    CHECK(f.hardware.currentState() == State::Fault);
    f.checkBlanked();
}

void shortCircuitAndLatchedFault() {
    Bus bus;
    Hardware hardware;
    bus.reg[StatusReg] = 8;
    CHECK(hardware.initialize(bus, ownedConfig(), Start) == Result::ShortCircuit);
    CHECK(hardware.currentState() == State::Fault && hardware.knownOff());
    CHECK(!hardware.isInitialized() && bus.reg[Enable] == 0 && bus.reg[Play] == 0x35);

    Fixture f;
    f.pulse();
    f.bus.reg[StatusReg] = 8;
    CHECK(f.hardware.advance(f.bus, Start + MS) == Result::ShortCircuit);
    CHECK(f.hardware.currentState() == State::Fault && f.hardware.lastResult() == Result::ShortCircuit);
    f.checkBlanked();
    f.bus.reg[StatusReg] = 0;
    const auto writes = f.bus.writes.size();
    CHECK(f.hardware.play(f.bus, Start + MS, 5, 1) == Result::Faulted);
    CHECK(f.hardware.initialize(f.bus, f.config, Start + MS) == Result::Faulted);
    CHECK(f.bus.writes.size() == writes);
    CHECK(f.hardware.stop(f.bus, Start + MS) == Result::ShortCircuit);
    CHECK(f.hardware.quiesce(f.bus, true) == Result::ShortCircuit);
    CHECK(f.hardware.currentState() == State::Fault);
}

void failedOutputCut() {
    Fixture playWrite;
    playWrite.pulse();
    playWrite.bus.failWriteAt = Play;
    playWrite.bus.writes.clear();
    CHECK(playWrite.hardware.quiesce(playWrite.bus, false) == Result::IOFailure);
    CHECK((playWrite.bus.writes == std::vector<std::pair<uint8_t, uint8_t>>{
        {Play, 0x35}, {Enable, 0}, {Play, 0x35}, {Enable, 0}}));
    CHECK(playWrite.bus.reg[Enable] == 0 && (playWrite.bus.reg[Play] & 0x80));
    CHECK(playWrite.hardware.knownOff() && playWrite.hardware.currentState() == State::Fault);

    Fixture unreadable;
    unreadable.pulse();
    unreadable.bus.failReadAt = Enable;
    CHECK(unreadable.hardware.quiesce(unreadable.bus, false) == Result::IOFailure);
    CHECK(unreadable.bus.reg[Enable] == 0 && unreadable.bus.reg[Play] == 0x35);
    CHECK(!unreadable.hardware.knownOff() && unreadable.hardware.currentState() == State::Fault);

    Fixture lostWrite;
    lostWrite.bus.ignoreWriteAt = Play;
    CHECK(lostWrite.hardware.play(lostWrite.bus, Start, 50, 1000) == Result::IOFailure);
    CHECK(lostWrite.hardware.currentState() == State::Fault);
    lostWrite.checkBlanked();
}

void suspendAndTimerFailures() {
    Fixture suspended;
    suspended.pulse();
    CHECK(suspended.hardware.quiesce(suspended.bus, true) == Result::Success);
    CHECK(suspended.hardware.currentState() == State::Suspended);
    suspended.checkBlanked();
    CHECK(suspended.hardware.play(suspended.bus, Start, 5, 1) == Result::NotReady);
    CHECK(suspended.hardware.initialize(suspended.bus, suspended.config, Start + MS) == Result::Success);
    CHECK(suspended.hardware.currentState() == State::Idle && suspended.hardware.knownOff());

    Fixture timer;
    timer.pulse();
    CHECK(timer.hardware.timerFailure(timer.bus) == Result::IOFailure);
    CHECK(timer.hardware.currentState() == State::Fault);
    timer.checkBlanked();

    Fixture backwards;
    backwards.pulse();
    CHECK(backwards.hardware.advance(backwards.bus, Start - 1) == Result::Invalid);
    CHECK(backwards.hardware.currentState() == State::Fault);
    backwards.checkBlanked();

    Fixture overflow;
    CHECK(overflow.hardware.play(overflow.bus, UINT64_MAX - 30 * MS, 5, 1000) == Result::Success);
    CHECK(overflow.hardware.stop(overflow.bus, UINT64_MAX - 25 * MS + 1) == Result::Invalid);
    CHECK(overflow.hardware.currentState() == State::Fault);
    overflow.checkBlanked();
}
}

int main() {
    const std::pair<const char *, void (*)()> cases[] = {
        {"config_and_ownership", configAndOwnership},
        {"identity_and_busy_bind", identityAndBusyBind},
        {"lra_configuration", lraConfiguration},
        {"pulse_bounds", pulseBounds},
        {"voltage_ceiling_and_quantization", voltageCeilingAndQuantization},
        {"stop_and_blank", stopAndBlank},
        {"natural_deadline_and_resonance", naturalDeadlineAndResonance},
        {"short_circuit_and_latched_fault", shortCircuitAndLatchedFault},
        {"failed_output_cut", failedOutputCut},
        {"suspend_and_timer_failures", suspendAndTimerFailures},
    };
    for (const auto &test : cases) {
        test.second();
        std::printf("PASS %s\n", test.first);
    }
}
