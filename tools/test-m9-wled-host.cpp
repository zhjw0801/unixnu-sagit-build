#include <PMI8998WLEDHardware.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {
using PMI8998Backlight::Config;
using PMI8998Backlight::Hardware;
using namespace QcomPower;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            std::exit(1);                                                       \
        }                                                                       \
    } while (false)

constexpr Config GoodConfig{1, 3, 42, 3, 0xd800, 0xd900, 3, 1200};
constexpr uint16_t Identity = 0x0104, FaultStatus = 0xd810, Module = 0xd846;
constexpr uint16_t Sinks = 0xd946, Sync = 0xd947, Dim = 0xd94a;
constexpr uint16_t String0 = 0xd957, String1 = 0xd967;
constexpr uint32_t Inherited = 0x2c1;

struct Event {
    enum class Kind { Write, Delay };
    Kind kind;
    uint16_t address;
    unsigned value, bytes;

    static Event write(uint16_t address, unsigned value, unsigned bytes = 1) {
        return {Kind::Write, address, value, bytes};
    }

    static Event delay(unsigned us) { return {Kind::Delay, 0, us, 0}; }

    bool operator==(const Event &other) const {
        return kind == other.kind && address == other.address && value == other.value &&
               bytes == other.bytes;
    }
};

struct FakeBus {
    std::array<uint8_t, 65536> registers{};
    std::vector<Event> events;
    bool controlIRQ = true, sinkIRQ = true;
    uint16_t failWrite = 0, corruptReadback = 0;
    bool readbackArmed = false;

    FakeBus() {
        registers[Identity] = 0x51;
        registers[Identity + 1] = 0x15;
        registers[Module] = 0xa5;
        registers[Sinks] = 0x30;
        registers[Sync] = 0xa7;  // Both owned bits are already asserted.
        registers[0xd950] = registers[0xd960] = 0x80;
        registers[String0] = registers[String1] = 0xc1;
        registers[String0 + 1] = 0xb2;
        registers[String1 + 1] = 0xe2;
    }

    bool irqChannel(unsigned sid, unsigned peripheral, uint16_t &apid) {
        CHECK(sid == 3);
        CHECK(peripheral == 0xd8 || peripheral == 0xd9);
        apid = uint16_t(peripheral);
        return peripheral == 0xd8 ? controlIRQ : sinkIRQ;
    }

    Status transfer(unsigned sid, uint16_t address, uint8_t *data, unsigned bytes, bool write) {
        CHECK(sid == (address == Identity ? 2u : 3u));
        CHECK((bytes == 1 || bytes == 2) && address + bytes <= registers.size());
        auto *reg = registers.data() + address;
        if (write) {
            const unsigned value = data[0] | (bytes == 2 ? unsigned(data[1]) << 8 : 0u);
            events.push_back(Event::write(address, value, bytes));
            std::copy_n(data, bytes, reg);
            if (address == corruptReadback)
                readbackArmed = true;
            // Model a bus failure reported after the write already reached the PMIC.
            return address == failWrite ? Failed : OK;
        }
        std::copy_n(reg, bytes, data);
        if (address == corruptReadback && readbackArmed) {
            data[0] ^= 1;
            readbackArmed = false;
        }
        return OK;
    }

    void delay(unsigned us) { events.push_back(Event::delay(us)); }
};

void pass(const char *name) {
    std::printf("PASS %s\n", name);
}

void checkState(const Hardware &hardware, uint32_t cached, uint32_t applied, bool powered,
                bool valid = true) {
    DisplayBacklight::Request state{};
    hardware.state(state);
    CHECK(state.brightness == cached && state.appliedBrightness == applied);
    CHECK(state.power == powered && state.valid == valid);
    CHECK(hardware.available() == valid);
}

void testConfig() {
    CHECK(GoodConfig.valid());
    pass("config_accepts_valid_values");

    struct InvalidField {
        const char *name;
        uint32_t Config::*member;
        uint32_t value;
    };
    const InvalidField fields[] = {
        {"config_rejects_even_sid", &Config::sid, 2},
        {"config_rejects_out_of_range_sid", &Config::sid, 17},
        {"config_rejects_wrong_control", &Config::control, 0xd801},
        {"config_rejects_wrong_sink", &Config::sink, 0xda00},
        {"config_rejects_empty_strings", &Config::strings, 0},
        {"config_rejects_out_of_range_strings", &Config::strings, 0x13},
        {"config_rejects_short_sync_delay", &Config::syncDelayUS, 999},
        {"config_rejects_long_sync_delay", &Config::syncDelayUS, 10001},
    };
    for (const auto &field : fields) {
        auto config = GoodConfig;
        config.*(field.member) = field.value;
        CHECK(!config.valid());
        pass(field.name);
    }
}

void rejectInit(const char *name, FakeBus &bus, Status expected) {
    Hardware hardware;
    CHECK(hardware.initialize(bus, GoodConfig) == expected);
    CHECK(bus.events.empty());
    checkState(hardware, 0, 0, false, false);
    pass(name);
}

void rejectInitRegister(const char *name, uint16_t address, uint8_t value, Status expected) {
    FakeBus bus;
    bus.registers[address] = value;
    rejectInit(name, bus, expected);
}

void testInitialization() {
    rejectInitRegister("init_rejects_wrong_chip_type", Identity, 0x50, Unsupported);
    rejectInitRegister("init_rejects_wrong_chip_subtype", Identity + 1, 0x14, Unsupported);
    FakeBus missingControl;
    missingControl.controlIRQ = false;
    rejectInit("init_rejects_missing_control_irq", missingControl, Denied);
    FakeBus missingSink;
    missingSink.sinkIRQ = false;
    rejectInit("init_rejects_missing_sink_irq", missingSink, Denied);
    rejectInitRegister("init_rejects_9_bit_mode", Dim, 2, NotReady);
    rejectInitRegister("init_rejects_live_ovp", FaultStatus, 2, NotReady);
    rejectInitRegister("init_rejects_live_short", FaultStatus, 4, NotReady);
    rejectInitRegister("init_rejects_mismatched_brightness", String1, 0xc0, Invalid);

    FakeBus bus;
    Hardware hardware;
    CHECK(hardware.initialize(bus, GoodConfig) == OK);
    CHECK(bus.events.empty());
    checkState(hardware, Inherited, Inherited, true);
    pass("init_adopts_inherited_brightness_without_writes");
}

void testBrightnessAndPower() {
    FakeBus bus;
    Hardware hardware;
    CHECK(hardware.initialize(bus, GoodConfig) == OK);
    CHECK(bus.events.empty());
    CHECK(hardware.setBrightness(bus, 0xabc) == OK);
    const std::vector<Event> litUpdate{
        Event::write(String0, 0xbabc, 2), Event::write(String1, 0xeabc, 2),
        Event::write(Sync, 0xa4), Event::delay(1200), Event::write(Sync, 0xa7)
    };
    CHECK(bus.events == litUpdate);
    checkState(hardware, 0xabc, 0xabc, true);
    pass("lit_brightness_preserves_msb_and_pulses_asserted_sync");

    const std::vector<Event> disable{Event::write(Module, 0x25)};
    bus.events.clear();
    CHECK(hardware.setBrightness(bus, 0) == OK);
    CHECK(bus.events == disable && bus.registers[Module] == 0x25);
    checkState(hardware, 0, 0, true);
    pass("zero_brightness_blanks_module");

    bus.events.clear();
    CHECK(hardware.setPower(bus, false) == OK);
    CHECK(hardware.setBrightness(bus, 0x456) == OK);
    CHECK(bus.events.empty() && bus.registers[Module] == 0x25);
    checkState(hardware, 0x456, 0, false);
    pass("off_state_brightness_caches_without_lighting");

    CHECK(hardware.setPower(bus, true) == OK);
    const std::vector<Event> repower{
        Event::write(String0, 0xb456, 2), Event::write(String1, 0xe456, 2),
        Event::write(Sync, 0xa4), Event::delay(1200), Event::write(Sync, 0xa7),
        Event::write(Module, 0xa5), Event::delay(10000)
    };
    CHECK(bus.events == repower && bus.registers[Module] == 0xa5);
    checkState(hardware, 0x456, 0x456, true);
    pass("power_on_applies_cache_with_10000_us_soft_start");
}

enum class Fault { Write, Readback, OVP };

void testFault(const char *name, Fault fault) {
    FakeBus bus;
    Hardware hardware;
    CHECK(hardware.initialize(bus, GoodConfig) == OK);
    Status expected = Failed;
    switch (fault) {
        case Fault::Write: bus.failWrite = String0; break;
        case Fault::Readback: bus.corruptReadback = Sync; break;
        case Fault::OVP: bus.registers[FaultStatus] = 2; expected = NotReady; break;
    }
    CHECK(hardware.setBrightness(bus, 0xabc) == expected);
    CHECK(!hardware.available());
    CHECK(bus.registers[Module] == 0xa5);
    bus.events.clear();
    CHECK(hardware.setPower(bus, true) == Stale);
    CHECK(hardware.setBrightness(bus, 0x123) == Stale);
    CHECK(bus.events.empty());

    CHECK(hardware.setPower(bus, false) == OK);
    const std::vector<Event> disable{Event::write(Module, 0x25)};
    CHECK(bus.events == disable && bus.registers[Module] == 0x25);
    checkState(hardware, Inherited, 0, false, false);
    bus.events.clear();
    bus.failWrite = bus.corruptReadback = 0;
    bus.registers[FaultStatus] = 0;
    CHECK(hardware.setPower(bus, true) == Stale);
    CHECK(hardware.setBrightness(bus, 0x123) == Stale);
    CHECK(bus.events.empty() && bus.registers[Module] == 0x25);
    pass(name);
}
}  // namespace

int main() {
    testConfig();
    testInitialization();
    testBrightnessAndPower();
    testFault("write_failure_latches_fault_but_allows_blanking", Fault::Write);
    testFault("readback_mismatch_latches_fault_but_allows_blanking", Fault::Readback);
    testFault("ovp_latches_fault_but_allows_blanking", Fault::OVP);
    return 0;
}
