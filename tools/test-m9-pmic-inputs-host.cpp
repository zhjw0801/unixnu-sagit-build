// SPDX-License-Identifier: GPL-2.0-only
#include <PMICInputs.h>
#include <ButtonState.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <tuple>
#include <utility>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace QcomPMICInput;
constexpr Button Power{0x30, 0, 0, 0, 15};
constexpr Button Up{0xe9, 1, 0, 6, 15};
constexpr Button Down{0xea, 0, 0, 1, 15};
constexpr std::array Buttons{Power, Up, Down};
constexpr uint64_t Millisecond = 1000000;

struct Bus {
    using Register = std::pair<unsigned, unsigned>;
    using Write = std::tuple<unsigned, unsigned, std::vector<uint8_t>>;
    std::map<Register, uint8_t> registers;
    std::vector<Write> writes;
    unsigned reads = 0;

    bool read(unsigned sid, unsigned address, uint8_t *bytes, unsigned count) {
        ++reads;
        for (unsigned i = 0; i < count; ++i) {
            auto reg = registers.find({sid, address + i});
            if (reg == registers.end()) return false;
            bytes[i] = reg->second;
        }
        return true;
    }

    bool write(unsigned sid, unsigned address, const uint8_t *bytes, unsigned count) {
        writes.emplace_back(sid, address, std::vector<uint8_t>(bytes, bytes + count));
        for (unsigned i = 0; i < count; ++i)
            registers[{sid, address + i}] = bytes[i];
        return true;
    }

    uint8_t &operator[](unsigned address) { return registers[{0, address}]; }
};

auto irqLine(const IRQ &r) { return std::make_tuple(r.sid, r.peripheral, r.bit); }

void sagitButtonIRQMapping() {
    constexpr std::array<IRQ, 3> expected{{{0, 0x08, 0, 3}, {0, 0xc5, 0, 3}, {0, 0x08, 1, 3}}};
    for (unsigned i = 0; i < Buttons.size(); ++i) {
        CHECK(valid(Buttons[i]));
        const auto irq = interrupt(Buttons[i]);
        CHECK(valid(irq) && irqLine(irq) == irqLine(expected[i]) && irq.trigger == 3);
        for (unsigned j = 0; j < i; ++j)
            CHECK(irqLine(irq) != irqLine(interrupt(Buttons[j])));
    }

    // QcomPMIC::start rejects registrations that share this tuple.
    const Button alias{Down.usage, Power.kind, Power.sid, Power.line, 100};
    CHECK(valid(alias) && irqLine(interrupt(alias)) == irqLine(interrupt(Power)));
    CHECK(irqLine(interrupt(Button{0x30, 0, 1, 0, 15})) != irqLine(interrupt(Power)));
}

void invalidEntriesAndBoundaries() {
    Bus bus;
    Hardware<Bus> hardware(bus);
    for (const unsigned trigger : {1u, 2u, 3u, 4u, 8u})
        CHECK(valid(IRQ{15, 255, 7, trigger}));
    for (const IRQ &irq : {
             IRQ{16, 255, 7, 3}, IRQ{15, 256, 7, 3}, IRQ{15, 255, 8, 3},
             IRQ{0, 8, 0, 0}, IRQ{0, 8, 0, 5}, IRQ{0, 8, 0, 6},
             IRQ{0, 8, 0, 7}, IRQ{0, 8, 0, 9}, IRQ{0, 8, 0, UINT32_MAX},
         }) {
        CHECK(!valid(irq) && !hardware.configureIRQ(irq));
        CHECK(!hardware.mask(irq) && !hardware.ack(irq) && !hardware.unmask(irq));
        CHECK(!hardware.exclusive(irq, 0xff));
    }
    CHECK(valid(Button{0x30, 0, 15, 1, 1}));
    CHECK(valid(Button{0xe9, 1, 15, 1, 100}));
    CHECK(valid(Button{0xea, 1, 15, 26, 100}));
    CHECK(irqLine(interrupt(Button{0xe9, 1, 15, 26, 100})) == std::make_tuple(15u, 0xd9u, 0u));
    for (const Button &b : {
             Button{0xeb, 0, 0, 0, 15}, Button{0x30, 2, 0, 0, 15}, Button{0x30, 0, 16, 0, 15},
             Button{0x30, 0, 0, 2, 15}, Button{0xe9, 1, 0, 0, 15}, Button{0xe9, 1, 0, 27, 15},
             Button{0x30, 0, 0, 0, 0}, Button{0x30, 0, 0, 0, 101},
         }) {
        bool down = true;
        CHECK(!valid(b) && !hardware.prepareButton(b) && !hardware.readButton(b, down));
        CHECK(down);
    }
    CHECK(bus.reads == 0 && bus.writes.empty());
}

void configureAndOwnIRQs() {
    struct Trigger { unsigned value; std::array<uint8_t, 3> expected; };
    for (const Trigger &trigger : {
             Trigger{1, {0xad, 0xbd, 0xc5}}, Trigger{2, {0xad, 0xb5, 0xcd}},
             Trigger{3, {0xad, 0xbd, 0xcd}}, Trigger{4, {0xa5, 0xbd, 0xc5}},
             Trigger{8, {0xa5, 0xb5, 0xcd}},
         }) {
        Bus bus;
        Hardware<Bus> hardware(bus);
        bus[0x811] = 0xad;
        bus[0x812] = 0xbd;
        bus[0x813] = 0xcd;
        IRQ irq{0, 8, 3, trigger.value};
        CHECK(hardware.configureIRQ(irq) && hardware.unmask(irq));
        CHECK((bus.writes == std::vector<Bus::Write>{{0, 0x816, {8}}, {0, 0x814, {8}},
            {0, 0x811, {trigger.expected.begin(), trigger.expected.end()}}, {0, 0x815, {8}}}));
        CHECK(hardware.exclusive(irq, 8));
        CHECK(!hardware.exclusive(irq, 0));
        bus[0x815] = 9;
        CHECK(!hardware.exclusive(irq, 8) && hardware.exclusive(irq, 9));
    }
}

void ponInputs() {
    Bus bus;
    Hardware<Bus> hardware(bus);
    bus[0x805] = 4;
    bus[0x870] = 0xa0;
    CHECK(hardware.prepareButton(Power) && hardware.prepareButton(Down));
    CHECK(hardware.prepareButton(Power) && hardware.prepareButton(Down));
    CHECK((bus.writes == std::vector<Bus::Write>{{0, 0x870, {0xa2}}, {0, 0x870, {0xa3}}}));
    for (unsigned bits = 0; bits < 4; ++bits) {
        bus[0x810] = 0xfc | bits;
        bool power = false, down = false;
        CHECK(hardware.readButton(Power, power) && power == bool(bits & 1));
        CHECK(hardware.readButton(Down, down) && down == bool(bits & 2));
    }
    bus[0x805] = 2;
    CHECK(!hardware.prepareButton(Power) && bus.writes.size() == 2);
    bus.registers.erase({0, 0x810});
    bool power = true;
    CHECK(!hardware.readButton(Power, power) && power);
}

void gpio6ActiveLow() {
    for (const uint8_t subtype : {0x01, 0x10}) {
        Bus bus;
        Hardware<Bus> hardware(bus);
        bus[0xc504] = 0x10;
        bus[0xc505] = subtype;
        bus[0xc546] = 0xa5;
        bus[0xc542] = 0x53;
        bus[0xc540] = 0;
        CHECK(hardware.prepareButton(Up));
        std::vector<Bus::Write> expected{{0, 0xc546, {0x25}}, {0, 0xc542, {0x50}}, {0, 0xc543, {0}}};
        expected.emplace_back(0, subtype == 0x10 ? 0xc544 : 0xc540, std::vector<uint8_t>{0});
        expected.emplace_back(0, 0xc546, std::vector<uint8_t>{0xa5});
        CHECK(bus.writes == expected);
        for (unsigned high : {1u, 0u, 1u}) {
            bool down = bool(high);
            bus[0xc510] = 0xa0 | high;
            CHECK(hardware.readButton(Up, down) && down == !high);
        }
        bus[0xc546] = 0x25;
        bool down = true;
        CHECK(!hardware.readButton(Up, down) && down);
        bus[0xc546] = 0xa5;
        bus[0xc505] = 0x14;
        CHECK(!hardware.prepareButton(Up) && !hardware.readButton(Up, down));
        CHECK(down && bus.writes == expected);
    }
}

void debouncePressAndRelease() {
    Bus bus;
    Hardware<Bus> hardware(bus);
    bus[0xc504] = 0x10;
    bus[0xc505] = 0x10;
    bus[0xc546] = 0x80;
    bus[0xc540] = 0;

    QcomButton::State state;
    for (unsigned i = 0; i < Buttons.size(); ++i)
        state.configure(i, Buttons[i].usage, Buttons[i].debounce);

    auto sample = [&](uint64_t now, uint8_t pon, bool gpioHigh, uint8_t report, bool waiting) {
        bus[0x810] = pon;
        bus[0xc510] = gpioHigh;
        uint32_t raw = 0;
        for (unsigned i = 0; i < Buttons.size(); ++i) {
            bool down = false;
            CHECK(hardware.readButton(Buttons[i], down));
            raw |= unsigned(down) << i;
        }
        bool pending = !waiting;
        CHECK(state.sample(raw, now, pending) == report && pending == waiting);
    };

    sample(0, 0, true, 0, false);
    sample(Millisecond, 1, true, 0, true);
    sample(2 * Millisecond, 0, true, 0, false);
    sample(3 * Millisecond, 1, true, 0, true);
    sample(18 * Millisecond - 1, 1, true, 0, true);
    sample(18 * Millisecond, 1, false, 1, true);
    sample(33 * Millisecond, 3, false, 3, true);
    sample(48 * Millisecond, 2, false, 7, true);
    sample(49 * Millisecond, 3, false, 7, false);
    sample(50 * Millisecond, 0, true, 7, true);
    sample(65 * Millisecond - 1, 0, true, 7, true);
    sample(65 * Millisecond, 0, true, 0, false);
}

void debounceBoundsAndClockRegression() {
    QcomButton::State state;
    state.configure(0, Power.usage, 1);
    state.configure(1, Up.usage, 100);
    state.configure(2, Down.usage, 15);
    bool pending = false;
    CHECK(state.sample(3, 20 * Millisecond, pending) == 0 && pending);
    CHECK(state.sample(3, 10 * Millisecond, pending) == 0 && pending);
    CHECK(state.sample(3, 11 * Millisecond - 1, pending) == 0 && pending);
    CHECK(state.sample(3, 11 * Millisecond, pending) == 1 && pending);
    CHECK(state.sample(3, 110 * Millisecond - 1, pending) == 1 && pending);
    CHECK(state.sample(3, 110 * Millisecond, pending) == 3 && !pending);
    state.reset();
    CHECK(state.sample(0, 110 * Millisecond, pending) == 0 && !pending);
}
}

int main() {
    struct Case { const char *name; void (*run)(); };
    for (const auto &test : {
             Case{"sagit_button_irq_mapping", sagitButtonIRQMapping},
             Case{"invalid_entries_and_boundaries", invalidEntriesAndBoundaries},
             Case{"configure_and_own_irqs", configureAndOwnIRQs},
             Case{"pon_inputs", ponInputs},
             Case{"gpio6_active_low", gpio6ActiveLow},
             Case{"debounce_press_and_release", debouncePressAndRelease},
             Case{"debounce_bounds_and_clock_regression", debounceBoundsAndClockRegression},
         }) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
