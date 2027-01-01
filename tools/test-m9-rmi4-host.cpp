// SPDX-License-Identifier: GPL-2.0-only
#include <RMI4.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <utility>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace RMI4;
using Bytes = std::vector<uint8_t>;
using Transfer = std::pair<uint16_t, size_t>;

constexpr uint16_t F01Query = 0x010, F01Control = 0x030, F01Data = 0x040;
constexpr uint16_t F12PDT = 0x9e9, F12Query = 0x910, F12Control = 0x940;
constexpr uint16_t F12Report = 0x945, F12Data = 0x981;

struct Bus {
    std::map<uint16_t, uint8_t> registers;
    std::vector<Transfer> reads, writes;
    std::optional<uint16_t> failWrite;
    std::vector<unsigned> delays;
    std::function<void()> onDelay;

    void put(uint16_t address, const Bytes &bytes) {
        for (uint8_t byte : bytes)
            registers[address++] = byte;
    }
    bool read(uint16_t address, uint8_t *bytes, size_t size) {
        reads.emplace_back(address, size);
        for (size_t i = 0; i < size; ++i) {
            const auto found = registers.find(address + i);
            if (found == registers.end())
                return false;
            bytes[i] = found->second;
        }
        return true;
    }
    bool write(uint16_t address, const uint8_t *bytes, size_t size) {
        writes.emplace_back(address, size);
        // A failed transaction can already have changed a register.
        if (failWrite == address) {
            registers[address] = bytes[0];
            failWrite.reset();
            return false;
        }
        put(address, Bytes(bytes, bytes + size));
        return true;
    }
    void delayMS(unsigned time) {
        delays.push_back(time);
        if (onDelay)
            onDelay();
    }
};

Bus fixture(uint8_t contacts = 3) {
    Bus bus;
    for (unsigned page = 0; page < 10; ++page)
        bus.put((page << 8) | 0xe9, Bytes(6));
    bus.put(0x0e9, {0x10, 0x20, 0x30, 0x40, 1, 1});
    bus.put(0x0e3, {0, 0, 0, 0, 0x87, 0x55});
    bus.put(0x0dd, Bytes(6));
    bus.put(0x0d7, {0x10, 0x20, 0x30, 0x40, 1, 1}); // ignored after terminator
    bus.put(0x1e9, {0x10, 0x20, 0x30, 0x60, 1, 0x11});
    bus.put(0x1e3, Bytes(6));
    bus.put(0xae9, {0x10, 0x20, 0x30, 0x40, 1, 1}); // beyond scan limit
    bus.put(F12PDT, {0x10, 0x20, 0x40, 0x80, 2, 0x12});
    bus.put(0x9e3, Bytes(6));

    bus.put(F01Query, Bytes(21));
    bus.put(F01Query, {1});
    bus.put(F01Query + 11, {'S', 'A', 'G', 'I', 'T', 0x1f, 0x7f, 'X', 'Y', 'Z'});
    bus.put(F01Control, {0x23, 0x5a, 0xa5});
    bus.put(F01Data, {0, 0x40, 0x06});

    // Query 8 overlaps the control presence read. C8/C9 and C23 select
    // bounds and object configuration, and the last bitmap byte enables Data0/1.
    bus.put(F12Query + 4, {5, 0, 0, 3, 0x80, 0x13, 0});
    // C8 bounds start at +0. C23 at +2 overlaps the packed Y bound.
    bus.put(F12Control, {0x34, 0x02, 1, contacts, 0, 0x55});
    bus.put(F12Data, Bytes(MaxContacts * 8));
    return bus;
}

void object(Bus &bus, unsigned slot, uint8_t type, uint16_t x, uint16_t y) {
    bus.put(F12Data + 8 * slot, {type, uint8_t(x), uint8_t(x >> 8),
                               uint8_t(y), uint8_t(y >> 8), 0x78, 0x0b, 0x0c});
}

bool same(const Contact &a, const Contact &b) {
    return a.active == b.active && a.x == b.x && a.y == b.y &&
           a.pressure == b.pressure && a.width == b.width && a.height == b.height;
}

void expectFrame(const Frame &frame, const Frame &expected) {
    for (unsigned slot = 0; slot < MaxContacts; ++slot)
        CHECK(same(frame.contacts[slot], expected.contacts[slot]));
}

void page_range_and_query_bitmap() {
    CHECK(range(0x0000, 255) && range(0x34fe, 1));
    CHECK(range(0x34ef, 16) && range(0xfffe, 1));
    CHECK(!range(0x0000, 0) && !range(0, 256) && !range(0, SIZE_MAX));
    CHECK(!range(0x34ff, 1) && !range(0x34fe, 2) && !range(0xffff, 2));
    const uint8_t query[]{0xff, 0x81, 0x02, 0x80, 0x80};
    CHECK(present(query, 5, 0) && present(query, 5, 7) && present(query, 5, 9));
    CHECK(present(query, 5, 23) && present(query, 5, 31));
    CHECK(!present(query, 5, 8) && !present(query, 5, 32));
    CHECK(!present(query, 4, 31) && !present(nullptr, 0, 0));
    CHECK(offset(query, 5, 23) == 3 && offset(query, 5, 31) == 4);
    CHECK(le16(query) == 0x81ff);
}

void cross_page_pdt_and_f12_configuration() {
    auto bus = fixture();
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    const std::vector<Transfer> scan{{0x0e9, 6}, {0x0e3, 6}, {0x0dd, 6}, {0x1e9, 6},
        {0x1e3, 6}, {0x2e9, 6}, {0x3e9, 6}, {0x4e9, 6}, {0x5e9, 6}, {0x6e9, 6},
        {0x7e9, 6}, {0x8e9, 6}, {0x9e9, 6}, {0x9e3, 6}};
    CHECK(bus.reads.size() >= scan.size());
    CHECK(std::equal(scan.begin(), scan.end(), bus.reads.begin()));
    CHECK(device.function() == 0x12 && device.contactCount() == 3);
    CHECK(device.reportDataAddress() == F12Data);
    CHECK(device.maxX == 0x234 && device.maxY == 0x301);
    CHECK(std::strcmp(device.product, "SAGIT__XYZ") == 0);
    const std::vector<Transfer> setup{{F12Report, 1}, {F01Control + 1, 2}, {F01Control, 1}};
    CHECK(bus.writes == setup);
    CHECK(bus.registers.at(F12Report) == 0xff);
    CHECK(bus.registers.at(F01Control) == 0xa0);
    CHECK(bus.registers.at(F01Control + 1) == 0x01 && bus.registers.at(F01Control + 2) == 0x06);
}

void f12_control31_and_data1_without_data0() {
    auto bus = fixture();
    bus.put(F12Query + 7, {2, 0x80, 0x92}); // C9/C23/C25/C28/C31, Data1 only
    bus.put(F12Control, {0, 1, 2, 0x57, 0x10, 0x02, 0x20, 0x03});
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    CHECK(device.contactCount() == 2 && device.reportDataAddress() == 0x980);
    CHECK(device.maxX == 0x210 && device.maxY == 0x320);
    CHECK(bus.registers.at(F12Control + 3) == 0xff);
    bus.put(0x980, {1, 0x10, 2, 0x20, 3, 4, 5, 6});
    Frame frame;
    CHECK(device.sample(frame) == Result::Success);
    CHECK(same(frame.contacts[0], Contact{true, 0x210, 0x320, 4, 5, 6}));
}

void f12_decode_lift_and_neutral() {
    auto bus = fixture();
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    object(bus, 0, 1, 0x234, 0x301);
    object(bus, 1, 6, 0, 0);
    object(bus, 2, 3, 0xffff, 0xffff); // ignored non-finger despite invalid coordinates
    Frame frame;
    CHECK(device.sample(frame) == Result::Success);
    Frame expected;
    expected.contacts[0] = {true, 0x234, 0x301, 0x78, 0x0b, 0x0c};
    expected.contacts[1] = {true, 0, 0, 0x78, 0x0b, 0x0c};
    expectFrame(frame, expected);
    CHECK(device.lastRawLength == 24 && device.lastRaw[8] == 6 && device.lastRaw[16] == 3);
    CHECK(device.lastStatus[0] == 0 && device.lastStatus[1] == 0x40 && device.lastStatus[2] == 0x06);

    for (const uint8_t inactive : {0, 2, 5, 0xff}) {
        object(bus, 0, inactive, 0xffff, 0xffff);
        CHECK(device.sample(frame) == Result::Success);
        expected.contacts[0] = {};
        expectFrame(frame, expected);
    }
    bus.put(F12Data, Bytes(24));
    CHECK(device.sample(frame) == Result::Success);
    expectFrame(frame, Frame{});
    CHECK(device.sample(frame) == Result::Success);
    expectFrame(frame, Frame{});
}

void f12_coordinate_rejection_preserves_previous_frame() {
    auto bus = fixture();
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    object(bus, 0, 1, 6, 7);
    object(bus, 2, 6, 8, 9);
    Frame frame;
    CHECK(device.sample(frame) == Result::Success);
    const Frame previous = frame;
    object(bus, 0, 1, 100, 200);
    for (const auto &xy : {std::pair<uint16_t, uint16_t>{0x235, 0x301}, {0x234, 0x302}}) {
        object(bus, 2, 6, xy.first, xy.second);
        CHECK(device.sample(frame) == Result::Invalid);
        expectFrame(frame, previous);
    }
}

void f12_max_contacts_and_last_usable_page_byte() {
    auto bus = fixture(10);
    bus.put(F12PDT + 3, {0xae}); // Data1 at 0x9af, final byte at 0x9fe.
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    CHECK(device.contactCount() == MaxContacts && device.reportDataAddress() == 0x9af);
    // Load the synthetic end-of-page report after scanning the PDT window.
    bus.put(0x9af, Bytes(80));
    bus.put(0x9f7, {1, 0x34, 2, 1, 10, 7, 8, 9});
    Frame frame;
    CHECK(device.sample(frame) == Result::Success);
    Frame expected;
    expected.contacts[9] = {true, 0x234, 0xa01, 7, 8, 9};
    expectFrame(frame, expected);
    CHECK(device.lastRawLength == 80 && device.lastRaw[79] == 9);
}

void f12_rejects_bad_contact_configuration_and_bounds() {
    for (const uint8_t count : {0, 11, 255}) {
        auto bus = fixture(count);
        Device<Bus> device(bus);
        CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
    }
    auto bus = fixture();
    Device<Bus> device(bus);
    bus.put(F12Control + 2, {0});
    CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
    bus.put(F12Control, {0, 0, 1});
    CHECK(device.initialize() == Result::Invalid && bus.writes.empty());
    bus = fixture(10);
    bus.put(F12PDT + 3, {0xaf}); // Data1 report would touch the page selector.
    CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
}

void f12_rejects_bad_query_sizes_and_missing_fields() {
    for (const auto &fault : std::vector<std::pair<uint16_t, uint8_t>>{
             {F12Query + 4, 4}, {F12Query + 4, 10}, {F12Query + 8, 0},
             {F12Query + 9, 0x03}, {F12Query + 7, 2}, {F12Query + 7, 1},
             {F12Query + 7, 0x0b}, {F12Query + 9, 0x11},
         }) {
        auto bus = fixture();
        bus.put(fault.first, {fault.second});
        Device<Bus> device(bus);
        CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
    }
}

void pdt_missing_duplicates_and_irq_limits() {
    for (const auto &fault : std::vector<std::pair<uint16_t, Bytes>>{
             {0x0ee, {0}}, {F12PDT + 5, {0}}, // the latter also remove F11 below
             {0x2e9, {0x10, 0x20, 0x30, 0x40, 1, 1}},
             {0x2e9, {0x10, 0x20, 0x30, 0x40, 1, 0x12}},
             {F12PDT + 4, {0}},
         }) {
        auto bus = fixture();
        if (fault.first == F12PDT + 5)
            bus.put(0x1ee, {0});
        if (fault.first == 0x2e9)
            bus.put(0x2e3, Bytes(6));
        bus.put(fault.first, fault.second);
        Device<Bus> device(bus);
        CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
    }

    for (uint8_t irqCount : {2, 3}) {
        auto bus = fixture();
        for (uint16_t page : {2, 3, 4}) {
            bus.put((page << 8) | 0xe9, {0, 0, 0, 0, 7, 0x55});
            bus.put((page << 8) | 0xe3, Bytes(6));
        }
        bus.put(F12PDT + 4, {irqCount}); // 30 preceding IRQ slots
        bus.put(F01Control + 3, {0x77, 0x88});
        Device<Bus> device(bus);
        if (irqCount == 2) {
            CHECK(device.initialize() == Result::Success);
            CHECK(bus.registers.at(F01Control + 4) == 0xc0);
        } else {
            CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
        }
    }
}

void initialize_rejects_truncated_reads_and_invalid_identity() {
    for (const uint16_t missing : {uint16_t(0x5ee), uint16_t(F01Query + 20),
                                   uint16_t(F12Query + 10), uint16_t(F12Report),
                                   uint16_t(F01Control + 2)}) {
        auto bus = fixture();
        bus.registers.erase(missing);
        Device<Bus> device(bus);
        CHECK(device.initialize() == Result::IO && bus.writes.empty());
        Frame frame;
        CHECK(device.sample(frame) == Result::Invalid);
    }
    auto bus = fixture();
    bus.put(F01Query, {2});
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Unsupported && bus.writes.empty());
}

void sample_status_and_transport_errors_preserve_frame() {
    auto bus = fixture();
    Device<Bus> device(bus);
    Frame frame;
    CHECK(device.sample(frame) == Result::Invalid && bus.reads.empty());
    CHECK(device.initialize() == Result::Success);
    object(bus, 0, 1, 12, 34);
    CHECK(device.sample(frame) == Result::Success);
    const Frame previous = frame;
    for (const auto &test : std::vector<std::pair<uint8_t, Result>>{
             {0x40, Result::Bootloader}, {0xc1, Result::Bootloader}, {1, Result::Reset},
             {0x80, Result::Reset}, {2, Result::IO},
         }) {
        bus.put(F01Data, {test.first});
        const size_t before = bus.reads.size();
        CHECK(device.sample(frame) == test.second);
        CHECK(bus.reads.size() == before + 1 && device.lastStatus[0] == test.first);
        expectFrame(frame, previous);
    }
    bus.put(F01Data, {0});
    bus.registers.erase(F12Data + 23);
    CHECK(device.sample(frame) == Result::IO);
    expectFrame(frame, previous);
    CHECK(device.lastRawLength == 24 && device.lastRaw[0] == 1);
    bus.registers.erase(F01Data + 2);
    const size_t before = bus.reads.size();
    CHECK(device.sample(frame) == Result::IO && bus.reads.size() == before + 1);
    expectFrame(frame, previous);
}

void setup_write_failure_rollback_and_restore() {
    for (const uint16_t address : {F12Report, uint16_t(F01Control + 1), F01Control}) {
        auto bus = fixture();
        bus.failWrite = address;
        Device<Bus> device(bus);
        CHECK(device.initialize() == Result::IO);
        CHECK(bus.registers.at(F12Report) == 0x55);
        CHECK(bus.registers.at(F01Control) == 0x23);
        CHECK(bus.registers.at(F01Control + 1) == 0x5a && bus.registers.at(F01Control + 2) == 0xa5);
        Frame frame;
        CHECK(device.sample(frame) == Result::Invalid);
        CHECK(device.initialize() == Result::Success && device.restore());
        CHECK(bus.registers.at(F12Report) == 0x55 && bus.registers.at(F01Control) == 0x23);
        CHECK(device.sample(frame) == Result::Invalid);
    }
}

void crc_rescans_pdt_and_times_out() {
    auto bus = fixture();
    bus.put(F01Data, {6});
    // The CRC wait changes the F01 data base; configuration must follow the new PDT.
    bus.onDelay = [&bus] {
        bus.put(F01Data, {0});
        bus.put(0x0ec, {0x50});
        bus.put(0x050, {0, 0x91, 0x02});
    };
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    CHECK(bus.delays == std::vector<unsigned>{10});
    CHECK(std::count(bus.reads.begin(), bus.reads.end(), Transfer{0x0e9, 6}) == 2);
    Frame frame;
    CHECK(device.sample(frame) == Result::Success && device.lastStatus[1] == 0x91);

    auto stuck = fixture();
    stuck.put(F01Data, {6});
    Device<Bus> stalled(stuck);
    CHECK(stalled.initialize() == Result::IO && stuck.writes.empty());
    CHECK(stuck.delays == std::vector<unsigned>(10, 10));
}

void initialization_status_gates_configuration() {
    for (const auto &test : std::vector<std::pair<uint8_t, Result>>{
             {0x40, Result::Bootloader}, {0x03, Result::IO}, {0x81, Result::Success},
         }) {
        auto bus = fixture();
        bus.put(F01Data, {test.first});
        Device<Bus> device(bus);
        CHECK(device.initialize() == test.second);
        CHECK(bus.writes.empty() == (test.second != Result::Success));
    }
}

void f11_fallback_decode_and_reserved_state() {
    auto bus = fixture();
    bus.put(F12PDT + 5, {0});
    bus.put(0x110, {0, 0x11, 0, 0, 0, 0});
    bus.put(0x136, {0x34, 0xf2, 0x67, 0xf5});
    bus.put(0x160, {0x09, 0x23, 0x56, 0x74, 0xa9, 0x55, 0, 0, 0, 0, 0x66});
    Device<Bus> device(bus);
    CHECK(device.initialize() == Result::Success);
    CHECK(device.function() == 0x11 && device.contactCount() == 2);
    CHECK(device.reportDataAddress() == 0x160 && device.maxX == 0x234 && device.maxY == 0x567);
    Frame frame;
    CHECK(device.sample(frame) == Result::Success);
    CHECK(device.lastRawLength == 11);
    Frame expected;
    expected.contacts[0] = {true, 0x234, 0x567, 0x55, 9, 10};
    expected.contacts[1] = {true, 0, 0, 0x66, 0, 0};
    expectFrame(frame, expected);
    bus.put(0x160, {0x0d});
    CHECK(device.sample(frame) == Result::Invalid);
    expectFrame(frame, expected);
    bus.put(0x160, {0});
    CHECK(device.sample(frame) == Result::Success);
    expectFrame(frame, Frame{});
}
} // namespace

#define RUN(test) do { test(); std::puts("PASS " #test); } while (false)

int main() {
    RUN(page_range_and_query_bitmap);
    RUN(cross_page_pdt_and_f12_configuration);
    RUN(f12_control31_and_data1_without_data0);
    RUN(f12_decode_lift_and_neutral);
    RUN(f12_coordinate_rejection_preserves_previous_frame);
    RUN(f12_max_contacts_and_last_usable_page_byte);
    RUN(f12_rejects_bad_contact_configuration_and_bounds);
    RUN(f12_rejects_bad_query_sizes_and_missing_fields);
    RUN(pdt_missing_duplicates_and_irq_limits);
    RUN(initialize_rejects_truncated_reads_and_invalid_identity);
    RUN(sample_status_and_transport_errors_preserve_frame);
    RUN(setup_write_failure_rollback_and_restore);
    RUN(crc_rescans_pdt_and_times_out);
    RUN(initialization_status_gates_configuration);
    RUN(f11_fallback_decode_and_reserved_state);
}
