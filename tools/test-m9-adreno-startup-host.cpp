#include <AdrenoStartup.h>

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
using namespace Adreno;

void testPower() {
    const FirmwarePower minimum{1, 19200000, 400000, 0};
    const FirmwarePower maximum{1, 1000000000, 2000000, 0};
    CHECK(minimum.valid() && maximum.valid());
    std::puts("PASS firmware_power_valid_limits");

    for (uint32_t hz : {19199999u, 1000000001u}) {
        auto power = minimum;
        power.frequency = hz;
        CHECK(!power.valid());
    }
    std::puts("PASS firmware_power_frequency_out_of_range");
    for (uint32_t uv : {399000u, 2001000u, 400001u}) {
        auto power = minimum;
        power.microvolts = uv;
        CHECK(!power.valid());
    }
    std::puts("PASS firmware_power_voltage_range_and_alignment");
    auto power = minimum;
    power.reserved = 1;
    CHECK(!power.valid());
    std::puts("PASS firmware_power_reserved");
}

void testHandoff() {
    const PlatformContract platform{1, PlatformContract::Required, GPU::ChipID, 1,
                                    MinimumVA, MinimumVA + 4096, 0};
    const FirmwareHandoff handoff{1, FirmwareHandoff::Required, platform.pm4, platform.pfp,
                                  MinimumVA + 8192, 4096, 4096, 8, 600000000, 900000, {}};
    CHECK(platform.valid() && handoff.valid(platform));
    std::puts("PASS firmware_handoff_adjacent_ranges");

    auto bad = handoff;
    bad.version = 2;
    CHECK(!bad.valid(platform));
    for (uint32_t flags : {handoff.flags & ~FirmwareHandoff::Retained, handoff.flags | 32}) {
        bad = handoff;
        bad.flags = flags;
        CHECK(!bad.valid(platform));
    }
    for (auto &reserved : bad.reserved) {
        bad = handoff;
        reserved = 1;
        CHECK(!bad.valid(platform));
    }
    std::puts("PASS firmware_handoff_version_flags_reserved");

    bad = handoff;
    bad.gpmu += 4;
    CHECK(!bad.valid(platform));
    bad = handoff;
    bad.pm4Bytes += 4;
    CHECK(!bad.valid(platform));
    auto unaligned = platform;
    unaligned.pfp += 4; // Still legal for PlatformContract.
    bad = handoff;
    bad.pfp = unaligned.pfp;
    CHECK(unaligned.valid() && !bad.valid(unaligned));
    std::puts("PASS firmware_handoff_alignment");

    bad = handoff;
    bad.pm4Bytes = 8192;
    CHECK(!bad.valid(platform)); // PM4 spans PFP.
    for (auto cpAddress : {handoff.pm4, handoff.pfp}) {
        bad = handoff;
        bad.gpmu = cpAddress;
        CHECK(!bad.valid(platform));
    }
    std::puts("PASS firmware_handoff_all_overlap_pairs");
}

constexpr unsigned PM4Offset = 80, PFPOffset = 96, GPMUOffset = 112, MetadataWords = 2;
constexpr uint32_t InstructionBase = 0xc0de0000;

void putWord(std::vector<uint8_t> &image, size_t offset, uint32_t value) {
    for (unsigned byte = 0; byte < 4; ++byte)
        image.at(offset + byte) = uint8_t(value >> (8 * byte));
}

std::vector<uint8_t> firmwareImage(uint32_t instructions) {
    const uint32_t gpmuBytes = 4 * (3 + MetadataWords + instructions);
    std::vector<uint8_t> image(GPMUOffset + gpmuBytes);
    putWord(image, 0, 0x57464751);
    putWord(image, 4, 1);
    putWord(image, 8, 3);
    putWord(image, 12, uint32_t(image.size()));
    putWord(image, 16, 16);
    const uint32_t offsets[] = {PM4Offset, PFPOffset, GPMUOffset};
    const uint32_t sizes[] = {12, 8, gpmuBytes};
    for (unsigned index = 0; index < 3; ++index) {
        putWord(image, 32 + index * 16, index);
        putWord(image, 36 + index * 16, offsets[index]);
        putWord(image, 40 + index * 16, sizes[index]);
    }
    putWord(image, PM4Offset, 0xfeed0001);
    putWord(image, PM4Offset + 4, 0x44332211);
    putWord(image, PM4Offset + 8, 0x88776655);
    putWord(image, PFPOffset, 0xfeed0002);
    putWord(image, PFPOffset + 4, 0xccbbaa99);
    putWord(image, GPMUOffset, instructions + MetadataWords + 2);
    putWord(image, GPMUOffset + 4, 2);
    putWord(image, GPMUOffset + 8, MetadataWords);
    putWord(image, GPMUOffset + 12, 0xdeadbeef);
    putWord(image, GPMUOffset + 16, 0xbadcafe);
    for (uint32_t index = 0; index < instructions; ++index)
        putWord(image, GPMUOffset + 4 * (3 + MetadataWords + index), InstructionBase + index);
    return image;
}

bool oddParity(uint32_t data, uint32_t parityBit) {
    unsigned ones = parityBit;
    while (data) {
        ones += data & 1;
        data >>= 1;
    }
    return ones % 2 == 1;
}

void testGPMUPackets(uint32_t instructions) {
    const auto image = firmwareImage(instructions);
    Firmware firmware;
    CHECK(firmware.open(image.data(), image.size()));
    const auto expectedWords = instructions + (instructions + 126) / 127;
    CHECK(firmware.gpmuWords() == expectedWords);
    constexpr uint32_t sentinel = 0xabcdef01;
    std::vector<uint32_t> commands(expectedWords + 1, sentinel);
    CHECK(!firmware.gpmuCommands(commands.data(), expectedWords - 1));
    CHECK(commands.front() == sentinel);
    CHECK(firmware.gpmuCommands(commands.data(), expectedWords));
    uint32_t cursor = 0;
    for (uint32_t written = 0; written < instructions;) {
        const uint32_t header = commands.at(cursor++);
        const uint32_t count = header & 0x7f;
        const uint32_t reg = (header >> 8) & 0x7ffff;
        const uint32_t remaining = instructions - written;
        CHECK((header >> 28) == 4 && count == (remaining > 127 ? 127 : remaining));
        CHECK(reg == 0x8800 + written);
        CHECK(oddParity(count, (header >> 7) & 1));
        CHECK(oddParity(reg, (header >> 27) & 1));
        for (unsigned index = 0; index < count; ++index)
            CHECK(commands.at(cursor++) == InstructionBase + written++);
    }
    CHECK(cursor == expectedWords && commands.at(cursor) == sentinel);
}

void testFirmware() {
    const auto image = firmwareImage(1);
    Firmware firmware;
    CHECK(firmware.open(image.data(), image.size()));
    CHECK(firmware.cpBytes(0) == 8 && firmware.cpBytes(1) == 4 && firmware.cpBytes(2) == 0);
    std::array<uint8_t, 13> output;
    output.fill(0xff);
    CHECK(!firmware.copyCP(0, output.data(), 7) && output.front() == 0xff);
    CHECK(!firmware.copyCP(2, output.data(), 12));
    CHECK(firmware.copyCP(0, output.data(), 12));
    const std::array<uint8_t, 13> pm4{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                      0, 0, 0, 0, 0xff};
    CHECK(output == pm4);
    output.fill(0xff);
    CHECK(firmware.copyCP(1, output.data(), 12));
    const std::array<uint8_t, 13> pfp{0x99, 0xaa, 0xbb, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0xff};
    CHECK(output == pfp);
    std::puts("PASS qgfw_open_copy_cp_header_strip_and_padding");

    for (uint32_t instructions : {1, 127, 128, 255, 0x1000}) testGPMUPackets(instructions);
    std::puts("PASS qgfw_gpmu_register_chunking_and_odd_parity");

    const struct { unsigned offset; uint32_t value; const char *name; } malformed[] = {
        {0, 0x57464750, "PASS qgfw_reject_magic"},
        {4, 2, "PASS qgfw_reject_container_version"},
        {8, 2, "PASS qgfw_reject_entry_count"},
        {36, PM4Offset + 1, "PASS qgfw_reject_unaligned_offset"},
        {GPMUOffset + 4, 1, "PASS qgfw_reject_gpmu_version"},
    };
    for (const auto &test : malformed) {
        auto bad = image;
        putWord(bad, test.offset, test.value);
        CHECK(firmware.open(image.data(), image.size()));
        CHECK(!firmware.open(bad.data(), bad.size()));
        CHECK(!firmware.cpBytes(0) && !firmware.gpmuWords());
        std::puts(test.name);
    }
    const auto oversized = firmwareImage(0x1001);
    CHECK(!firmware.open(oversized.data(), oversized.size()) && !firmware.gpmuWords());
    std::puts("PASS qgfw_reject_instruction_ram_overflow");
}

enum Operation { Read, Write, Delay };
using Access = std::array<uint32_t, 3>;
constexpr uint32_t RBControlReg = 0xa887 * 4, RBStatusReg = 0xa88d * 4;
constexpr uint32_t SPControlReg = 0xa881 * 4, SPStatusReg = 0xa88b * 4;
constexpr uint32_t Enable = 0x778000, Ready = 1u << 20;

struct Registers {
    std::vector<Access> accesses;
    unsigned rbReads = 0, spReads = 0;
    uint32_t rbResult = Ready, spResult = Ready;

    void write(uint32_t address, uint32_t value) { accesses.push_back({Write, address, value}); }
    void delay(uint32_t usec) { accesses.push_back({Delay, 0, usec}); }
    uint32_t read(uint32_t address) {
        CHECK(address == RBStatusReg || address == SPStatusReg);
        const auto value = address == RBStatusReg ? (rbReads++ ? rbResult : 1u << 19)
                                                   : (spReads++ ? spResult : 1u << 21);
        accesses.push_back({Read, address, value});
        return value;
    }
};

void testCoreBlocks() {
    Registers registers;
    CHECK(enableCoreBlocks(registers));
    const std::vector<Access> expected{
        {Write, RBControlReg, Enable}, {Delay, 0, 3}, {Read, RBStatusReg, 1u << 19},
        {Delay, 0, 1}, {Read, RBStatusReg, Ready}, {Write, SPControlReg, Enable},
        {Read, SPStatusReg, 1u << 21}, {Delay, 0, 1}, {Read, SPStatusReg, Ready},
    };
    CHECK(registers.accesses == expected);
    std::puts("PASS core_blocks_rbccu_ready_before_sp");

    for (auto response : {0u, UINT32_MAX}) {
        registers = {};
        registers.rbResult = response;
        const unsigned polls = response == 0 ? 101 : 2;
        CHECK(!enableCoreBlocks(registers));
        CHECK(registers.rbReads == polls && registers.spReads == 0);
        CHECK(registers.accesses.size() == 2 * polls + 1);
        CHECK((registers.accesses.back() == Access{Read, RBStatusReg, response}));
        std::puts(response == 0 ? "PASS core_blocks_rbccu_timeout" : "PASS core_blocks_rbccu_invalid_read");

        registers = {};
        registers.spResult = response;
        CHECK(!enableCoreBlocks(registers));
        CHECK(registers.rbReads == 2 && registers.spReads == polls);
        CHECK(registers.accesses.size() == 2 * polls + 5);
        CHECK((registers.accesses.back() == Access{Read, SPStatusReg, response}));
        std::puts(response == 0 ? "PASS core_blocks_sp_timeout" : "PASS core_blocks_sp_invalid_read");
    }
}
}

int main() {
    testPower();
    testHandoff();
    testFirmware();
    testCoreBlocks();
}
