// SPDX-License-Identifier: BSD-2-Clause
#include <MIPIDSIProtocol.h>

#include <algorithm>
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
using namespace MIPIDSI;
using ReadbackBytes = std::array<uint8_t, 16>;
constexpr uint8_t Guard = 0xa5;

constexpr struct ShortType { uint8_t type; unsigned length; } ShortTypes[] = {
    {0x03, 0}, {0x04, 0}, {0x05, 1}, {0x06, 1}, {0x13, 1}, {0x14, 1},
    {0x15, 2}, {0x23, 2}, {0x24, 2}, {0x37, 2},
};

void shortDMAHeaders() {
    const uint8_t payload[]{0x2a, 0x7f};
    for (const auto &entry : ShortTypes) {
        for (bool read : {false, true}) {
            std::array<uint8_t, 6> out{};
            out.fill(Guard);
            CHECK(packet(out.data() + 1, 4, entry.type, entry.length ? payload : nullptr,
                         entry.length, read) == 4);
            const std::array<uint8_t, 6> expected{Guard, uint8_t(entry.length ? 0x2a : 0),
                uint8_t(entry.length == 2 ? 0x7f : 0), entry.type, uint8_t(read ? 0xa0 : 0x80), Guard};
            CHECK(out == expected);
        }
    }
}

void longDMAHeadersAndPadding() {
    constexpr uint8_t payload[]{0x2c, 0x01, 0x23, 0x45, 0x67};
    for (uint8_t type : {0x29, 0x39}) {
        for (bool read : {false, true}) {
            for (size_t length = 1; length <= sizeof(payload); ++length) {
                std::array<uint8_t, 13> out{};
                out.fill(Guard);
                const size_t produced = length == 5 ? 12 : 8;
                CHECK(packet(out.data(), produced, type, payload, length, read) == produced);
                CHECK(out[0] == length && out[1] == 0 && out[2] == type);
                CHECK(out[3] == (read ? 0xe0 : 0xc0));
                CHECK(std::equal(payload, payload + length, out.begin() + 4));
                CHECK(std::all_of(out.begin() + 4 + length, out.begin() + produced,
                                  [](uint8_t byte) { return byte == 0xff; }));
                CHECK(out[produced] == Guard);
            }
        }
    }
}

void maximumPayloadAndWordCount() {
    static_assert(MaxPayload == 4092 && CommandBufferSize == 4096);
    std::array<uint8_t, MaxPayload> payload{};
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = uint8_t(i * 29);
    for (const size_t length : {size_t(255), size_t(256), size_t(4091), size_t(4092)}) {
        std::array<uint8_t, CommandBufferSize + 1> out{};
        out.fill(Guard);
        const size_t expected = length <= 256 ? 260 : 4096;
        CHECK(packet(out.data(), expected, 0x39, payload.data(), length) == expected);
        CHECK(out[0] == (length & 0xff) && out[1] == length >> 8);
        CHECK(out[2] == 0x39 && out[3] == 0xc0);
        CHECK(std::equal(payload.begin(), payload.begin() + length, out.begin() + 4));
        if (length % 4) CHECK(out[expected - 1] == 0xff);
        CHECK(out[expected] == Guard);
    }
}

void malformedCommandRejectedWithoutWrites() {
    constexpr uint8_t payload[]{0x2a, 0x7f, 0x12};
    std::array<uint8_t, CommandBufferSize + 1> out{};
    out.fill(Guard);
    const auto unchanged = out;
    auto reject = [&](uint8_t type, const uint8_t *p, size_t size, size_t capacity) {
        CHECK(packet(out.data(), capacity, type, p, size) == 0);
        CHECK(out == unchanged);
    };
    CHECK(packet(nullptr, 4, 0x03, nullptr, 0) == 0);
    for (unsigned type = 0; type <= 0xff; ++type) {
        const auto known = std::find_if(std::begin(ShortTypes), std::end(ShortTypes),
                                        [type](const auto &entry) { return entry.type == type; });
        if (known == std::end(ShortTypes) && type != 0x29 && type != 0x39)
            reject(uint8_t(type), payload, 0, out.size());
    }
    for (const auto &entry : ShortTypes) {
        for (size_t n = 0; n < 4; ++n)
            if (n != entry.length) reject(entry.type, payload, n, 4);
        for (size_t capacity = 0; capacity < 4; ++capacity)
            reject(entry.type, payload, entry.length, capacity);
        if (entry.length) reject(entry.type, nullptr, entry.length, 4);
    }
    for (uint8_t type : {0x29, 0x39}) {
        reject(type, payload, 0, out.size());
        reject(type, nullptr, 1, out.size());
        reject(type, payload, MaxPayload + 1, out.size());
        reject(type, payload, SIZE_MAX, out.size());
        reject(type, payload, 1, 4);
        reject(type, payload, 3, 7);
        std::array<uint8_t, MaxPayload> max{};
        reject(type, max.data(), max.size(), CommandBufferSize - 1);
    }
}

void shortReadbackAndFallback() {
    const std::array<uint8_t, 4> types{0x11, 0x21, 0x12, 0x22};
    for (size_t i = 0; i < types.size(); ++i) {
        const unsigned expected = i < 2 ? 1 : 2;
        for (unsigned capacity = expected; capacity <= 10; ++capacity) {
            ReadbackBytes raw{};
            raw[12] = types[i];
            raw[13] = 0x33;
            raw[14] = 0x44;
            raw[15] = 0xfc;
            std::array<uint8_t, 11> out;
            out.fill(Guard);
            unsigned actual = 99;
            CHECK(response(raw.data(), capacity, out.data(), actual) == Result::Success);
            CHECK(actual == expected && out[0] == 0x33 && out[actual] == Guard);
            if (actual == 2) CHECK(out[1] == 0x44);
        }
    }
}

void longReadbackLayout() {
    // Readback consumes bytes from fixed hardware slots. ECC and CRC slots
    // can vary without changing the bytes this API extracts.
    for (uint8_t type : {0x1a, 0x1c}) {
        for (unsigned capacity = 3; capacity <= 10; ++capacity) {
            for (unsigned length : {1u, capacity - 1, capacity}) {
                for (uint8_t trailer : {0, 0xff}) {
                    ReadbackBytes raw{};
                    auto *p = raw.data() + 10 - capacity;
                    p[0] = type;
                    p[1] = uint8_t(length);
                    p[3] = trailer;
                    p[4 + length] = trailer ^ 0x55;
                    p[5 + length] = trailer ^ 0xaa;
                    for (unsigned i = 0; i < length; ++i) p[4 + i] = uint8_t(0x90 + i);
                    std::array<uint8_t, 11> out;
                    out.fill(Guard);
                    unsigned actual = 99;
                    CHECK(response(raw.data(), capacity, out.data(), actual) == Result::Success);
                    CHECK(actual == length && std::equal(p + 4, p + 4 + length, out.begin()));
                    CHECK(out[actual] == Guard);
                }
            }
        }
    }
}

void rejectsReadbackErrorsAndLengths() {
    std::array<uint8_t, 11> out;
    out.fill(Guard);
    const auto unchanged = out;
    auto reject = [&](const ReadbackBytes &raw, unsigned capacity, Result reason) {
        unsigned actual = 99;
        CHECK(response(raw.data(), capacity, out.data(), actual) == reason);
        CHECK(actual == 0 && out == unchanged);
    };
    ReadbackBytes raw{};
    for (unsigned capacity : {0u, 11u, UINT32_MAX}) reject(raw, capacity, Result::BadArgument);
    unsigned actual = 99;
    CHECK(response(raw.data(), 1, nullptr, actual) == Result::BadArgument && actual == 0);
    reject(raw, 2, Result::HardwareError);
    reject(raw, 10, Result::HardwareError);
    raw[12] = 0x22;
    reject(raw, 1, Result::HardwareError);
    raw[12] = 0x02;
    reject(raw, 2, Result::HardwareError);
    raw[0] = 0x02;
    raw[12] = 0x21;
    reject(raw, 10, Result::HardwareError);

    for (unsigned capacity = 3; capacity <= 10; ++capacity) {
        raw = {};
        const unsigned start = 10 - capacity;
        raw[start] = 0x1c;
        for (unsigned length : {0u, capacity + 1, 255u, 256u, 65535u}) {
            raw[start + 1] = uint8_t(length);
            raw[start + 2] = uint8_t(length >> 8);
            reject(raw, capacity, Result::HardwareError);
        }
    }
    raw = {};
    raw[12] = 0x1a;
    raw[13] = 2; // Two bytes cannot fit after the header in the last register.
    reject(raw, 2, Result::HardwareError);
}

struct Registers {
    unsigned statusReads = 0, delayCalls = 0, irqReads = 0;
    bool busyAtEntry = false, busyAtExit = false;
    uint32_t completion = DMAComplete;
    std::vector<std::pair<uint32_t, uint32_t>> writes;

    uint32_t read(uint32_t reg) {
        switch (reg) {
        case Status: return (++statusReads == 1 ? busyAtEntry : busyAtExit) ? uint32_t(DMAActive) : 0u;
        case Control: return VideoEnable;
        case DMAControl: return 0x1234;
        case TriggerControl: return 0xb3;
        case InterruptControl:
            return ++irqReads == 1 ? DMAMask | ErrorMask | (1u << 9) : completion;
        default: CHECK(false); return 0;
        }
    }

    void write(uint32_t reg, uint32_t value) { writes.emplace_back(reg, value); }
    void delay(unsigned usec) { CHECK(usec == 10); ++delayCalls; }
};

void dmaBoundsAndWriteCompletion() {
    Registers regs;
    Host<Registers> host(regs);
    CHECK(host.transfer(0, 0, false, false) == Result::BadArgument);
    CHECK(host.transfer(0, 4100, false, false) == Result::BadArgument);
    CHECK(host.transfer(0, 3, false, false) == Result::BadArgument);
    CHECK(host.transfer(2, 4, false, false) == Result::BadArgument);
    CHECK(host.transfer(uint64_t(1) << 32, 4, false, false) == Result::BadArgument);
    CHECK(host.transfer(0xfffffffc, 8, false, false) == Result::BadArgument);
    CHECK(regs.statusReads == 0 && regs.writes.empty());
    regs.busyAtEntry = true;
    CHECK(host.transfer(0xfffff000, 4096, false, true) == Result::Busy);
    CHECK(regs.statusReads == 1 && regs.writes.empty());
    regs = {};
    CHECK(host.transfer(0xfffff000, 4096, false, true) == Result::Success);
    constexpr uint32_t owned = DMAComplete | BTAComplete | Error;
    const std::vector<std::pair<uint32_t, uint32_t>> expected{
        {InterruptControl, (1u << 9) | owned},
        {Control, VideoEnable | Enable | CommandEnable | (1u << 20) | (1u << 24)},
        {DMAControl, FromMemory | LowPower}, {TriggerControl, 0xb4},
        {DMABase, 0xfffff000}, {DMALength, 4096}, {TriggerDMA, 1},
        {InterruptControl, DMAMask | ErrorMask | (1u << 9) | owned},
        {TriggerControl, 0xb3}, {DMAControl, 0x1234}, {Control, VideoEnable},
    };
    CHECK(regs.writes == expected && regs.statusReads == 2 && regs.delayCalls == 0);
}

void readDMAStatusAndTimeout() {
    Registers regs;
    Host<Registers> host(regs);
    regs.completion = DMAComplete | BTAComplete;
    CHECK(host.transfer(0x1000, 4, true, false) == Result::Success);
    CHECK(regs.writes[2].second == FromMemory && regs.delayCalls == 0);
    regs = {};
    regs.completion = DMAComplete | BTAComplete | Error;
    CHECK(host.transfer(0x1000, 4, true, false) == Result::HardwareError);
    CHECK(regs.delayCalls == 0 && regs.writes.size() == 11);
    for (bool stillActive : {false, true}) {
        regs = {};
        regs.busyAtExit = stillActive;
        CHECK(host.transfer(0x1000, 4, true, false) == Result::Timeout);
        CHECK(regs.delayCalls == 10000 && regs.writes.size() == (stillActive ? 7u : 11u));
    }
}
} // namespace

int main() {
    const struct { const char *name; void (*run)(); } cases[] = {
        {"short_dma_headers", shortDMAHeaders},
        {"long_dma_headers_and_padding", longDMAHeadersAndPadding},
        {"maximum_payload_and_word_count", maximumPayloadAndWordCount},
        {"malformed_command_rejected_without_writes", malformedCommandRejectedWithoutWrites},
        {"short_readback_and_fallback", shortReadbackAndFallback},
        {"long_readback_layout", longReadbackLayout},
        {"rejects_readback_errors_and_lengths", rejectsReadbackErrorsAndLengths},
        {"dma_bounds_and_write_completion", dmaBoundsAndWriteCompletion},
        {"read_dma_status_and_timeout", readDMAStatusAndTimeout},
    };
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
