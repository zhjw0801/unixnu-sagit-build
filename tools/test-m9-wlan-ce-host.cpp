// SPDX-License-Identifier: BSD-2-Clause
#include <WLANCopyEngine.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <iterator>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace WLAN;
constexpr uint64_t dmaEnd = uint64_t{1} << 35;
constexpr unsigned noIndex = UINT32_MAX;
constexpr uint64_t noCookie = UINT64_MAX;

void descriptor_layout_and_little_endian_fields() {
    static_assert(sizeof(CEDescriptor) == 16 && alignof(CEDescriptor) == 8);
    CEDescriptor descriptor;
    std::fill_n(descriptor.bytes, sizeof(descriptor.bytes), 0xff);
    CHECK(encodeDescriptor(descriptor, 0x7fedcba98, 0xa1b2, 0xabc) == Result::Success);
    const std::array<uint8_t, 16> expected{
        0x98, 0xba, 0xdc, 0xfe, 0x07, 0, 0, 0, 0xb2, 0xa1, 0xc0, 0xab, 0, 0, 0, 0,
    };
    CHECK(std::equal(expected.begin(), expected.end(), descriptor.bytes));
}

void descriptor_accepts_exact_limits() {
    CEDescriptor descriptor{};
    CHECK(encodeDescriptor(descriptor, dmaEnd - UINT16_MAX, UINT16_MAX, 0xfff) ==
          Result::Success);
    CHECK(descriptor.bytes[8] == 0xff && descriptor.bytes[9] == 0xff);
    CHECK(descriptor.bytes[10] == 0xf0 && descriptor.bytes[11] == 0xff);
    // encodeDescriptor uses the default byte alignment for DMA buffers.
    CHECK(encodeDescriptor(descriptor, dmaEnd - 1, 1, 0) == Result::Success);
    CHECK(descriptor.bytes[0] == 0xff && descriptor.bytes[4] == 7);
    CHECK(encodeDescriptor(descriptor, 1, 1, 0) == Result::Success);
}

void descriptor_rejects_invalid_fields_without_modifying_output() {
    struct Input { uint64_t address; uint32_t length; uint16_t metadata; };
    const Input invalid[] = {
        {0, 1, 0}, {1, 0, 0}, {1, UINT16_MAX + 1u, 0}, {1, UINT32_MAX, 0},
        {1, 1, 0x1000}, {1, 1, UINT16_MAX}, {dmaEnd, 1, 0}, {dmaEnd - 1, 2, 0},
        {dmaEnd - UINT16_MAX + 1, UINT16_MAX, 0}, {UINT64_MAX, 2, 0},
    };
    CEDescriptor descriptor;
    std::fill_n(descriptor.bytes, sizeof(descriptor.bytes), 0xa5);
    for (const auto &input : invalid) {
        CHECK(encodeDescriptor(descriptor, input.address, input.length, input.metadata) ==
              Result::Invalid);
        CHECK(std::all_of(std::begin(descriptor.bytes), std::end(descriptor.bytes),
                          [](uint8_t byte) { return byte == 0xa5; }));
    }
}

void dma_alignment_and_overflow_checks() {
    CHECK(validDMA(dmaEnd - 4096, 4096, 4096));
    CHECK(!validDMA(dmaEnd - 4096, 4097, 4096));
    CHECK(!validDMA(dmaEnd - 4095, 1, 4096));
    CHECK(!validDMA(4096, 1, 0));
    CHECK(!validDMA(4096, 1, 3));
    CHECK(!validDMA(4096, UINT64_MAX, 4096));
}

void host_pipe_table_has_valid_ring_sizes() {
    CHECK(CopyEngineCount == 12);
    for (const auto &pipe : Pipes) {
        for (const unsigned count : {pipe.sourceEntries, pipe.destinationEntries})
            CHECK(count == 0 || (count >= 2 && count <= 2048 && (count & (count - 1)) == 0));
        CHECK((pipe.maximumBytes == 0) ==
              (pipe.sourceEntries == 0 && pipe.destinationEntries == 0));
    }
    CHECK(Pipes[4].use == PipeUse::HTTTX && Pipes[4].sourceEntries == 2048);
    CHECK(Pipes[5].use == PipeUse::HTTRX && Pipes[5].destinationEntries == 512);
    CHECK(Pipes[6].use == PipeUse::FirmwareOnly);
    CHECK(Pipes[7].use == PipeUse::Diagnostic && Pipes[7].sourceEntries == 2 &&
          Pipes[7].destinationEntries == 2);
}

void ring_rejects_invalid_epochs_cursors_and_empty_completion() {
    CopyEngineRing<4> ring;
    unsigned index = noIndex;
    uint64_t cookie = noCookie;
    CHECK(ring.pending() == 0 && !ring.isQuarantined());
    CHECK(ring.submit(1, 99, index) == Result::NotReady);
    CHECK(ring.complete(1, 0, cookie) == Result::NotReady);
    CHECK(ring.retireAfterIsolation(1) == Result::NotReady);
    CHECK(ring.begin(0) == Result::Invalid);
    CHECK(ring.begin(1, 4) == Result::Invalid);
    CHECK(ring.begin(1, noIndex) == Result::Invalid);
    CHECK(ring.begin(1, 3) == Result::Success);
    CHECK(ring.begin(2) == Result::Busy);
    CHECK(ring.submit(0, 99, index) == Result::NotReady);
    CHECK(ring.submit(2, 99, index) == Result::NotReady);
    CHECK(ring.complete(2, 3, cookie) == Result::NotReady);
    CHECK(ring.complete(1, 3, cookie) == Result::Invalid);
    CHECK(ring.pending() == 0 && index == noIndex && cookie == noCookie);
}

void ring_preserves_order_and_outputs_on_error() {
    CopyEngineRing<4> ring;
    unsigned index = noIndex;
    uint64_t cookie = noCookie;
    CHECK(ring.begin(7, 3) == Result::Success);
    CHECK(ring.submit(7, 0, index) == Result::Invalid && index == noIndex);
    CHECK(ring.submit(7, 100, index) == Result::Success && index == 3);
    CHECK(ring.submit(7, 101, index) == Result::Success && index == 0);
    index = noIndex;
    CHECK(ring.submit(7, 100, index) == Result::Invalid && index == noIndex);
    for (const unsigned invalid : {0u, 2u, 4u, noIndex}) {
        CHECK(ring.complete(7, invalid, cookie) == Result::Invalid && cookie == noCookie);
        CHECK(ring.pending() == 2);
    }
    CHECK(ring.complete(7, 3, cookie) == Result::Success && cookie == 100);
    CHECK(ring.complete(7, 3, cookie) == Result::Invalid && cookie == 100);
    CHECK(ring.submit(7, 100, index) == Result::Success && index == 1);
    CHECK(ring.complete(7, 0, cookie) == Result::Success && cookie == 101);
    CHECK(ring.complete(7, 1, cookie) == Result::Success && cookie == 100);
    CHECK(ring.pending() == 0);
}

template<unsigned Count>
void fill_wrap_and_drain() {
    CopyEngineRing<Count> ring;
    CHECK(ring.begin(1, Count - 1) == Result::Success);
    for (unsigned lap = 0; lap < 2; ++lap) {
        const unsigned start = Count - 1 - lap;
        for (unsigned n = 0; n < Count - 1; ++n) {
            unsigned index = noIndex;
            CHECK(ring.submit(1, n + 1, index) == Result::Success);
            CHECK(index == (start + n) % Count && ring.pending() == n + 1);
        }
        unsigned index = noIndex;
        CHECK(ring.submit(1, Count, index) == Result::Busy && index == noIndex);
        CHECK(ring.pending() == Count - 1);
        for (unsigned n = 0; n < Count - 1; ++n) {
            uint64_t cookie = noCookie;
            CHECK(ring.complete(1, (start + n) % Count, cookie) == Result::Success);
            CHECK(cookie == n + 1 && ring.pending() == Count - 2 - n);
        }
        uint64_t cookie = noCookie;
        CHECK(ring.complete(1, (start + Count - 1) % Count, cookie) == Result::Invalid);
        CHECK(cookie == noCookie);
    }
}

void minimum_ring_capacity_and_wrap() { fill_wrap_and_drain<2>(); }
void maximum_ring_capacity_and_wrap() { fill_wrap_and_drain<2048>(); }

void timeout_quarantines_pending_work_until_isolation() {
    CopyEngineRing<4> ring;
    unsigned index = noIndex;
    uint64_t cookie = noCookie;
    CHECK(ring.begin(7, 2) == Result::Success);
    ring.timeout();
    CHECK(!ring.isQuarantined());
    CHECK(ring.submit(7, 1, index) == Result::Success && index == 2);
    CHECK(ring.submit(7, 2, index) == Result::Success && index == 3);
    ring.timeout();
    CHECK(ring.isQuarantined() && ring.pending() == 2);
    CHECK(ring.submit(7, 3, index) == Result::NotReady && index == 3);
    CHECK(ring.complete(7, 2, cookie) == Result::NotReady && cookie == noCookie);
    CHECK(ring.begin(8) == Result::Busy);
    CHECK(ring.retireAfterIsolation(8) == Result::NotReady);
    CHECK(ring.isQuarantined() && ring.pending() == 2);
    CHECK(ring.retireAfterIsolation(7) == Result::Success);
    CHECK(!ring.isQuarantined() && ring.pending() == 0);
    CHECK(ring.begin(7) == Result::Invalid && ring.begin(6) == Result::Invalid);
    CHECK(ring.begin(8) == Result::Success);
    CHECK(ring.submit(7, 1, index) == Result::NotReady);
    CHECK(ring.submit(8, 1, index) == Result::Success && index == 0);
    CHECK(ring.complete(8, 0, cookie) == Result::Success && cookie == 1);
}

void generation_does_not_wrap() {
    CopyEngineRing<2> ring;
    CHECK(ring.begin(UINT64_MAX - 1) == Result::Success);
    CHECK(ring.retireAfterIsolation(UINT64_MAX - 1) == Result::Success);
    CHECK(ring.begin(UINT64_MAX) == Result::Success);
    CHECK(ring.retireAfterIsolation(UINT64_MAX) == Result::Success);
    CHECK(ring.begin(0) == Result::Invalid);
    CHECK(ring.begin(1) == Result::Invalid);
    CHECK(ring.begin(UINT64_MAX) == Result::Invalid);
}
} // namespace

#define RUN(test) do { test(); std::puts("PASS " #test); } while (false)

int main() {
    RUN(descriptor_layout_and_little_endian_fields);
    RUN(descriptor_accepts_exact_limits);
    RUN(descriptor_rejects_invalid_fields_without_modifying_output);
    RUN(dma_alignment_and_overflow_checks);
    RUN(host_pipe_table_has_valid_ring_sizes);
    RUN(ring_rejects_invalid_epochs_cursors_and_empty_completion);
    RUN(ring_preserves_order_and_outputs_on_error);
    RUN(minimum_ring_capacity_and_wrap);
    RUN(maximum_ring_capacity_and_wrap);
    RUN(timeout_quarantines_pending_work_until_isolation);
    RUN(generation_does_not_wrap);
}
