// SPDX-License-Identifier: BSD-2-Clause
#include <BasebandFIFO.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <utility>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace Baseband;
using Bytes = std::vector<uint8_t>;
enum class Op { None, Head, Tail, Acquire, Read, Write, Release, SetHead, SetTail, Kick };

struct Call {
    Op op;
    uint32_t at = 0;
    size_t bytes = 0;

    bool operator==(const Call &other) const {
        return op == other.op && at == other.at && bytes == other.bytes;
    }
};

struct Backend {
    Bytes memory;
    uint32_t headCursor, tailCursor;
    std::vector<Call> calls;
    Op failure = Op::None;
    uint32_t failureOffset = 0;

    explicit Backend(uint32_t length, uint32_t head = 0, uint32_t tail = 0)
        : memory(length, 0xa5), headCursor(head), tailCursor(tail) {}

    bool head(uint32_t &value) {
        calls.push_back({Op::Head});
        value = headCursor;
        return failure != Op::Head;
    }
    bool tail(uint32_t &value) {
        calls.push_back({Op::Tail});
        value = tailCursor;
        return failure != Op::Tail;
    }
    void acquire() { calls.push_back({Op::Acquire}); }
    void release() { calls.push_back({Op::Release}); }
    bool kick() {
        calls.push_back({Op::Kick});
        return failure != Op::Kick;
    }
    bool setHead(uint32_t value) {
        calls.push_back({Op::SetHead, value});
        if (failure == Op::SetHead) return false;
        headCursor = value;
        return true;
    }
    bool setTail(uint32_t value) {
        calls.push_back({Op::SetTail, value});
        if (failure == Op::SetTail) return false;
        tailCursor = value;
        return true;
    }
    bool read(uint32_t at, void *out, size_t bytes) {
        calls.push_back({Op::Read, at, bytes});
        CHECK(at < memory.size() && bytes && bytes <= memory.size() - at);
        if (failure == Op::Read && at == failureOffset) return false;
        std::memcpy(out, memory.data() + at, bytes);
        return true;
    }
    bool write(uint32_t at, const void *in, size_t bytes) {
        calls.push_back({Op::Write, at, bytes});
        CHECK(at < memory.size() && bytes && bytes <= memory.size() - at);
        if (failure == Op::Write && at == failureOffset) return false;
        std::memcpy(memory.data() + at, in, bytes);
        return true;
    }
};

using HostFIFO = FIFO<Backend>;
const std::vector<Call> observe{{Op::Head}, {Op::Tail}, {Op::Acquire}};
constexpr std::array<uint8_t, 8> notification{13, 0, 0, 0, 0, 0, 0, 0};

void expectCalls(Backend &io, std::initializer_list<Call> afterObserve = {}) {
    auto expected = observe;
    expected.insert(expected.end(), afterObserve.begin(), afterObserve.end());
    CHECK(io.calls == expected);
    io.calls.clear();
}

Bytes pattern(size_t bytes) {
    Bytes data(bytes);
    for (size_t n = 0; n < bytes; ++n)
        data[n] = uint8_t(n + 1);
    return data;
}

void checkAvailable(HostFIFO &fifo, size_t expected) {
    size_t bytes = std::numeric_limits<size_t>::max();
    CHECK(fifo.available(bytes) == Result::OK && bytes == expected);
}

void empty_fifo_allows_zero_length_peek_and_rejects_consume() {
    Backend io(32, 8, 8);
    HostFIFO fifo(io, 32);
    CHECK(!fifo.lastCursors().observed && !fifo.quarantined());
    checkAvailable(fifo, 0);
    expectCalls(io);
    CHECK(fifo.lastCursors().observed && fifo.lastCursors().head == 8 &&
          fifo.lastCursors().tail == 8);
    CHECK(fifo.peek(0, nullptr, 0) == Result::OK);
    expectCalls(io);
    CHECK(fifo.peek(1, nullptr, 0) == Result::NotReady);
    expectCalls(io);
    uint8_t byte = 0xff;
    CHECK(fifo.peek(0, &byte, 1) == Result::NotReady && byte == 0xff);
    expectCalls(io);
    CHECK(fifo.consume(0) == Result::Invalid);
    expectCalls(io);
    CHECK(fifo.consume(8) == Result::Invalid);
    expectCalls(io);
    CHECK(io.headCursor == 8 && io.tailCursor == 8 && !fifo.quarantined());
}

void contiguous_push_peek_and_partial_consume() {
    Backend io(64, 16, 16);
    HostFIFO fifo(io, 64);
    const Bytes payload = pattern(16);
    CHECK(fifo.push(payload.data(), payload.size()) == Result::OK);
    expectCalls(io, {{Op::Write, 16, 16}, {Op::Release}, {Op::SetHead, 32}, {Op::Kick}});
    CHECK(io.headCursor == 32 && io.tailCursor == 16);
    checkAvailable(fifo, 16);
    expectCalls(io);
    Bytes part(6);
    CHECK(fifo.peek(3, part.data(), part.size()) == Result::OK);
    expectCalls(io, {{Op::Read, 19, part.size()}});
    CHECK(part == Bytes(payload.begin() + 3, payload.begin() + 9));
    CHECK(io.tailCursor == 16);
    CHECK(fifo.consume(8) == Result::OK);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 24}});
    CHECK(io.tailCursor == 24);
    checkAvailable(fifo, 8);
    expectCalls(io);
    Bytes remaining(8);
    CHECK(fifo.peek(0, remaining.data(), remaining.size()) == Result::OK);
    expectCalls(io, {{Op::Read, 24, remaining.size()}});
    CHECK(remaining == Bytes(payload.begin() + 8, payload.end()));
    CHECK(fifo.consume(8) == Result::OK);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 32}});
    checkAvailable(fifo, 0);
}

void wrapped_push_peek_and_consume_on_aligned_non_power_of_two_capacity() {
    Backend io(40, 32, 32);
    HostFIFO fifo(io, 40);
    const Bytes payload = pattern(16);
    CHECK(fifo.push(payload.data(), payload.size()) == Result::OK);
    expectCalls(io, {{Op::Write, 32, 8}, {Op::Write, 0, 8}, {Op::Release},
                     {Op::SetHead, 8}, {Op::Kick}});
    checkAvailable(fifo, 16);
    expectCalls(io);
    Bytes all(16);
    CHECK(fifo.peek(0, all.data(), all.size()) == Result::OK && all == payload);
    expectCalls(io, {{Op::Read, 32, 8}, {Op::Read, 0, 8}});
    Bytes spanning(5);
    CHECK(fifo.peek(6, spanning.data(), spanning.size()) == Result::OK);
    expectCalls(io, {{Op::Read, 38, 2}, {Op::Read, 0, 3}});
    CHECK(spanning == Bytes(payload.begin() + 6, payload.begin() + 11));
    Bytes startingAfterWrap(3);
    CHECK(fifo.peek(9, startingAfterWrap.data(), startingAfterWrap.size()) == Result::OK);
    expectCalls(io, {{Op::Read, 1, 3}});
    CHECK(startingAfterWrap == Bytes(payload.begin() + 9, payload.begin() + 12));
    CHECK(fifo.consume(16) == Result::OK);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 8}});
    checkAvailable(fifo, 0);
}

void wrapped_push_zero_pads_to_eight_bytes() {
    Backend io(64, 56, 56);
    HostFIFO fifo(io, 64);
    const Bytes payload = pattern(13);
    CHECK(fifo.push(payload.data(), payload.size()) == Result::OK);
    expectCalls(io, {{Op::Write, 56, 8}, {Op::Write, 0, 5}, {Op::Write, 5, 3},
                     {Op::Release}, {Op::SetHead, 8}, {Op::Kick}});
    CHECK(io.memory[8] == 0xa5 && io.memory[55] == 0xa5);
    Bytes expected = payload;
    expected.resize(16, 0);
    Bytes readback(16);
    checkAvailable(fifo, 16);
    expectCalls(io);
    CHECK(fifo.peek(0, readback.data(), readback.size()) == Result::OK && readback == expected);
    expectCalls(io, {{Op::Read, 56, 8}, {Op::Read, 0, 8}});
    CHECK(fifo.consume(8) == Result::OK);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 0}});
    checkAvailable(fifo, 8);
}

void peek_and_consume_reject_out_of_range_requests() {
    Backend io(64, 16, 0);
    HostFIFO fifo(io, 64);
    uint8_t byte = 0x77;
    constexpr size_t huge = std::numeric_limits<size_t>::max();
    CHECK(fifo.peek(16, nullptr, 0) == Result::OK);
    expectCalls(io);
    CHECK(fifo.peek(0, nullptr, 1) == Result::NotReady);
    expectCalls(io);
    for (const auto &range : {std::pair<size_t, size_t>{16, 1}, {15, 2}, {17, 0},
                              {huge, 1}, {1, huge}}) {
        CHECK(fifo.peek(range.first, &byte, range.second) == Result::NotReady);
        expectCalls(io);
    }
    for (size_t count : {size_t{1}, size_t{15}, size_t{24}, huge}) {
        CHECK(fifo.consume(count) == Result::Invalid);
        expectCalls(io);
    }
    CHECK(byte == 0x77 && io.tailCursor == 0 && !fifo.quarantined());
}

void full_fifo_reserves_notification_and_empty_slots() {
    Backend io(32);
    HostFIFO fifo(io, 32);
    const Bytes payload = pattern(16);
    CHECK(fifo.push(payload.data(), payload.size()) == Result::OK);
    expectCalls(io, {{Op::Write, 0, 16}, {Op::Release}, {Op::SetHead, 16}, {Op::Kick}});
    CHECK(fifo.push(payload.data(), 8) == Result::Busy);
    expectCalls(io);
    CHECK(fifo.push(notification.data(), notification.size(), true) == Result::OK);
    expectCalls(io, {{Op::Write, 16, 8}, {Op::Release}, {Op::SetHead, 24}, {Op::Kick}});
    CHECK(fifo.push(notification.data(), notification.size(), true) == Result::Busy);
    expectCalls(io);
    CHECK(fifo.push(payload.data(), 8) == Result::Busy);
    expectCalls(io);
    checkAvailable(fifo, 24);
    expectCalls(io);
    CHECK(fifo.consume(16) == Result::OK);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 16}});
    CHECK(fifo.push(payload.data(), 8) == Result::OK);
    expectCalls(io, {{Op::Write, 24, 8}, {Op::Release}, {Op::SetHead, 0}, {Op::Kick}});
    checkAvailable(fifo, 16);
}

void rejects_invalid_push_and_notification_sizes() {
    Backend io(32);
    HostFIFO fifo(io, 32);
    Bytes payload(32, 0);
    payload[0] = 13;
    CHECK(fifo.push(nullptr, 8) == Result::Invalid);
    expectCalls(io);
    for (const size_t bytes : {size_t{0}, size_t{7}, size_t{25},
                               std::numeric_limits<size_t>::max()}) {
        CHECK(fifo.push(payload.data(), bytes) == Result::Invalid);
        expectCalls(io);
    }
    CHECK(fifo.push(payload.data(), 24) == Result::Busy);
    expectCalls(io);
    CHECK(fifo.push(payload.data(), 17) == Result::Busy);
    expectCalls(io);
    CHECK(fifo.push(payload.data(), 9, true) == Result::Invalid);
    expectCalls(io);
    payload[1] = 1;
    CHECK(fifo.push(payload.data(), 8, true) == Result::Invalid);
    expectCalls(io);
    CHECK(io.headCursor == 0 && io.memory == Bytes(32, 0xa5) && !fifo.quarantined());
}

void capacity_bounds_allow_exact_maximum() {
    constexpr uint32_t maximum = 1024 * 1024;
    Backend io(maximum, maximum - 8, maximum - 8);
    HostFIFO fifo(io, maximum);
    const Bytes payload = pattern(8);
    CHECK(fifo.push(payload.data(), payload.size()) == Result::OK);
    expectCalls(io, {{Op::Write, maximum - 8, 8}, {Op::Release}, {Op::SetHead, 0},
                     {Op::Kick}});
    checkAvailable(fifo, 8);
    expectCalls(io);
    Bytes readback(8);
    CHECK(fifo.peek(0, readback.data(), readback.size()) == Result::OK && readback == payload);
    expectCalls(io, {{Op::Read, maximum - 8, 8}});
    CHECK(fifo.consume(8) == Result::OK);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 0}});
    for (const uint32_t invalid : {0u, 24u, 31u, 33u, maximum + 8, UINT32_MAX}) {
        HostFIFO bad(io, invalid);
        size_t available = 99;
        CHECK(bad.available(available) == Result::Invalid && available == 0);
        CHECK(!bad.lastCursors().observed && !bad.quarantined() && io.calls.empty());
    }
}

void corrupted_head_or_tail_quarantines_until_reinitialization() {
    for (const auto &cursors : {std::pair<uint32_t, uint32_t>{32, 0}, {0, 32}, {1, 0},
                                {0, 1}, {UINT32_MAX, 0}, {0, UINT32_MAX}}) {
        Backend io(32);
        HostFIFO fifo(io, 32);
        checkAvailable(fifo, 0);
        expectCalls(io);
        io.headCursor = cursors.first;
        io.tailCursor = cursors.second;
        size_t available = 99;
        CHECK(fifo.available(available) == Result::Invalid && available == 0);
        expectCalls(io);
        CHECK(fifo.quarantined());
        CHECK(fifo.lastCursors().observed && fifo.lastCursors().head == cursors.first &&
              fifo.lastCursors().tail == cursors.second);

        io.headCursor = io.tailCursor = 0;
        CHECK(fifo.available(available) == Result::Quarantined && available == 0);
        CHECK(fifo.peek(0, nullptr, 0) == Result::Quarantined);
        CHECK(fifo.consume(8) == Result::Quarantined);
        CHECK(fifo.push(notification.data(), notification.size(), true) == Result::Quarantined);
        CHECK(io.calls.empty() && fifo.lastCursors().head == cursors.first &&
              fifo.lastCursors().tail == cursors.second);
        HostFIFO initialized(io, 32);
        checkAvailable(initialized, 0);
        expectCalls(io);
    }
}

void cursor_read_failure_is_retriable_and_keeps_last_observation() {
    Backend io(32, 8, 0);
    HostFIFO fifo(io, 32);
    checkAvailable(fifo, 8);
    expectCalls(io);
    io.headCursor = 16;
    for (const Op failure : {Op::Head, Op::Tail}) {
        io.failure = failure;
        size_t count = 99;
        CHECK(fifo.available(count) == Result::Invalid && count == 0);
        std::vector<Call> expected{{Op::Head}};
        if (failure == Op::Tail) expected.push_back({Op::Tail});
        CHECK(io.calls == expected && !fifo.quarantined());
        CHECK(fifo.lastCursors().observed && fifo.lastCursors().head == 8 &&
              fifo.lastCursors().tail == 0);
        io.calls.clear();
    }
    io.failure = Op::None;
    checkAvailable(fifo, 16);
    expectCalls(io);
}

void wrapped_read_failure_preserves_tail_and_can_be_retried() {
    Backend io(32, 8, 24);
    HostFIFO fifo(io, 32);
    const Bytes payload = pattern(16);
    std::copy_n(payload.begin(), 8, io.memory.begin() + 24);
    std::copy_n(payload.begin() + 8, 8, io.memory.begin());
    io.failure = Op::Read;
    io.failureOffset = 24;
    Bytes out(16, 0);
    CHECK(fifo.peek(0, out.data(), out.size()) == Result::IO && out == Bytes(16, 0));
    expectCalls(io, {{Op::Read, 24, 8}});
    io.failureOffset = 0;
    CHECK(fifo.peek(0, out.data(), out.size()) == Result::IO);
    expectCalls(io, {{Op::Read, 24, 8}, {Op::Read, 0, 8}});
    CHECK(std::equal(payload.begin(), payload.begin() + 8, out.begin()));
    CHECK(io.tailCursor == 24 && !fifo.quarantined());
    io.failure = Op::None;
    CHECK(fifo.peek(0, out.data(), out.size()) == Result::OK && out == payload);
}

void write_or_pad_failure_does_not_publish_head() {
    const Bytes payload = pattern(13);
    for (const uint32_t offset : {56u, 0u, 5u}) {
        Backend io(64, 56, 56);
        HostFIFO fifo(io, 64);
        io.failure = Op::Write;
        io.failureOffset = offset;
        CHECK(fifo.push(payload.data(), payload.size()) == Result::IO);
        CHECK(io.headCursor == 56 && !fifo.quarantined());
        auto expected = observe;
        expected.push_back({Op::Write, 56, 8});
        if (offset != 56) expected.push_back({Op::Write, 0, 5});
        if (offset == 5) expected.push_back({Op::Write, 5, 3});
        CHECK(io.calls == expected);
        io.failure = Op::None;
        checkAvailable(fifo, 0);
        CHECK(fifo.push(payload.data(), payload.size()) == Result::OK && io.headCursor == 8);
    }
}

void failed_cursor_publish_or_kick_quarantines_fifo() {
    for (const Op failure : {Op::SetHead, Op::Kick}) {
        Backend io(32);
        HostFIFO fifo(io, 32);
        io.failure = failure;
        const Bytes payload = pattern(8);
        CHECK(fifo.push(payload.data(), payload.size()) == Result::Quarantined);
        auto expected = observe;
        expected.insert(expected.end(), {{Op::Write, 0, 8}, {Op::Release}, {Op::SetHead, 8}});
        if (failure == Op::Kick) expected.push_back({Op::Kick});
        CHECK(io.calls == expected);
        CHECK(io.headCursor == (failure == Op::Kick ? 8u : 0u));
        CHECK(fifo.quarantined());
        io.calls.clear();
        CHECK(fifo.push(payload.data(), payload.size()) == Result::Quarantined);
        CHECK(io.calls.empty());
    }

    Backend io(32, 8, 0);
    HostFIFO fifo(io, 32);
    io.failure = Op::SetTail;
    CHECK(fifo.consume(8) == Result::Quarantined);
    expectCalls(io, {{Op::Release}, {Op::SetTail, 8}});
    CHECK(fifo.quarantined() && io.tailCursor == 0);
    CHECK(fifo.consume(8) == Result::Quarantined && io.calls.empty());
}
} // namespace

#define RUN(test) do { test(); std::puts("PASS " #test); } while (false)

int main() {
    RUN(empty_fifo_allows_zero_length_peek_and_rejects_consume);
    RUN(contiguous_push_peek_and_partial_consume);
    RUN(wrapped_push_peek_and_consume_on_aligned_non_power_of_two_capacity);
    RUN(wrapped_push_zero_pads_to_eight_bytes);
    RUN(peek_and_consume_reject_out_of_range_requests);
    RUN(full_fifo_reserves_notification_and_empty_slots);
    RUN(rejects_invalid_push_and_notification_sizes);
    RUN(capacity_bounds_allow_exact_maximum);
    RUN(corrupted_head_or_tail_quarantines_until_reinitialization);
    RUN(cursor_read_failure_is_retriable_and_keeps_last_observation);
    RUN(wrapped_read_failure_preserves_tail_and_can_be_retried);
    RUN(write_or_pad_failure_does_not_publish_head);
    RUN(failed_cursor_publish_or_kick_quarantines_fifo);
}
