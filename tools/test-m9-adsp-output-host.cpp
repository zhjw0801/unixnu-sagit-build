#include <ADSPOutput.h>

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(1); \
    } \
} while (false)

namespace {
using namespace ADSP;

constexpr uint16_t Session = 3, Copp = 9, Port = 0x0301;
constexpr uint32_t Handle = 0x2468, RingBytes = 16384, PeriodBytes = 2048;
constexpr uint64_t PCMAddress = 0x234000, StartTime = 0x100000300, HostTime = 123456789;

Handoff handoff() {
    return {HandoffMagic, 1, sizeof(Handoff), OutputFlags, 0, 1, 0x88000000, 0x2000,
            0x89000000, PCMAddress, RingBytes, Session, Copp, 0x1006, 64};
}

uint64_t le64(const uint8_t *p) {
    return uint64_t(read32(p)) | (uint64_t(read32(p + 4)) << 32);
}

struct Request {
    uint8_t service;
    uint16_t port;
    uint32_t opcode, response;
    std::vector<uint8_t> payload;
};

struct MockIO {
    Transaction transaction;
    std::vector<Request> requests;
    std::vector<std::array<uint64_t, 3>> copies;
    std::vector<uint32_t> writes;
    uint32_t nextToken = 1, timeoutOn = 0;
    uint64_t clock = StartTime;
    bool shortMapResponse = false;

    bool uncertain() const { return transaction.poisoned(); }
    uint64_t now() const { return HostTime; }
    Result token(uint32_t &out) { out = nextToken++; return Result::OK; }

    Result request(uint8_t service, uint16_t port, uint32_t opcode, uint32_t response,
                   const void *payload, size_t bytes, uint8_t *reply, size_t &length) {
        requests.push_back({service, port, opcode, response, {}});
        if (bytes) {
            const auto *start = static_cast<const uint8_t *>(payload);
            requests.back().payload.assign(start, start + bytes);
        }
        uint32_t serial = 0;
        token(serial);
        const auto begun = transaction.begin(1, service, port, serial, opcode, response);
        if (begun != Result::OK) return begun;
        uint8_t data[20]{};
        Packet packet{Message::Response, service, port, port, serial, BasicResponse, data, 8};
        write32(data, opcode);
        if (opcode == timeoutOn) {
            transaction.timeout();
            CHECK(transaction.receive(1, packet) == Result::Stale);
            return transaction.result();
        }
        // Exercise the same synchronous transaction type used by the driver.
        CHECK(transaction.receive(1, packet) == Result::OK);
        if (response) {
            CHECK(transaction.pending() && !transaction.done());
            packet.opcode = response;
            if (response == MapResponse) {
                packet.bytes = shortMapResponse ? 3 : 4;
                write32(data, Handle);
            } else {
                CHECK(response == SessionTimeResponse);
                packet.bytes = sizeof(data);
                write32(data, 0);
                write64(data + 4, clock);
            }
            CHECK(transaction.receive(1, packet) == Result::OK);
        }
        CHECK(transaction.done() && transaction.bytes() <= length);
        length = transaction.bytes();
        std::memcpy(reply, transaction.data(), length);
        return transaction.result();
    }

    Result copyPCM(uint64_t source, uint64_t destination, size_t bytes) {
        CHECK(bytes == PeriodBytes && source + bytes <= RingBytes && destination + bytes <= RingBytes);
        copies.push_back({source, destination, bytes});
        return Result::OK;
    }

    Result send(uint8_t service, uint16_t port, uint32_t token, uint32_t opcode,
                const uint8_t *payload, size_t bytes) {
        const auto sequence = writes.size();
        const auto offset = sequence % 8 * PeriodBytes;
        CHECK(service == ASM && port == Port && token && opcode == Write && bytes == 32);
        CHECK(le64(payload) == PCMAddress + offset && read32(payload + 8) == Handle);
        CHECK(read32(payload + 12) == PeriodBytes && read32(payload + 16) == sequence);
        CHECK(le64(payload + 20) == 0 && read32(payload + 28) == 0);
        CHECK(copies.size() == sequence + 1);
        CHECK((copies.back() == std::array<uint64_t, 3>{offset, offset, PeriodBytes}));
        writes.push_back(token);
        return Result::OK;
    }
};

void expectRequest(const MockIO &io, size_t index, uint8_t service, uint16_t port,
                   uint32_t opcode, uint32_t response, size_t bytes) {
    const auto &request = io.requests.at(index);
    CHECK(request.service == service && request.port == port && request.opcode == opcode);
    CHECK(request.response == response && request.payload.size() == bytes);
}

Result done(Output &output, const MockIO &io, unsigned sequence,
            uint32_t opcode = WriteDone, size_t bytes = 16, uint32_t addressDelta = 0) {
    uint8_t payload[16]{};
    write64(payload, PCMAddress + (sequence % 8) * PeriodBytes + addressDelta);
    write32(payload + 8, Handle);
    return output.completion({Message::Event, ASM, Port, Port, io.writes.at(sequence), opcode, payload, bytes});
}

void testLifecycle() {
    MockIO io;
    Output output;
    CHECK(output.prepare(io, handoff()) == Result::OK);
    CHECK(output.retained() && output.handle() == Handle && !output.active() && !output.faulted());
    CHECK(io.requests.size() == 5);
    expectRequest(io, 0, ASM, 0, Map, MapResponse, 20);
    const auto *map = io.requests[0].payload.data();
    CHECK(read16(map) == 3 && read16(map + 2) == 1 && !read32(map + 4));
    CHECK(le64(map + 8) == PCMAddress && read32(map + 16) == RingBytes);
    expectRequest(io, 1, ASM, Port, OpenWrite, 0, 16);
    const auto *open = io.requests[1].payload.data();
    CHECK(read16(open + 6) == 16 && read32(open + 8) == 0x10c68 && read32(open + 12) == PCMFormat);
    expectRequest(io, 2, ASM, Port, FormatUpdate, 0, 24);
    const auto *format = io.requests[2].payload.data();
    CHECK(read32(format) == 20 && read16(format + 4) == 2 && read16(format + 6) == 16);
    CHECK(read32(format + 8) == 48000 && read16(format + 12) == 1 && format[16] == 1 && format[17] == 2);
    expectRequest(io, 3, ADM, 0, MatrixMap, 0, 16);
    const auto *route = io.requests[3].payload.data();
    CHECK(read32(route + 4) == 1 && read16(route + 8) == Session);
    CHECK(read16(route + 10) == 1 && read16(route + 12) == Copp);
    expectRequest(io, 4, ASM, Port, SessionTime, SessionTimeResponse, 0);
    std::puts("PASS output_map_open_format_route");

    CHECK(output.start(io, 7) == Result::OK && output.active() && output.generation() == 7);
    expectRequest(io, 5, ASM, Port, SessionTime, SessionTimeResponse, 0);
    expectRequest(io, 6, ASM, Port, Run, 0, 12);
    CHECK(io.writes.size() == 4);
    uint8_t accepted[8]{};
    write32(accepted, Write);
    CHECK(output.completion({Message::Response, ASM, Port, Port, io.writes[0], BasicResponse,
                             accepted, sizeof(accepted)}) == Result::OK);
    CHECK(done(output, io, 1) == Result::OK); // Out of order first.
    CHECK(done(output, io, 0) == Result::OK);
    CHECK(done(output, io, 0) == Result::Stale);
    CHECK(done(output, io, 2) == Result::OK && done(output, io, 3) == Result::OK);
    CHECK(output.fill(io) == Result::OK && io.writes.size() == 4);
    std::puts("PASS output_run_submit_and_out_of_order_write_done");

    AudioOutput::Position position{};
    io.clock += 42667;
    CHECK(output.position(io, position) == Result::OK);
    CHECK(position.generation == 7 && position.frames == 2048 && position.hostTime == HostTime);
    CHECK(io.writes.size() == 8);
    for (unsigned sequence = 4; sequence < 8; ++sequence)
        CHECK(done(output, io, sequence) == Result::OK);
    io.clock += 42667;
    CHECK(output.position(io, position) == Result::OK && position.frames == 4096);
    CHECK(io.writes.size() == 12 && io.copies.at(8).at(0) == 0);
    std::puts("PASS output_position_prefetch_bound_and_ring_wrap");

    const auto stop = io.requests.size();
    CHECK(output.stop(io) == Result::OK && !output.active() && output.retained());
    expectRequest(io, stop, ASM, Port, Pause, 0, 0);
    expectRequest(io, stop + 1, ASM, Port, Flush, 0, 0);
    CHECK(done(output, io, 8) == Result::Stale);
    CHECK(output.release(io) == Result::OK && !output.retained() && !output.handle());
    expectRequest(io, stop + 2, ASM, Port, Close, 0, 0);
    expectRequest(io, stop + 3, ASM, 0, Unmap, 0, 4);
    CHECK(read32(io.requests.back().payload.data()) == Handle);
    CHECK(io.requests.size() == stop + 4);
    std::puts("PASS output_pause_flush_close_unmap");
}

void testInvalidState() {
    MockIO io;
    Output output;
    AudioOutput::Position position{};
    CHECK(output.start(io, 1) == Result::NotReady && output.fill(io) == Result::NotReady);
    CHECK(output.position(io, position) == Result::NotReady && io.requests.empty());
    CHECK(output.prepare(io, handoff()) == Result::OK);
    CHECK(output.prepare(io, handoff()) == Result::Busy);
    CHECK(output.start(io, 0) == Result::Invalid);
    CHECK(output.start(io, 1) == Result::OK);
    CHECK(output.start(io, 2) == Result::Invalid);
    CHECK(output.stop(io) == Result::OK);
    CHECK(output.start(io, 1) == Result::Invalid);
    std::puts("PASS output_invalid_state_and_generation");
}

void testTimeout() {
    MockIO io;
    Output output;
    io.timeoutOn = OpenWrite;
    CHECK(output.prepare(io, handoff()) == Result::Timeout);
    CHECK(io.transaction.result() == Result::Timeout && io.transaction.poisoned());
    CHECK(io.transaction.begin(1, ASM, Port, 99, Close, 0) == Result::Quarantined);
    CHECK(output.retained() && output.faulted() && output.handle() == Handle);
    CHECK(output.start(io, 1) == Result::NotReady);
    CHECK(output.release(io) == Result::Quarantined && io.requests.size() == 2);
    std::puts("PASS output_timeout_poison_blocks_release");
}

void testMalformedInputs() {
    {
        MockIO io;
        Output output;
        auto h = handoff();
        h.pcmBytes = RingBytes - PeriodBytes;
        CHECK(output.prepare(io, h) == Result::Invalid && io.requests.empty());
        std::puts("PASS output_reject_wrong_ring_extent");
    }
    {
        MockIO io;
        Output output;
        io.shortMapResponse = true;
        CHECK(output.prepare(io, handoff()) == Result::Quarantined && !output.handle());
        CHECK(output.faulted() && output.retained() && output.release(io) == Result::Quarantined);
        CHECK(io.requests.size() == 1);
        std::puts("PASS output_reject_malformed_map_reply");
    }
    {
        MockIO io;
        Output output;
        CHECK(output.prepare(io, handoff()) == Result::OK && output.start(io, 1) == Result::OK);
        CHECK(done(output, io, 0, Pause) == Result::Stale && !output.faulted());
        CHECK(done(output, io, 0, WriteDone, 15) == Result::Invalid && output.faulted());
        CHECK(output.fill(io) == Result::NotReady);
        std::puts("PASS output_reject_wrong_opcode_and_write_done_length");
    }
    {
        MockIO io;
        Output output;
        CHECK(output.prepare(io, handoff()) == Result::OK && output.start(io, 1) == Result::OK);
        CHECK(done(output, io, 0, WriteDone, 16, PeriodBytes) == Result::Invalid && output.faulted());
        std::puts("PASS output_reject_wrong_write_done_address");
    }
    {
        MockIO io;
        Output output;
        CHECK(output.prepare(io, handoff()) == Result::OK && output.start(io, 1) == Result::OK);
        AudioOutput::Position position{};
        io.clock = StartTime - 1;
        CHECK(output.position(io, position) == Result::Invalid);
        io.clock = StartTime + 42688; // 2049 frames, one past the four submitted periods.
        CHECK(output.position(io, position) == Result::Invalid && io.writes.size() == 4);
        CHECK(position.generation == 0 && position.frames == 0 && position.hostTime == 0);
        std::puts("PASS output_reject_time_before_baseline_and_frame_overrun");
    }
}
}

int main() {
    testLifecycle();
    testInvalidState();
    testTimeout();
    testMalformedInputs();
}
