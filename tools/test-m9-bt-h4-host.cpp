// SPDX-License-Identifier: BSD-2-Clause
#include <BluetoothH4.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace Bluetooth;
using Bytes = std::vector<uint8_t>;

struct Sink {
    std::vector<Bytes> packets;
    Bytes signals;
    Result packetResult = Result::Success;
    Result signalResult = Result::Success;

    Result packet(const uint8_t *data, size_t size) {
        packets.emplace_back(data, data + size);
        return packetResult;
    }
    Result signal(uint8_t byte) {
        signals.push_back(byte);
        return signalResult;
    }
};

const Bytes command{0x01, 0x03, 0x0c, 0x00};
const Bytes acl{0x02, 0x01, 0x20, 0x03, 0x00, 0xfc, 0xfd, 0xfe};
const Bytes sco{0x03, 0x02, 0x00, 0x02, 0xa3, 0x04};
const Bytes event{0x04, 0xff, 0x02, 0x02, 0x01};
const Bytes resetStatus{0x04, 0x0f, 0x04, 0x00, 0x01, 0x03, 0x0c};
const Bytes resetComplete{0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00};

void packet_type_direction_and_lengths() {
    CHECK(headerBytes(1) == 4 && headerBytes(2) == 5);
    CHECK(headerBytes(3) == 4 && headerBytes(4) == 3 && headerBytes(5) == 0);
    CHECK(std::equal(command.begin(), command.end(), ResetCommand));
    const Bytes commandWithPayload{0x01, 0x11, 0x22, 0x02, 0xaa, 0xbb};
    for (const auto &frame : {command, commandWithPayload, acl, sco, event}) {
        const uint8_t type = frame.front();
        CHECK(validPacket(frame.data(), frame.size(), true) == (type != Event));
        CHECK(validPacket(frame.data(), frame.size(), false) == (type != Command));
        CHECK(payloadBytes(frame.data()) == frame.size() - headerBytes(type));
    }
}

void packet_validation_rejects_invalid_lengths_and_types() {
    CHECK(!validPacket(nullptr, 1, false));
    CHECK(!validPacket(event.data(), 0, false));
    for (const auto &frame : {command, acl, sco, event}) {
        const bool outgoing = frame.front() == Command;
        for (size_t size = 1; size < frame.size(); ++size)
            CHECK(!validPacket(frame.data(), size, outgoing));
        Bytes padded = frame;
        padded.push_back(0);
        CHECK(!validPacket(padded.data(), padded.size(), outgoing));
    }
    for (const auto &invalid : {Bytes{0, 0, 0}, Bytes{5, 1, 0, 0, 0}, Bytes{0xff, 0, 0}})
        CHECK(!validPacket(invalid.data(), invalid.size(), false));
}

void fragmented_at_every_split() {
    for (const auto &frame : {acl, sco, event}) {
        for (size_t split = 1; split < frame.size(); ++split) {
            H4Decoder decoder;
            Sink sink;
            CHECK(decoder.feed(frame.data(), split, sink) == Result::Success);
            CHECK(!decoder.atBoundary() && !decoder.poisoned() && sink.packets.empty());
            CHECK(decoder.feed(nullptr, 0, sink) == Result::Success);
            CHECK(decoder.feed(frame.data() + split, frame.size() - split, sink) == Result::Success);
            CHECK(decoder.atBoundary() && !decoder.poisoned());
            CHECK(sink.packets == std::vector<Bytes>{frame});
            CHECK(sink.signals.empty());
        }
    }
}

void one_byte_at_a_time() {
    H4Decoder decoder;
    Sink sink;
    size_t completed = 0;
    for (const auto &frame : {event, acl, sco}) {
        for (size_t i = 0; i < frame.size(); ++i) {
            const bool last = i + 1 == frame.size();
            CHECK(decoder.feed(&frame[i], 1, sink) == Result::Success);
            CHECK(decoder.atBoundary() == last);
            CHECK(sink.packets.size() == completed + (last ? 1 : 0));
        }
        ++completed;
        CHECK(sink.packets.back() == frame);
    }
}

void coalesced_frames_and_partial_tail() {
    const Bytes emptyEvent{4, 0xff, 0};
    const Bytes emptyACL{2, 1, 0, 0, 0};
    const Bytes emptySCO{3, 1, 0, 0};
    const std::vector<Bytes> expected{emptyEvent, emptyACL, emptySCO, acl, sco, event};
    Bytes stream;
    for (const auto &frame : expected)
        stream.insert(stream.end(), frame.begin(), frame.end());
    H4Decoder decoder;
    Sink sink;
    CHECK(decoder.feed(stream.data(), stream.size() - 1, sink) == Result::Success);
    CHECK(!decoder.atBoundary());
    CHECK(sink.packets == std::vector<Bytes>(expected.begin(), expected.end() - 1));
    CHECK(decoder.feed(&stream.back(), 1, sink) == Result::Success);
    CHECK(decoder.atBoundary() && sink.packets == expected);
}

void maximum_payload_lengths() {
    for (const auto &header : {Bytes{2, 1, 0, 0, 0x10}, Bytes{3, 1, 0, 0xff}, Bytes{4, 0xff, 0xff}}) {
        const size_t payload = header.front() == ACL ? 4096 : 255;
        Bytes frame = header;
        frame.resize(header.size() + payload, 0xee);
        CHECK(validPacket(frame.data(), frame.size(), false));
        H4Decoder decoder;
        Sink sink;
        CHECK(decoder.feed(frame.data(), header.size(), sink) == Result::Success);
        CHECK(!decoder.atBoundary() && sink.packets.empty());
        CHECK(decoder.feed(frame.data() + header.size(), payload, sink) == Result::Success);
        CHECK(decoder.atBoundary() && sink.packets == std::vector<Bytes>{frame});
    }
}

void oversized_acl_header_poisoning() {
    for (const auto &header : {Bytes{2, 1, 0, 1, 0x10}, Bytes{2, 1, 0, 0xff, 0xff}}) {
        Bytes tooLong(MaxH4Frame + 1, 0);
        std::copy(header.begin(), header.end(), tooLong.begin());
        CHECK(!validPacket(tooLong.data(), tooLong.size(), false));
        CHECK(!validPacket(tooLong.data(), MaxH4Frame, false));
        H4Decoder decoder;
        Sink sink;
        CHECK(decoder.feed(header.data(), 4, sink) == Result::Success);
        CHECK(decoder.feed(&header.back(), 1, sink) == Result::Invalid);
        CHECK(decoder.poisoned() && sink.packets.empty());
        CHECK(decoder.feed(event.data(), event.size(), sink) == Result::Fault);
        decoder.reset();
        CHECK(decoder.atBoundary() && !decoder.poisoned());
        CHECK(decoder.feed(event.data(), event.size(), sink) == Result::Success);
        CHECK(sink.packets == std::vector<Bytes>{event});
    }
}

void unsupported_and_wrong_direction_types() {
    for (const uint8_t type : {0, 1, 5, 0xff, 0xfe}) {
        H4Decoder decoder;
        Sink sink;
        Bytes stream{type};
        stream.insert(stream.end(), event.begin(), event.end());
        CHECK(decoder.feed(stream.data(), stream.size(), sink) == Result::Invalid);
        CHECK(decoder.atBoundary() && decoder.poisoned());
        CHECK(sink.packets.empty() && sink.signals.empty());
        CHECK(decoder.feed(nullptr, 0, sink) == Result::Fault);
    }
}

void invalid_input_and_reset_of_truncated_header() {
    H4Decoder decoder;
    Sink sink;
    CHECK(decoder.feed(nullptr, 1, sink) == Result::Invalid);
    CHECK(decoder.atBoundary() && !decoder.poisoned());
    CHECK(decoder.feed(acl.data(), 4, sink) == Result::Success);
    CHECK(!decoder.atBoundary() && sink.packets.empty());
    CHECK(decoder.feed(nullptr, 1, sink) == Result::Invalid);
    CHECK(!decoder.atBoundary() && !decoder.poisoned());
    decoder.reset();
    CHECK(decoder.atBoundary());
    CHECK(decoder.feed(sco.data(), sco.size(), sink) == Result::Success);
    CHECK(sink.packets == std::vector<Bytes>{sco});
}

void ibs_signals_only_at_frame_boundaries() {
    H4Decoder decoder;
    Sink sink;
    decoder.enableIBS();
    Bytes stream{0xfd};
    stream.insert(stream.end(), acl.begin(), acl.end());
    stream.insert(stream.end(), {0xfc, 0xfe});
    CHECK(decoder.feed(stream.data(), 6, sink) == Result::Success);
    CHECK(sink.signals == Bytes{0xfd} && sink.packets.empty() && !decoder.atBoundary());
    CHECK(decoder.feed(stream.data() + 6, stream.size() - 6, sink) == Result::Success);
    const Bytes expectedSignals{0xfd, 0xfc, 0xfe};
    CHECK(sink.signals == expectedSignals && sink.packets == std::vector<Bytes>{acl});
    CHECK(decoder.atBoundary());
    decoder.reset();
    CHECK(decoder.feed(stream.data(), 1, sink) == Result::Invalid);
}

void sink_errors_poison_without_delivering_tail() {
    H4Decoder decoder;
    Sink sink;
    decoder.reset(true);
    const Bytes signalThenEvent{0xfc, 4, 0xff, 0};
    sink.signalResult = Result::Busy;
    CHECK(decoder.feed(signalThenEvent.data(), signalThenEvent.size(), sink) == Result::Busy);
    CHECK(decoder.poisoned() && sink.signals == Bytes{0xfc} && sink.packets.empty());

    decoder.reset(true);
    const Bytes eventThenSignal{4, 0xff, 0, 0xfd};
    sink.packetResult = Result::NotReady;
    CHECK(decoder.feed(eventThenSignal.data(), eventThenSignal.size(), sink) == Result::NotReady);
    CHECK(decoder.poisoned() && decoder.atBoundary());
    CHECK(sink.signals == Bytes{0xfc} && sink.packets.size() == 1);
}

void reset_transaction_requires_command_complete() {
    ResetTransaction transaction;
    transaction.reset(7);
    CHECK(transaction.begin(0, 100, 10) == Result::NotReady);
    CHECK(transaction.begin(7, 100, 0) == Result::Invalid);
    CHECK(transaction.begin(7, UINT64_MAX - 1, 2) == Result::Invalid);
    CHECK(transaction.begin(7, 100, 10) == Result::Success);
    CHECK(transaction.begin(7, 101, 10) == Result::Busy);
    CHECK(transaction.receive(8, 101, resetComplete.data(), resetComplete.size()) == Result::Ignored);
    CHECK(transaction.receive(7, 102, resetStatus.data(), resetStatus.size()) == Result::Pending);
    CHECK(transaction.pending());
    CHECK(transaction.receive(7, 103, resetComplete.data(), resetComplete.size()) == Result::Success);
    CHECK(!transaction.pending() && transaction.poll(7, 103) == Result::Ignored);
    CHECK(transaction.begin(7, 104, 10) == Result::Fault);
}

void reset_transaction_ignores_unrelated_and_rejects_malformed() {
    ResetTransaction transaction;
    transaction.reset(7);
    CHECK(transaction.begin(7, 0, 10) == Result::Success);
    Bytes otherOpcode = resetComplete;
    otherOpcode[4] = 0x04;
    CHECK(transaction.receive(7, 1, otherOpcode.data(), otherOpcode.size()) == Result::Ignored);
    CHECK(transaction.receive(7, 1, event.data(), event.size()) == Result::Ignored);
    const Bytes shortComplete{4, 0x0e, 3, 1, 3, 0x0c};
    const Bytes shortStatus{4, 0x0f, 3, 0, 1, 3};
    for (const auto &frame : {shortComplete, shortStatus, acl})
        CHECK(transaction.receive(7, 2, frame.data(), frame.size()) == Result::Invalid);
    CHECK(transaction.receive(7, 2, resetComplete.data(), resetComplete.size() - 1) == Result::Invalid);
    CHECK(transaction.pending());
    CHECK(transaction.receive(7, 3, resetComplete.data(), resetComplete.size()) == Result::Success);
}

void reset_transaction_timeout_and_controller_errors() {
    ResetTransaction transaction;
    transaction.reset(7);
    CHECK(transaction.begin(7, 10, 3) == Result::Success);
    CHECK(transaction.poll(7, 12) == Result::Pending);
    CHECK(transaction.receive(7, 13, resetComplete.data(), resetComplete.size()) == Result::Timeout);
    CHECK(!transaction.pending() && transaction.poll(7, 14) == Result::Fault);
    CHECK(transaction.begin(7, 14, 10) == Result::Fault);

    for (bool complete : {false, true}) {
        transaction.reset(8);
        CHECK(transaction.begin(8, 0, 10) == Result::Success);
        Bytes rejected = complete ? resetComplete : resetStatus;
        rejected[complete ? 6 : 3] = 1;
        CHECK(transaction.receive(8, 1, rejected.data(), rejected.size()) == Result::Fault);
        CHECK(!transaction.pending() && transaction.poll(8, 2) == Result::Fault);
    }
}
} // namespace

#define RUN(test) do { test(); std::puts("PASS " #test); } while (false)

int main() {
    RUN(packet_type_direction_and_lengths);
    RUN(packet_validation_rejects_invalid_lengths_and_types);
    RUN(fragmented_at_every_split);
    RUN(one_byte_at_a_time);
    RUN(coalesced_frames_and_partial_tail);
    RUN(maximum_payload_lengths);
    RUN(oversized_acl_header_poisoning);
    RUN(unsupported_and_wrong_direction_types);
    RUN(invalid_input_and_reset_of_truncated_header);
    RUN(ibs_signals_only_at_frame_boundaries);
    RUN(sink_errors_poison_without_delivering_tail);
    RUN(reset_transaction_requires_command_complete);
    RUN(reset_transaction_ignores_unrelated_and_rejects_malformed);
    RUN(reset_transaction_timeout_and_controller_errors);
}
