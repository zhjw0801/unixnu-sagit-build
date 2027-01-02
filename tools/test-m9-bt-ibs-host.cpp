// SPDX-License-Identifier: BSD-2-Clause
#include <BluetoothIBS.h>

#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <tuple>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace Bluetooth;

enum class Operation { ClockOn, ClockOff, Control };
using Call = std::tuple<Operation, uint8_t, uint64_t>;

struct Backend {
    std::vector<Call> calls;
    Result voteResult = Result::Success;
    Result controlResult = Result::Success;

    Result vote(bool on, uint64_t epoch) {
        calls.emplace_back(on ? Operation::ClockOn : Operation::ClockOff, 0, epoch);
        return voteResult;
    }
    Result control(uint8_t byte, uint64_t epoch) {
        calls.emplace_back(Operation::Control, byte, epoch);
        return controlResult;
    }
};

using IBS = InBandSleep<Backend>;
using TX = IBS::TX;
constexpr uint64_t Epoch = 42;
constexpr Call On{Operation::ClockOn, 0, Epoch};
constexpr Call Off{Operation::ClockOff, 0, Epoch};
constexpr Call Wake{Operation::Control, 0xfd, Epoch};
constexpr Call Ack{Operation::Control, 0xfc, Epoch};
constexpr Call Sleep{Operation::Control, 0xfe, Epoch};

void expectCalls(const Backend &backend, std::initializer_list<Call> expected) {
    CHECK(backend.calls == std::vector<Call>(expected));
}

void expectState(const IBS &ibs, TX tx, bool rx, bool clock, bool fault = false) {
    CHECK(ibs.transmitState() == tx);
    CHECK(ibs.receiveAwake() == rx);
    CHECK(ibs.ownsClock() == clock);
    CHECK(ibs.faulted() == fault);
}

void startAsleep(IBS &ibs) {
    CHECK(ibs.start(Epoch) == Result::Success);
    expectState(ibs, TX::Asleep, false, false);
}

void wakeTX(IBS &ibs, uint64_t now) {
    CHECK(ibs.requestTransmit(Epoch, now) == Result::Pending);
    CHECK(ibs.signal(Epoch, 0xfc) == Result::Success);
    expectState(ibs, TX::Awake, false, true);
}

void lifecycle_rejects_invalid_and_stale_generation() {
    Backend backend;
    IBS ibs(backend);
    CHECK(ibs.start(0) == Result::Invalid);
    CHECK(ibs.requestTransmit(Epoch, 0) == Result::NotReady);
    CHECK(ibs.signal(Epoch, 0xfd) == Result::NotReady);
    CHECK(ibs.transmitDrained(Epoch, 0) == Result::NotReady);
    CHECK(ibs.tick(Epoch, 0) == Result::Ignored);
    CHECK(ibs.quiesce(false) == Result::Busy);
    startAsleep(ibs);
    CHECK(ibs.start(Epoch + 1) == Result::Busy);
    CHECK(ibs.requestTransmit(Epoch - 1, 0) == Result::NotReady);
    CHECK(ibs.signal(Epoch - 1, 0xfd) == Result::NotReady);
    CHECK(ibs.transmitDrained(Epoch, 0) == Result::NotReady);
    CHECK(ibs.tick(Epoch - 1, UINT64_MAX) == Result::Ignored);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {});
}

void tx_wake_ack_and_sleep_after_idle_boundary() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    CHECK(ibs.requestTransmit(Epoch, 10) == Result::Pending);
    expectState(ibs, TX::Waking, false, true);
    CHECK(ibs.requestTransmit(Epoch, 11) == Result::Pending);
    CHECK(ibs.transmitDrained(Epoch, 11) == Result::NotReady);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.signal(Epoch, 0xfc) == Result::Success);
    expectState(ibs, TX::Awake, false, true);
    CHECK(ibs.signal(Epoch, 0xfc) == Result::Success);
    CHECK(ibs.tick(Epoch, 2010) == Result::Success);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.transmitDrained(Epoch - 1, 2010) == Result::NotReady);
    CHECK(ibs.transmitDrained(Epoch, 2010) == Result::Success);
    CHECK(ibs.tick(Epoch, 4009) == Result::Success);
    expectState(ibs, TX::Awake, false, true);
    CHECK(ibs.tick(Epoch, 4010) == Result::Success);
    expectState(ibs, TX::Asleep, false, false);
    CHECK(ibs.tick(Epoch, 4011) == Result::Success);
    expectCalls(backend, {On, Wake, Sleep, Off});
}

void new_tx_cancels_and_drain_rearms_idle() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    wakeTX(ibs, 0);
    CHECK(ibs.transmitDrained(Epoch, 20) == Result::Success);
    CHECK(ibs.requestTransmit(Epoch, 2019) == Result::Success);
    CHECK(ibs.tick(Epoch, 2020) == Result::Success);
    CHECK(ibs.transmitDrained(Epoch, 2021) == Result::Success);
    CHECK(ibs.transmitDrained(Epoch, 2022) == Result::Success);
    CHECK(ibs.tick(Epoch, 4021) == Result::Success);
    expectState(ibs, TX::Awake, false, true);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.tick(Epoch, 4022) == Result::Success);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {On, Wake, Sleep, Off});
}

void rx_wake_reack_and_sleep_without_tx() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    CHECK(ibs.signal(Epoch, 0xfc) == Result::Success); // unsolicited ACK
    CHECK(ibs.signal(Epoch, 0xfe) == Result::Success); // already asleep
    expectCalls(backend, {});
    CHECK(ibs.signal(Epoch, 0xfd) == Result::Success);
    expectState(ibs, TX::Asleep, true, true);
    CHECK(ibs.signal(Epoch, 0xfd) == Result::Success);
    expectCalls(backend, {On, Ack, Ack});
    CHECK(ibs.signal(Epoch, 0xfe) == Result::Success);
    CHECK(ibs.signal(Epoch, 0xfe) == Result::Success);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {On, Ack, Ack, Off});
}

void concurrent_tx_rx_keep_clock_until_both_sleep() {
    for (bool rxSleepsFirst : {true, false}) {
        Backend backend;
        IBS ibs(backend);
        startAsleep(ibs);
        CHECK(ibs.requestTransmit(Epoch, 10) == Result::Pending);
        CHECK(ibs.signal(Epoch, 0xfd) == Result::Success);
        expectState(ibs, TX::Waking, true, true);
        CHECK(ibs.signal(Epoch - 1, 0xfc) == Result::NotReady);
        expectState(ibs, TX::Waking, true, true);
        CHECK(ibs.signal(Epoch, 0xfc) == Result::Success);
        CHECK(ibs.transmitDrained(Epoch, 12) == Result::Success);
        expectCalls(backend, {On, Wake, Ack});
        if (rxSleepsFirst) {
            CHECK(ibs.signal(Epoch, 0xfe) == Result::Success);
            expectState(ibs, TX::Awake, false, true);
            expectCalls(backend, {On, Wake, Ack});
            CHECK(ibs.tick(Epoch, 2012) == Result::Success);
        } else {
            CHECK(ibs.tick(Epoch, 2012) == Result::Success);
            expectState(ibs, TX::Asleep, true, true);
            expectCalls(backend, {On, Wake, Ack, Sleep});
            CHECK(ibs.signal(Epoch, 0xfe) == Result::Success);
        }
        expectState(ibs, TX::Asleep, false, false);
        expectCalls(backend, {On, Wake, Ack, Sleep, Off});
    }
}

void unexpected_bytes_do_not_change_state_or_deadline() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    const auto invalidSignals = {0x00, 0x04, 0xfb, 0xff};
    for (uint8_t byte : invalidSignals)
        CHECK(ibs.signal(Epoch, byte) == Result::Invalid);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {});
    CHECK(ibs.requestTransmit(Epoch, 10) == Result::Pending);
    for (uint8_t byte : invalidSignals)
        CHECK(ibs.signal(Epoch, byte) == Result::Invalid);
    CHECK(ibs.signal(Epoch, 0xfe) == Result::Success);
    expectState(ibs, TX::Waking, false, true);
    CHECK(ibs.tick(Epoch, 109) == Result::Success);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.tick(Epoch, 110) == Result::Success);
    expectCalls(backend, {On, Wake, Wake});
    CHECK(ibs.signal(Epoch, 0xfc) == Result::Success);
    expectState(ibs, TX::Awake, false, true);
    CHECK(ibs.tick(Epoch, 210) == Result::Success);
    expectCalls(backend, {On, Wake, Wake});
}

void wake_retries_timeout_and_quiesce() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    CHECK(ibs.requestTransmit(Epoch, 10) == Result::Pending);
    CHECK(ibs.tick(Epoch, 109) == Result::Success);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.tick(Epoch, 110) == Result::Success);
    CHECK(ibs.requestTransmit(Epoch, 170) == Result::Pending);
    CHECK(ibs.tick(Epoch, 209) == Result::Success);
    expectCalls(backend, {On, Wake, Wake});
    CHECK(ibs.tick(Epoch, 210) == Result::Success);
    CHECK(ibs.tick(Epoch, 309) == Result::Success);
    CHECK(ibs.tick(Epoch, 310) == Result::Timeout);
    expectState(ibs, TX::Waking, false, true, true);
    expectCalls(backend, {On, Wake, Wake, Wake});
    CHECK(ibs.tick(Epoch, 311) == Result::Fault);
    CHECK(ibs.signal(Epoch, 0xfc) == Result::Fault);
    CHECK(ibs.requestTransmit(Epoch, 311) == Result::Fault);
    CHECK(ibs.quiesce(false) == Result::Busy);
    expectCalls(backend, {On, Wake, Wake, Wake});
    CHECK(ibs.quiesce(true) == Result::Success);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {On, Wake, Wake, Wake, Off});
    CHECK(ibs.start(Epoch + 1) == Result::Success);
    CHECK(ibs.tick(Epoch, 500) == Result::Ignored);
    CHECK(ibs.requestTransmit(Epoch + 1, 500) == Result::Pending);
    expectCalls(backend, {On, Wake, Wake, Wake, Off,
                          {Operation::ClockOn, 0, Epoch + 1}, {Operation::Control, 0xfd, Epoch + 1}});
}

void deadline_overflow_before_initial_wake_or_idle() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    CHECK(ibs.requestTransmit(Epoch, UINT64_MAX - 99) == Result::Invalid);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {});
    wakeTX(ibs, UINT64_MAX - 100); // exactly representable wake deadline
    CHECK(ibs.transmitDrained(Epoch, UINT64_MAX - 1999) == Result::Invalid);
    CHECK(ibs.tick(Epoch, UINT64_MAX) == Result::Success);
    expectState(ibs, TX::Awake, false, true);
    CHECK(ibs.transmitDrained(Epoch, UINT64_MAX - 2000) == Result::Success);
    CHECK(ibs.tick(Epoch, UINT64_MAX - 1) == Result::Success);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.tick(Epoch, UINT64_MAX) == Result::Success);
    expectCalls(backend, {On, Wake, Sleep, Off});
}

void retry_deadline_overflow_faults_with_clock_held() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    CHECK(ibs.requestTransmit(Epoch, UINT64_MAX - 100) == Result::Pending);
    CHECK(ibs.tick(Epoch, UINT64_MAX - 1) == Result::Success);
    CHECK(ibs.tick(Epoch, UINT64_MAX) == Result::Invalid);
    expectState(ibs, TX::Waking, false, true, true);
    expectCalls(backend, {On, Wake});
    CHECK(ibs.quiesce(true) == Result::Success);
    expectCalls(backend, {On, Wake, Off});
}

void clock_vote_failure_prevents_control_output() {
    for (bool receive : {false, true}) {
        Backend backend;
        IBS ibs(backend);
        startAsleep(ibs);
        backend.voteResult = Result::Busy;
        if (receive)
            CHECK(ibs.signal(Epoch, 0xfd) == Result::Busy);
        else
            CHECK(ibs.requestTransmit(Epoch, 0) == Result::Busy);
        expectState(ibs, TX::Asleep, false, false, true);
        CHECK(ibs.quiesce(true) == Result::Success);
        expectCalls(backend, {On});
    }
}

void failed_wake_or_ack_write_keeps_clock_for_quiesce() {
    for (bool receive : {false, true}) {
        Backend backend;
        IBS ibs(backend);
        startAsleep(ibs);
        backend.controlResult = Result::Fault;
        if (receive)
            CHECK(ibs.signal(Epoch, 0xfd) == Result::Fault);
        else
            CHECK(ibs.requestTransmit(Epoch, 0) == Result::Fault);
        expectState(ibs, TX::Asleep, receive, true, true);
        expectCalls(backend, {On, receive ? Ack : Wake});
        CHECK(ibs.signal(Epoch, 0xfe) == Result::Fault);
        CHECK(ibs.quiesce(false) == Result::Busy);
        CHECK(ibs.quiesce(true) == Result::Success);
        expectState(ibs, TX::Asleep, false, false);
        expectCalls(backend, {On, receive ? Ack : Wake, Off});
    }
}

void failed_retry_and_sleep_writes_preserve_tx_state() {
    for (bool retry : {false, true}) {
        Backend backend;
        IBS ibs(backend);
        startAsleep(ibs);
        if (retry)
            CHECK(ibs.requestTransmit(Epoch, 0) == Result::Pending);
        else {
            wakeTX(ibs, 0);
            CHECK(ibs.transmitDrained(Epoch, 1) == Result::Success);
        }
        backend.controlResult = Result::Busy;
        CHECK(ibs.tick(Epoch, retry ? 100 : 2001) == Result::Busy);
        expectState(ibs, retry ? TX::Waking : TX::Awake, false, true, true);
        expectCalls(backend, {On, Wake, retry ? Wake : Sleep});
        CHECK(ibs.tick(Epoch, 3000) == Result::Fault);
        CHECK(ibs.quiesce(true) == Result::Success);
        expectCalls(backend, {On, Wake, retry ? Wake : Sleep, Off});
    }
}

void failed_clock_release_can_be_retried_after_uart_stop() {
    Backend backend;
    IBS ibs(backend);
    startAsleep(ibs);
    CHECK(ibs.signal(Epoch, 0xfd) == Result::Success);
    backend.voteResult = Result::Busy;
    CHECK(ibs.signal(Epoch, 0xfe) == Result::Busy);
    expectState(ibs, TX::Asleep, false, true, true);
    expectCalls(backend, {On, Ack, Off});
    CHECK(ibs.quiesce(false) == Result::Busy);
    CHECK(ibs.quiesce(true) == Result::Busy);
    expectState(ibs, TX::Asleep, false, true, true);
    CHECK(ibs.start(Epoch + 1) == Result::Busy);
    backend.voteResult = Result::Success;
    CHECK(ibs.quiesce(true) == Result::Success);
    expectState(ibs, TX::Asleep, false, false);
    expectCalls(backend, {On, Ack, Off, Off, Off});
}
} // namespace

#define RUN(test) do { test(); std::puts("PASS " #test); } while (false)

int main() {
    RUN(lifecycle_rejects_invalid_and_stale_generation);
    RUN(tx_wake_ack_and_sleep_after_idle_boundary);
    RUN(new_tx_cancels_and_drain_rearms_idle);
    RUN(rx_wake_reack_and_sleep_without_tx);
    RUN(concurrent_tx_rx_keep_clock_until_both_sleep);
    RUN(unexpected_bytes_do_not_change_state_or_deadline);
    RUN(wake_retries_timeout_and_quiesce);
    RUN(deadline_overflow_before_initial_wake_or_idle);
    RUN(retry_deadline_overflow_faults_with_clock_held);
    RUN(clock_vote_failure_prevents_control_output);
    RUN(failed_wake_or_ack_write_keeps_clock_for_quiesce);
    RUN(failed_retry_and_sleep_writes_preserve_tx_state);
    RUN(failed_clock_release_can_be_retried_after_uart_stop);
}
