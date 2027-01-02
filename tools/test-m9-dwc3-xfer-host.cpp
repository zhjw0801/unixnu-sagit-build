// SPDX-License-Identifier: BSD-2-Clause
#include <DWC3Transfer.h>

#include <array>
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
using namespace DWC3;
using USB::Result;
using State = TransferState;

static_assert(sizeof(TRB) == 16 && alignof(TRB) == 16);
static_assert(offsetof(TRB, addressLo) == 0 && offsetof(TRB, addressHi) == 4 &&
              offsetof(TRB, size) == 8 && offsetof(TRB, control) == 12);

constexpr uint64_t Ring = 0x100001000ULL, Data = 0x200003000ULL;
constexpr uint64_t Epoch = 0x1234567887654321ULL, Cookie = 0x8765432112345678ULL;

struct Order {
    const std::array<TRB, 65> &memory;
    std::vector<std::array<TRB, 65>> publications;
    unsigned reads = 0;

    void dmaWriteBarrier() { publications.push_back(memory); }
    void dmaReadBarrier() { ++reads; }
};

struct Controller {
    const Order &order;
    unsigned bits = 40, endpoints = 8, resource = 127;
    unsigned starts = 0, ends = 0, writesAtStart = 0, lastEP = 0;
    uint32_t endFlags = 0;
    uint64_t lastDMA = 0;
    TRBType lastType = TRBType::Normal;
    bool halted = false;
    Result startResult = Result::Success, endResult = Result::Pending;

    unsigned dmaBits() const { return bits; }
    unsigned endpointCount() const { return endpoints; }
    bool stopped() const { return halted; }

    Result startTransfer(unsigned ep, uint64_t dma, TRBType type, uint32_t &reply) {
        ++starts;
        lastEP = ep;
        lastDMA = dma;
        lastType = type;
        writesAtStart = order.publications.size();
        reply = uint32_t(resource) << 16 | 0xf0000006;
        return startResult;
    }

    Result command(unsigned ep, Command command, uint32_t p0, uint32_t p1,
                   uint32_t p2, uint32_t flags, uint32_t &) {
        ++ends;
        CHECK(ep == lastEP && command == Command::End && !p0 && !p1 && !p2);
        endFlags = flags;
        return endResult;
    }
};

struct Fixture {
    std::array<TRB, 65> memory{};
    Order order{memory, {}};
    Controller controller{order};
    Transfer<Controller, Order> transfer{controller, order};
    TransferCompletion completion{Result::Invalid, 1, 2, 3};

    void initialize(unsigned ep = 3, unsigned capacity = 4) {
        CHECK(transfer.initialize(ep, memory.data(), Ring, capacity, Epoch) == Result::Success);
    }

    void retire(unsigned i, uint32_t residual = 0, unsigned status = 0) {
        memory[i].control &= ~Owned;
        memory[i].size = residual | (uint32_t(status) << 28);
    }

    Result handle(unsigned type = 1, unsigned status = 0, unsigned parameters = 0) {
        return transfer.handle(Event{(transfer.physicalEndpoint() << 1) | (type << 6) |
                                     (status << 12) | (parameters << 16)}, Epoch, completion);
    }

    void checkCompletion(Result result, uint32_t bytes, uint64_t cookie = Cookie) {
        CHECK(completion.result == result && completion.bytes == bytes);
        CHECK(completion.cookie == cookie && completion.epoch == Epoch);
        CHECK(transfer.currentState() == State::Idle && !transfer.ownsBuffers());
        CHECK(transfer.transferResource() == 0);
    }
};

void eventFields() {
    const Event endpointEvent{0x89abe3fe};
    CHECK(!endpointEvent.device() && !endpointEvent.deviceSpecific());
    CHECK(endpointEvent.endpointNumber() == 31 && endpointEvent.type() == 15);
    CHECK(endpointEvent.status() == 14 && endpointEvent.parameters() == 0x89ab);
    const Event deviceEvent{0x1234ab01};
    CHECK(deviceEvent.device() && deviceEvent.deviceSpecific() && deviceEvent.type() == 11);
    CHECK(deviceEvent.status() == 10 && deviceEvent.parameters() == 0x1234);
    const Event otherDeviceEvent{0x43};
    CHECK(otherDeviceEvent.device() && !otherDeviceEvent.deviceSpecific());
}

void initializationBounds() {
    Fixture f;
    f.memory.fill({1, 2, 3, 4});
    auto &td = f.transfer;
    CHECK(td.currentState() == State::Uninitialized && !td.ownsBuffers());
    CHECK(td.submit(nullptr, 0, 0, 64, TRBType::Normal, Cookie) == Result::NotReady);
    CHECK(td.cancel() == Result::NotReady && td.reclaimAfterHalt(f.completion) == Result::NotReady);
    auto reject = [&](unsigned ep, TRB *p, uint64_t dma, unsigned n) {
        CHECK(td.initialize(ep, p, dma, n, Epoch) == Result::Invalid);
        CHECK(td.currentState() == State::Uninitialized && f.order.publications.empty());
        CHECK(f.memory[0].control == 4);
    };
    reject(8, f.memory.data(), Ring, 1);
    reject(3, nullptr, Ring, 1);
    auto *raw = reinterpret_cast<unsigned char *>(f.memory.data());
    reject(3, reinterpret_cast<TRB *>(raw + 1), Ring, 1);
    reject(3, f.memory.data(), Ring + 1, 1);
    reject(3, f.memory.data(), Ring, 0);
    reject(3, f.memory.data(), Ring, 65);
    reject(3, f.memory.data(), (uint64_t(1) << 40) - 16, 2);
    reject(3, f.memory.data(), UINT64_MAX - 15, 2);
    f.controller.bits = 31;
    reject(3, f.memory.data(), Ring, 1);
    f.controller.bits = 40;
    CHECK(td.initialize(7, f.memory.data(), (uint64_t(1) << 40) - 16, 1, Epoch) == Result::Success);
    CHECK(td.currentState() == State::Idle && td.physicalEndpoint() == 7);
    const auto &one = f.memory[0];
    CHECK(!one.addressLo && !one.addressHi && !one.size && !one.control);
    CHECK(f.memory[1].control == 4 && f.order.publications.size() == 1);
    CHECK(td.initialize(7, f.memory.data(), Ring, 1, Epoch) == Result::Busy);
}

void trbPublicationAndCompletion() {
    Fixture f;
    f.initialize();
    const DMASegment sg[]{{Data, 64}, {Data + 0x102, 64}};
    auto &td = f.transfer;
    CHECK(td.submit(sg, 2, 128, 64, TRBType::Normal, Cookie, true) == Result::Success);
    CHECK(td.currentState() == State::Active && td.ownsBuffers() && td.transferResource() == 127);
    CHECK(f.controller.lastEP == 3 && f.controller.lastDMA == Ring);
    CHECK(f.controller.lastType == TRBType::Normal && f.controller.writesAtStart == 3);
    const auto &before = f.order.publications[1];
    const auto &after = f.order.publications[2];
    CHECK(before[0].control == 0x414 && after[0].control == 0x415);
    CHECK(before[1].control == 0x415 && before[2].control == 0xc13);
    CHECK(after[0].addressLo == 0x3000 && after[0].addressHi == 2 && after[0].size == 64);
    CHECK(after[1].addressLo == 0x3102 && after[1].addressHi == 2 && after[1].size == 64);
    CHECK(!after[2].addressLo && !after[2].addressHi && !after[2].size && after[2].control == 0xc13);
    CHECK(after[3].control == 0);
    CHECK(td.submit(sg, 2, 128, 64, TRBType::Normal, Cookie) == Result::NotReady);
    for (unsigned i = 0; i < 3; ++i) f.retire(i);
    CHECK(f.handle() == Result::Success && f.order.reads == 1);
    f.checkCompletion(Result::Success, 128);
    CHECK(f.handle() == Result::NotReady && f.order.reads == 1);
}

void fullDescriptorArrayAndReuse() {
    Fixture f;
    f.memory.back() = {1, 2, 3, 4};
    f.initialize(3, 64);
    std::array<DMASegment, 64> segments{};
    for (unsigned i = 0; i < segments.size(); ++i)
        segments[i] = {Data + i * uint64_t(0x01000000), 0x00ffffff};
    const uint32_t total = uint32_t(segments.size()) * 0x00ffffff;
    CHECK(f.transfer.submit(segments.data(), segments.size(), total, 1024,
                            TRBType::Normal, Cookie) == Result::Success);
    for (unsigned i = 0; i < segments.size(); ++i) {
        CHECK(f.memory[i].control == (i == 63 ? 0xc13u : 0x415u));
        CHECK(f.memory[i].size == 0xffffff);
        f.retire(i);
    }
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::Success, total);
    CHECK(f.transfer.submit(nullptr, 0, 0, 1, TRBType::Normal, Cookie + 1) == Result::Success);
    CHECK(f.memory[0].control == 0xc13 && f.memory[1].control == 0x414);
    CHECK(f.memory[64].control == 4 && f.memory[64].size == 3);
    f.retire(0);
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::Success, 0, Cookie + 1);
}

void rejectsInvalidTD() {
    Fixture f;
    f.initialize(3, 2);
    auto &td = f.transfer;
    const DMASegment good{Data, 64};
    auto reject = [&](const DMASegment *s, unsigned count, uint32_t len, unsigned packet = 64,
                      TRBType type = TRBType::Normal, uint64_t cookie = Cookie, bool zlp = false) {
        CHECK(td.submit(s, count, len, packet, type, cookie, zlp) == Result::Invalid);
        CHECK(td.currentState() == State::Idle && f.controller.starts == 0 &&
              f.order.publications.size() == 1);
        CHECK(f.memory[0].control == 0 && f.memory[1].control == 0);
    };
    reject(&good, 1, 64, 0);
    reject(&good, 1, 64, 1025);
    reject(&good, 1, 64, 64, TRBType::Normal, 0);
    reject(nullptr, 1, 64);
    reject(nullptr, 0, 1);
    reject(&good, 3, 64);
    reject(&good, 1, 63);
    reject(&good, 1, 65);
    reject(&good, 1, UINT32_MAX);
    reject(&good, 1, 64, 63, TRBType::Normal, Cookie, true);
    reject(nullptr, 0, 0, 64, TRBType::Normal, Cookie, true);
    for (TRBType type : {TRBType::Iso, TRBType::IsoFirst, TRBType::Link, TRBType::ControlData,
                         TRBType::Setup, TRBType::Status2, TRBType::Status3, TRBType(0xff)})
        reject(&good, 1, 64, 64, type);
    for (const DMASegment bad : {DMASegment{Data, 0}, {Data, 0x01000000},
                                 {(uint64_t(1) << 40) - 63, 64}, {UINT64_MAX - 62, 64},
                                 {Ring, 64}, {Ring - 63, 64}}) {
        reject(&bad, 1, bad.length);
    }
    reject(reinterpret_cast<const DMASegment *>(f.memory.data()), 1, 64);
    const DMASegment full[]{{Data, 64}, {Data + 128, 64}};
    CHECK(td.submit(full, 2, 128, 64, TRBType::Normal, Cookie, true) == Result::Busy);
    CHECK(!td.ownsBuffers() && f.controller.starts == 0);
    CHECK(USB::dmaRange(UINT64_MAX - 3, 4, 64, 4));
    CHECK(!USB::dmaRange(UINT64_MAX - 3, 5, 64, 4));
    CHECK(!USB::dmaRange(Data, 64, 40, 0) && !USB::dmaRange(Data, 64, 40, 3));
}

void outBounceAndShortSuffix() {
    Fixture f;
    f.initialize(2, 3);
    const DMASegment segments[]{{Data, 64}, {Data + 256, 64}, {Data + 512, 64}};
    auto &td = f.transfer;
    CHECK(td.submit(segments, 3, 128, 64, TRBType::Normal, Cookie) == Result::Invalid);
    CHECK(td.submit(segments, 3, 129, 64, TRBType::Normal, Cookie, true) == Result::Invalid);
    CHECK(td.submit(nullptr, 0, 0, 64, TRBType::Normal, Cookie) == Result::Invalid);
    const DMASegment unaligned[]{{Data, 63}, {Data + 256, 65}};
    CHECK(td.submit(unaligned, 2, 65, 64, TRBType::Normal, Cookie) == Result::Invalid);
    CHECK(f.controller.starts == 0 && f.order.publications.size() == 1);

    CHECK(td.submit(segments, 3, 129, 64, TRBType::Normal, Cookie) == Result::Success);
    f.retire(0);
    f.retire(1, 32);
    CHECK(f.memory[2].control & Owned);
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::Success, 96);

    CHECK(td.submit(segments, 1, 1, 64, TRBType::Normal, Cookie) == Result::Success);
    f.retire(0);
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::Overflow, 1);

    CHECK(td.submit(segments, 1, 0, 64, TRBType::Normal, Cookie) == Result::Success);
    f.retire(0, 64);
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::Success, 0);
}

void eventFilteringAndErrors() {
    Fixture f;
    f.initialize();
    const DMASegment data{Data, 16};
    auto &td = f.transfer;
    CHECK(td.submit(&data, 1, 16, 64, TRBType::Normal, Cookie) == Result::Success);
    CHECK(td.handle(Event{0x46}, Epoch + 1, f.completion) == Result::Invalid);
    CHECK(td.handle(Event{0x44}, Epoch, f.completion) == Result::Invalid);
    CHECK(td.handle(Event{0x47}, Epoch, f.completion) == Result::Invalid);
    CHECK(f.handle(7, 0, 0x800) == Result::Invalid);
    CHECK(f.handle(7, 0, 0x600) == Result::Pending);
    CHECK(f.handle(2) == Result::Pending && td.ownsBuffers());
    CHECK(f.order.reads == 0 && f.completion.result == Result::Invalid);
    f.retire(0, 0, 2);
    CHECK(f.handle(1, 0) == Result::Success);
    f.checkCompletion(Result::HardwareError, 16);

    CHECK(td.submit(&data, 1, 16, 64, TRBType::Normal, Cookie) == Result::Success);
    f.retire(0);
    CHECK(f.handle(1, 1) == Result::Success);
    f.checkCompletion(Result::HardwareError, 16);
}

void contradictoryCompletionRetainsDMA() {
    const DMASegment data{Data, 16};
    for (bool owned : {false, true}) {
        Fixture f;
        f.initialize();
        auto &td = f.transfer;
        CHECK(td.submit(&data, 1, 16, 64, TRBType::Normal, Cookie) == Result::Success);
        if (!owned) f.retire(0, 17);
        CHECK(f.handle() == Result::HardwareError && td.currentState() == State::Fault);
        CHECK(td.ownsBuffers() && f.completion.cookie == 1);
        CHECK(f.handle() == Result::NotReady);
        CHECK(td.cancel() == Result::NotReady && td.reclaimAfterHalt(f.completion) == Result::NotReady);
        f.controller.halted = true;
        CHECK(td.reclaimAfterHalt(f.completion) == Result::Success && f.order.reads == 2);
        f.checkCompletion(Result::HardwareError, 0);
    }
}

void controlStages() {
    Fixture f;
    f.initialize(0, 2);
    f.controller.resource = 0;
    auto &td = f.transfer;
    const DMASegment setup{Data, 8};
    CHECK(td.submit(&setup, 1, 7, 64, TRBType::Setup, Cookie) == Result::Invalid);
    CHECK(td.submit(&setup, 1, 8, 64, TRBType::Setup, Cookie) == Result::Success);
    CHECK(td.transferResource() == 0 && f.memory[0].control == 0xc23);
    f.retire(0);
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::Success, 8);

    const DMASegment data{Data + 8, 64};
    CHECK(td.submit(&data, 1, 63, 64, TRBType::ControlData, Cookie) == Result::Success);
    CHECK(f.memory[0].control == 0xc53);
    f.retire(0, 8, 2);
    CHECK(f.handle() == Result::Success);
    f.checkCompletion(Result::SetupPending, 0);

    for (const auto type : {TRBType::Status2, TRBType::Status3}) {
        CHECK(td.submit(&setup, 1, 0, 64, type, Cookie) == Result::Invalid);
        CHECK(td.submit(nullptr, 0, 1, 64, type, Cookie) == Result::Invalid);
        CHECK(td.submit(nullptr, 0, 0, 64, type, Cookie) == Result::Success);
        CHECK(f.memory[0].control == (type == TRBType::Status2 ? 0xc33u : 0xc43u));
        f.retire(0, 0, 2);
        CHECK(f.handle(1, 1) == Result::Success);
        f.checkCompletion(Result::HardwareError, 0);
    }

    Fixture in;
    in.initialize(1);
    CHECK(in.transfer.submit(&setup, 1, 8, 64, TRBType::Setup, Cookie) == Result::Invalid);
    CHECK(in.transfer.submit(&data, 1, 64, 64, TRBType::ControlData, Cookie, true) == Result::Success);
    CHECK(in.memory[1].control == 0xc53 && in.memory[1].size == 0);
    in.retire(0);
    in.retire(1);
    CHECK(in.handle() == Result::Success);
    in.checkCompletion(Result::Success, 64);
}

void cancelAndEndRace() {
    for (Result reason : {Result::Aborted, Result::Timeout}) {
        Fixture f;
        f.initialize();
        auto &td = f.transfer;
        CHECK(td.submit(nullptr, 0, 0, 64, TRBType::Normal, Cookie) == Result::Success);
        CHECK(td.cancel(Result::Busy) == Result::Invalid && td.currentState() == State::Active);
        CHECK(td.cancel(reason) == Result::Pending && td.currentState() == State::Stopping);
        CHECK(f.controller.endFlags == 0x7f0900);
        CHECK(td.cancel() == Result::Pending && f.controller.ends == 1);
        CHECK(td.submit(nullptr, 0, 0, 64, TRBType::Normal, Cookie) == Result::NotReady);
        f.retire(0);
        CHECK(f.handle() == Result::Pending && td.ownsBuffers() && f.order.reads == 0);
        CHECK(f.handle(7, 0, 0x800) == Result::Success && f.order.reads == 1);
        f.checkCompletion(reason, 0);
    }
}

void commandErrorsAndHalt() {
    for (Result start : {Result::Timeout, Result::Success}) {
        Fixture f;
        f.initialize();
        f.controller.startResult = start;
        f.controller.resource = 0;
        auto &td = f.transfer;
        CHECK(td.submit(nullptr, 0, 0, 64, TRBType::Normal, Cookie) ==
              (start == Result::Success ? Result::HardwareError : start));
        CHECK(td.currentState() == State::Fault && td.ownsBuffers());
        CHECK(td.reclaimAfterHalt(f.completion) == Result::NotReady);
        f.controller.halted = true;
        CHECK(td.reclaimAfterHalt(f.completion) == Result::Success);
        f.checkCompletion(Result::HardwareError, 0);
    }
    for (Result end : {Result::Success, Result::Timeout, Result::Pending}) {
        Fixture f;
        f.initialize();
        auto &td = f.transfer;
        CHECK(td.submit(nullptr, 0, 0, 64, TRBType::Normal, Cookie) == Result::Success);
        f.controller.endResult = end;
        CHECK(td.cancel() == (end == Result::Success ? Result::HardwareError : end));
        if (end == Result::Pending) CHECK(f.handle(7, 1, 0x800) == Result::HardwareError);
        CHECK(td.currentState() == State::Fault && td.ownsBuffers());
        CHECK(f.order.reads == 0 && f.completion.cookie == 1);
        CHECK(td.reclaimAfterHalt(f.completion) == Result::NotReady);
        f.controller.halted = true;
        CHECK(td.reclaimAfterHalt(f.completion) == Result::Success);
        f.checkCompletion(Result::HardwareError, 0);
    }
}
} // namespace

int main() {
    const struct { const char *name; void (*run)(); } cases[] = {
        {"event_fields", eventFields},
        {"initialization_bounds", initializationBounds},
        {"trb_publication_and_completion", trbPublicationAndCompletion},
        {"full_descriptor_array_and_reuse", fullDescriptorArrayAndReuse},
        {"rejects_invalid_td", rejectsInvalidTD},
        {"out_bounce_and_short_suffix", outBounceAndShortSuffix},
        {"event_filtering_and_errors", eventFilteringAndErrors},
        {"contradictory_completion_retains_dma", contradictoryCompletionRetainsDMA},
        {"control_stages", controlStages},
        {"cancel_and_end_race", cancelAndEndRace},
        {"command_errors_and_halt", commandErrorsAndHalt},
    };
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
