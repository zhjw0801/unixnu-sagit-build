#include <ADSPProtocol.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>

namespace {
using namespace ADSP;

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            std::exit(1);                                                       \
        }                                                                       \
    } while (false)

constexpr uint16_t Port = 0x1234;
constexpr uint32_t Token = 0x1298abcd;
constexpr uint64_t Epoch = 42;
constexpr std::array<uint8_t, 4> Payload{0xde, 0xad, 0xbe, 0xef};
using Frame = std::array<uint8_t, 20 + Payload.size()>;

void pass(const char *name) {
    std::printf("PASS %s\n", name);
}

Frame inboundCommand(uint8_t service, uint32_t opcode) {
    Frame frame{};
    CHECK(command(frame.data(), frame.size(), service, Port, Token, opcode,
                  Payload.data(), Payload.size()) == frame.size());
    CHECK(frame[0] == 0x50 && frame[1] == 0x02);
    CHECK(frame[2] == frame.size() && frame[3] == 0);
    CHECK(frame[4] == service && frame[8] == service);
    CHECK(frame[5] == 5 && frame[9] == 4);  // APPS to ADSP
    // Present the same command fields in the inbound ADSP-to-APPS direction.
    std::swap(frame[5], frame[9]);
    return frame;
}

void roundTrip(const char *name, uint8_t service, uint32_t opcode) {
    const auto frame = inboundCommand(service, opcode);
    Packet packet{};
    CHECK(parseAPR(frame.data(), frame.size(), packet) == Result::OK);
    CHECK(packet.type == Message::Command && packet.service == service);
    CHECK(packet.sourcePort == Port && packet.destinationPort == Port);
    CHECK(packet.token == Token && packet.opcode == opcode);
    CHECK(packet.payload == frame.data() + 20 && packet.bytes == Payload.size());
    CHECK(std::equal(Payload.begin(), Payload.end(), packet.payload));
    pass(name);
}

void rejectAPR(const char *name, size_t offset, uint8_t value) {
    auto frame = inboundCommand(Core, GetState);
    Packet packet{};
    CHECK(parseAPR(frame.data(), frame.size(), packet) == Result::OK);
    CHECK(frame[offset] != value);
    frame[offset] = value;
    CHECK(parseAPR(frame.data(), frame.size(), packet) == Result::Invalid);
    CHECK(packet.payload == nullptr && packet.bytes == 0);
    pass(name);
}

Transaction beginTransaction() {
    Transaction transaction;
    CHECK(transaction.begin(Epoch, Core, Port, Token, GetState, StateResponse) == Result::OK);
    CHECK(transaction.pending() && !transaction.done() && !transaction.poisoned());
    CHECK(transaction.result() == Result::NotReady && transaction.bytes() == 0);
    return transaction;
}

Packet reply(uint32_t opcode, const uint8_t *payload = nullptr, size_t bytes = 0) {
    return {Message::Response, Core, Port, Port, Token, opcode, payload, bytes};
}

void transactionCompletes() {
    auto transaction = beginTransaction();
    CHECK(transaction.receive(Epoch, reply(Accepted)) == Result::OK);
    CHECK(transaction.pending() && !transaction.done());
    CHECK(transaction.result() == Result::NotReady && transaction.bytes() == 0);
    pass("accepted_stays_pending");

    // A basic response echoes GetState (0x1290c) with a zero status word.
    const std::array<uint8_t, 8> basic{0x0c, 0x29, 0x01, 0x00, 0, 0, 0, 0};
    CHECK(transaction.receive(Epoch, reply(BasicResponse, basic.data(), basic.size())) == Result::OK);
    CHECK(transaction.pending() && !transaction.done());
    CHECK(transaction.result() == Result::NotReady && transaction.bytes() == 0);
    pass("basic_success_waits_for_typed_response");

    auto typed = Payload;
    CHECK(transaction.receive(Epoch, reply(StateResponse, typed.data(), typed.size())) == Result::OK);
    typed.fill(0);  // Transaction must own its copy.
    CHECK(!transaction.pending() && transaction.done() && !transaction.poisoned());
    CHECK(transaction.result() == Result::OK && transaction.bytes() == Payload.size());
    CHECK(std::equal(Payload.begin(), Payload.end(), transaction.data()));
    pass("typed_response_completes_and_copies");
}

void rejectStale(const char *name, uint64_t epoch, uint32_t token, uint8_t service) {
    auto transaction = beginTransaction();
    auto packet = reply(StateResponse, Payload.data(), Payload.size());
    packet.token = token;
    packet.service = service;
    CHECK(transaction.receive(epoch, packet) == Result::Stale);
    CHECK(transaction.pending() && !transaction.done() && transaction.bytes() == 0);
    CHECK(transaction.receive(Epoch, reply(StateResponse, Payload.data(), Payload.size())) == Result::OK);
    CHECK(transaction.done());
    pass(name);
}

void transactionTimesOut() {
    auto transaction = beginTransaction();
    transaction.timeout();
    CHECK(!transaction.pending() && transaction.done() && transaction.poisoned());
    CHECK(transaction.result() == Result::Timeout && transaction.bytes() == 0);
    CHECK(transaction.begin(Epoch, Core, Port, Token + 1, GetState, StateResponse) ==
          Result::Quarantined);
    CHECK(transaction.receive(Epoch, reply(StateResponse, Payload.data(), Payload.size())) ==
          Result::Stale);
    CHECK(transaction.result() == Result::Timeout && transaction.bytes() == 0);
    pass("timeout_quarantines_and_rejects_late_reply");
}

constexpr Handoff Transport{
    0x50534441, 1, 72, 15, 0, 1, 0x88000000, 0x200000, 0, 0, 0, 0, 0, 0, 0
};
constexpr Handoff Output{
    0x50534441, 1, 72, 127, 0, 1, 0x88000000, 0x200000,
    0x88200000, 0x90000000, 16384, 1, 2, 0x1006, 256
};

template <typename Field>
void rejectHandoff(const char *name, Handoff handoff, Field Handoff::*member, Field value) {
    CHECK(handoff.*member != value);
    handoff.*member = value;
    CHECK(!validHandoff(handoff));
    pass(name);
}
}  // namespace

int main() {
    roundTrip("apr_round_trip_core", 3, GetState);
    roundTrip("apr_round_trip_afe", 4, Map);
    roundTrip("apr_round_trip_asm", 7, OpenWrite);
    roundTrip("apr_round_trip_adm", 8, MatrixMap);
    rejectAPR("apr_rejects_bad_version", 0, 0x52);
    rejectAPR("apr_rejects_bad_length", 2, 23);
    rejectAPR("apr_rejects_short_header", 0, 0x40);
    rejectAPR("apr_rejects_header_beyond_packet", 0, 0x70);
    {
        Frame frame{};
        CHECK(command(frame.data(), frame.size(), 6, Port, Token, GetState,
                      Payload.data(), Payload.size()) == 0);
        auto invalidService = inboundCommand(Core, GetState);
        invalidService[4] = invalidService[8] = 6;
        Packet packet{};
        CHECK(parseAPR(invalidService.data(), invalidService.size(), packet) == Result::Invalid);
        pass("apr_rejects_invalid_service");
    }
    rejectAPR("apr_rejects_mismatched_services", 8, AFE);

    transactionCompletes();
    rejectStale("transaction_rejects_stale_token", Epoch, Token + 1, Core);
    rejectStale("transaction_rejects_stale_epoch", Epoch - 1, Token, Core);
    rejectStale("transaction_rejects_stale_service", Epoch, Token, AFE);
    transactionTimesOut();

    CHECK(validHandoff(Transport));
    pass("handoff_accepts_transport");
    CHECK(validHandoff(Output));
    pass("handoff_accepts_output");
    rejectHandoff("handoff_rejects_bad_magic", Transport, &Handoff::magic, uint32_t{0});
    rejectHandoff("handoff_rejects_bad_version", Transport, &Handoff::version, uint16_t{2});
    rejectHandoff("handoff_rejects_reserved_bits", Transport, &Handoff::reserved, uint32_t{1});
    rejectHandoff("handoff_rejects_firmware_smem_overlap", Transport, &Handoff::firmwarePA, SMEMBase);
    rejectHandoff("handoff_rejects_pcm_smem_overlap", Output, &Handoff::pcmPA, SMEMBase);
    rejectHandoff("handoff_rejects_pcm_firmware_overlap", Output, &Handoff::pcmPA, Output.firmwarePA);
    rejectHandoff("handoff_rejects_wrong_afe_port", Output, &Handoff::afePort, uint32_t{0x1007});
    rejectHandoff("handoff_rejects_wrong_pcm_bytes", Output, &Handoff::pcmBytes, uint32_t{8192});
    rejectHandoff("handoff_rejects_unaligned_firmware_pa", Transport, &Handoff::firmwarePA,
                  Transport.firmwarePA + 1);
    rejectHandoff("handoff_rejects_unaligned_pcm_pa", Output, &Handoff::pcmPA, Output.pcmPA + 1);
    return 0;
}
