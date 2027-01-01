// SPDX-License-Identifier: BSD-2-Clause
#include <WLANBoardData.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        std::exit(EXIT_FAILURE); \
    } \
} while (false)

namespace {
using namespace WLAN;
using Bytes = std::vector<uint8_t>;
constexpr char magic[] = "QCA-ATH10K-BOARD";
constexpr size_t firstTLV = 20;
constexpr size_t tlvHeader = 8;
constexpr size_t maxBoard = 1024 * 1024;
constexpr size_t maxContainer = 16 * 1024 * 1024;
constexpr std::string_view identity = "sagit";
const Bytes calibration{0x01, 0x80, 0xff};

void append32(Bytes &bytes, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8)
        bytes.push_back(uint8_t(value >> shift));
}

void appendTLV(Bytes &bytes, uint32_t type, const Bytes &payload, uint8_t pad = 0) {
    append32(bytes, type);
    append32(bytes, uint32_t(payload.size()));
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    bytes.resize(bytes.size() + (4 - payload.size() % 4) % 4, pad);
}

void appendName(Bytes &records, std::string_view name) {
    appendTLV(records, 0, Bytes(name.begin(), name.end()), 0x5a);
}

void appendEntry(Bytes &container, std::string_view name, const Bytes &data) {
    Bytes records;
    appendName(records, name);
    appendTLV(records, 1, data, 0xa5);
    appendTLV(container, 0, records);
}

Bytes containerHeader() {
    Bytes bytes(magic, magic + sizeof(magic));
    bytes.resize(firstTLV, 0xee);
    return bytes;
}

Bytes singleEntry() {
    Bytes bytes = containerHeader();
    appendEntry(bytes, identity, calibration);
    return bytes;
}

Result select(const Bytes &bytes, std::string_view name, BoardView &out) {
    return selectBoard(bytes.data(), bytes.size(), name.data(), name.size(), out);
}

void expectRejection(const Bytes &bytes, Result result, std::string_view name = identity) {
    BoardView out{calibration.data(), 99};
    CHECK(select(bytes, name, out) == result);
    CHECK(out.data == nullptr && out.length == 0);
}

void checkView(const BoardView &view, const uint8_t *location, const Bytes &expected) {
    CHECK(view.data == location && view.length == expected.size());
    CHECK(std::equal(expected.begin(), expected.end(), view.data));
}

void selects_exact_entry_and_returns_original_payload() {
    Bytes bytes = containerHeader();
    appendEntry(bytes, "sagit-other", Bytes{0xcc});
    const size_t target = bytes.size();
    appendEntry(bytes, identity, calibration);
    appendEntry(bytes, "Sagit", Bytes{0xdd});
    BoardView out{};
    CHECK(select(bytes, identity, out) == Result::Success);
    checkView(out, bytes.data() + target + 3 * tlvHeader + 8, calibration);
    expectRejection(bytes, Result::NotReady, "sagi");
    expectRejection(bytes, Result::NotReady, "SAGIT");
    expectRejection(bytes, Result::NotReady, std::string_view("sagit\0", 6));
}

void binary_identity_is_length_delimited() {
    Bytes bytes = containerHeader();
    const std::string_view name("a\0b", 3);
    appendEntry(bytes, name, calibration);
    BoardView out{};
    CHECK(select(bytes, name, out) == Result::Success);
    checkView(out, bytes.data() + firstTLV + 3 * tlvHeader + 4, calibration);
    expectRejection(bytes, Result::NotReady, "a");
    expectRejection(bytes, Result::NotReady, std::string_view("a\0c", 3));
}

void skips_unknown_tlvs_and_uses_relative_four_byte_padding() {
    Bytes records;
    appendTLV(records, 99, Bytes{0x80}, 0x7f);
    appendName(records, identity);
    appendTLV(records, 100, Bytes{}, 0x7f);
    appendTLV(records, 1, calibration, 0x7f);
    Bytes bytes = containerHeader();
    appendTLV(bytes, 42, Bytes{9, 8, 7, 6, 5}, 0x7f);
    const size_t target = bytes.size();
    appendTLV(bytes, 0, records);
    appendTLV(bytes, 43, Bytes{}, 0x7f);

    Bytes storage{0x11};
    storage.insert(storage.end(), bytes.begin(), bytes.end());
    BoardView out{};
    CHECK(selectBoard(storage.data() + 1, bytes.size(), identity.data(), identity.size(), out) ==
          Result::Success);
    checkView(out, storage.data() + 1 + target + 5 * tlvHeader + 4 + 8, calibration);
}

void checks_input_pointers_and_identity_size_limit() {
    const std::string longest(200, 'z');
    Bytes bytes = containerHeader();
    appendEntry(bytes, longest, calibration);
    BoardView out{};
    CHECK(select(bytes, longest, out) == Result::Success);
    checkView(out, bytes.data() + firstTLV + 3 * tlvHeader + longest.size(), calibration);
    expectRejection(bytes, Result::Invalid, "");
    expectRejection(bytes, Result::Invalid, longest + 'z');

    out = {calibration.data(), 99};
    CHECK(selectBoard(nullptr, bytes.size(), longest.data(), longest.size(), out) ==
          Result::Invalid);
    CHECK(out.data == nullptr && out.length == 0);
    out = {calibration.data(), 99};
    CHECK(selectBoard(bytes.data(), bytes.size(), nullptr, longest.size(), out) == Result::Invalid);
    CHECK(out.data == nullptr && out.length == 0);
}

void rejects_each_corrupt_magic_byte_including_terminator() {
    for (size_t n = 0; n < sizeof(magic); ++n) {
        Bytes bytes = singleEntry();
        bytes[n] ^= 0x80;
        expectRejection(bytes, Result::Invalid);
    }
}

void checks_all_truncation_offsets() {
    const Bytes full = singleEntry();
    for (size_t length = 0; length < full.size(); ++length) {
        const Bytes partial(full.begin(), full.begin() + length);
        const bool hasOnlyMagicAndPadding = length >= sizeof(magic) && length <= firstTLV;
        expectRejection(partial, hasOnlyMagicAndPadding ? Result::NotReady : Result::Invalid);
    }
}

void rejects_missing_outer_padding_and_partial_trailing_header() {
    Bytes bytes = singleEntry();
    for (unsigned length = 1; length < tlvHeader; ++length) {
        Bytes trailing = bytes;
        trailing.resize(bytes.size() + length, 0);
        expectRejection(trailing, Result::Invalid);
    }
    appendTLV(bytes, 42, Bytes{0x11});
    bytes.pop_back();
    expectRejection(bytes, Result::Invalid);
}

void rejects_inner_length_and_padding_overruns() {
    Bytes records;
    appendName(records, identity);
    appendTLV(records, 1, calibration);
    // The outer length and padding still describe a complete TLV.
    records.pop_back();
    Bytes bytes = containerHeader();
    appendTLV(bytes, 0, records);
    expectRejection(bytes, Result::Invalid);

    records.pop_back();
    bytes = containerHeader();
    appendTLV(bytes, 0, records);
    expectRejection(bytes, Result::Invalid);

    records.clear();
    appendName(records, identity);
    records.resize(records.size() + tlvHeader - 1, 0);
    bytes = containerHeader();
    appendTLV(bytes, 0, records);
    expectRejection(bytes, Result::Invalid);
}

void rejects_wrapping_tlv_lengths() {
    for (const size_t offset : {firstTLV + 4, firstTLV + tlvHeader + 4,
                                firstTLV + 2 * tlvHeader + 8 + 4}) {
        Bytes bytes = singleEntry();
        std::fill_n(bytes.begin() + offset, 4, 0xff);
        expectRejection(bytes, Result::Invalid);
    }
}

void rejects_missing_misordered_and_duplicate_subrecords() {
    enum class Record { Name, Data };
    const auto name = Record::Name;
    const auto data = Record::Data;
    const std::vector<Record> malformed[] = {
        {}, {name}, {data}, {data, name}, {name, name, data}, {name, data, data},
    };
    for (const auto &sequence : malformed) {
        Bytes records;
        for (const auto kind : sequence) {
            if (kind == Record::Name)
                appendName(records, identity);
            else
                appendTLV(records, 1, calibration);
        }
        Bytes bytes = containerHeader();
        appendTLV(bytes, 0, records);
        expectRejection(bytes, Result::Invalid);
    }
}

void rejects_duplicate_identity_and_malformed_entries_after_match() {
    Bytes duplicate = singleEntry();
    appendEntry(duplicate, identity, Bytes{0xaa});
    expectRejection(duplicate, Result::Invalid);

    Bytes malformed = singleEntry();
    Bytes noData;
    appendName(noData, "other");
    appendTLV(malformed, 0, noData);
    expectRejection(malformed, Result::Invalid);

    Bytes absent = containerHeader();
    appendEntry(absent, "other", Bytes{0xaa});
    expectRejection(absent, Result::NotReady);
}

void checks_data_size_limits() {
    Bytes bytes = containerHeader();
    appendEntry(bytes, identity, Bytes{});
    expectRejection(bytes, Result::Invalid);

    Bytes data(maxBoard, 0x18);
    data.back() = 0xd3;
    bytes = containerHeader();
    appendEntry(bytes, identity, data);
    BoardView out{};
    CHECK(select(bytes, identity, out) == Result::Success);
    checkView(out, bytes.data() + firstTLV + 3 * tlvHeader + 8, data);

    data.push_back(0x21);
    bytes = containerHeader();
    appendEntry(bytes, identity, data);
    expectRejection(bytes, Result::Invalid);
}

void checks_container_size_limit() {
    Bytes bytes = singleEntry();
    const auto unused = uint32_t(maxContainer - bytes.size() - tlvHeader);
    append32(bytes, 42);
    append32(bytes, unused);
    bytes.resize(maxContainer, 0x64);
    BoardView out{};
    CHECK(select(bytes, identity, out) == Result::Success);
    checkView(out, bytes.data() + firstTLV + 3 * tlvHeader + 8, calibration);
    bytes.push_back(0x00);
    expectRejection(bytes, Result::Invalid);
}

void snoc_ids_use_short_lowercase_hex_and_exact_match() {
    struct Entry { uint32_t id; const char *name; };
    const Entry entries[] = {
        {0, "bus=snoc,qmi-board-id=0"},
        {0xf, "bus=snoc,qmi-board-id=f"},
        {0xff, "bus=snoc,qmi-board-id=ff"},
        {0x1000af, "bus=snoc,qmi-board-id=1000af"},
        {UINT32_MAX, "bus=snoc,qmi-board-id=ffffffff"},
    };
    Bytes bytes = containerHeader();
    appendEntry(bytes, "bus=snoc,qmi-board-id=00", Bytes{0xee});
    appendEntry(bytes, "bus=snoc,qmi-board-id=FF", Bytes{0xee});
    uint8_t tag = 1;
    for (const auto &entry : entries)
        appendEntry(bytes, entry.name, Bytes{tag++});
    tag = 1;
    BoardView out{};
    for (const auto &entry : entries) {
        CHECK(selectSNOCBoard(bytes.data(), bytes.size(), entry.id, out) == Result::Success);
        CHECK(out.length == 1 && *out.data == tag++);
    }
    CHECK(selectSNOCBoard(bytes.data(), bytes.size(), 0xfe, out) == Result::NotReady);
    CHECK(out.data == nullptr && out.length == 0);
}
} // namespace

#define RUN(test) do { test(); std::puts("PASS " #test); } while (false)

int main() {
    RUN(selects_exact_entry_and_returns_original_payload);
    RUN(binary_identity_is_length_delimited);
    RUN(skips_unknown_tlvs_and_uses_relative_four_byte_padding);
    RUN(checks_input_pointers_and_identity_size_limit);
    RUN(rejects_each_corrupt_magic_byte_including_terminator);
    RUN(checks_all_truncation_offsets);
    RUN(rejects_missing_outer_padding_and_partial_trailing_header);
    RUN(rejects_inner_length_and_padding_overruns);
    RUN(rejects_wrapping_tlv_lengths);
    RUN(rejects_missing_misordered_and_duplicate_subrecords);
    RUN(rejects_duplicate_identity_and_malformed_entries_after_match);
    RUN(checks_data_size_limits);
    RUN(checks_container_size_limit);
    RUN(snoc_ids_use_short_lowercase_hex_and_exact_match);
}
