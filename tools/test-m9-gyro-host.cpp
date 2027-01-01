// SPDX-License-Identifier: GPL-2.0-only
#include <GyroSensor.h>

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
using namespace Gyro;
constexpr Model ST = Model::LSM6DSM;
constexpr Model ICM = Model::ICM20690;
constexpr Sample Sentinel{{11, 22, 33}};

struct Layout {
    Model model;
    uint8_t who, identity, config, interface, power, status, readyMask, data, fifoControl;
};

constexpr Layout Models[] = {
    {ST, 0x0f, 0x6a, 0x11, 0x12, 0x13, 0x1e, 0x02, 0x22, 0x0a},
    {ICM, 0x75, 0x20, 0x1b, 0x6c, 0x6b, 0x3a, 0x01, 0x43, 0x23},
};

using Write = std::pair<uint8_t, uint8_t>;

struct Transport {
    std::array<uint8_t, 128> reg{};
    std::vector<std::pair<uint8_t, size_t>> reads;
    std::vector<Write> writes;
    std::vector<unsigned> delays;
    std::vector<size_t> delaysBeforeBurst;
    int failReadAt = -1, failWriteAt = -1, ignoreWriteAt = -1;

    bool read(uint8_t address, uint8_t *buffer, size_t count) {
        CHECK(count == 1 || count == 6);
        CHECK(address + count <= reg.size());
        reads.emplace_back(address, count);
        if (count == 6) delaysBeforeBurst.push_back(delays.size());
        if (address == failReadAt) {
            // A transport can fail after only part of the burst reached its buffer.
            if (count > 1) buffer[0] = 0xee;
            return false;
        }
        for (size_t i = 0; i < count; ++i) buffer[i] = reg[address + i];
        return true;
    }

    bool write(uint8_t address, uint8_t value) {
        CHECK(address < reg.size());
        writes.emplace_back(address, value);
        if (address == failWriteAt) return false;
        if (address != ignoreWriteAt) reg[address] = value;
        return true;
    }

    void delayMS(unsigned ms) { delays.push_back(ms); }
};

struct Fixture {
    Transport bus;
    Sensor<Transport> sensor{bus};
    const Layout &chip;

    explicit Fixture(const Layout &layout) : chip(layout) {
        bus.reg[chip.who] = chip.identity;
        if (chip.model == ST) {
            bus.reg[0x11] = 0x2c;
            bus.reg[0x12] = 0x32;
            bus.reg[0x13] = 0x78;
            bus.reg[0x14] = 0xab;
            bus.reg[0x15] = 0xff;
            bus.reg[0x16] = 0x10;
            bus.reg[0x0d] = 0xfd;
            bus.reg[0x0e] = 0xfe;
        } else {
            bus.reg[0x6b] = 0x41;
            bus.reg[0x6c] = 0x24;
            bus.reg[0x6a] = 0x40;
            bus.reg[0x37] = 0xb0;
            bus.reg[0x38] = 0x10;
            bus.reg[0x1a] = 6;
            bus.reg[0x1b] = 4;
            bus.reg[0x19] = 1;
        }
        bus.reg[chip.fifoControl] = 0xff;
    }

    void start() {
        CHECK(sensor.initialize(chip.model) == Result::Success);
        CHECK(sensor.ready() && sensor.pendingRestore());
    }

    void setData(const std::array<uint8_t, 6> &bytes) {
        for (size_t i = 0; i < bytes.size(); ++i) bus.reg[chip.data + i] = bytes[i];
    }
};

void checkSample(const Sample &sample, const Sample &expected) {
    for (unsigned axis = 0; axis < 3; ++axis) CHECK(sample.axis[axis] == expected.axis[axis]);
}

void invalidModelAndIdentity() {
    Fixture invalid(Models[0]);
    CHECK(invalid.sensor.initialize(static_cast<Model>(0)) == Result::Invalid);
    CHECK(invalid.sensor.initialize(static_cast<Model>(3)) == Result::Invalid);
    CHECK(invalid.bus.reads.empty() && invalid.bus.writes.empty());
    for (const auto &chip : Models) {
        Fixture f(chip);
        f.bus.reg[chip.who] = chip.model == ST ? 0x20 : 0x6a;
        CHECK(f.sensor.initialize(chip.model) == Result::Identity);
        CHECK(!f.sensor.ready() && !f.sensor.pendingRestore());
        CHECK(f.bus.reads.size() == 1 && f.bus.reads.front().first == chip.who);
        CHECK(f.bus.writes.empty() && f.bus.delays.empty());
        f.bus.failReadAt = chip.who;
        CHECK(f.sensor.initialize(chip.model) == Result::IO);
        CHECK(f.bus.writes.empty() && !f.sensor.pendingRestore());
    }
}

void rejectHardwareConfiguration() {
    struct InvalidSetting {
        size_t modelIndex;
        uint8_t reg, mask;
    };
    for (const auto &setting : std::array<InvalidSetting, 8>{{
             {0, 0x01, 0x20}, {0, 0x01, 0x80}, {0, 0x12, 0x01}, {0, 0x12, 0x08},
             {0, 0x12, 0x80}, {1, 0x6b, 0x80}, {1, 0x6a, 0x01}, {1, 0x6a, 0x08}}}) {
        Fixture f(Models[setting.modelIndex]);
        f.bus.reg[setting.reg] |= setting.mask;
        CHECK(f.sensor.initialize(f.chip.model) == Result::Configuration);
        CHECK(!f.sensor.ready() && !f.sensor.pendingRestore());
        CHECK(f.bus.writes.empty() && f.bus.delays.empty());
    }

    for (const auto &chip : Models) {
        Fixture f(chip);
        f.bus.failReadAt = chip.fifoControl; // Failure while saving originals.
        CHECK(f.sensor.initialize(chip.model) == Result::IO);
        CHECK(!f.sensor.ready() && !f.sensor.pendingRestore() && f.bus.writes.empty());
        f.bus.failReadAt = -1;
        f.start();
    }
}

void configureAndDisableFifo() {
    for (const auto &chip : Models) {
        Fixture f(chip);
        const auto originals = f.bus.reg;
        f.start();
        if (chip.model == ST) {
            CHECK((f.bus.writes == std::vector<Write>{
                {0x11, 0x0c}, {0x12, 0x74}, {0x13, 4}, {0x14, 3}, {0x15, 0x1c},
                {0x16, 0}, {0x0a, 0}, {0x0d, 0}, {0x0e, 0}, {0x11, 0x5c}}));
            CHECK((f.bus.delays == std::vector<unsigned>{100}));
        } else {
            CHECK((f.bus.writes == std::vector<Write>{
                {0x6b, 1}, {0x6c, 0x38}, {0x6a, 0x10}, {0x23, 0}, {0x37, 0},
                {0x38, 1}, {0x1a, 3}, {0x1b, 0x0c}, {0x19, 4}}));
            CHECK((f.bus.delays == std::vector<unsigned>{100, 100}));
        }
        CHECK(f.bus.reg[chip.fifoControl] == 0);
        CHECK(f.bus.reads.back() == std::make_pair(chip.data, size_t(6)));
        CHECK(f.bus.delaysBeforeBurst == std::vector<size_t>{f.bus.delays.size()});

        CHECK(f.sensor.sleep() && !f.sensor.ready() && f.sensor.pendingRestore());
        Sample out = Sentinel;
        CHECK(f.sensor.sample(out) == Result::Configuration);
        checkSample(out, Sentinel);
        CHECK(f.sensor.restore() && !f.sensor.pendingRestore() && !f.sensor.ready());
        CHECK(f.bus.reg == originals);
        const uint8_t restoredLast = chip.model == ST ? 0x11 : 0x6b;
        CHECK(f.bus.writes.back() == std::make_pair(restoredLast, originals[restoredLast]));
    }
}

void directSamplesAtLimits() {
    Fixture st(Models[0]);
    st.start();
    st.setData({0x34, 0x12, 0x00, 0x80, 0xff, 0x7f});
    st.bus.reg[st.chip.status] = 0x03; // Accel-ready and gyro-ready.
    Sample out = Sentinel;
    CHECK(st.sensor.sample(out) == Result::Success);
    checkSample(out, {{5693264, -40033664, 40032443}});
    CHECK(st.bus.reads.back() == std::make_pair(st.chip.data, size_t(6)));

    Fixture icm(Models[1]);
    icm.start();
    icm.setData({0x12, 0x34, 0x80, 0x00, 0x7f, 0xff});
    icm.bus.reg[icm.chip.status] = 0x01;
    CHECK(icm.sensor.sample(out) == Result::Success);
    checkSample(out, {{4959289, -34872530, 34871466}});
    CHECK(icm.bus.reads.back() == std::make_pair(icm.chip.data, size_t(6)));

    st.setData({0, 0, 1, 0, 0xff, 0xff});
    icm.setData({0, 0, 0, 1, 0xff, 0xff});
    CHECK(st.sensor.sample(out) == Result::Success);
    checkSample(out, {{0, 1222, -1222}});
    CHECK(icm.sensor.sample(out) == Result::Success);
    checkSample(out, {{0, 1064, -1064}});
}

void scalingAndMountBounds() {
    CHECK(angularRate(ST, INT16_MIN) == -40033664);
    CHECK(angularRate(ST, INT16_MAX) == 40032443);
    CHECK(angularRate(ICM, INT16_MIN) == -34872530);
    CHECK(angularRate(ICM, INT16_MAX) == 34871466);
    for (const auto &chip : Models) {
        CHECK(angularRate(chip.model, 0) == 0);
        CHECK(angularRate(chip.model, -0x1234) == -angularRate(chip.model, 0x1234));
    }
    const Mount identity, rotated{{2, -1, 3}};
    Sample out = Sentinel;
    CHECK(identity.valid() && identity.apply(Sentinel, out));
    checkSample(out, Sentinel);
    CHECK(rotated.valid() && rotated.apply({{-40033664, 0, 40032443}}, out));
    checkSample(out, {{0, 40033664, 40032443}});

    for (const Mount &invalid : std::array<Mount, 6>{{
             {{0, 2, 3}}, {{4, 2, 3}}, {{-4, 2, 3}}, {{1, -1, 3}},
             {{-1, 2, 3}}, {{2, 1, 3}}}}) {
        out = Sentinel;
        CHECK(!invalid.valid() && !invalid.apply({{1, 2, 3}}, out));
        checkSample(out, Sentinel);
    }
    CHECK(!rotated.apply({{INT32_MIN, 0, 0}}, out));
    checkSample(out, Sentinel);
}

void missingDataAndUnrelatedStatus() {
    for (const auto &chip : Models) {
        Fixture f(chip);
        Sample out = Sentinel;
        CHECK(f.sensor.sample(out) == Result::Configuration);
        CHECK(f.bus.reads.empty());
        f.start();
        f.setData({1, 2, 3, 4, 5, 6});
        for (const uint8_t status : {uint8_t(0), uint8_t(0xff ^ chip.readyMask)}) {
            f.bus.reg[chip.status] = status;
            f.bus.reads.clear();
            CHECK(f.sensor.sample(out) == Result::NoData);
            checkSample(out, Sentinel);
            const std::vector<std::pair<uint8_t, size_t>> expected{
                {chip.who, 1}, {chip.config, 1}, {chip.interface, 1}, {chip.power, 1}, {chip.status, 1}};
            CHECK(f.bus.reads == expected);
        }
    }
}

void rejectChangedSampleConfiguration() {
    for (const auto &chip : Models) {
        Fixture f(chip);
        f.start();
        f.bus.reg[chip.status] = chip.readyMask;
        const auto burstCount = f.bus.delaysBeforeBurst.size();
        for (const uint8_t reg : {chip.who, chip.config, chip.interface, chip.power}) {
            const auto original = f.bus.reg[reg];
            f.bus.reg[reg] ^= 1;
            Sample out = Sentinel;
            CHECK(f.sensor.sample(out) == Result::Configuration);
            checkSample(out, Sentinel);
            CHECK(f.bus.delaysBeforeBurst.size() == burstCount);
            f.bus.reg[reg] = original;
        }
    }
}

void transportTimeoutDoesNotPublish() {
    // The SPI transport surfaces timeouts and other read failures as false.
    for (const auto &chip : Models) {
        Fixture f(chip);
        f.start();
        f.bus.reg[chip.status] = chip.readyMask;
        const auto burstCount = f.bus.delaysBeforeBurst.size();
        for (const uint8_t reg : {chip.who, chip.config, chip.interface, chip.power, chip.status}) {
            f.bus.failReadAt = reg;
            Sample out = Sentinel;
            CHECK(f.sensor.sample(out) == Result::IO);
            checkSample(out, Sentinel);
            CHECK(f.bus.delaysBeforeBurst.size() == burstCount);
        }
        f.bus.failReadAt = chip.data;
        Sample out = Sentinel;
        CHECK(f.sensor.sample(out) == Result::IO);
        checkSample(out, Sentinel);
        CHECK(f.bus.delaysBeforeBurst.size() == burstCount + 1);
        f.bus.failReadAt = -1;
        CHECK(f.sensor.sample(out) == Result::Success);
        checkSample(out, {{0, 0, 0}});
    }
}

void initializationRollbackAndRetry() {
    for (const auto &chip : Models) {
        Fixture f(chip);
        const auto original = f.bus.reg;
        f.bus.failReadAt = chip.data;
        CHECK(f.sensor.initialize(chip.model) == Result::IO);
        CHECK(!f.sensor.ready() && !f.sensor.pendingRestore() && f.bus.reg == original);

        f.bus.failReadAt = -1;
        f.bus.ignoreWriteAt = chip.fifoControl;
        CHECK(f.sensor.initialize(chip.model) == Result::IO); // Readback mismatch.
        CHECK(!f.sensor.ready() && !f.sensor.pendingRestore() && f.bus.reg == original);

        f.bus.ignoreWriteAt = -1;
        f.bus.failWriteAt = chip.fifoControl;
        CHECK(f.sensor.initialize(chip.model) == Result::Restore);
        CHECK(!f.sensor.ready() && f.sensor.pendingRestore());
        CHECK(!f.sensor.restore() && f.sensor.pendingRestore());
        f.bus.failWriteAt = -1;
        CHECK(f.sensor.restore() && f.bus.reg == original && !f.sensor.pendingRestore());
        f.start();
    }
}
}

int main() {
    const std::pair<const char *, void (*)()> cases[] = {
        {"invalid_model_and_identity", invalidModelAndIdentity},
        {"reject_hardware_configuration", rejectHardwareConfiguration},
        {"configure_and_disable_fifo", configureAndDisableFifo},
        {"direct_samples_at_limits", directSamplesAtLimits},
        {"scaling_and_mount_bounds", scalingAndMountBounds},
        {"missing_data_and_unrelated_status", missingDataAndUnrelatedStatus},
        {"reject_changed_sample_configuration", rejectChangedSampleConfiguration},
        {"transport_timeout_does_not_publish", transportTimeoutDoesNotPublish},
        {"initialization_rollback_and_retry", initializationRollbackAndRetry},
    };
    for (const auto &test : cases) {
        test.second();
        std::printf("PASS %s\n", test.first);
    }
}
