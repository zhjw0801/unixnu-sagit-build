#include "SagitButtons.h"

namespace {
constexpr uint8_t kPhysical = SAGIT_BUTTONS_POWER | SAGIT_BUTTONS_VOL_UP |
                              SAGIT_BUTTONS_VOL_DOWN;
constexpr uint8_t kInputs = kPhysical | SAGIT_BUTTONS_HOME;

enum ChordPhase : uint8_t { Idle, Qualifying, HomePressed, Draining };

constexpr uint8_t kDescriptor[] = {
    0x05, 0x0c, // Usage Page (Consumer)
    0x09, 0x01, // Usage (Consumer Control)
    0xa1, 0x01, // Collection (Application)
    0x15, 0x00, // Logical Minimum (0)
    0x25, 0x01, // Logical Maximum (1)
    0x75, 0x01, // Report Size (1 bit)
    0x95, 0x04, // Report Count (4 fields)
    0x09, 0x40, // Usage (Menu / Home)
    0x09, 0x30, // Usage (Power)
    0x09, 0xe9, // Usage (Volume Increment)
    0x09, 0xea, // Usage (Volume Decrement)
    0x81, 0x02, // Input (Data, Variable, Absolute)
    0x95, 0x04, // Report Count (4 padding bits)
    0x81, 0x03, // Input (Constant, Variable, Absolute)
    0xc0        // End Collection
};

void debounce(SagitButtons &state, uint8_t raw, uint64_t now_ms)
{
    for (unsigned index = 0; index < 4; ++index) {
        const uint8_t bit = 1u << index;
        const bool pressed = (raw & bit) != 0;
        const bool blocked = (state.blocked & bit) != 0;
        const bool stable = (state.stable & bit) != 0;
        uint32_t &samples = state.edge_samples[index];
        if (blocked ? pressed : pressed == stable) {
            samples = 0;
            continue;
        }

        if (samples == 0)
            state.edge_since_ms[index] = now_ms;
        if (samples < state.config.debounce_samples)
            ++samples;
        if (samples < state.config.debounce_samples ||
            now_ms - state.edge_since_ms[index] < state.config.debounce_ms)
            continue;

        samples = 0;
        state.blocked &= ~bit;
        state.stable = (state.stable & ~bit) | (raw & bit);
    }
}

uint8_t map_home(SagitButtons &state, uint64_t now_ms)
{
    const uint8_t chord = state.config.home_chord_mask;
    if (!chord)
        return state.stable;

    const uint8_t down = state.stable & chord;
    if (state.chord_phase == HomePressed && down != chord)
        state.chord_phase = Draining;
    if (state.chord_phase == Draining) {
        if (!down)
            state.chord_phase = Idle;
        return state.stable & ~chord;
    }
    if (down != chord) {
        state.chord_phase = Idle;
        return state.stable;
    }
    if (state.chord_phase == Idle) {
        state.chord_since_ms = now_ms;
        state.chord_phase = Qualifying;
    }
    if (now_ms - state.chord_since_ms >= state.config.home_hold_ms)
        state.chord_phase = HomePressed;

    const uint8_t home = state.chord_phase == HomePressed ? SAGIT_BUTTONS_HOME : 0;
    return (state.stable & ~chord) | home;
}
} // namespace

void sagit_buttons_init(SagitButtons *state, const SagitButtonsConfig *config)
{
    constexpr SagitButtonsConfig defaults = SAGIT_BUTTONS_DEFAULT_CONFIG;
    SagitButtonsConfig selected = config ? *config : defaults;
    if (!selected.debounce_samples)
        selected.debounce_samples = defaults.debounce_samples;
    selected.active_low_mask &= kPhysical;
    selected.home_chord_mask &= kPhysical;
    const uint8_t chord = selected.home_chord_mask;
    if ((chord & (chord - 1)) == 0)
        selected.home_chord_mask = 0;

    *state = SagitButtons{};
    state->config = selected;
}

uint8_t sagit_buttons_update(SagitButtons *state, uint8_t pon_rt_sts,
                             uint8_t gpio6_rt_sts, uint8_t home_hint,
                             uint64_t now_ms)
{
    const uint8_t levels = ((pon_rt_sts & SAGIT_BUTTONS_PON_POWER_MASK) ? SAGIT_BUTTONS_POWER : 0)
        | ((pon_rt_sts & SAGIT_BUTTONS_PON_RESIN_MASK) ? SAGIT_BUTTONS_VOL_DOWN : 0)
        | ((gpio6_rt_sts & SAGIT_BUTTONS_GPIO6_VOL_UP_MASK) ? SAGIT_BUTTONS_VOL_UP : 0)
        | (home_hint ? SAGIT_BUTTONS_HOME : 0);
    debounce(*state, levels ^ state->config.active_low_mask, now_ms);
    return sagit_buttons_build_report(map_home(*state, now_ms));
}

uint8_t sagit_buttons_force_release(SagitButtons *state)
{
    sagit_buttons_init(state, &state->config);
    state->blocked = kInputs;
    return sagit_buttons_build_report(0);
}

const uint8_t *sagit_buttons_descriptor(size_t *size)
{
    if (size)
        *size = sizeof(kDescriptor);
    return kDescriptor;
}

uint8_t sagit_buttons_build_report(uint8_t pressed_mask)
{
    return pressed_mask & kInputs;
}
