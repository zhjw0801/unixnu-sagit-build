#ifndef SAGIT_BUTTONS_H
#define SAGIT_BUTTONS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* PM8998 SID 0, rebased/0058-sagit-spmi-touch-probe.patch. */
enum {
    SAGIT_BUTTONS_PON_PPID = 0x008,
    SAGIT_BUTTONS_GPIO6_PPID = 0x0c5,
    SAGIT_BUTTONS_RT_STS = 0x10,
    SAGIT_BUTTONS_PON_POWER_MASK = 1u << 0,
    SAGIT_BUTTONS_PON_RESIN_MASK = 1u << 1,
    SAGIT_BUTTONS_GPIO6_VOL_UP_MASK = 1u << 0
};

/* One input byte, without a Report ID. Bits 4–7 are constant zero. */
enum {
    SAGIT_BUTTONS_HOME = 1u << 0,
    SAGIT_BUTTONS_POWER = 1u << 1,
    SAGIT_BUTTONS_VOL_UP = 1u << 2,
    SAGIT_BUTTONS_VOL_DOWN = 1u << 3
};

typedef struct SagitButtonsConfig {
    uint32_t debounce_samples; /* 0 selects the default of 2, for both edges. */
    uint32_t debounce_ms;      /* Optional minimum elapsed time since first matching sample. */
    uint32_t home_hold_ms;     /* Time both debounced keys must be down. 0 allows short presses. */
    uint8_t active_low_mask;   /* Report bits for the three physical keys. */
    uint8_t home_chord_mask;   /* At least two physical keys, or 0 to disable. */
} SagitButtonsConfig;

#define SAGIT_BUTTONS_DEFAULT_CONFIG \
    { 2u, 0u, 0u, SAGIT_BUTTONS_VOL_UP, SAGIT_BUTTONS_VOL_UP | SAGIT_BUTTONS_VOL_DOWN }

/* Caller-owned storage. Initialize before use and serialize access per instance. */
typedef struct SagitButtons {
    SagitButtonsConfig config;
    uint64_t edge_since_ms[4];
    uint64_t chord_since_ms;
    uint32_t edge_samples[4];
    uint8_t stable;
    uint8_t blocked;
    uint8_t chord_phase;
} SagitButtons;

/* A NULL config selects SAGIT_BUTTONS_DEFAULT_CONFIG. */
void sagit_buttons_init(SagitButtons *state, const SagitButtonsConfig *config);

/*
 * Supply one complete pair of valid RT_STS reads and an independent, active-high
 * home_hint. now_ms is a caller-supplied monotonic tick in milliseconds (may be
 * zero throughout if both time thresholds are zero). Home hint also debounces.
 * Chord members are suppressed while the chord qualifies and, once Home fires,
 * stay suppressed until all members are up. Other keys remain independent.
 * Returns the current report byte. Publish it when it changes, including zero.
 */
uint8_t sagit_buttons_update(SagitButtons *state, uint8_t pon_rt_sts,
                             uint8_t gpio6_rt_sts, uint8_t home_hint,
                             uint64_t now_ms);

/*
 * Returns a neutral byte for immediate publication. Each input rearms only
 * after a debounced up level, so a key held across sleep cannot retrigger.
 */
uint8_t sagit_buttons_force_release(SagitButtons *state);

/* Static descriptor storage, valid for the lifetime of the program. */
const uint8_t *sagit_buttons_descriptor(size_t *size);

/* Convert the bit mask above into the one-byte HID input report. */
uint8_t sagit_buttons_build_report(uint8_t pressed_mask);

#ifdef __cplusplus
}
#endif

#endif
