#!/usr/bin/env python3
"""Compile the input probe from patch 0058 and exercise QUP5/RMI4 on a host."""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


PATCH = Path(__file__).resolve().parents[1] / "rebased/0058-sagit-spmi-touch-probe.patch"
PROBE = "osfmk/arm64/sagit_input_probe.c"
HUNK_HEADER = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?")


def extract_probe(patch):
    """Validate both counts in every hunk and extract the added probe source."""
    probe = None
    for section in re.split(r"(?m)(?=^diff --git )", patch):
        if not section:
            continue
        metadata, *hunks = re.split(r"(?m)(?=^@@)", section)
        path = metadata.splitlines()[0].split(" b/", 1)[1]
        if not hunks:
            raise ValueError(f"{path}: missing hunks")
        for hunk in hunks:
            header, *body = hunk.splitlines(keepends=True)
            match = HUNK_HEADER.fullmatch(header.rstrip("\n"))
            if not match:
                raise ValueError(f"{path}: invalid hunk header {header!r}")
            old_start, old_count, new_start, new_count = match.groups()
            old_lines = new_lines = 0
            for line in body:
                if line.rstrip("\n") == r"\ No newline at end of file":
                    continue
                if line[0] not in " +-":
                    raise ValueError(f"{path}: invalid hunk line {line!r}")
                old_lines += line[0] in " -"
                new_lines += line[0] in " +"
            declared = (int(old_count or 1), int(new_count or 1))
            if (old_lines, new_lines) != declared:
                raise ValueError(
                    f"{path}: {header.strip()} declares {declared}, "
                    f"found {(old_lines, new_lines)}"
                )
            if path == PROBE:
                if len(hunks) != 1 or (old_start, old_lines, new_start) != ("0", 0, "1"):
                    raise ValueError(f"{path}: expected a single new-file hunk")
                probe = "".join(line[1:] for line in body if line.startswith("+"))
    if probe is None:
        raise ValueError(f"{PROBE}: missing")
    return probe


HARNESS = r"""
#include <assert.h>
#include <stdarg.h>
#include "sagit_input_probe.c"

static char log_line[256];
static unsigned log_count;

int
host_input_printf(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(log_line, sizeof(log_line), fmt, args);
    va_end(args);
    assert(len >= 0 && (size_t)len < sizeof(log_line));
    log_count++;
    return len;
}

enum receive_pattern {
    FIFO,
    FINAL_DONE_ONLY,
    FINAL_DONE_WITH_SERVICE,
    FINAL_BLOCK_REQUEST,
    NACK_AFTER_BLOCK,
    EARLY_DONE_AFTER_BLOCK,
    STALLED,
    FINAL_AT_DEADLINE,
};

struct qup_mock {
    enum receive_pattern pattern;
    uint32_t len;
    uint32_t state;
    uint32_t modes;
    uint32_t write_count;
    uint32_t read_count;
    uint32_t input_count;
    uint32_t rx_pos;
    uint32_t fifo_reads;
    uint32_t service_acks;
    uint32_t resets;
    uint32_t tx[3];
    uint32_t tx_words;
    uint64_t now;
    uint32_t poll_delays;
    bool stretch_poll_delay;
    bool started;
    bool acked;
};

static uint8_t
wire_byte(uint32_t pos, uint32_t len)
{
    if (pos == 0U) {
        return QUP_TAG_READ_STOP;
    }
    if (pos == 1U) {
        return (uint8_t)len;
    }
    return (uint8_t)(0x31U + pos * 13U);
}

static bool
after_first_block(const struct qup_mock *mock, enum receive_pattern pattern)
{
    return mock->pattern == pattern && mock->rx_pos == 16U;
}

static uint32_t
mock_operational(const struct qup_mock *mock)
{
    uint32_t op = QUP_OP_MAX_OUT_DONE;
    uint32_t left = mock->len + 2U - mock->rx_pos;
    if (mock->pattern == STALLED) {
        return op;
    }
    if (after_first_block(mock, NACK_AFTER_BLOCK)) {
        return op | QUP_OP_OUT_NOT_EMPTY | QUP_OP_IN_SVC;
    }
    if (after_first_block(mock, EARLY_DONE_AFTER_BLOCK)) {
        return op | QUP_OP_MAX_IN_DONE | QUP_OP_IN_SVC;
    }
    if (left == 0U) {
        return op | QUP_OP_MAX_IN_DONE;
    }
    if (mock->pattern == FIFO) {
        return op | QUP_OP_MAX_IN_DONE | QUP_OP_IN_SVC;
    }
    if (left >= 16U) {
        return op | QUP_OP_IN_SVC | QUP_OP_IN_BLK_READ;
    }
    op |= QUP_OP_MAX_IN_DONE;
    if (mock->pattern != FINAL_DONE_ONLY) {
        op |= QUP_OP_IN_SVC;
    }
    if (mock->pattern == FINAL_BLOCK_REQUEST) {
        op |= QUP_OP_IN_BLK_READ;
    }
    return op;
}

static uint32_t
mock_read32(void *ctx, uint32_t reg)
{
    struct qup_mock *mock = ctx;
    switch (reg) {
    case QUP_IO_MODES:
        return 0xa5U;
    case QUP_STATE:
        return QUP_STATE_VALID | QUP_CONFIG_VALID | mock->state;
    case QUP_I2C_STATUS:
        if (!mock->started) {
            return 0x0c000000U;
        }
        if (after_first_block(mock, NACK_AFTER_BLOCK)) {
            return 0x0c000108U;
        }
        if (mock->pattern == FINAL_AT_DEADLINE && mock->rx_pos == mock->len) {
            /* The controller completes on the wire before the final FIFO read. */
            mock->now = 100000U;
            return 0x0c000000U;
        }
        return 0x0c000000U |
            (mock->rx_pos < mock->len + 2U ? QUP_I2C_BUS_ACTIVE : 0U);
    case QUP_ERROR_FLAGS:
        return mock->started && after_first_block(mock, NACK_AFTER_BLOCK) ? 0x04U : 0U;
    case QUP_OPERATIONAL:
        return mock->started ? mock_operational(mock) : 0U;
    case QUP_INPUT_FIFO: {
        assert(mock->started);
        assert(!after_first_block(mock, EARLY_DONE_AFTER_BLOCK));
        uint32_t left = mock->len + 2U - mock->rx_pos;
        assert(left > 0U);
        assert(mock->acked || (mock->pattern == FINAL_DONE_ONLY && left < 16U));
        uint32_t word = 0U;
        for (unsigned byte = 0; byte < 4U; byte++) {
            uint8_t value = byte < left ? wire_byte(mock->rx_pos++, mock->len) : 0xeeU;
            word |= (uint32_t)value << (8U * byte);
        }
        mock->fifo_reads++;
        if (mock->rx_pos % 16U == 0U && mock->pattern != FIFO) {
            mock->acked = false;
        }
        return word;
    }
    default:
        assert(!"unexpected MMIO read");
        return 0U;
    }
}

static void
mock_write32(void *ctx, uint32_t reg, uint32_t value)
{
    struct qup_mock *mock = ctx;
    switch (reg) {
    case QUP_SW_RESET:
        mock->state = QUP_STATE_RESET;
        mock->started = false;
        mock->resets++;
        break;
    case QUP_STATE:
        mock->started = value == QUP_STATE_RUN && mock->state == QUP_STATE_PAUSE;
        mock->state = value;
        if (value == QUP_STATE_PAUSE) {
            mock->rx_pos = mock->fifo_reads = mock->service_acks = mock->tx_words = 0U;
            mock->acked = false;
        }
        break;
    case QUP_IO_MODES:
        mock->modes = value;
        break;
    case QUP_MX_WRITE_CNT:
        mock->write_count = value;
        break;
    case QUP_MX_READ_CNT:
        mock->read_count = value;
        break;
    case QUP_MX_INPUT_CNT:
        mock->input_count = value;
        break;
    case QUP_OUTPUT_FIFO:
        assert(mock->tx_words < sizeof(mock->tx) / sizeof(mock->tx[0]));
        mock->tx[mock->tx_words++] = value;
        break;
    case QUP_OPERATIONAL:
        assert(value == QUP_OP_IN_SVC && (mock_operational(mock) & value) != 0U);
        assert(!mock->acked);
        mock->acked = true;
        mock->service_acks++;
        break;
    default:
        break;
    }
}

static uint64_t
mock_now_us(void *ctx)
{
    return ((struct qup_mock *)ctx)->now;
}

static void
mock_delay_us(void *ctx, uint32_t us)
{
    struct qup_mock *mock = ctx;
    if (us == 10U) {
        mock->poll_delays++;
        if (mock->stretch_poll_delay) {
            us = 23000U;
        }
    }
    mock->now += us;
}

static const struct sagit_io_ops mock_ops = {
    .read32 = mock_read32,
    .write32 = mock_write32,
    .now_us = mock_now_us,
    .delay_us = mock_delay_us,
};

static void
init_qup(struct sagit_qup_i2c *qup, struct qup_mock *mock)
{
    assert(sagit_qup_i2c_init(qup, &mock_ops, mock, QUP5_CORE_HZ, QUP5_BUS_HZ));
    assert(qup->in_block == 16U && qup->out_block == 16U);
    assert(qup->in_size == 64U && qup->out_size == 64U);
}

static bool
read_f12(struct sagit_qup_i2c *qup, uint8_t *buf, uint8_t len)
{
    const struct sagit_rmi4_bus bus = {
        .ctx = qup,
        .read_reg = xnu_i2c_read_reg,
        .write_reg = xnu_i2c_write_reg,
        .select_page = xnu_i2c_select_page,
    };
    struct sagit_rmi4_info info = { .cur_page = 0U };
    return sagit_rmi4_poll_read(&bus, &info, qup, 0x0008U, buf, len);
}

static void
test_read(enum receive_pattern pattern, uint8_t len)
{
    struct qup_mock mock = { .pattern = pattern, .len = len };
    struct sagit_qup_i2c qup;
    uint8_t buf[82];
    memset(buf, 0xaa, sizeof(buf));
    init_qup(&qup, &mock);
    assert(read_f12(&qup, buf + 1, len));
    bool block = len == 80U;
    assert(mock.modes == (QUP_MODE_TAG_V2 | (block ? QUP_MODE_RX_BLOCK : 0U)));
    assert(mock.input_count == (block ? 82U : 0U));
    assert(mock.read_count == (block ? 0U : 18U));
    assert(mock.rx_pos == len + 2U && mock.fifo_reads == (block ? 21U : 5U));
    assert(mock.service_acks == (block ? (pattern == FINAL_DONE_ONLY ? 5U : 6U) : 1U));
    assert(mock.resets == 2U && log_count == 0U);

    /* Register write, repeated START, and one read of the complete payload. */
    assert(mock.write_count == 9U && mock.tx_words == 3U);
    assert(mock.tx[0] == 0x01824081U && mock.tx[1] == 0x87418108U && mock.tx[2] == len);
    assert(buf[0] == 0xaaU && buf[len + 1U] == 0xaaU);
    for (uint32_t i = 0; i < len; i++) {
        assert(buf[i + 1U] == wire_byte(i + 2U, len));
    }
}

static void
test_diagnostics(void)
{
    struct qup_mock mock = { .pattern = NACK_AFTER_BLOCK, .len = 80U };
    struct sagit_qup_i2c qup;
    uint8_t buf[80];
    memset(buf, 0xaa, sizeof(buf));
    init_qup(&qup, &mock);
    assert(!read_f12(&qup, buf, sizeof(buf)));
    assert(!mock.started && mock.resets == 2U && mock.fifo_reads == 4U);
    assert(log_count == 1U);
    assert(strcmp(log_line, "sagit_input: RMI4 I2C read failed rc=-5 addr=0x0008 len=80 "
        "op=0x00000610 status=0x0c000108 errors=0x00000004 received=16 "
        "tx_size=9 rx_size=82 in_size=64 in_block=16\n") == 0);
    for (unsigned i = 0; i < sizeof(buf); i++) {
        assert(buf[i] == 0xaaU);
    }
    for (unsigned i = 0; i < 8U; i++) {
        assert(!read_f12(&qup, buf, sizeof(buf)));
    }
    assert(log_count == 5U);
}

static void
test_early_done(void)
{
    struct qup_mock mock = { .pattern = EARLY_DONE_AFTER_BLOCK, .len = 80U };
    struct sagit_qup_i2c qup;
    uint8_t buf[80];
    init_qup(&qup, &mock);
    assert(!read_f12(&qup, buf, sizeof(buf)));
    assert(mock.fifo_reads == 4U && log_count == 1U);
    assert(strcmp(log_line, "sagit_input: RMI4 I2C read failed rc=-4 addr=0x0008 len=80 "
        "op=0x00000e00 status=0x0c000100 errors=0x00000000 received=16 "
        "tx_size=9 rx_size=82 in_size=64 in_block=16\n") == 0);
}

static void
test_ready_blocks(enum receive_pattern pattern)
{
    struct qup_mock mock = { .pattern = pattern, .len = 80U, .stretch_poll_delay = true };
    struct sagit_qup_i2c qup;
    uint8_t buf[80];
    init_qup(&qup, &mock);
    assert(read_f12(&qup, buf, sizeof(buf)));
    assert(qup.last_xfer.rc == I2C_OK);
    assert(mock.modes == (QUP_MODE_TAG_V2 | QUP_MODE_RX_BLOCK));
    assert(mock.input_count == 82U && mock.rx_pos == 82U && qup.last_xfer.received == 82U);
    assert(mock.poll_delays == 0U);
    for (uint32_t i = 0; i < sizeof(buf); i++) {
        assert(buf[i] == wire_byte(i + 2U, sizeof(buf)));
    }
    if (pattern == FINAL_AT_DEADLINE) {
        assert(mock.now == 100000U);
        assert((qup.last_xfer.status & QUP_I2C_BUS_ACTIVE) == 0U);
        assert((qup.last_xfer.op & QUP_OP_MAX_IN_DONE) != 0U);
    } else {
        assert(mock.now == 0U);
    }
}

static void
test_stretched_timeout(enum receive_pattern pattern, uint32_t expected_received)
{
    struct qup_mock mock = { .pattern = pattern, .len = 80U, .stretch_poll_delay = true };
    struct sagit_qup_i2c qup;
    uint8_t buf[80];
    init_qup(&qup, &mock);
    assert(!read_f12(&qup, buf, sizeof(buf)));
    assert(qup.last_xfer.rc == I2C_ERR_TIMEOUT);
    assert(mock.rx_pos == expected_received && qup.last_xfer.received == expected_received);
    assert(!mock.started && mock.resets == 2U);
    assert(mock.poll_delays == 5U && mock.now == 115000U);
    assert(QUP_XFER_TIMEOUT_US == 100000U);
}

static void
test_packet_capacity(void)
{
    struct qup_mock mock = { 0 };
    struct sagit_qup_i2c qup;
    struct sagit_qup_packet packet = { .rx_size = sizeof(packet.rx) + 1U };
    uint32_t received = sizeof(packet.rx);
    init_qup(&qup, &mock);
    sagit_qup_read_fifo(&qup, &packet, &received, 16U);
    assert(received == sizeof(packet.rx) && mock.fifo_reads == 0U);
}

int
main(int argc, char **argv)
{
    assert(argc == 2);
    if (strcmp(argv[1], "fifo") == 0) {
        test_read(FIFO, 16U);
    } else if (strcmp(argv[1], "done-only") == 0) {
        test_read(FINAL_DONE_ONLY, 80U);
    } else if (strcmp(argv[1], "done-service") == 0) {
        test_read(FINAL_DONE_WITH_SERVICE, 80U);
    } else if (strcmp(argv[1], "block-request") == 0) {
        test_read(FINAL_BLOCK_REQUEST, 80U);
    } else if (strcmp(argv[1], "diagnostics") == 0) {
        test_diagnostics();
    } else if (strcmp(argv[1], "early-done") == 0) {
        test_early_done();
    } else if (strcmp(argv[1], "ready-blocks") == 0) {
        test_ready_blocks(FINAL_BLOCK_REQUEST);
    } else if (strcmp(argv[1], "stalled") == 0) {
        test_stretched_timeout(STALLED, 0U);
    } else if (strcmp(argv[1], "final-at-deadline") == 0) {
        test_ready_blocks(FINAL_AT_DEADLINE);
    } else if (strcmp(argv[1], "early-done-stretched") == 0) {
        test_stretched_timeout(EARLY_DONE_AFTER_BLOCK, 16U);
    } else if (strcmp(argv[1], "capacity") == 0) {
        test_packet_capacity();
    } else {
        assert(!"unknown test case");
    }
    return 0;
}
"""


class PatchTest(unittest.TestCase):
    def test_patch_hunk_headers(self):
        patch = PATCH.read_text()
        self.assertTrue(extract_probe(patch))
        malformed = patch.replace("@@ -42,6 +42,7 @@", "@@ -42,5 +42,8 @@", 1)
        with self.assertRaisesRegex(ValueError, "declares"):
            extract_probe(malformed)


class QupRmi4Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="sagit-qup5-rmi4-")
        cls.addClassCleanup(temporary.cleanup)
        root = Path(temporary.name)
        (root / "sagit_input_probe.c").write_text(extract_probe(PATCH.read_text()))
        harness = root / "host_test.c"
        harness.write_text(HARNESS)
        cls.executable = root / "host_test"
        compiler = os.environ.get("CC") or shutil.which("clang") or "/usr/bin/cc"
        subprocess.run(
            [
                compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-DSAGIT_INPUT_HOST_TEST", str(harness), "-o", str(cls.executable),
            ],
            check=True,
        )

    def run_case(self, name):
        subprocess.run([str(self.executable), name], cwd=self.executable.parent,
                       check=True, timeout=5)

    def test_fifo_16_bytes(self):
        self.run_case("fifo")

    def test_block_80_bytes_final_max_done_only(self):
        self.run_case("done-only")

    def test_block_80_bytes_final_max_done_and_service(self):
        self.run_case("done-service")

    def test_block_80_bytes_final_block_request(self):
        self.run_case("block-request")

    def test_failure_snapshot_and_log_limit(self):
        self.run_case("diagnostics")

    def test_max_done_does_not_authorize_draining_full_blocks(self):
        self.run_case("early-done")

    def test_ready_blocks_skip_poll_delay(self):
        self.run_case("ready-blocks")

    def test_stalled_read_times_out(self):
        self.run_case("stalled")

    def test_final_block_completes_at_deadline(self):
        self.run_case("final-at-deadline")

    def test_early_done_times_out_with_stretched_delays(self):
        self.run_case("early-done-stretched")

    def test_fifo_rejects_oversized_packet(self):
        self.run_case("capacity")


if __name__ == "__main__":
    unittest.main()
