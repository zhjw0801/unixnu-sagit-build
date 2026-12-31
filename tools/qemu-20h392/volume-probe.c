/* Freestanding, polling-only VirtIO 1.2 block reader for QEMU virt at EL1.
 * No MMU or data cache at entry. Only VIRTIO_BLK_T_IN is submitted. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    QUEUE_SIZE = 8, BLOCK = 4096, SECTOR = 512, SECTORS = BLOCK / SECTOR,
    NEXT = 1, WRITE_BUFFER = 2, RO = 1 << 5, V1_HIGH = 1,
    ACK_DRIVER = 3, FEATURES_OK = 8, DRIVER_OK = 4,
};

struct Descriptor {
    uint64_t addr;
    uint32_t len;
    uint16_t flags, next;
};

struct Queue {
    struct Descriptor desc[QUEUE_SIZE];
    uint16_t flags, avail, head[QUEUE_SIZE];
    _Alignas(64) uint16_t used_flags;
    uint16_t used;
    struct { uint32_t id, len; } completion[QUEUE_SIZE];
    struct { uint32_t type, reserved; uint64_t sector; } request;
    uint8_t status;
};

_Static_assert(offsetof(struct Queue, used) == offsetof(struct Queue, used_flags) + 2,
               "VirtIO used index follows flags");
_Static_assert(offsetof(struct Queue, completion) == offsetof(struct Queue, used_flags) + 4,
               "VirtIO completion follows used index");

static volatile struct Queue queues[2] __attribute__((aligned(4096)));
static volatile uint32_t *mmio;

static void barrier(void)
{
    __asm__ volatile("dmb sy" ::: "memory");
}

static void write_reg(unsigned offset, uint32_t value)
{
    mmio[offset / 4] = value;
}

static uint32_t read_reg(unsigned offset)
{
    return mmio[offset / 4];
}

static void address(unsigned offset, const volatile void *p)
{
    uint64_t physical = (uintptr_t)p;
    write_reg(offset, (uint32_t)physical);
    write_reg(offset + 4, physical >> 32);
}

static bool reset(void)
{
    write_reg(0x70, 0);
    for (unsigned n = 0; n < 100000; ++n) {
        if (read_reg(0x70) == 0)
            return true;
    }
    return false;
}

static uint64_t start(volatile struct Queue *queue)
{
    if (read_reg(0) != 0x74726976 || read_reg(4) != 2 || read_reg(8) != 2 || !reset())
        return 0;
    write_reg(0x70, 1);
    write_reg(0x70, ACK_DRIVER);
    write_reg(0x14, 0);
    if (!(read_reg(0x10) & RO))
        return 0;
    write_reg(0x14, 1);
    if (!(read_reg(0x10) & V1_HIGH))
        return 0;
    write_reg(0x24, 0);
    write_reg(0x20, RO);
    write_reg(0x24, 1);
    write_reg(0x20, V1_HIGH);
    write_reg(0x70, ACK_DRIVER | FEATURES_OK);
    if (!(read_reg(0x70) & FEATURES_OK))
        return 0;
    write_reg(0x30, 0);
    if (read_reg(0x44) || read_reg(0x34) < QUEUE_SIZE)
        return 0;

    queue->flags = 1;  /* Suppress used-buffer interrupts. */
    queue->desc[0] = (struct Descriptor){(uintptr_t)&queue->request, 16, NEXT, 1};
    queue->desc[2] = (struct Descriptor){(uintptr_t)&queue->status, 1, WRITE_BUFFER, 0};
    barrier();
    write_reg(0x38, QUEUE_SIZE);
    address(0x80, queue->desc);
    address(0x90, &queue->flags);
    address(0xa0, &queue->used_flags);
    write_reg(0x44, 1);
    write_reg(0x70, ACK_DRIVER | FEATURES_OK | DRIVER_OK);
    uint32_t generation = read_reg(0xfc);
    uint64_t sectors = read_reg(0x100) | ((uint64_t)read_reg(0x104) << 32);
    return generation == read_reg(0xfc) ? sectors : 0;
}

static bool read_block(volatile struct Queue *queue, uint64_t sector, uintptr_t dest)
{
    unsigned slot = queue->avail;
    if (slot >= QUEUE_SIZE)
        return false;
    queue->request.type = 0;
    queue->request.sector = sector;
    queue->desc[1] = (struct Descriptor){dest, BLOCK, NEXT | WRITE_BUFFER, 2};
    queue->status = 0xff;
    queue->head[slot] = 0;
    barrier();
    queue->avail = slot + 1;
    barrier();
    write_reg(0x50, 0);
    for (unsigned n = 0; n < 10000000; ++n) {
        if (queue->used == slot + 1) {
            barrier();
            return queue->completion[slot].id == 0 &&
                   queue->completion[slot].len == BLOCK + 1 && queue->status == 0;
        }
    }
    return false;
}

/* The host compares every byte at the physical entry breakpoint, before XNU
 * takes ownership of memory. Each slot has a metadata page and four samples. */
int probe_volumes(void)
{
    for (unsigned index = 0; index != 2; ++index) {
        mmio = (volatile uint32_t *)(uintptr_t)(0x0a000000 + 0x200 * index);
        volatile struct Queue *queue = &queues[index];
        uint64_t capacity = start(queue);
        if (capacity < 64)
            return 1;
        uintptr_t base = 0x42000000 + index * 5 * BLOCK;
        volatile uint64_t *result = (volatile uint64_t *)base;
        result[0] = capacity;
        result[1] = 0;
        result[2] = index == 0 ? 34 : SECTORS;
        result[3] = (capacity / 2) & ~(uint64_t)(SECTORS - 1);
        result[4] = capacity - SECTORS;
        for (unsigned block = 1; block <= 4; ++block) {
            if (!read_block(queue, result[block], base + block * BLOCK))
                return 2;
        }
        if (!reset())
            return 3;
    }
    barrier();
    return 0;
}
