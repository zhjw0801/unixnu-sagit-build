#ifndef QEMU_20H392_FILE_DIGEST_H
#define QEMU_20H392_FILE_DIGEST_H

#include <arm_neon.h>
#include <stddef.h>
#include <stdint.h>

typedef struct __attribute__((aligned(16))) {
    uint32_t state[8];
    unsigned char block[64];
    uint64_t total_bytes;
    size_t block_bytes;
} FileDigest;

static const uint32_t file_digest_round_constants[64]
    __attribute__((aligned(16))) = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

#define FILE_DIGEST_ROUND4(ABCD, EFGH, WORD, ROUND) do {                    \
    const uint32x4_t file_digest_wk = vaddq_u32(                            \
        (WORD), vld1q_u32(&file_digest_round_constants[(ROUND)]));           \
    const uint32x4_t file_digest_next_abcd =                                 \
        vsha256hq_u32((ABCD), (EFGH), file_digest_wk);                       \
    (EFGH) = vsha256h2q_u32((EFGH), (ABCD), file_digest_wk);                 \
    (ABCD) = file_digest_next_abcd;                                          \
} while (0)

#define FILE_DIGEST_SCHEDULE(W0, W1, W2, W3) do {                           \
    (W0) = vsha256su0q_u32((W0), (W1));                                      \
    (W0) = vsha256su1q_u32((W0), (W2), (W3));                                \
} while (0)

#define FILE_DIGEST_COMPRESS(CONTEXT, BYTES) do {                           \
    uint32x4_t file_digest_abcd = vld1q_u32(&(CONTEXT)->state[0]);           \
    uint32x4_t file_digest_efgh = vld1q_u32(&(CONTEXT)->state[4]);           \
    uint32x4_t file_digest_w0 = vreinterpretq_u32_u8(                        \
        vrev32q_u8(vld1q_u8((BYTES) + 0)));                                  \
    uint32x4_t file_digest_w1 = vreinterpretq_u32_u8(                        \
        vrev32q_u8(vld1q_u8((BYTES) + 16)));                                 \
    uint32x4_t file_digest_w2 = vreinterpretq_u32_u8(                        \
        vrev32q_u8(vld1q_u8((BYTES) + 32)));                                 \
    uint32x4_t file_digest_w3 = vreinterpretq_u32_u8(                        \
        vrev32q_u8(vld1q_u8((BYTES) + 48)));                                 \
                                                                              \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w0, 0);                                    \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w1, 4);                                    \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w2, 8);                                    \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w3, 12);                                   \
                                                                              \
    FILE_DIGEST_SCHEDULE(file_digest_w0, file_digest_w1,                     \
                         file_digest_w2, file_digest_w3);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w0, 16);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w1, file_digest_w2,                     \
                         file_digest_w3, file_digest_w0);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w1, 20);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w2, file_digest_w3,                     \
                         file_digest_w0, file_digest_w1);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w2, 24);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w3, file_digest_w0,                     \
                         file_digest_w1, file_digest_w2);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w3, 28);                                   \
                                                                              \
    FILE_DIGEST_SCHEDULE(file_digest_w0, file_digest_w1,                     \
                         file_digest_w2, file_digest_w3);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w0, 32);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w1, file_digest_w2,                     \
                         file_digest_w3, file_digest_w0);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w1, 36);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w2, file_digest_w3,                     \
                         file_digest_w0, file_digest_w1);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w2, 40);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w3, file_digest_w0,                     \
                         file_digest_w1, file_digest_w2);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w3, 44);                                   \
                                                                              \
    FILE_DIGEST_SCHEDULE(file_digest_w0, file_digest_w1,                     \
                         file_digest_w2, file_digest_w3);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w0, 48);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w1, file_digest_w2,                     \
                         file_digest_w3, file_digest_w0);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w1, 52);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w2, file_digest_w3,                     \
                         file_digest_w0, file_digest_w1);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w2, 56);                                   \
    FILE_DIGEST_SCHEDULE(file_digest_w3, file_digest_w0,                     \
                         file_digest_w1, file_digest_w2);                     \
    FILE_DIGEST_ROUND4(file_digest_abcd, file_digest_efgh,                   \
                       file_digest_w3, 60);                                   \
                                                                              \
    vst1q_u32(&(CONTEXT)->state[0],                                          \
              vaddq_u32(vld1q_u32(&(CONTEXT)->state[0]),                     \
                        file_digest_abcd));                                   \
    vst1q_u32(&(CONTEXT)->state[4],                                          \
              vaddq_u32(vld1q_u32(&(CONTEXT)->state[4]),                     \
                        file_digest_efgh));                                   \
} while (0)

static void file_digest_init(FileDigest *digest)
{
    digest->state[0] = 0x6a09e667u;
    digest->state[1] = 0xbb67ae85u;
    digest->state[2] = 0x3c6ef372u;
    digest->state[3] = 0xa54ff53au;
    digest->state[4] = 0x510e527fu;
    digest->state[5] = 0x9b05688cu;
    digest->state[6] = 0x1f83d9abu;
    digest->state[7] = 0x5be0cd19u;
    digest->total_bytes = 0;
    digest->block_bytes = 0;
}

static void file_digest_update(FileDigest *digest,
                               const unsigned char *bytes, size_t byte_count)
{
    size_t copied;
    size_t i;

    digest->total_bytes += (uint64_t)byte_count;

    if (digest->block_bytes != 0) {
        copied = 64 - digest->block_bytes;
        if (copied > byte_count)
            copied = byte_count;
        for (i = 0; i < copied; ++i)
            digest->block[digest->block_bytes + i] = bytes[i];
        digest->block_bytes += copied;
        bytes += copied;
        byte_count -= copied;

        if (digest->block_bytes == 64) {
            FILE_DIGEST_COMPRESS(digest, digest->block);
            digest->block_bytes = 0;
        }
    }

    while (byte_count >= 64) {
        FILE_DIGEST_COMPRESS(digest, bytes);
        bytes += 64;
        byte_count -= 64;
    }

    if (byte_count != 0) {
        for (i = 0; i < byte_count; ++i)
            digest->block[i] = bytes[i];
        digest->block_bytes = byte_count;
    }
}

static void file_digest_final(FileDigest *digest, unsigned char output[32])
{
    const uint64_t bit_count = digest->total_bytes * 8;
    unsigned char padding[64] __attribute__((aligned(16)));
    size_t padding_bytes;
    size_t i;

    for (i = 0; i < sizeof(padding); ++i)
        padding[i] = 0;
    padding[0] = 0x80u;

    padding_bytes = digest->block_bytes < 56
        ? 56 - digest->block_bytes
        : 120 - digest->block_bytes;
    file_digest_update(digest, padding, padding_bytes);

    for (i = 0; i < 8; ++i)
        padding[i] = (unsigned char)(bit_count >> (56 - i * 8));
    file_digest_update(digest, padding, 8);

    for (i = 0; i < 8; ++i) {
        output[i * 4] = (unsigned char)(digest->state[i] >> 24);
        output[i * 4 + 1] = (unsigned char)(digest->state[i] >> 16);
        output[i * 4 + 2] = (unsigned char)(digest->state[i] >> 8);
        output[i * 4 + 3] = (unsigned char)digest->state[i];
    }
}

#undef FILE_DIGEST_COMPRESS
#undef FILE_DIGEST_SCHEDULE
#undef FILE_DIGEST_ROUND4

#endif
