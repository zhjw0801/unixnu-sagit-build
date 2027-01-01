/*
 * Minimal freestanding SHA-384 and RSA-3072 PKCS#1 v1.5 verifier for the
 * QEMU-only owner pre-stage. It is deliberately independent of XNU and the
 * host Python signer; the public modulus is linked into the pre-stage image.
 */
#include "prestage_verify.h"

static uint32_t rd32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t rd64be(const uint8_t *p)
{
    return ((uint64_t)rd32be(p) << 32) | rd32be(p + 4);
}

static uint32_t rd32le(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *p)
{
    return (uint64_t)rd32le(p) | ((uint64_t)rd32le(p + 4) << 32);
}

static void wr64be(uint8_t *p, uint64_t value)
{
    for (int i = 7; i >= 0; --i) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

static int equal_bytes(const uint8_t *a, const uint8_t *b, uint64_t n)
{
    uint8_t diff = 0;
    for (uint64_t i = 0; i < n; ++i) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

static void copy_bytes(uint8_t *dst, const uint8_t *src, uint64_t n)
{
    for (uint64_t i = 0; i < n; ++i) {
        dst[i] = src[i];
    }
}

static void zero_bytes(uint8_t *dst, uint64_t n)
{
    for (uint64_t i = 0; i < n; ++i) {
        dst[i] = 0;
    }
}

static uint64_t rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64 - n));
}

static const uint64_t sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
    0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
    0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
    0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
    0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
    0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
    0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
    0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
    0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
    0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
    0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

struct sha384_context {
    uint64_t state[8];
    uint8_t buffer[128];
    uint64_t buffered;
    uint64_t total_bytes;
};

static void sha384_compress(struct sha384_context *ctx, const uint8_t *block)
{
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = rd64be(block + i * 8);
    }
    for (int i = 16; i < 80; ++i) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = ctx->state[0], b = ctx->state[1];
    uint64_t c = ctx->state[2], d = ctx->state[3];
    uint64_t e = ctx->state[4], f = ctx->state[5];
    uint64_t g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 80; ++i) {
        uint64_t s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + s1 + ch + sha512_k[i] + w[i];
        uint64_t s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha384_init(struct sha384_context *ctx)
{
    static const uint64_t initial[8] = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
        0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
    };
    for (int i = 0; i < 8; ++i) {
        ctx->state[i] = initial[i];
    }
    ctx->buffered = 0;
    ctx->total_bytes = 0;
}

static void sha384_update(struct sha384_context *ctx,
                          const uint8_t *data, uint64_t length)
{
    ctx->total_bytes += length;
    if (ctx->buffered) {
        uint64_t take = 128 - ctx->buffered;
        if (take > length) {
            take = length;
        }
        copy_bytes(ctx->buffer + ctx->buffered, data, take);
        ctx->buffered += take;
        data += take;
        length -= take;
        if (ctx->buffered == 128) {
            sha384_compress(ctx, ctx->buffer);
            ctx->buffered = 0;
        }
    }
    while (length >= 128) {
        sha384_compress(ctx, data);
        data += 128;
        length -= 128;
    }
    if (length) {
        copy_bytes(ctx->buffer, data, length);
        ctx->buffered = length;
    }
}

static void sha384_final(struct sha384_context *ctx, uint8_t out[48])
{
    uint8_t tail[256];
    uint64_t bit_length = ctx->total_bytes << 3;
    uint64_t high_bits = ctx->total_bytes >> 61;
    zero_bytes(tail, sizeof(tail));
    copy_bytes(tail, ctx->buffer, ctx->buffered);
    tail[ctx->buffered] = 0x80;
    uint64_t tail_bytes = ctx->buffered < 112 ? 128 : 256;
    wr64be(tail + tail_bytes - 16, high_bits);
    wr64be(tail + tail_bytes - 8, bit_length);
    for (uint64_t i = 0; i < tail_bytes; i += 128) {
        sha384_compress(ctx, tail + i);
    }
    for (int i = 0; i < 6; ++i) {
        wr64be(out + i * 8, ctx->state[i]);
    }
}

void sha384_hash(const uint8_t *data, uint64_t length, uint8_t out[48])
{
    struct sha384_context ctx;
    sha384_init(&ctx);
    sha384_update(&ctx, data, length);
    sha384_final(&ctx, out);
}

/* Fixed-size unsigned integers for the RSA-3072 public operation. */
#define RSA_LIMBS 96u
#define RSA_PRODUCT_LIMBS 192u

static void load_limbs(const uint8_t in[384], uint32_t out[RSA_LIMBS])
{
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        out[RSA_LIMBS - 1 - i] = rd32be(in + i * 4);
    }
}

static void store_limbs(const uint32_t in[RSA_LIMBS], uint8_t out[384])
{
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        uint32_t value = in[RSA_LIMBS - 1 - i];
        out[i * 4] = (uint8_t)(value >> 24);
        out[i * 4 + 1] = (uint8_t)(value >> 16);
        out[i * 4 + 2] = (uint8_t)(value >> 8);
        out[i * 4 + 3] = (uint8_t)value;
    }
}

static int limbs_compare(const uint32_t a[RSA_LIMBS],
                         const uint32_t b[RSA_LIMBS])
{
    for (int i = (int)RSA_LIMBS - 1; i >= 0; --i) {
        if (a[i] < b[i]) {
            return -1;
        }
        if (a[i] > b[i]) {
            return 1;
        }
    }
    return 0;
}

static void limbs_sub(uint32_t a[RSA_LIMBS],
                      const uint32_t b[RSA_LIMBS])
{
    uint64_t borrow = 0;
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        uint64_t value = (uint64_t)a[i] - b[i] - borrow;
        a[i] = (uint32_t)value;
        borrow = (value >> 63) & 1u;
    }
}

static void limbs_mul(const uint32_t a[RSA_LIMBS],
                      const uint32_t b[RSA_LIMBS],
                      uint32_t out[RSA_PRODUCT_LIMBS])
{
    zero_bytes((uint8_t *)out, sizeof(uint32_t) * RSA_PRODUCT_LIMBS);
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        uint64_t carry = 0;
        for (unsigned j = 0; j < RSA_LIMBS; ++j) {
            uint64_t value = (uint64_t)a[i] * b[j] +
                             out[i + j] + carry;
            out[i + j] = (uint32_t)value;
            carry = value >> 32;
        }
        unsigned k = i + RSA_LIMBS;
        while (carry && k < RSA_PRODUCT_LIMBS) {
            uint64_t value = (uint64_t)out[k] + carry;
            out[k] = (uint32_t)value;
            carry = value >> 32;
            ++k;
        }
    }
}

static void limbs_mod(uint32_t value[RSA_PRODUCT_LIMBS],
                      const uint32_t modulus[RSA_LIMBS],
                      uint32_t out[RSA_LIMBS])
{
    uint32_t rem[RSA_LIMBS];
    zero_bytes((uint8_t *)rem, sizeof(rem));
    for (int bit = (int)(RSA_PRODUCT_LIMBS * 32) - 1; bit >= 0; --bit) {
        uint32_t carry = (value[bit / 32] >> (bit % 32)) & 1u;
        for (unsigned i = 0; i < RSA_LIMBS; ++i) {
            uint32_t next = rem[i] >> 31;
            rem[i] = (rem[i] << 1) | carry;
            carry = next;
        }
        if (carry || limbs_compare(rem, modulus) >= 0) {
            limbs_sub(rem, modulus);
        }
    }
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        out[i] = rem[i];
    }
}

static void limbs_modmul(const uint32_t a[RSA_LIMBS],
                         const uint32_t b[RSA_LIMBS],
                         const uint32_t modulus[RSA_LIMBS],
                         uint32_t out[RSA_LIMBS])
{
    uint32_t product[RSA_PRODUCT_LIMBS];
    limbs_mul(a, b, product);
    limbs_mod(product, modulus, out);
}

static void limbs_pow65537(const uint32_t base[RSA_LIMBS],
                           const uint32_t modulus[RSA_LIMBS],
                           uint32_t out[RSA_LIMBS])
{
    uint32_t square[RSA_LIMBS];
    uint32_t result[RSA_LIMBS];
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        square[i] = base[i];
        result[i] = 0;
    }
    result[0] = 1;
    for (unsigned i = 0; i < 16; ++i) {
        limbs_modmul(square, square, modulus, square);
    }
    limbs_modmul(square, base, modulus, result);
    for (unsigned i = 0; i < RSA_LIMBS; ++i) {
        out[i] = result[i];
    }
}

static int rsa_verify_sha384(const uint8_t modulus_bytes[384],
                             const uint8_t digest[48],
                             const uint8_t signature[384])
{
    uint32_t modulus[RSA_LIMBS];
    uint32_t sig[RSA_LIMBS];
    uint32_t message[RSA_LIMBS];
    uint8_t encoded[384];
    static const uint8_t digest_info_prefix[19] = {
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
        0x00, 0x04, 0x30,
    };
    if (!(modulus_bytes[0] & 0x80) || !(modulus_bytes[383] & 1)) {
        return 0;
    }
    load_limbs(modulus_bytes, modulus);
    load_limbs(signature, sig);
    if (limbs_compare(sig, modulus) >= 0) {
        return 0;
    }
    limbs_pow65537(sig, modulus, message);
    store_limbs(message, encoded);
    if (encoded[0] != 0 || encoded[1] != 1) {
        return 0;
    }
    for (unsigned i = 2; i < 316; ++i) {
        if (encoded[i] != 0xff) {
            return 0;
        }
    }
    if (encoded[316] != 0) {
        return 0;
    }
    return equal_bytes(encoded + 317, digest_info_prefix, 19) &&
           equal_bytes(encoded + 336, digest, 48);
}

int boot_manifest_verify(const uint8_t *manifest, uint64_t length,
                         const uint8_t modulus[384],
                         struct boot_manifest_info *info)
{
    if (!manifest || !modulus || !info || length != SBM_MANIFEST_BYTES) {
        return 1;
    }
    if (!equal_bytes(manifest, (const uint8_t *)SBM_MAGIC, 8)) {
        return 2;
    }
    if (rd32le(manifest + 8) != SBM_VERSION ||
        rd32le(manifest + 12) != SBM_BODY_BYTES ||
        rd32le(manifest + 16) != 1 ||
        rd32le(manifest + 20) != 1) {
        return 3;
    }
    for (unsigned i = 328; i < SBM_BODY_BYTES; ++i) {
        if (manifest[i] != 0) {
            return 4;
        }
    }
    uint8_t digest[48];
    sha384_hash(manifest, SBM_BODY_BYTES, digest);
    if (!rsa_verify_sha384(modulus, digest,
                           manifest + SBM_BODY_BYTES)) {
        return 5;
    }
    info->kernel_size = rd64le(manifest + 24);
    info->tree_length = rd64le(manifest + 32);
    info->trust_size = rd64le(manifest + 40);
    info->boot_args_size = rd64le(manifest + 48);
    info->kernel_entry = rd64le(manifest + 56);
    info->boot_args_pa = rd64le(manifest + 64);
    info->ramdisk_pa = rd64le(manifest + 72);
    info->ramdisk_size = rd64le(manifest + 80);
    if (!info->kernel_size || !info->tree_length || !info->trust_size ||
        info->boot_args_size != SBM_BOOT_ARGS_BYTES ||
        !info->boot_args_pa || !info->ramdisk_pa || !info->ramdisk_size) {
        return 6;
    }
    copy_bytes(info->kernel_sha384, manifest + 88, 48);
    copy_bytes(info->tree_sha384, manifest + 136, 48);
    copy_bytes(info->trust_sha384, manifest + 184, 48);
    copy_bytes(info->boot_args_sha384, manifest + 232, 48);
    copy_bytes(info->ramdisk_sha384, manifest + 280, 48);
    sha384_hash(manifest, SBM_MANIFEST_BYTES, info->manifest_sha384);
    return 0;
}
