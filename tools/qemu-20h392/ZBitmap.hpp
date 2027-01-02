// Decoder for the 64 KiB decmpfs type 14 units in the pinned SystemOS image.
// The caller supplies the exact logical length. All state is local to one unit.
#pragma once

#include <stdint.h>
#include <stddef.h>

namespace zbitmap {

static inline unsigned get24(const uint8_t *p)
{
    return p[0] | (p[1] << 8) | (p[2] << 16);
}

struct Tokens {
    const uint8_t *data;
    unsigned count;
    unsigned index;

    unsigned peek() const
    {
        return (data[index / 2] >> ((index & 1) * 4)) & 15;
    }

    bool next(unsigned &code, unsigned &repeat)
    {
        if (index == count || (code = peek()) == 15)
            return false;
        ++index;
        repeat = 1;
        if (index < count && peek() == 15) {
            ++index;
            repeat = 4;
            unsigned extra;
            do {
                if (index == count)
                    return false;
                extra = peek();
                ++index;
                repeat += extra;
            } while (extra == 15);
        }
        return true;
    }
};

static bool unpack(const uint8_t *src, unsigned length, uint8_t *out, unsigned pos, unsigned end)
{
    if (length == end - pos + 6) {
        memcpy(out + pos, src + 6, end - pos);
        return true;
    }
    // Three 24-bit offsets split literals, distances, explicit bitmaps and
    // nibble codes. The suffix holds twelve packed 10-bit codes and two zeros.
    if (length < 32 || (end - pos) % 8)
        return false;
    unsigned distanceStart = get24(src + 6);
    unsigned maskStart = get24(src + 9);
    unsigned tokenStart = get24(src + 12);
    unsigned tableStart = length - 17;
    if (distanceStart < 15 || distanceStart > maskStart || maskStart > tokenStart ||
        tokenStart > tableStart || src[length - 2] || src[length - 1])
        return false;
    unsigned table[12];
    for (unsigned i = 0; i < 12; ++i) {
        unsigned bit = 10 * i;
        table[i] = (get24(src + tableStart + bit / 8) >> (bit % 8)) & 1023;
        if (table[i] >= 768)
            return false;
    }

    Tokens tokens = {src + tokenStart, (tableStart - tokenStart) * 2, 0};
    unsigned literal = 15, distance = distanceStart, mask = maskStart, back = 8;
    while (pos < end) {
        unsigned code, repeat;
        if (!tokens.next(code, repeat) || repeat > (end - pos) / 8)
            return false;
        for (unsigned i = 0; i < repeat; ++i) {
            unsigned bitmap, width;
            if (code < 3) {
                if (mask == tokenStart)
                    return false;
                bitmap = src[mask++];
                width = code;
            } else {
                unsigned entry = table[code - 3];
                bitmap = entry & 255;
                width = entry >> 8;
            }
            if (width) {
                if (width > maskStart - distance)
                    return false;
                back = src[distance++];
                if (width == 2)
                    back |= src[distance++] << 8;
            }
            for (unsigned bit = 0; bit < 8; ++bit) {
                if (bitmap & (1u << bit)) {
                    if (literal == distanceStart)
                        return false;
                    out[pos] = src[literal++];
                } else {
                    if (!back || back > pos)
                        return false;
                    out[pos] = out[pos - back];
                }
                ++pos;
            }
        }
    }
    return literal == distanceStart && distance == maskStart && mask == tokenStart &&
           (tokens.index + 1) / 2 == tableStart - tokenStart;
}

static bool decode(const uint8_t *data, unsigned size, uint8_t *out, unsigned expected)
{
    if (!expected || expected > 65536 || size < 10 || memcmp(data, "ZBM\t", 4))
        return false;
    unsigned input = 4, output = 0;
    while (size - input >= 6) {
        unsigned packed = get24(data + input), plain = get24(data + input + 3);
        if (packed < 6 || packed > size - input || plain > 32768 || plain > expected - output)
            return false;
        // The resource-fork block may have unused bytes after the terminator.
        if (!plain)
            return packed == 6 && output == expected;
        if (!unpack(data + input, packed, out, output, output + plain))
            return false;
        input += packed;
        output += plain;
    }
    return false;
}

} // namespace zbitmap
