//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <array> // array
#include <cstddef> // size_t
#include <cstdint> // uint16_t, uint32_t, uint64_t
#include <cstring> // memcpy

#include <nlohmann/detail/bit_ops.hpp>
#include <nlohmann/detail/conversions/to_chars.hpp>
#include <nlohmann/detail/input/string_scan.hpp>
#include <nlohmann/detail/macro_scope.hpp>

// Writers of JSON text at a char pointer, shared by serializer (dump()), the
// struct writer (basic_json::write()) and json_view's serializer. The caller
// checks the room: several of them store whole words or vectors and may write
// a few bytes past the end they return, so each states the room it needs.

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

// ---- integers -------------------------------------------------------------------

/// each number below 100 as two digits
inline const std::array<std::array<char, 2>, 100>& decimal_digit_pairs() noexcept
{
    static constexpr std::array<std::array<char, 2>, 100> pairs
    {
        {
            {{'0', '0'}}, {{'0', '1'}}, {{'0', '2'}}, {{'0', '3'}}, {{'0', '4'}}, {{'0', '5'}}, {{'0', '6'}}, {{'0', '7'}}, {{'0', '8'}}, {{'0', '9'}},
            {{'1', '0'}}, {{'1', '1'}}, {{'1', '2'}}, {{'1', '3'}}, {{'1', '4'}}, {{'1', '5'}}, {{'1', '6'}}, {{'1', '7'}}, {{'1', '8'}}, {{'1', '9'}},
            {{'2', '0'}}, {{'2', '1'}}, {{'2', '2'}}, {{'2', '3'}}, {{'2', '4'}}, {{'2', '5'}}, {{'2', '6'}}, {{'2', '7'}}, {{'2', '8'}}, {{'2', '9'}},
            {{'3', '0'}}, {{'3', '1'}}, {{'3', '2'}}, {{'3', '3'}}, {{'3', '4'}}, {{'3', '5'}}, {{'3', '6'}}, {{'3', '7'}}, {{'3', '8'}}, {{'3', '9'}},
            {{'4', '0'}}, {{'4', '1'}}, {{'4', '2'}}, {{'4', '3'}}, {{'4', '4'}}, {{'4', '5'}}, {{'4', '6'}}, {{'4', '7'}}, {{'4', '8'}}, {{'4', '9'}},
            {{'5', '0'}}, {{'5', '1'}}, {{'5', '2'}}, {{'5', '3'}}, {{'5', '4'}}, {{'5', '5'}}, {{'5', '6'}}, {{'5', '7'}}, {{'5', '8'}}, {{'5', '9'}},
            {{'6', '0'}}, {{'6', '1'}}, {{'6', '2'}}, {{'6', '3'}}, {{'6', '4'}}, {{'6', '5'}}, {{'6', '6'}}, {{'6', '7'}}, {{'6', '8'}}, {{'6', '9'}},
            {{'7', '0'}}, {{'7', '1'}}, {{'7', '2'}}, {{'7', '3'}}, {{'7', '4'}}, {{'7', '5'}}, {{'7', '6'}}, {{'7', '7'}}, {{'7', '8'}}, {{'7', '9'}},
            {{'8', '0'}}, {{'8', '1'}}, {{'8', '2'}}, {{'8', '3'}}, {{'8', '4'}}, {{'8', '5'}}, {{'8', '6'}}, {{'8', '7'}}, {{'8', '8'}}, {{'8', '9'}},
            {{'9', '0'}}, {{'9', '1'}}, {{'9', '2'}}, {{'9', '3'}}, {{'9', '4'}}, {{'9', '5'}}, {{'9', '6'}}, {{'9', '7'}}, {{'9', '8'}}, {{'9', '9'}},
        }
    };
    return pairs;
}

/*!
@brief write the digits of @a value (not zero) at @a p, as dump() writes them

Up to eight digits (most numbers): one word, without leading zeros. 9 and 10
digits (ids and timestamps): the first one or two from a table, then eight.
Up to 16 digits: eight at a time (as the digits of floats), without leading
zeros. 17 to 20 digits: the first one to four, then twice eight. Needs room
for 24 bytes (whole eight-byte words are stored).

@return the number of digits (a length rather than the end: it is what
dump_integer() adds to its position)
*/
JSON_HEDLEY_ALWAYS_INLINE unsigned int write_digits_at(char* p, const std::uint64_t value) noexcept
{
    JSON_ASSERT(value != 0);
    if (value < 100000000u)
    {
        // up to eight digits: one word, without leading zeros
        const std::uint64_t first = dtoa_impl::eight_digit_bytes(value);
        const auto leading = static_cast<unsigned>(count_leading_zeros(first) / 8); // (first is not 0)
        dtoa_impl::store_msb_first(p, (first << (8 * leading)) + 0x3030303030303030u);
        return 8 - leading;
    }
    if (value < 10000000000u)
    {
        const std::uint64_t top = value / 100000000u; // 1 to 99
        const auto index = static_cast<std::size_t>(top); // (size_t has 32 bits on 32-bit targets)
        const unsigned int lead = top >= 10 ? 2u : 1u;
        const auto& digits_to_99 = decimal_digit_pairs();
        p[0] = digits_to_99[index][2 - lead]; // (its second digit if top < 10)
        p[1] = digits_to_99[index][1];
        dtoa_impl::store_msb_first(p + lead, dtoa_impl::eight_digit_bytes(value - (top * 100000000u)) + 0x3030303030303030u);
        return lead + 8;
    }

    if (value < 10000000000000000u)
    {
        const std::uint64_t upper = value / 100000000u;
        const std::uint64_t first = dtoa_impl::eight_digit_bytes(upper != 0 ? upper : value);
        const auto leading = static_cast<unsigned>(count_leading_zeros(first) / 8); // (first is not 0)
        dtoa_impl::store_msb_first(p, (first << (8 * leading)) + 0x3030303030303030u);
        unsigned int n_chars = 8 - leading;
        if (upper != 0)
        {
            dtoa_impl::store_msb_first(p + 8 - leading, dtoa_impl::eight_digit_bytes(value - (upper * 100000000u)) + 0x3030303030303030u);
            n_chars += 8;
        }
        return n_chars;
    }

    const std::uint64_t top = value / 10000000000000000u; // 1 to 1844
    const std::uint64_t low16 = value - (top * 10000000000000000u);
    const std::uint64_t middle = low16 / 100000000u;
    const std::uint64_t first = dtoa_impl::eight_digit_bytes(top);
    const auto leading = static_cast<unsigned>(count_leading_zeros(first) / 8); // (first is not 0)
    dtoa_impl::store_msb_first(p, (first << (8 * leading)) + 0x3030303030303030u);
    dtoa_impl::store_msb_first(p + 8 - leading, dtoa_impl::eight_digit_bytes(middle) + 0x3030303030303030u);
    dtoa_impl::store_msb_first(p + 16 - leading, dtoa_impl::eight_digit_bytes(low16 - (middle * 100000000u)) + 0x3030303030303030u);
    return 24 - leading;
}

// ---- floating-point numbers -------------------------------------------------------

/*!
@brief write the double @a x as dump() writes it, at @a w

From the bits, without the checks of to_chars(): NaN and the infinities as
null, zero as 0.0 or -0.0, everything else as the shortest digits of Zmij.
Needs room for 64 bytes (to_chars() formats into a local buffer and copies
the text when it gets less than the 41 bytes it may write).

@return the end of the text
*/
inline char* write_double_at(char* w, const double x) noexcept
{
    auto bits = bit_cast<std::uint64_t>(x);
    if (JSON_HEDLEY_UNLIKELY((bits & 0x7FF0000000000000u) == 0x7FF0000000000000u))
    {
        std::memcpy(w, "null", 4); // NOLINT(bugprone-not-null-terminated-result)
        return w + 4;
    }
    *w = '-';
    w += bits >> 63u;
    bits &= ~(std::uint64_t{1} << 63u);
    if (bits == 0)
    {
        std::memcpy(w, "0.0", 3); // NOLINT(bugprone-not-null-terminated-result)
        return w + 3;
    }
    return dtoa_impl::write_shortest_inline<true>(w, zmij::to_shortest(bits));
}

// ---- strings ------------------------------------------------------------------------

/*!
@brief the JSON form of each character below 0x60

Entry c holds the escape sequence of character c - the short form for
\\b, \\t, \\n, \\f, \\r, \\" and \\\\, \\u00xx for the other control characters -
or c itself if it needs no escaping, padded with zeros to 7 bytes. The last
byte is the length of the sequence. The 8 bytes of an entry are copied at
once, so writing an escape needs neither a branch nor a byte-wise loop.
*/
inline const std::array<std::array<char, 8>, 0x60>& ascii_escapes() noexcept
{
    static const std::array<std::array<char, 8>, 0x60> escapes =
    {
        {
            {{'\\', 'u', '0', '0', '0', '0', 0, 6}}, // 0x00
            {{'\\', 'u', '0', '0', '0', '1', 0, 6}}, // 0x01
            {{'\\', 'u', '0', '0', '0', '2', 0, 6}}, // 0x02
            {{'\\', 'u', '0', '0', '0', '3', 0, 6}}, // 0x03
            {{'\\', 'u', '0', '0', '0', '4', 0, 6}}, // 0x04
            {{'\\', 'u', '0', '0', '0', '5', 0, 6}}, // 0x05
            {{'\\', 'u', '0', '0', '0', '6', 0, 6}}, // 0x06
            {{'\\', 'u', '0', '0', '0', '7', 0, 6}}, // 0x07
            {{'\\', 'b', 0, 0, 0, 0, 0, 2}}, // 0x08
            {{'\\', 't', 0, 0, 0, 0, 0, 2}}, // 0x09
            {{'\\', 'n', 0, 0, 0, 0, 0, 2}}, // 0x0A
            {{'\\', 'u', '0', '0', '0', 'b', 0, 6}}, // 0x0B
            {{'\\', 'f', 0, 0, 0, 0, 0, 2}}, // 0x0C
            {{'\\', 'r', 0, 0, 0, 0, 0, 2}}, // 0x0D
            {{'\\', 'u', '0', '0', '0', 'e', 0, 6}}, // 0x0E
            {{'\\', 'u', '0', '0', '0', 'f', 0, 6}}, // 0x0F
            {{'\\', 'u', '0', '0', '1', '0', 0, 6}}, // 0x10
            {{'\\', 'u', '0', '0', '1', '1', 0, 6}}, // 0x11
            {{'\\', 'u', '0', '0', '1', '2', 0, 6}}, // 0x12
            {{'\\', 'u', '0', '0', '1', '3', 0, 6}}, // 0x13
            {{'\\', 'u', '0', '0', '1', '4', 0, 6}}, // 0x14
            {{'\\', 'u', '0', '0', '1', '5', 0, 6}}, // 0x15
            {{'\\', 'u', '0', '0', '1', '6', 0, 6}}, // 0x16
            {{'\\', 'u', '0', '0', '1', '7', 0, 6}}, // 0x17
            {{'\\', 'u', '0', '0', '1', '8', 0, 6}}, // 0x18
            {{'\\', 'u', '0', '0', '1', '9', 0, 6}}, // 0x19
            {{'\\', 'u', '0', '0', '1', 'a', 0, 6}}, // 0x1A
            {{'\\', 'u', '0', '0', '1', 'b', 0, 6}}, // 0x1B
            {{'\\', 'u', '0', '0', '1', 'c', 0, 6}}, // 0x1C
            {{'\\', 'u', '0', '0', '1', 'd', 0, 6}}, // 0x1D
            {{'\\', 'u', '0', '0', '1', 'e', 0, 6}}, // 0x1E
            {{'\\', 'u', '0', '0', '1', 'f', 0, 6}}, // 0x1F
            {{' ', 0, 0, 0, 0, 0, 0, 1}}, // 0x20
            {{'!', 0, 0, 0, 0, 0, 0, 1}}, // 0x21
            {{'\\', '"', 0, 0, 0, 0, 0, 2}}, // 0x22
            {{'#', 0, 0, 0, 0, 0, 0, 1}}, // 0x23
            {{'$', 0, 0, 0, 0, 0, 0, 1}}, // 0x24
            {{'%', 0, 0, 0, 0, 0, 0, 1}}, // 0x25
            {{'&', 0, 0, 0, 0, 0, 0, 1}}, // 0x26
            {{'\'', 0, 0, 0, 0, 0, 0, 1}}, // 0x27
            {{'(', 0, 0, 0, 0, 0, 0, 1}}, // 0x28
            {{')', 0, 0, 0, 0, 0, 0, 1}}, // 0x29
            {{'*', 0, 0, 0, 0, 0, 0, 1}}, // 0x2A
            {{'+', 0, 0, 0, 0, 0, 0, 1}}, // 0x2B
            {{',', 0, 0, 0, 0, 0, 0, 1}}, // 0x2C
            {{'-', 0, 0, 0, 0, 0, 0, 1}}, // 0x2D
            {{'.', 0, 0, 0, 0, 0, 0, 1}}, // 0x2E
            {{'/', 0, 0, 0, 0, 0, 0, 1}}, // 0x2F
            {{'0', 0, 0, 0, 0, 0, 0, 1}}, // 0x30
            {{'1', 0, 0, 0, 0, 0, 0, 1}}, // 0x31
            {{'2', 0, 0, 0, 0, 0, 0, 1}}, // 0x32
            {{'3', 0, 0, 0, 0, 0, 0, 1}}, // 0x33
            {{'4', 0, 0, 0, 0, 0, 0, 1}}, // 0x34
            {{'5', 0, 0, 0, 0, 0, 0, 1}}, // 0x35
            {{'6', 0, 0, 0, 0, 0, 0, 1}}, // 0x36
            {{'7', 0, 0, 0, 0, 0, 0, 1}}, // 0x37
            {{'8', 0, 0, 0, 0, 0, 0, 1}}, // 0x38
            {{'9', 0, 0, 0, 0, 0, 0, 1}}, // 0x39
            {{':', 0, 0, 0, 0, 0, 0, 1}}, // 0x3A
            {{';', 0, 0, 0, 0, 0, 0, 1}}, // 0x3B
            {{'<', 0, 0, 0, 0, 0, 0, 1}}, // 0x3C
            {{'=', 0, 0, 0, 0, 0, 0, 1}}, // 0x3D
            {{'>', 0, 0, 0, 0, 0, 0, 1}}, // 0x3E
            {{'?', 0, 0, 0, 0, 0, 0, 1}}, // 0x3F
            {{'@', 0, 0, 0, 0, 0, 0, 1}}, // 0x40
            {{'A', 0, 0, 0, 0, 0, 0, 1}}, // 0x41
            {{'B', 0, 0, 0, 0, 0, 0, 1}}, // 0x42
            {{'C', 0, 0, 0, 0, 0, 0, 1}}, // 0x43
            {{'D', 0, 0, 0, 0, 0, 0, 1}}, // 0x44
            {{'E', 0, 0, 0, 0, 0, 0, 1}}, // 0x45
            {{'F', 0, 0, 0, 0, 0, 0, 1}}, // 0x46
            {{'G', 0, 0, 0, 0, 0, 0, 1}}, // 0x47
            {{'H', 0, 0, 0, 0, 0, 0, 1}}, // 0x48
            {{'I', 0, 0, 0, 0, 0, 0, 1}}, // 0x49
            {{'J', 0, 0, 0, 0, 0, 0, 1}}, // 0x4A
            {{'K', 0, 0, 0, 0, 0, 0, 1}}, // 0x4B
            {{'L', 0, 0, 0, 0, 0, 0, 1}}, // 0x4C
            {{'M', 0, 0, 0, 0, 0, 0, 1}}, // 0x4D
            {{'N', 0, 0, 0, 0, 0, 0, 1}}, // 0x4E
            {{'O', 0, 0, 0, 0, 0, 0, 1}}, // 0x4F
            {{'P', 0, 0, 0, 0, 0, 0, 1}}, // 0x50
            {{'Q', 0, 0, 0, 0, 0, 0, 1}}, // 0x51
            {{'R', 0, 0, 0, 0, 0, 0, 1}}, // 0x52
            {{'S', 0, 0, 0, 0, 0, 0, 1}}, // 0x53
            {{'T', 0, 0, 0, 0, 0, 0, 1}}, // 0x54
            {{'U', 0, 0, 0, 0, 0, 0, 1}}, // 0x55
            {{'V', 0, 0, 0, 0, 0, 0, 1}}, // 0x56
            {{'W', 0, 0, 0, 0, 0, 0, 1}}, // 0x57
            {{'X', 0, 0, 0, 0, 0, 0, 1}}, // 0x58
            {{'Y', 0, 0, 0, 0, 0, 0, 1}}, // 0x59
            {{'Z', 0, 0, 0, 0, 0, 0, 1}}, // 0x5A
            {{'[', 0, 0, 0, 0, 0, 0, 1}}, // 0x5B
            {{'\\', '\\', 0, 0, 0, 0, 0, 2}}, // 0x5C
            {{']', 0, 0, 0, 0, 0, 0, 1}}, // 0x5D
            {{'^', 0, 0, 0, 0, 0, 0, 1}}, // 0x5E
            {{'_', 0, 0, 0, 0, 0, 0, 1}}, // 0x5F
        }
    };
    return escapes;
}

// the word and vector helpers assemble words from little-endian loads
#if JSON_LITTLE_ENDIAN_TARGET
/// the longest string copy_plain_short() takes
constexpr std::size_t plain_short_max = JSON_SCAN_VECTOR ? 32 : 16;

/// the high bit of every byte of @a v that is not printable ASCII or is a
/// quote, a backslash, or DEL (zero if the bytes can be copied as they are)
inline std::uint64_t swar_not_plain(const std::uint64_t v) noexcept
{
    constexpr std::uint64_t ones = 0x0101010101010101ull;
    const std::uint64_t q = v ^ 0x2222222222222222ull; // '"'
    const std::uint64_t b = v ^ 0x5C5C5C5C5C5C5C5Cull; // '\\'
    // (see swar_string_special(): the bytes from 0x80 are flagged anyway)
    return ((q - ones) | (b - ones) | (v - 0x2020202020202020ull) | v | (v + ones)) & 0x8080808080808080ull;
}

template<typename WordType>
inline WordType load_word(const char* p) noexcept
{
    WordType w;
    std::memcpy(&w, p, sizeof(w));
    return w;
}

template<typename WordType>
inline void store_word(char* p, const WordType w) noexcept
{
    std::memcpy(p, &w, sizeof(w));
}

#if JSON_SCAN_VECTOR
/// copy the 8 to 15 bytes [@a p, @a p + @a n) to @a d with two overlapping
/// words, tested together as one vector, see copy_plain_vectors()
inline bool copy_plain_halves(char* d, const char* p, const std::size_t n) noexcept
{
#if JSON_SCAN_NEON
    const uint8x8_t lo = vld1_u8(reinterpret_cast<const std::uint8_t*>(p));
    const uint8x8_t hi = vld1_u8(reinterpret_cast<const std::uint8_t*>(p + n - 8));
    const uint8x16_t in = vcombine_u8(lo, hi);
    // (int8_t)(c ^ 2) < 33: the quote, the control characters and the
    // non-ASCII bytes (see vector_plain_run())
    const uint8x16_t special = vorrq_u8(vorrq_u8(vceqq_u8(in, vdupq_n_u8('\\')), vceqq_u8(in, vdupq_n_u8(0x7F))),
                                        vcltq_s8(vreinterpretq_s8_u8(veorq_u8(in, vdupq_n_u8(2))), vdupq_n_s8(33)));
    if (vmaxvq_u8(special) != 0)
    {
        return false;
    }
    vst1_u8(reinterpret_cast<std::uint8_t*>(d), lo);
    vst1_u8(reinterpret_cast<std::uint8_t*>(d + n - 8), hi);
#else
    const __m128i lo = _mm_loadl_epi64(static_cast<const __m128i*>(static_cast<const void*>(p))); // NOLINT(bugprone-casting-through-void)
    const __m128i hi = _mm_loadl_epi64(static_cast<const __m128i*>(static_cast<const void*>(p + n - 8))); // NOLINT(bugprone-casting-through-void)
    const __m128i in = _mm_unpacklo_epi64(lo, hi);
    const __m128i special = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(in, _mm_set1_epi8('\\')), _mm_cmpeq_epi8(in, _mm_set1_epi8(0x7F))),
                                         _mm_cmplt_epi8(_mm_xor_si128(in, _mm_set1_epi8(2)), _mm_set1_epi8(33)));
    if (_mm_movemask_epi8(special) != 0)
    {
        return false;
    }
    _mm_storel_epi64(static_cast<__m128i*>(static_cast<void*>(d)), lo); // NOLINT(bugprone-casting-through-void)
    _mm_storel_epi64(static_cast<__m128i*>(static_cast<void*>(d + n - 8)), hi); // NOLINT(bugprone-casting-through-void)
#endif
    return true;
}

/// copy the 16 bytes at @a p to @a d; true if none of them is a quote, a
/// backslash, a control character, DEL or not ASCII (the bytes are stored
/// either way)
inline bool copy_plain_block(char* d, const char* p) noexcept
{
#if JSON_SCAN_NEON
    const uint8x16_t a = vld1q_u8(reinterpret_cast<const std::uint8_t*>(p));
    // (int8_t)(c ^ 2) < 33: the quote, the control characters and the
    // non-ASCII bytes (see vector_plain_run())
    const uint8x16_t special = vorrq_u8(vorrq_u8(vceqq_u8(a, vdupq_n_u8('\\')), vceqq_u8(a, vdupq_n_u8(0x7F))),
                                        vcltq_s8(vreinterpretq_s8_u8(veorq_u8(a, vdupq_n_u8(2))), vdupq_n_s8(33)));
    vst1q_u8(reinterpret_cast<std::uint8_t*>(d), a);
    return vmaxvq_u8(special) == 0;
#else
    const __m128i a = _mm_loadu_si128(static_cast<const __m128i*>(static_cast<const void*>(p))); // NOLINT(bugprone-casting-through-void)
    // (int8_t)(c ^ 2) < 33: the quote, the control characters and the
    // non-ASCII bytes (see vector_plain_run())
    const __m128i special = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(a, _mm_set1_epi8('\\')), _mm_cmpeq_epi8(a, _mm_set1_epi8(0x7F))),
                                         _mm_cmplt_epi8(_mm_xor_si128(a, _mm_set1_epi8(2)), _mm_set1_epi8(33)));
    _mm_storeu_si128(static_cast<__m128i*>(static_cast<void*>(d)), a); // NOLINT(bugprone-casting-through-void)
    return _mm_movemask_epi8(special) == 0;
#endif
}

/// copy the 16 to 32 bytes [@a p, @a p + @a n) to @a d with two overlapping
/// vectors, unless one of them is a quote, a backslash, a control
/// character, DEL or not ASCII
inline bool copy_plain_vectors(char* d, const char* p, const std::size_t n) noexcept
{
#if JSON_SCAN_NEON
    const uint8x16_t a = vld1q_u8(reinterpret_cast<const std::uint8_t*>(p));
    const uint8x16_t b = vld1q_u8(reinterpret_cast<const std::uint8_t*>(p + n - 16));
    // (int8_t)(c ^ 2) < 33: the quote, the control characters and the
    // non-ASCII bytes (see vector_plain_run())
    const uint8x16_t flip = vdupq_n_u8(2);
    const int8x16_t limit = vdupq_n_s8(33);
    const uint8x16_t special = vorrq_u8(vorrq_u8(vorrq_u8(vceqq_u8(a, vdupq_n_u8('\\')), vceqq_u8(b, vdupq_n_u8('\\'))),
                                        vorrq_u8(vceqq_u8(a, vdupq_n_u8(0x7F)), vceqq_u8(b, vdupq_n_u8(0x7F)))),
                                        vorrq_u8(vcltq_s8(vreinterpretq_s8_u8(veorq_u8(a, flip)), limit), vcltq_s8(vreinterpretq_s8_u8(veorq_u8(b, flip)), limit)));
    if (vmaxvq_u8(special) != 0)
    {
        return false;
    }
    vst1q_u8(reinterpret_cast<std::uint8_t*>(d), a);
    vst1q_u8(reinterpret_cast<std::uint8_t*>(d + n - 16), b);
#else
    const __m128i a = _mm_loadu_si128(static_cast<const __m128i*>(static_cast<const void*>(p))); // NOLINT(bugprone-casting-through-void)
    const __m128i b = _mm_loadu_si128(static_cast<const __m128i*>(static_cast<const void*>(p + n - 16))); // NOLINT(bugprone-casting-through-void)
    // (int8_t)(c ^ 2) < 33: the quote, the control characters and the
    // non-ASCII bytes (see vector_plain_run())
    const __m128i backslash = _mm_set1_epi8('\\');
    const __m128i del = _mm_set1_epi8(0x7F);
    const __m128i flip = _mm_set1_epi8(2);
    const __m128i limit = _mm_set1_epi8(33);
    const __m128i special = _mm_or_si128(_mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(a, backslash), _mm_cmpeq_epi8(b, backslash)),
                                         _mm_or_si128(_mm_cmpeq_epi8(a, del), _mm_cmpeq_epi8(b, del))),
                                         _mm_or_si128(_mm_cmplt_epi8(_mm_xor_si128(a, flip), limit), _mm_cmplt_epi8(_mm_xor_si128(b, flip), limit)));
    if (_mm_movemask_epi8(special) != 0)
    {
        return false;
    }
    _mm_storeu_si128(static_cast<__m128i*>(static_cast<void*>(d)), a); // NOLINT(bugprone-casting-through-void)
    _mm_storeu_si128(static_cast<__m128i*>(static_cast<void*>(d + n - 16)), b); // NOLINT(bugprone-casting-through-void)
#endif
    return true;
}
#endif

/*!
@brief copy the @a n bytes at @a p to @a d if none of them needs escaping

A string of up to @ref plain_short_max printable ASCII characters (no quote,
backslash, or DEL) is read with two overlapping loads and written with two
overlapping stores, instead of scanning it and calling memcpy with a length
that is only known at run time. Writes exactly [@a d, @a d + @a n), and only
if it returns true.
*/
JSON_HEDLEY_ALWAYS_INLINE bool copy_plain_short(char* d, const char* p, const std::size_t n) noexcept
{
    if (n >= 8)
    {
#if JSON_SCAN_VECTOR
        if (!(n >= 16 ? copy_plain_vectors(d, p, n) : copy_plain_halves(d, p, n)))
        {
            return false;
        }
#else
        const auto a = load_word<std::uint64_t>(p);
        const auto b = load_word<std::uint64_t>(p + n - 8);
        if ((swar_not_plain(a) | swar_not_plain(b)) != 0)
        {
            return false;
        }
        store_word(d, a);
        store_word(d + n - 8, b);
#endif
    }
    else if (n >= 4)
    {
        const auto a = load_word<std::uint32_t>(p);
        const auto b = load_word<std::uint32_t>(p + n - 4);
        // the bytes above the string are filled with a plain character
        const std::uint64_t w = a | (static_cast<std::uint64_t>(b) << (8 * (n - 4)))
                                | (0x4141414141414141ull << (8 * n));
        if (swar_not_plain(w) != 0)
        {
            return false;
        }
        store_word(d, a);
        store_word(d + n - 4, b);
    }
    else if (n >= 2)
    {
        const auto a = load_word<std::uint16_t>(p);
        const auto b = load_word<std::uint16_t>(p + n - 2);
        const std::uint64_t w = a | (static_cast<std::uint64_t>(b) << (8 * (n - 2)))
                                | (0x4141414141414141ull << (8 * n));
        if (swar_not_plain(w) != 0)
        {
            return false;
        }
        store_word(d, a);
        store_word(d + n - 2, b);
    }
    else if (n == 1)
    {
        const std::uint64_t w = static_cast<std::uint64_t>(static_cast<unsigned char>(p[0])) | (0x4141414141414141ull << 8u);
        if (swar_not_plain(w) != 0)
        {
            return false;
        }
        *d = p[0];
    }
    return true;
}

#if JSON_SCAN_VECTOR
/*!
@brief copy the @a n bytes (16 or more) at @a p to @a d, 16 at a time, while
they need no escaping and no check

@return @a n if all bytes were plain (the last 16 bytes overlap the last
block), else the length of the plain blocks before the first one that is not;
the bytes of that block are stored as well (up to @a d + @a n)
*/
JSON_HEDLEY_ALWAYS_INLINE std::size_t copy_plain_prefix(char* d, const char* p, const std::size_t n) noexcept
{
    JSON_ASSERT(n >= 16);
    std::size_t k = 0;
    while (k + 16 <= n && copy_plain_block(d + k, p + k))
    {
        k += 16;
    }
    if (k + 16 > n && copy_plain_block(d + n - 16, p + n - 16))
    {
        return n;
    }
    return k;
}
#endif
#endif

/// write_escaped_at() for the strings that are not short and plain: @a w is
/// after the opening quote (out of line, so that its registers, stack frame
/// and vector constants cost nothing where a short plain string ends)
JSON_HEDLEY_NEVER_INLINE inline char* write_escaped_rest(char* w, const char* s, const std::size_t n) noexcept
{
    std::size_t i = 0;
#if JSON_LITTLE_ENDIAN_TARGET && JSON_SCAN_VECTOR
    if (n > plain_short_max)
    {
        i = copy_plain_prefix(w, s, n);
        if (i == n)
        {
            w[n] = '"';
            return w + n + 1;
        }
        w += i;
    }
#endif
    const auto* const u = reinterpret_cast<const unsigned char*>(s);
    while (i < n)
    {
        const std::size_t run = string_bulk_run(u + i, n - i);
        std::memcpy(w, s + i, run);
        w += run;
        i += run;
        if (i == n)
        {
            break;
        }
        // the scan stops at a quote, a backslash, a control character, or
        // the first byte of an ill-formed sequence (i < n, but the analyzer does
        // not know the length of a string literal key)
        if (JSON_HEDLEY_UNLIKELY(u[i] >= 0x80)) // NOLINT(clang-analyzer-security.ArrayBound)
        {
            return nullptr;
        }
        const auto& escape = ascii_escapes()[u[i]];
        std::memcpy(w, escape.data(), escape.size());
        w += static_cast<std::size_t>(escape[7]);
        ++i;
    }
    *w = '"';
    return w + 1;
}

/*!
@brief write @a s (@a n bytes) in quotes as dump() writes a string with its
defaults (ensure_ascii false, error_handler_t::strict), at @a w

Short plain strings (most keys and values) are copied here; the others go to
write_escaped_rest(): plain strings are copied in one pass
(copy_plain_prefix()), and from the first byte to escape or check on, runs
come from the one-pass scan string_bulk_run() of dump() and json_view, and
escapes from ascii_escapes(). Needs room for 6 * @a n + 8 bytes (escapes are
stored as whole table entries).

@return the end of the text, or nullptr if @a s is not valid UTF-8; the caller
then lets dump() throw, so that the exception and its message are the same
*/
JSON_HEDLEY_NEVER_INLINE inline char* write_escaped_at(char* w, const char* s, const std::size_t n) noexcept
{
    *w++ = '"';
#if JSON_LITTLE_ENDIAN_TARGET
    if (n <= plain_short_max && copy_plain_short(w, s, n))
    {
        w[n] = '"';
        return w + n + 1;
    }
#endif
    return write_escaped_rest(w, s, n);
}

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
