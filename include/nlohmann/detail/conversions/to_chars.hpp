//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2025 Victor Zverovich <https://github.com/vitaut/zmij>
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <array> // array
#include <cmath>   // signbit, isfinite
#include <cstddef> // size_t
#include <cstdint> // intN_t, uintN_t
#include <cstring> // memcpy, memmove
#include <limits> // numeric_limits
#include <type_traits> // integral_constant


// The shortest-digit conversion of doubles (see zmij.hpp) and the writing of
// its digits, including the conversion of the digits to text by Xiang JunBo
// and the SIMD instruction sequence by Dougall Johnson, are ported from Zmij
// by Victor Zverovich (https://github.com/vitaut/zmij, MIT license).
//
// SSE2 (every x86-64 CPU) and NEON (every 64-bit Arm CPU) convert the 16
// digits of a double at once (unless JSON_NO_SIMD selects the portable code)
#if !defined(JSON_NO_SIMD) && (defined(__x86_64__) || (defined(_M_X64) && !defined(_M_ARM64EC)))
    #include <emmintrin.h>
    #define JSON_DTOA_SSE2 1
    #define JSON_DTOA_NEON 0
#elif !defined(JSON_NO_SIMD) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(_M_ARM64EC) && !defined(__ARM_BIG_ENDIAN)
    #include <arm_neon.h>
    #define JSON_DTOA_SSE2 0
    #define JSON_DTOA_NEON 1
#else
    #define JSON_DTOA_SSE2 0
    #define JSON_DTOA_NEON 0
#endif

#include <nlohmann/detail/bit_ops.hpp>
#include <nlohmann/detail/conversions/zmij.hpp>
#include <nlohmann/detail/macro_scope.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

/// the two digits of the numbers up to 99
inline const std::array<std::array<char, 2>, 100>& digits_to_99() noexcept
{
    static constexpr std::array<std::array<char, 2>, 100> digits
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
    return digits;
}

/*!
@brief implements binary to decimal floating-point conversion for IEEE 754
binary64 and binary32 numbers: the shortest digits of Zmij (see zmij.hpp) and
their layout.
*/
namespace dtoa_impl
{

/*!
@brief appends a decimal representation of e to buf
@return a pointer to the element following the exponent.
@pre -1000 < e < 1000
@note always inlined: Clang otherwise calls it from write_decimal() and
      write_shortest()
*/
JSON_HEDLEY_NON_NULL(1)
JSON_HEDLEY_RETURNS_NON_NULL
JSON_HEDLEY_ALWAYS_INLINE char* append_exponent(char* buf, int e) noexcept
{
    JSON_ASSERT(e > -1000 && e < 1000);

    const int negative = static_cast<int>(e < 0);
    const auto k = static_cast<std::uint32_t>(e < 0 ? -e : e);
    const std::uint32_t hundreds = (k * 41u) >> 12u; // k / 100 (k is below 1000)
    buf[0] = static_cast<char>('+' + (negative * ('-' - '+')));
    // Always print at least two digits in the exponent.
    // This is for compatibility with printf("%g").
    // The hundreds come first, and the other two digits after them: over
    // them if there are none.
    buf[1] = static_cast<char>('0' + hundreds);
    char* const last_two = buf + 1 + static_cast<int>(hundreds != 0);
    const auto& pair = digits_to_99()[k - (hundreds * 100u)];
    last_two[0] = pair[0];
    last_two[1] = pair[1];
    return last_two + 2;
}

/*!
@brief prettify v = buf * 10^decimal_exponent

If v is in the range [10^min_exp, 10^max_exp) it will be printed in fixed-point
notation. Otherwise it will be printed in exponential notation.

@pre min_exp < 0
@pre max_exp > 0
*/
JSON_HEDLEY_NON_NULL(1)
JSON_HEDLEY_RETURNS_NON_NULL
inline char* format_buffer(char* buf, int len, int decimal_exponent,
                           int min_exp, int max_exp)
{
    JSON_ASSERT(min_exp < 0);
    JSON_ASSERT(max_exp > 0);

    const int k = len;
    const int n = len + decimal_exponent;

    // v = buf * 10^(n-k)
    // k is the length of the buffer (number of decimal digits)
    // n is the position of the decimal point relative to the start of the buffer.

    if (k <= n && n <= max_exp)
    {
        // digits[000]
        // len <= max_exp + 2

        std::memset(buf + k, '0', static_cast<size_t>(n) - static_cast<size_t>(k));
        // Make it look like a floating-point number (#362, #378)
        buf[n + 0] = '.';
        buf[n + 1] = '0';
        return buf + (static_cast<size_t>(n) + 2);
    }

    if (0 < n && n <= max_exp)
    {
        // dig.its
        // len <= max_digits10 + 1

        JSON_ASSERT(k > n);

        std::memmove(buf + (static_cast<size_t>(n) + 1), buf + n, static_cast<size_t>(k) - static_cast<size_t>(n));
        buf[n] = '.';
        return buf + (static_cast<size_t>(k) + 1U);
    }

    if (min_exp < n && n <= 0)
    {
        // 0.[000]digits
        // len <= 2 + (-min_exp - 1) + max_digits10

        std::memmove(buf + (2 + static_cast<size_t>(-n)), buf, static_cast<size_t>(k));
        buf[0] = '0';
        buf[1] = '.';
        std::memset(buf + 2, '0', static_cast<size_t>(-n));
        return buf + (2U + static_cast<size_t>(-n) + static_cast<size_t>(k));
    }

    if (k == 1)
    {
        // dE+123
        // len <= 1 + 5

        buf += 1;
    }
    else
    {
        // d.igitsE+123
        // len <= max_digits10 + 1 + 5

        std::memmove(buf + 2, buf + 1, static_cast<size_t>(k) - 1);
        buf[1] = '.';
        buf += 1 + static_cast<size_t>(k);
    }

    *buf++ = 'e';
    return append_exponent(buf, n - 1);
}

/// eight decimal digits (a value below 10^8) as bytes 0..9, the first digit
/// in the most significant byte: three steps that divide all lanes at once
/// by a multiplication (the conversion of Xiang JunBo, as in Zmij)
inline std::uint64_t eight_digit_bytes(std::uint64_t abcdefgh) noexcept
{
    const std::uint64_t abcd_efgh = abcdefgh + (((std::uint64_t{1} << 32u) - 10000u) * ((abcdefgh * (((std::uint64_t{1} << 40u) / 10000u) + 1u)) >> 40u));
    const std::uint64_t ab_cd_ef_gh = abcd_efgh + (((std::uint64_t{1} << 16u) - 100u) * (((abcd_efgh * (((std::uint64_t{1} << 19u) / 100u) + 1u)) >> 19u) & 0x7F0000007Fu));
    return ab_cd_ef_gh + (((std::uint64_t{1} << 8u) - 10u) * (((ab_cd_ef_gh * (((std::uint64_t{1} << 10u) / 10u) + 1u)) >> 10u) & 0x000F000F000F000Fu));
}

/// store the bytes of v, the most significant one first (one byte swap and
/// one store where the byte order is known: compilers do not reliably merge
/// the byte stores once this is inlined)
inline void store_msb_first(char* p, std::uint64_t v) noexcept
{
#if JSON_LITTLE_ENDIAN_TARGET
    v = byteswap(v);
    std::memcpy(p, &v, sizeof(v));
#elif JSON_BIG_ENDIAN_TARGET
    std::memcpy(p, &v, sizeof(v));
#else
    for (unsigned i = 0; i < 8; ++i)
    {
        p[i] = static_cast<char>(v >> (56u - (8u * i)));
    }
#endif
}

/*!
@brief digits * 10^exp for a double, in the layout of format_buffer()

The layout is that of format_buffer() with min_exp -4 and max_exp 15 (the
digits10 of double). The digits are converted eight at a time and placed
with fixed-size moves instead of per-digit loops and moves of the buffer.

@param[in] digits  the digits (not 0, at most 17 digits; trailing zeros allowed)
@param[in] exp     the decimal exponent of the last digit
@return a pointer past the text; up to 41 bytes at @a first are written
        (some beyond the returned end)
*/
JSON_HEDLEY_NON_NULL(1)
JSON_HEDLEY_RETURNS_NON_NULL
inline char* write_decimal(char* first, std::uint64_t digits, int exp) noexcept
{
    JSON_ASSERT(digits != 0 && digits < 100000000000000000u);
    const std::uint64_t upper = digits / 100000000u;
    const std::uint64_t b0 = upper / 100000000u; // (one digit: it is its own byte)
    const std::uint64_t b1 = eight_digit_bytes(upper % 100000000u);
    const std::uint64_t b2 = eight_digit_bytes(digits % 100000000u);
    // leading and trailing zero digits: zero bytes, counted without division
    int leading = 16;
    int zeros = 16;
    if (b0 != 0)
    {
        leading = count_leading_zeros(b0) / 8;
    }
    else if (b1 != 0)
    {
        leading = 8 + (count_leading_zeros(b1) / 8);
    }
    else
    {
        leading += count_leading_zeros(b2) / 8;
    }
    if (b2 != 0)
    {
        zeros = count_trailing_zeros(b2) / 8;
    }
    else if (b1 != 0)
    {
        zeros = 8 + (count_trailing_zeros(b1) / 8);
    }
    // (else: 16, b0 is the one digit that is not 0)
    // the digits as text at text + leading, then '0's, so that fixed-size
    // moves need not check how many digits there are
    // (not initialized: MSVC would write the zeros, too)
    std::array<char, 64> text; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read; LCOV_EXCL_LINE (GCC counts no execution without an initializer)
    store_msb_first(text.data(), b0 + 0x3030303030303030u);
    store_msb_first(text.data() + 8, b1 + 0x3030303030303030u);
    store_msb_first(text.data() + 16, b2 + 0x3030303030303030u);
    std::memset(text.data() + 24, '0', 40);
    const int k = 24 - leading - zeros; // significant digits
    const int n = k + exp + zeros;      // position of the decimal point after the first digit
    const char* const s0 = text.data() + leading;

    if (-4 < n && n <= 15)
    {
        // "0.[000]digits" (n <= 0) is the digits after 1 - n leading '0's
        // with the point after the first; "digits[000].0" (n >= k) and
        // "dig.its" put the point after n characters
        const int pad = n <= 0 ? 1 - n : 0;
        const char* const s = s0 - pad;
        const int len = k + pad;
        const int point = n + pad;
        std::memcpy(first, s, 16);
        std::memcpy(first + point + 1, s + point, 24);
        first[point] = '.';
        return first + (point >= len ? point + 2 : len + 1);
    }

    // d.igitse+XX
    std::memcpy(first, s0, 16);
    std::memcpy(first + 2, s0 + 1, 16);
    first[1] = '.';
    char* const end = first + (k == 1 ? 1 : k + 1);
    *end = 'e';
    return append_exponent(end + 1, n - 1);
}

/*!
@brief the shortest decimal of a positive double (Zmij), as write_decimal()
writes it

For a normal double, the shorter candidate has 15 or 16 digits: they are
converted at once (two halves of eight digits) and followed by the digit
after them, if there is one, without the multiplication and division by 10
that counting the digits of one number would take. The fixed layouts move
the digits after the point by one byte.

@return a pointer past the text; up to 41 bytes at @a first are written
        (some beyond the returned end)
*/
JSON_HEDLEY_NON_NULL(1)
JSON_HEDLEY_RETURNS_NON_NULL
inline char* write_shortest(char* first, const zmij::shortest_decimal d) noexcept
{
    const std::uint64_t sig = d.integral;
    if (JSON_HEDLEY_UNLIKELY(sig < 100000000000000u))
    {
        // (subnormals)
        return d.has_digit ? write_decimal(first, (sig * 10) + d.digit, d.exponent) : write_decimal(first, sig, d.exponent + 1);
    }
    const bool sixteen = sig >= 1000000000000000u; // (else 15 digits)
    const int last = d.has_digit ? d.digit : 0;
    const std::uint64_t upper = sig / 100000000u;
#if JSON_DTOA_SSE2
    // NOLINTBEGIN(portability-simd-intrinsics)
    // the two halves in the 64-bit lanes, each as abcd * 2^32 + efgh, then as
    // bytes (as eight_digit_bytes(), one lane each)
    const __m128i x = _mm_set_epi64x(static_cast<long long>(sig - (upper * 100000000u)), static_cast<long long>(upper)); // NOLINT(runtime/int)
    const __m128i abcd = _mm_srli_epi64(_mm_mul_epu32(x, _mm_set1_epi64x(109951163)), 40); // 2^40 / 10000 + 1
    const __m128i abcd_efgh = _mm_add_epi64(x, _mm_mul_epu32(abcd, _mm_set1_epi64x(4294957296))); // 2^32 - 10000
    // 32-bit lanes in the order of the text: abcd, efgh of both halves
    const __m128i fours = _mm_shuffle_epi32(abcd_efgh, _MM_SHUFFLE(2, 3, 0, 1));
    const __m128i ab = _mm_srli_epi16(_mm_mulhi_epu16(fours, _mm_set1_epi32(5243)), 3);
    const __m128i ab_cd = _mm_or_si128(_mm_slli_epi32(_mm_sub_epi16(fours, _mm_mullo_epi16(ab, _mm_set1_epi32(100))), 16), ab);
    // 16-bit lanes ab (< 100) -> bytes a, b: 256 * ab - 2559 * (ab / 10)
    const __m128i bytes = _mm_sub_epi16(_mm_slli_epi16(ab_cd, 8), _mm_mullo_epi16(_mm_set1_epi16(2559), _mm_mulhi_epu16(ab_cd, _mm_set1_epi16(6554))));
    // the last digit that is not 0 (sig is not 0)
    const auto nonzero = static_cast<std::uint64_t>(_mm_movemask_epi8(_mm_cmpgt_epi8(bytes, _mm_setzero_si128())));
    const int digits = 63 - count_leading_zeros(nonzero) + (sixteen ? 1 : 0); // without trailing zeros
    const __m128i chars = _mm_add_epi8(bytes, _mm_set1_epi8('0'));
    // the 16 characters from the first digit
    const __m128i s = sixteen ? chars : _mm_or_si128(_mm_srli_si128(chars, 1), _mm_slli_si128(_mm_cvtsi32_si128('0' + last), 15));
    const char s16 = static_cast<char>(sixteen ? '0' + last : '0'); // the 17th
    const auto store_16 = [&s](char* p) noexcept
    {
        std::memcpy(p, &s, 16);
    };
    const char first_digit = static_cast<char>(_mm_cvtsi128_si32(s));
    // NOLINTEND(portability-simd-intrinsics)
#elif JSON_DTOA_NEON
    // as with SSE2: the halves in 32-bit lanes, then abcd, efgh of both
    const uint32x2_t halves = vcreate_u32(upper | ((sig - (upper * 100000000u)) << 32u));
    const uint32x2_t abcd = vmovn_u64(vshrq_n_u64(vmull_n_u32(halves, static_cast<std::uint32_t>(((std::uint64_t{1} << 40u) / 10000u) + 1u)), 40));
    const uint32x2_t efgh = vmls_n_u32(halves, abcd, 10000u);
    const uint32x4_t fours = vcombine_u32(vzip1_u32(abcd, efgh), vzip2_u32(abcd, efgh));
    const uint32x4_t ab = vshrq_n_u32(vmulq_n_u32(fours, 5243u), 19);
    const uint16x8_t ab_cd = vreinterpretq_u16_u32(vorrq_u32(ab, vshlq_n_u32(vmlsq_n_u32(fours, ab, 100u), 16)));
    const uint16x8_t tens = vshrq_n_u16(vmulq_n_u16(ab_cd, 103u), 10);
    const uint8x16_t bytes = vreinterpretq_u8_u16(vorrq_u16(tens, vshlq_n_u16(vmlsq_n_u16(ab_cd, tens, 10u), 8)));
    // the last digit that is not 0 (sig is not 0): a nibble per byte
    const std::uint64_t nonzero = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(vtstq_u8(bytes, bytes)), 4)), 0);
    const int digits = ((63 - count_leading_zeros(nonzero)) / 4) + (sixteen ? 1 : 0); // without trailing zeros
    const uint8x16_t chars = vaddq_u8(bytes, vdupq_n_u8('0'));
    // the 16 characters from the first digit
    const uint8x16_t s = sixteen ? chars : vextq_u8(chars, vdupq_n_u8(static_cast<std::uint8_t>('0' + last)), 1);
    const char s16 = static_cast<char>(sixteen ? '0' + last : '0'); // the 17th
    const auto store_16 = [&s](char* p) noexcept
    {
        vst1q_u8(reinterpret_cast<std::uint8_t*>(p), s); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
    };
    const auto first_digit = static_cast<char>(vgetq_lane_u8(s, 0));
#else
    const std::uint64_t hi = eight_digit_bytes(upper);
    const std::uint64_t lo = eight_digit_bytes(sig - (upper * 100000000u));
    // trailing zero digits: zero bytes (sig is not 0)
    const int zeros = lo != 0 ? count_trailing_zeros(lo) / 8 : 8 + (count_trailing_zeros(hi) / 8);
    const int digits = 15 - zeros + (sixteen ? 1 : 0); // without trailing zeros
    // the 16 characters from the first digit
    const std::uint64_t s_hi = (sixteen ? hi : (hi << 8u) | (lo >> 56u)) + 0x3030303030303030u;
    const std::uint64_t s_lo = (sixteen ? lo : (lo << 8u) | static_cast<std::uint64_t>(last)) + 0x3030303030303030u;
    const char s16 = static_cast<char>(sixteen ? '0' + last : '0'); // the 17th
    const auto store_16 = [s_hi, s_lo](char* p) noexcept
    {
        store_msb_first(p, s_hi);
        store_msb_first(p + 8, s_lo);
    };
    const auto first_digit = static_cast<char>(s_hi >> 56u);
#endif
    const int len = d.has_digit ? 16 + (sixteen ? 1 : 0) : digits; // significant digits
    const int n = 16 + (sixteen ? 1 : 0) + d.exponent;           // digits before the point

    if (JSON_HEDLEY_LIKELY(n >= 1 && n <= 15))
    {
        // "dig.its" and "digits[000].0": the digits after the point move by
        // one byte ('0's follow the digits)
#if JSON_DTOA_SSE2
        // NOLINTBEGIN(portability-simd-intrinsics)
        // (in the register: reading the digits back from memory right after
        // storing them waits until the stores are done)
        const __m128i at = _mm_set1_epi8(static_cast<char>(n));
        const __m128i index = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        const __m128i before = _mm_cmpgt_epi8(at, index);
        const __m128i after = _mm_cmpgt_epi8(index, at);
        const __m128i text = _mm_or_si128(_mm_or_si128(_mm_and_si128(s, before), _mm_and_si128(_mm_slli_si128(s, 1), after)),
                                          _mm_andnot_si128(_mm_or_si128(before, after), _mm_set1_epi8('.')));
        // all 16 digits one byte further on puts the 16th in place; the text
        // then overwrites the 15 before it
        store_16(first + 1);
        std::memcpy(first, &text, 16);
        first[17] = s16;
        // NOLINTEND(portability-simd-intrinsics)
#elif JSON_DTOA_NEON
        const uint8x16_t index = vcombine_u8(vcreate_u8(0x0706050403020100u), vcreate_u8(0x0F0E0D0C0B0A0908u));
        const uint8x16_t at = vdupq_n_u8(static_cast<std::uint8_t>(n));
        const uint8x16_t after_point = vbslq_u8(vcgtq_u8(index, at), vextq_u8(vdupq_n_u8(0), s, 15), vdupq_n_u8('.'));
        vst1q_u8(reinterpret_cast<std::uint8_t*>(first), vbslq_u8(vcltq_u8(index, at), s, after_point)); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        first[16] = static_cast<char>(vgetq_lane_u8(s, 15));
        first[17] = s16;
#else
        store_16(first);
        first[16] = s16;
        std::uint64_t after_point[2]; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays,cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read
        std::memcpy(after_point, first + n, 16);
        std::memcpy(first + n + 1, after_point, 16);
        first[n] = '.';
#endif
        return first + (n >= len ? n + 2 : len + 1);
    }
    if (n <= 0 && n > -4)
    {
        // "0.[000]digits"
        std::memset(first, '0', 8);
        first[1] = '.';
        store_16(first + 2 - n);
        first[18 - n] = s16;
        return first + 2 - n + len;
    }
    // d.igitse+XX
    store_16(first + 1);
    first[17] = s16;
    first[0] = first_digit;
    first[1] = '.';
    char* const end = first + (len == 1 ? 1 : len + 1);
    *end = 'e';
    return append_exponent(end + 1, n - 1);
}

/// the powers of ten up to 10^19 (all that fit in std::uint64_t)
inline const std::array<std::uint64_t, 20>& powers_of_ten() noexcept
{
    static const std::array<std::uint64_t, 20> powers =
    {
        {
            1u,
            10u,
            100u,
            1000u,
            10000u,
            100000u,
            1000000u,
            10000000u,
            100000000u,
            1000000000u,
            10000000000u,
            100000000000u,
            1000000000000u,
            10000000000000u,
            100000000000000u,
            1000000000000000u,
            10000000000000000u,
            100000000000000000u,
            1000000000000000000u,
            10000000000000000000u
        }
    };
    return powers;
}

/*!
@brief digits * 10^exp, as write_decimal() writes it, for the digits of a
double that need no conversion (count digits, at most 15, the first not 0;
trailing zeros allowed): extended to 16 digits and written by write_shortest()

@return a pointer past the text; up to 41 bytes at @a first are written
        (some beyond the returned end)
*/
JSON_HEDLEY_NON_NULL(1)
JSON_HEDLEY_RETURNS_NON_NULL
inline char* write_short_decimal(char* first, std::uint64_t digits, int count, int exp) noexcept
{
    JSON_ASSERT(digits >= powers_of_ten()[static_cast<std::size_t>(count - 1)] && count <= 15);
    const int scale = 16 - count;
    return write_shortest(first, zmij::shortest_decimal{digits * powers_of_ten()[static_cast<std::size_t>(scale)], exp - scale - 1, 0, false});
}

/// as write_short_decimal(), counting the digits (not 0, less than 10^15)
JSON_HEDLEY_NON_NULL(1)
JSON_HEDLEY_RETURNS_NON_NULL
inline char* write_short_decimal(char* first, std::uint64_t digits, int exp) noexcept
{
    JSON_ASSERT(digits != 0 && digits < 1000000000000000u);
    // floor(log10(2^bits)) + 1 digits, or one less
    const int log2_bound = ((64 - count_leading_zeros(digits)) * 1233) >> 12;
    const int count = log2_bound + (digits >= powers_of_ten()[static_cast<std::size_t>(log2_bound)] ? 1 : 0);
    return write_short_decimal(first, digits, count, exp);
}

/*!
@brief whether FloatType is an IEEE 754 binary64 type (a double, or a long double
that has the same format, as with MSVC and on Apple's Arm CPUs)

These are the types the conversion of Zmij (see zmij.hpp) is used for with
write_shortest(); binary32 numbers use it with format_buffer(). Other formats
(e.g. the 80-bit long double of x87) are not supported: the serializer writes
them with snprintf.
*/
template<typename FloatType>
constexpr bool has_binary64_format() noexcept
{
    return std::numeric_limits<FloatType>::is_iec559
           && std::numeric_limits<FloatType>::digits == 53
           && std::numeric_limits<FloatType>::max_exponent == 1024
           && sizeof(FloatType) == sizeof(std::uint64_t);
}

template<typename FloatType>
struct is_binary64 : std::integral_constant<bool, has_binary64_format<FloatType>()> {};

/// whether FloatType is an IEEE 754 binary32 type (a float); these use the
/// conversion of Zmij as well
template<typename FloatType>
constexpr bool has_binary32_format() noexcept
{
    return std::numeric_limits<FloatType>::is_iec559
           && std::numeric_limits<FloatType>::digits == 24
           && std::numeric_limits<FloatType>::max_exponent == 128
           && sizeof(FloatType) == sizeof(std::uint32_t);
}

/// the conversion for a floating-point type: 1 for Zmij on binary64, 2 for
/// Zmij on binary32, 0 for an unsupported type
template<typename FloatType>
struct float_conversion : std::integral_constant < int, (has_binary64_format<FloatType>() ? 1 : 0) + (has_binary32_format<FloatType>() ? 2 : 0) > {};

/// the magnitude of a finite binary64 number: the shortest digits (Zmij), laid out by
/// write_shortest() (through a local buffer if [first, last) is shorter than
/// the 41 bytes it may write). Zmij takes the exponent and the significand
/// from the bits of the value and does not look at the sign bit.
template<typename FloatType>
JSON_HEDLEY_NON_NULL(1, 2)
JSON_HEDLEY_RETURNS_NON_NULL
char* write_magnitude_zmij(char* first, const char* last, FloatType value)
{
    static_assert(is_binary64<FloatType>::value,
                  "internal error: the conversion of Zmij needs IEEE 754 binary64 numbers");
    const auto bits = bit_cast<std::uint64_t>(value);
    const zmij::shortest_decimal d = zmij::to_shortest(bits);
    if (JSON_HEDLEY_LIKELY(last - first >= 41))
    {
        return write_shortest(first, d);
    }
    std::array<char, 64> buf; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read
    const auto len = static_cast<std::size_t>(write_shortest(buf.data(), d) - buf.data());
    JSON_ASSERT(last - first >= static_cast<std::ptrdiff_t>(len));
    std::memcpy(first, buf.data(), len);
    return first + len;
}

/// the magnitude of a finite binary32 number: the shortest digits (Zmij), laid out by
/// format_buffer()
template<typename FloatType>
JSON_HEDLEY_NON_NULL(1, 2)
JSON_HEDLEY_RETURNS_NON_NULL
char* write_magnitude_zmij_binary32(char* first, const char* last, FloatType value)
{
    static_assert(has_binary32_format<FloatType>(),
                  "internal error: this conversion of Zmij needs IEEE 754 binary32 numbers");
    const zmij::shortest_decimal d = zmij::to_shortest_of<zmij::binary32_format>(bit_cast<std::uint32_t>(value));
    std::uint64_t digits = d.has_digit ? (d.integral * 10) + d.digit : d.integral;
    int decimal_exponent = d.has_digit ? d.exponent : d.exponent + 1;
    while (digits % 10 == 0)
    {
        digits /= 10;
        ++decimal_exponent;
    }
    // at most 9 digits (max_digits10), written from the end
    std::array<char, 9> buf; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read
    std::size_t start = buf.size();
    do
    {
        buf[--start] = static_cast<char>('0' + (digits % 10));
        digits /= 10;
    }
    while (digits != 0);
    const auto len = static_cast<int>(buf.size() - start);

    JSON_ASSERT(last - first >= std::numeric_limits<FloatType>::max_digits10 + 6);
    JSON_ASSERT(last - first >= 2 + 3 + std::numeric_limits<FloatType>::max_digits10);
    static_cast<void>(last); // (only used in the assertions)
    std::memcpy(first, buf.data() + start, static_cast<std::size_t>(len));
    // format the buffer like printf("%.*g", prec, value), but use digits10 to
    // increase compatibility with version 2
    return format_buffer(first, len, decimal_exponent, -4, std::numeric_limits<FloatType>::digits10);
}

/// the magnitude of a finite binary64 number: Zmij (as a long double has the format of
/// a double here, its bits are those of the double of the same value)
template<typename FloatType>
JSON_HEDLEY_NON_NULL(1, 2)
JSON_HEDLEY_RETURNS_NON_NULL
char* write_magnitude(char* first, const char* last, FloatType value, std::integral_constant<int, 1> /*binary64*/)
{
    return write_magnitude_zmij(first, last, value);
}

/// the magnitude of a finite binary32 number: Zmij
template<typename FloatType>
JSON_HEDLEY_NON_NULL(1, 2)
JSON_HEDLEY_RETURNS_NON_NULL
char* write_magnitude(char* first, const char* last, FloatType value, std::integral_constant<int, 2> /*binary32*/)
{
    return write_magnitude_zmij_binary32(first, last, value);
}

/// the magnitude of a finite binary64 or binary32 number: Zmij
template<typename FloatType>
JSON_HEDLEY_NON_NULL(1, 2)
JSON_HEDLEY_RETURNS_NON_NULL
char* write_magnitude(char* first, const char* last, FloatType value)
{
    static_assert(float_conversion<FloatType>::value != 0,
                  "internal error: to_chars() needs IEEE 754 binary64 or binary32 numbers");
    return write_magnitude(first, last, value, float_conversion<FloatType> {});
}

}  // namespace dtoa_impl

/*!
@brief generates a decimal representation of the floating-point number value in [first, last).

The format of the resulting decimal representation is similar to printf's %g
format. Returns an iterator pointing past-the-end of the decimal representation.

@note The input number must be finite, i.e. NaN's and Inf's are not supported.
@note The buffer must be large enough.
@note The result is NOT null-terminated.
*/
template<typename FloatType>
JSON_HEDLEY_NON_NULL(1, 2)
JSON_HEDLEY_RETURNS_NON_NULL
char* to_chars(char* first, const char* last, FloatType value)
{
    JSON_ASSERT(std::isfinite(value));

    // Use signbit(value) instead of (value < 0) since signbit works for -0.
    // The '-' is written in any case and kept only for a negative value (what
    // follows overwrites it otherwise), so there is no branch on the sign.
    // The value keeps its sign: write_magnitude() ignores it.
    *first = '-';
    first += static_cast<int>(std::signbit(value));

#ifdef __GNUC__
    JSON_HEDLEY_DIAGNOSTIC_PUSH
    JSON_HEDLEY_PRAGMA(GCC diagnostic ignored "-Wfloat-equal")
#endif
    if (value == 0) // +-0
    {
        *first++ = '0';
        // Make it look like a floating-point number (#362, #378)
        *first++ = '.';
        *first++ = '0';
        return first;
    }
#ifdef __GNUC__
    JSON_HEDLEY_DIAGNOSTIC_POP
#endif

    return dtoa_impl::write_magnitude(first, last, value);
}

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
