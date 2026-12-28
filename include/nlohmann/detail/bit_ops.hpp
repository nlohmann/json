//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef> // size_t
#include <cstdint> // uint32_t, uint64_t
#include <cstring> // memcmp, memcpy, strlen
#include <string> // string
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64)) && (!defined(__SIZEOF_INT128__) || (!defined(__GNUC__) && !defined(__clang__)))
    #include <intrin0.h> // __umulh, _umul128, _BitScanForward64, _BitScanReverse64
#endif

#ifdef _MSC_VER
    #include <cstdlib> // _byteswap_ushort, _byteswap_ulong, _byteswap_uint64
#endif
#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_IX86) || defined(_M_ARM))
    #include <intrin.h> // _BitScanForward, _BitScanReverse
#endif

#include <nlohmann/detail/macro_scope.hpp> // JSON_HEDLEY_ALWAYS_INLINE, NLOHMANN_JSON_NAMESPACE_BEGIN

#if defined(__cpp_lib_bit_cast) || defined(__cpp_lib_bitops) || defined(__cpp_lib_byteswap)
    #include <bit> // bit_cast, byteswap, countl_zero, countr_zero
#endif

// Portable bit-level helpers for the number and string scanners. They use
// compiler builtins or platform-specific intrinsics where available, the
// C++20 <bit> functions next, and plain C++ otherwise, so they work regardless
// of byte order. (The builtins and intrinsics come first: MSVC's
// std::countl_zero checks for LZCNT at run time unless AVX2 is enabled.)

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

/// number of leading zero bits of x (x != 0)
inline int count_leading_zeros(std::uint64_t x) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_clzll(x);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long index = 0; // NOLINT(runtime/int): the type _BitScan*64 takes
    _BitScanReverse64(&index, x);
    return 63 - static_cast<int>(index);
#elif defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_ARM))
    unsigned long index = 0; // NOLINT(runtime/int): the type _BitScan* takes
    if (_BitScanReverse(&index, static_cast<unsigned long>(x >> 32u))) // NOLINT(runtime/int)
    {
        return 31 - static_cast<int>(index);
    }
    _BitScanReverse(&index, static_cast<unsigned long>(x)); // NOLINT(runtime/int)
    return 63 - static_cast<int>(index);
#elif defined(__cpp_lib_bitops)
    return std::countl_zero(x);
#else
    int n = 0;
    for (int shift = 32; shift != 0; shift >>= 1)
    {
        if ((x >> (64 - shift)) == 0)
        {
            n += shift;
            x <<= shift;
        }
    }
    return n;
#endif
}

/// number of trailing zero bits of x (x != 0)
inline int count_trailing_zeros(std::uint64_t x) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_ctzll(x);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long index = 0; // NOLINT(runtime/int): the type _BitScan*64 takes
    _BitScanForward64(&index, x);
    return static_cast<int>(index);
#elif defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_ARM))
    unsigned long index = 0; // NOLINT(runtime/int): the type _BitScan* takes
    if (_BitScanForward(&index, static_cast<unsigned long>(x))) // NOLINT(runtime/int)
    {
        return static_cast<int>(index);
    }
    _BitScanForward(&index, static_cast<unsigned long>(x >> 32u)); // NOLINT(runtime/int)
    return 32 + static_cast<int>(index);
#elif defined(__cpp_lib_bitops)
    return std::countr_zero(x);
#else
    int n = 0;
    for (int shift = 32; shift != 0; shift >>= 1)
    {
        if ((x << (64 - shift)) == 0)
        {
            n += shift;
            x >>= shift;
        }
    }
    return n;
#endif
}

/// the object representation of @a from as a @a To (std::bit_cast in C++20)
template<typename To, typename From>
JSON_HEDLEY_ALWAYS_INLINE To bit_cast(const From& from) noexcept
{
    static_assert(sizeof(To) == sizeof(From), "bit_cast needs types of the same size");
#if defined(__cpp_lib_bit_cast)
    return std::bit_cast<To>(from);
#else
    To to {};
    std::memcpy(&to, &from, sizeof(To));
    return to;
#endif
}

/// x with its bytes in reverse order (std::byteswap in C++23); compilers lower
/// it to a single bswap/rev/movbe
inline std::uint16_t byteswap(std::uint16_t x) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap16(x);
#elif defined(_MSC_VER)
    return _byteswap_ushort(x);
#elif defined(__cpp_lib_byteswap)
    return std::byteswap(x);
#else
    return static_cast<std::uint16_t>((x >> 8u) | (x << 8u));
#endif
}

/// x with its bytes in reverse order (std::byteswap in C++23)
inline std::uint32_t byteswap(std::uint32_t x) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap32(x);
#elif defined(_MSC_VER)
    return _byteswap_ulong(x);
#elif defined(__cpp_lib_byteswap)
    return std::byteswap(x);
#else
    return ((x & 0x000000FFu) << 24u) | ((x & 0x0000FF00u) << 8u)
           | ((x & 0x00FF0000u) >> 8u) | ((x & 0xFF000000u) >> 24u);
#endif
}

/// x with its bytes in reverse order (std::byteswap in C++23)
inline std::uint64_t byteswap(std::uint64_t x) noexcept
{
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap64(x);
#elif defined(_MSC_VER)
    return _byteswap_uint64(x);
#elif defined(__cpp_lib_byteswap)
    return std::byteswap(x);
#else
    x = ((x & 0x00000000FFFFFFFFull) << 32u) | ((x & 0xFFFFFFFF00000000ull) >> 32u);
    x = ((x & 0x0000FFFF0000FFFFull) << 16u) | ((x & 0xFFFF0000FFFF0000ull) >> 16u);
    x = ((x & 0x00FF00FF00FF00FFull) << 8u) | ((x & 0xFF00FF00FF00FF00ull) >> 8u);
    return x;
#endif
}

/// the 128-bit product of two 64-bit numbers
struct uint128_parts
{
    std::uint64_t low;
    std::uint64_t high;
};

inline uint128_parts full_multiplication(std::uint64_t a, std::uint64_t b) noexcept
{
#if defined(__SIZEOF_INT128__)
    __extension__ using uint128 = unsigned __int128;
    const uint128 r = static_cast<uint128>(a) * b;
    return {static_cast<std::uint64_t>(r), static_cast<std::uint64_t>(r >> 64u)};
#elif defined(_MSC_VER) && defined(_M_X64)
    std::uint64_t high = 0;
    const std::uint64_t low = _umul128(a, b, &high);
    return {low, high};
#elif defined(_MSC_VER) && defined(_M_ARM64)
    return {a * b, __umulh(a, b)};
#else
    const std::uint64_t a_lo = a & 0xFFFFFFFFu;
    const std::uint64_t a_hi = a >> 32u;
    const std::uint64_t b_lo = b & 0xFFFFFFFFu;
    const std::uint64_t b_hi = b >> 32u;
    const std::uint64_t lo_lo = a_lo * b_lo;
    const std::uint64_t hi_lo = a_hi * b_lo;
    const std::uint64_t lo_hi = a_lo * b_hi;
    const std::uint64_t hi_hi = a_hi * b_hi;
    const std::uint64_t cross = (lo_lo >> 32u) + (hi_lo & 0xFFFFFFFFu) + lo_hi;
    return {(cross << 32u) | (lo_lo & 0xFFFFFFFFu), (hi_lo >> 32u) + (cross >> 32u) + hi_hi};
#endif
}

/// eight bytes as a little-endian word (a single load on little-endian
/// targets; always inlined, as GCC otherwise calls it in the number loops)
JSON_HEDLEY_ALWAYS_INLINE std::uint64_t read_eight_bytes(const unsigned char* b) noexcept
{
#if JSON_LITTLE_ENDIAN_TARGET
    // the byte order already matches
    std::uint64_t result = 0;
    std::memcpy(&result, b, sizeof(result));
    return result;
#else
    return static_cast<std::uint64_t>(b[0]) | (static_cast<std::uint64_t>(b[1]) << 8u)
           | (static_cast<std::uint64_t>(b[2]) << 16u) | (static_cast<std::uint64_t>(b[3]) << 24u)
           | (static_cast<std::uint64_t>(b[4]) << 32u) | (static_cast<std::uint64_t>(b[5]) << 40u)
           | (static_cast<std::uint64_t>(b[6]) << 48u) | (static_cast<std::uint64_t>(b[7]) << 56u);
#endif
}

/// eight bytes as a little-endian word
JSON_HEDLEY_ALWAYS_INLINE std::uint64_t read_eight_bytes(const char* p) noexcept
{
    return read_eight_bytes(reinterpret_cast<const unsigned char*>(p)); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
}

/// whether the @a n bytes at @a x and @a y are equal; the short texts of JSON
/// (keys, numbers, most strings) are compared by overlapping 8-byte or 4-byte
/// loads instead of a library call
JSON_HEDLEY_ALWAYS_INLINE bool bytes_equal(const char* x, const char* y, std::size_t n) noexcept
{
    // the byte order does not matter for equality
    const auto load8 = [](const char* p)
    {
        std::uint64_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    };
    const auto load4 = [](const char* p)
    {
        std::uint32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    };
    if (n >= 8)
    {
        // 8-byte chunks, then the last (possibly overlapping) 8 bytes
        for (std::size_t i = 0; i + 8 < n; i += 8)
        {
            if (load8(x + i) != load8(y + i))
            {
                return false;
            }
        }
        return load8(x + n - 8) == load8(y + n - 8);
    }
    if (n >= 4)
    {
        return load4(x) == load4(y) && load4(x + n - 4) == load4(y + n - 4);
    }
    for (std::size_t i = 0; i < n; ++i)
    {
        if (x[i] != y[i])
        {
            return false;
        }
    }
    return true;
}

/// whether two object keys are equal; a std::string of up to 128 bytes is
/// compared with bytes_equal, which is faster than memcmp there
template<typename StringType>
inline bool strings_equal(const StringType& a, const StringType& b)
{
    return a == b;
}

inline bool strings_equal(const std::string& a, const std::string& b) noexcept
{
    if (a.size() != b.size())
    {
        return false;
    }
    if (JSON_HEDLEY_UNLIKELY(a.size() > 128))
    {
        return std::memcmp(a.data(), b.data(), a.size()) == 0;
    }
    return bytes_equal(a.data(), b.data(), a.size());
}

/// the first eight of the @a n bytes at @a p as a big-endian number, filled up
/// with zeros; two such numbers are ordered like the bytes
JSON_HEDLEY_ALWAYS_INLINE std::uint64_t first_eight_bytes(const char* p, std::size_t n) noexcept
{
    if (n >= 8)
    {
        return byteswap(read_eight_bytes(p));
    }
    const auto byte = [p](std::size_t i)
    {
        return static_cast<std::uint64_t>(static_cast<unsigned char>(p[i])) << (56u - (8u * i));
    };
    if (n >= 4)
    {
        // two overlapping loads of four bytes; no byte behind the text is read
        const auto load4 = [](const char* q)
        {
            std::uint32_t v = 0;
#if JSON_LITTLE_ENDIAN_TARGET || JSON_BIG_ENDIAN_TARGET
            std::memcpy(&v, q, sizeof(v));
#if JSON_LITTLE_ENDIAN_TARGET
            v = byteswap(v);
#endif
#else
            // the byte order is unknown
            for (int i = 0; i < 4; ++i)
            {
                v = (v << 8u) | static_cast<unsigned char>(q[i]);
            }
#endif
            return static_cast<std::uint64_t>(v);
        };
        return (load4(p) << 32u) | ((load4(p + n - 4) << (8u * (8u - n))) & 0xFFFFFFFFu);
    }
#if JSON_LITTLE_ENDIAN_TARGET
    if (n >= 2)
    {
        // two overlapping loads of two bytes; each memcpy() is a single load
        const auto load2 = [](const char* q)
        {
            std::uint16_t v = 0;
            std::memcpy(&v, q, sizeof(v));
            return static_cast<std::uint64_t>(byteswap(v));
        };
        return (load2(p) << 48u) | (load2(p + n - 2) << (8u * (8u - n)));
    }
#endif
    return n == 0 ? 0 : (byte(0) | byte(n / 2) | byte(n - 1));
}

/// a text to search a std::map with std::string keys and std::less<> for: its
/// length and first bytes are determined once, not for each visited node
class c_string_key
{
  public:
    /// whether a literal of @a array_size characters (with the null character) is
    /// so short that comparing texts is faster than comparing first_eight_bytes()
    static constexpr bool is_short_literal_size(std::size_t array_size) noexcept
    {
#if defined(__clang__)
        return array_size <= 4;
#else
        return array_size <= 2;
#endif
    }

    /// @pre @a s is null-terminated, as for the std::string made from it otherwise
    explicit c_string_key(const char* s) noexcept
    // flawfinder: ignore (null-terminated by precondition)
        : text(s), size(s != nullptr ? std::strlen(s) : 0), prefix(first_eight_bytes(s, size))
    {}

    explicit c_string_key(const std::string& s) noexcept
        : text(s.data()), size(s.size()), prefix(first_eight_bytes(text, size))
    {}

    friend bool operator<(const std::string& lhs, const c_string_key& rhs) noexcept
    {
        return rhs.compare(lhs) > 0;
    }

    friend bool operator<(const c_string_key& lhs, const std::string& rhs) noexcept
    {
        return lhs.compare(rhs) < 0;
    }

  private:
    /// negative, zero, or positive like std::string::compare()
    int compare(const std::string& key) const noexcept
    {
        const std::size_t key_size = key.size();
        const std::uint64_t key_prefix = first_eight_bytes(key.data(), key_size);
        if (prefix != key_prefix)
        {
            return prefix < key_prefix ? -1 : 1;
        }
        // equal prefixes only leave bytes to compare if both texts are longer
        if (size > 8 && key_size > 8)
        {
            const int result = std::memcmp(text + 8, key.data() + 8, (size < key_size ? size : key_size) - 8);
            if (result != 0)
            {
                return result;
            }
        }
        return size == key_size ? 0 : (size < key_size ? -1 : 1); // NOLINT(readability-avoid-nested-conditional-operator)
    }

    const char* text;
    std::size_t size;
    std::uint64_t prefix; ///< first_eight_bytes() of the text
};

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
