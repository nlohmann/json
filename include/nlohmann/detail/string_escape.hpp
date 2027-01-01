//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef> // size_t
#include <cstdint> // uint64_t
#include <cstring> // memcpy, memmove

#include <nlohmann/detail/abi_macros.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

/// whether one of the 8 characters at @a s is "~" or "/"
inline bool has_escape_in_block(const char* s) noexcept
{
    constexpr std::uint64_t ones = 0x0101010101010101ull;
    std::uint64_t v = 0;
    std::memcpy(&v, s, sizeof(v));
    const std::uint64_t tilde = v ^ (ones * 0x7Eu);
    const std::uint64_t slash = v ^ (ones * 0x2Fu);
    // the usual test for a zero byte, which is exact for the whole word
    return ((((tilde - ones) & ~tilde) | ((slash - ones) & ~slash)) & (ones << 7u)) != 0;
}

/// whether @ref escape changes the @a size characters at @a s
inline bool needs_escape(const char* s, const std::size_t size) noexcept
{
    if (size >= 8)
    {
        for (std::size_t i = 0; i + 8 < size; i += 8)
        {
            if (has_escape_in_block(s + i))
            {
                return true;
            }
        }
        // the last 8 characters, some of which may have been tested before
        return has_escape_in_block(s + (size - 8));
    }
    for (std::size_t i = 0; i < size; ++i)
    {
        if (s[i] == '~' || s[i] == '/')
        {
            return true;
        }
    }
    return false;
}

/// append @a s to @a out, escaped like @ref escape does
template<typename StringType>
inline void escape_into(StringType& out, const StringType& s)
{
    const std::size_t size = s.size();
    // nothing to escape is the common case
    if (!needs_escape(s.data(), size))
    {
        out.append(s.data(), size);
        return;
    }
    std::size_t run = 0;
    for (std::size_t i = 0; i < size; ++i)
    {
        const char c = s[i];
        if (c == '~' || c == '/')
        {
            out.append(s.data() + run, i - run);
            out.append(c == '~' ? "~0" : "~1", 2);
            run = i + 1;
        }
    }
    out.append(s.data() + run, size - run);
}

/*!
 * @brief string escaping as described in RFC 6901 (Sect. 4)
 * @param[in] s string to escape
 * @return    escaped string
 *
 * Note the order of escaping "~" to "~0" and "/" to "~1" is important.
 *
 * The string is rebuilt in a single pass, appending whole runs between the
 * characters that need escaping, while repeated replace() calls would move
 * the tail of the string once per escaped character. @ref escape_into appends
 * the escaped string to an existing one.
 */
template<typename StringType>
inline StringType escape(const StringType& s)
{
    // a single scan for both special characters; nothing to escape is the common case
    const std::size_t size = s.size();
    if (!needs_escape(s.data(), size))
    {
        return s;
    }

    StringType result;
    result.reserve(size + 2);
    escape_into(result, s);
    return result;
}

/*!
 * @brief string unescaping as described in RFC 6901 (Sect. 4)
 * @param[in,out] s string to unescape in place
 *
 * Note the order of escaping "~1" to "/" and "~0" to "~" is important.
 *
 * Compacted in place in a single pass. A "~" that is followed by
 * neither "0" nor "1" is passed through unchanged; @ref json_pointer rejects
 * such input before it gets here.
 */
template<typename StringType>
inline void unescape(StringType& s)
{
    auto pos = s.find_first_of('~', 0);
    if (pos == StringType::npos)
    {
        return;
    }

    std::size_t run = 0;
    std::size_t output = 0;
    while (pos != StringType::npos)
    {
        const auto count = pos - run;
        if (count != 0 && output != run)
        {
            std::memmove(&s[output], &s[run], count * sizeof(s[0]));
        }
        output += count;

        const auto next = pos + 1;
        if (next < s.size() && (s[next] == '0' || s[next] == '1'))
        {
            s[output++] = s[next] == '0' ? '~' : '/';
            run = pos + 2;
        }
        else
        {
            s[output++] = '~';
            run = pos + 1;
        }
        pos = s.find_first_of('~', run);
    }
    const auto count = s.size() - run;
    if (count != 0 && output != run)
    {
        std::memmove(&s[output], &s[run], count * sizeof(s[0]));
    }
    s.resize(output + count);
}

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
