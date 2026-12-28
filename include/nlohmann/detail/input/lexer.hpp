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
#include <cstdint> // uint8_t, uint32_t
#include <cstdio> // snprintf
#include <cstring> // memcmp
#include <initializer_list> // initializer_list
#include <limits> // numeric_limits
#include <string> // char_traits, string
#include <utility> // move
#include <vector> // vector

#include <nlohmann/detail/bit_ops.hpp>
#include <nlohmann/detail/input/input_adapters.hpp>
#include <nlohmann/detail/input/number_parse.hpp>
#include <nlohmann/detail/input/position_t.hpp>
#include <nlohmann/detail/input/string_scan.hpp>
#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/string_utils.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

///////////
// lexer //
///////////

template<typename BasicJsonType>
class lexer_base
{
  public:
    /// token types for the parser
    enum class token_type
    {
        uninitialized,    ///< indicating the scanner is uninitialized
        literal_true,     ///< the `true` literal
        literal_false,    ///< the `false` literal
        literal_null,     ///< the `null` literal
        value_string,     ///< a string -- use get_string() for actual value
        value_unsigned,   ///< an unsigned integer -- use get_number_unsigned() for actual value
        value_integer,    ///< a signed integer -- use get_number_integer() for actual value
        value_float,      ///< an floating point number -- use get_number_float() for actual value
        begin_array,      ///< the character for array begin `[`
        begin_object,     ///< the character for object begin `{`
        end_array,        ///< the character for array end `]`
        end_object,       ///< the character for object end `}`
        name_separator,   ///< the name separator `:`
        value_separator,  ///< the value separator `,`
        parse_error,      ///< indicating a parse error
        end_of_input,     ///< indicating the end of the input buffer
        literal_or_value  ///< a literal or the begin of a value (only for diagnostics)
    };

    /// return name of values of type token_type (only used for errors)
    JSON_HEDLEY_RETURNS_NON_NULL
    JSON_HEDLEY_CONST
    static const char* token_type_name(const token_type t) noexcept
    {
        switch (t)
        {
            case token_type::uninitialized:
                return "<uninitialized>";
            case token_type::literal_true:
                return "true literal";
            case token_type::literal_false:
                return "false literal";
            case token_type::literal_null:
                return "null literal";
            case token_type::value_string:
                return "string literal";
            case token_type::value_unsigned:
            case token_type::value_integer:
            case token_type::value_float:
                return "number literal";
            case token_type::begin_array:
                return "'['";
            case token_type::begin_object:
                return "'{'";
            case token_type::end_array:
                return "']'";
            case token_type::end_object:
                return "'}'";
            case token_type::name_separator:
                return "':'";
            case token_type::value_separator:
                return "','";
            case token_type::parse_error:
                return "<parse error>";
            case token_type::end_of_input:
                return "end of input";
            case token_type::literal_or_value:
                return "'[', '{', or a literal";
            // LCOV_EXCL_START
            default: // catch non-enum values
                return "unknown token";
                // LCOV_EXCL_STOP
        }
    }
};

// Detect whether an input adapter can reconstruct already-consumed input on
// demand (see iterator_input_adapter::supports_seek). Adapters that do not
// expose the flag - e.g. file, stream, wide-string, and user-defined adapters -
// are treated as non-seekable streaming input, for which the lexer keeps
// copying every scanned character eagerly. The value is read via tag dispatch
// on is_detected so the flag is only referenced for adapters that provide it.
template<typename InputAdapterType>
using detect_supports_seek = decltype(InputAdapterType::supports_seek);

template<typename InputAdapterType>
constexpr bool input_adapter_supports_seek(std::true_type /*detected*/)
{
    return InputAdapterType::supports_seek;
}

template<typename InputAdapterType>
constexpr bool input_adapter_supports_seek(std::false_type /*detected*/)
{
    return false;
}

// Detect whether an input adapter reads with one character of lookahead that
// can be left in the input (see input_stream_adapter::supports_lookahead,
// which is only defined with JSON_PRECISE_STREAM_POSITION), detected like
// supports_seek above.
template<typename InputAdapterType>
using detect_supports_lookahead = decltype(InputAdapterType::supports_lookahead);

template<typename InputAdapterType>
constexpr bool input_adapter_supports_lookahead(std::true_type /*detected*/)
{
    return InputAdapterType::supports_lookahead;
}

template<typename InputAdapterType>
constexpr bool input_adapter_supports_lookahead(std::false_type /*detected*/)
{
    return false;
}

// Detect whether an input adapter exposes a contiguous byte block that the
// lexer can scan directly (see iterator_input_adapter::supports_bulk_scan).
// Adapters without the flag - file, stream, wide-string, user-defined - fall
// back to the character-at-a-time string scanner.
template<typename InputAdapterType>
using detect_supports_bulk_scan = decltype(InputAdapterType::supports_bulk_scan);

template<typename InputAdapterType>
constexpr bool input_adapter_supports_bulk_scan(std::true_type /*detected*/)
{
    return InputAdapterType::supports_bulk_scan;
}

template<typename InputAdapterType>
constexpr bool input_adapter_supports_bulk_scan(std::false_type /*detected*/)
{
    return false;
}

// Detect whether an input adapter keeps the current token itself and can
// hand it out on demand (see input_stream_adapter::supports_token_tracking),
// so the lexer need not copy every scanned character into token_string.
template<typename InputAdapterType>
using detect_supports_token_tracking = decltype(InputAdapterType::supports_token_tracking);

template<typename InputAdapterType>
constexpr bool input_adapter_supports_token_tracking(std::true_type /*detected*/)
{
    return InputAdapterType::supports_token_tracking;
}

template<typename InputAdapterType>
constexpr bool input_adapter_supports_token_tracking(std::false_type /*detected*/)
{
    return false;
}

// Detect whether the contiguous block of a bulk-scan adapter is only a window
// into the input (see input_stream_adapter::bulk_window): its end is not the
// end of the input, so a token that touches it must be finished character by
// character.
template<typename InputAdapterType>
using detect_bulk_window = decltype(InputAdapterType::bulk_window);

template<typename InputAdapterType>
constexpr bool input_adapter_bulk_window(std::true_type /*detected*/)
{
    return InputAdapterType::bulk_window;
}

template<typename InputAdapterType>
constexpr bool input_adapter_bulk_window(std::false_type /*detected*/)
{
    return false;
}

/*!
@brief lexical analysis

This class organizes the lexical analysis during JSON deserialization.

DiscardValues: the caller only needs the token types and never looks at the values of number and string tokens (only
accept(), which parses through json_sax_acceptor). A template parameter rather than a member, so that the lexer of
parse() is compiled without the paths of accept(): with both string scans in one scan(), parse() was up to 2 % slower
on Apple M1.
*/
template<typename BasicJsonType, typename InputAdapterType, bool DiscardValues = false>
class lexer : public lexer_base<BasicJsonType>
{
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    using number_float_t = typename BasicJsonType::number_float_t;
    using string_t = typename BasicJsonType::string_t;
    using char_type = typename InputAdapterType::char_type;
    using char_int_type = typename char_traits<char_type>::int_type;

    /// whether the last read token can be reconstructed from the input adapter
    /// on demand (in error paths) instead of being copied on every scanned
    /// character; see input_adapter_supports_seek
    static constexpr bool seekable =
        input_adapter_supports_seek<InputAdapterType>(is_detected<detect_supports_seek, InputAdapterType> {});

    /// whether the adapter keeps the token itself (mark_token_start() /
    /// copy_token()); see input_adapter_supports_token_tracking
    static constexpr bool adapter_token =
        !seekable && input_adapter_supports_token_tracking<InputAdapterType>(is_detected<detect_supports_token_tracking, InputAdapterType> {});

    /// whether the last read token is obtained from the input adapter on
    /// demand (in error paths) instead of being copied on every scanned
    /// character: seekable adapters reconstruct it from the consumed input,
    /// token-tracking adapters keep it themselves
    static constexpr bool lazy_token_string = seekable || adapter_token;

    /// whether the read position is derived from the input adapter on demand
    /// instead of being counted on every scanned character. Seekable adapters
    /// know how much input they consumed and can revisit it, so
    /// chars_read_total is the adapter's read count (minus a pending unget),
    /// and line and column are recomputed from the consumed input only when
    /// get_position() is called (errors). Counting per character kept two
    /// increments and a newline check in the hot path of every get().
    static constexpr bool lazy_position = seekable;

    /// whether a simulated unget can be passed on to the input adapter, which
    /// then leaves the character in the input; see
    /// input_adapter_supports_lookahead
    static constexpr bool can_release_lookahead =
        input_adapter_supports_lookahead<InputAdapterType>(is_detected<detect_supports_lookahead, InputAdapterType> {});

    /// whether string scanning may bulk-consume runs of ordinary characters
    /// directly from a contiguous input buffer (SWAR fast path). Without
    /// lazy_token_string / lazy_position, the bulk paths copy the consumed
    /// characters into token_string and advance the position counters
    /// themselves (see bulk_consume).
    static constexpr bool bulk_scan =
        input_adapter_supports_bulk_scan<InputAdapterType>(is_detected<detect_supports_bulk_scan, InputAdapterType> {});

    /// whether the contiguous block is only a window into the input, so that
    /// its end does not end a token; see input_adapter_bulk_window
    static constexpr bool bulk_window =
        input_adapter_bulk_window<InputAdapterType>(is_detected<detect_bulk_window, InputAdapterType> {});

  public:
    using token_type = typename lexer_base<BasicJsonType>::token_type;

    explicit lexer(InputAdapterType&& adapter, bool ignore_comments_ = false) noexcept
        : ia(std::move(adapter))
        , ignore_comments(ignore_comments_)
    {
        // the token string of an error before the first token is everything
        // read so far
        begin_token(std::integral_constant<bool, adapter_token> {});
    }

    // deleted because of pointer members
    lexer(const lexer&) = delete;
    lexer(lexer&&) = default; // NOLINT(hicpp-noexcept-move,performance-noexcept-move-constructor)
    lexer& operator=(lexer&) = delete;
    lexer& operator=(lexer&&) = default; // NOLINT(hicpp-noexcept-move,performance-noexcept-move-constructor)
    ~lexer() = default;

  private:
    /////////////////////
    // scan functions
    /////////////////////

    /// contiguous input: try to decode the 4 hex digits following `\\u`
    /// directly from the input buffer via hex_codepoint(), instead of 4 calls
    /// to get(). On success, advances the adapter exactly as those 4 get()
    /// calls would (including the position and token bookkeeping of a
    /// streaming adapter, see bulk_consume) and leaves @a current holding the last of
    /// the 4 digits, just as the last such get() would; the codepoint is
    /// written to @a out. Makes no state change and returns false for fewer
    /// than 4 remaining bytes or any of the 4 bytes not being a hex digit, so
    /// the caller falls back unchanged to the per-character loop, which then
    /// reports the same diagnostic (stopping at the first invalid digit) as
    /// before this optimization.
    bool get_codepoint_bulk(std::true_type /*bulk*/, int& out)
    {
        // no unget is pending inside a string (see get_after_string_run())
        JSON_ASSERT(!next_unget);
        if (ia.bulk_remaining() < 4)
        {
            return false;
        }
        const char_type* const raw = ia.bulk_data();
        const int codepoint = hex_codepoint(reinterpret_cast<const unsigned char*>(raw));
        if (codepoint < 0)
        {
            return false;
        }
        bulk_consume(reinterpret_cast<const char*>(raw), 4);
        current = char_traits<char_type>::to_int_type(raw[3]);
        out = codepoint;
        return true;
    }

    /// streaming input: no bulk fast path
    bool get_codepoint_bulk(std::false_type /*bulk*/, int& /*out*/) const noexcept
    {
        return false;
    }

    /*!
    @brief get codepoint from 4 hex characters following `\\u`

    For input "\\u c1 c2 c3 c4" the codepoint is:
      (c1 * 0x1000) + (c2 * 0x0100) + (c3 * 0x0010) + c4
    = (c1 << 12) + (c2 << 8) + (c3 << 4) + (c4 << 0)

    Furthermore, the possible characters '0'..'9', 'A'..'F', and 'a'..'f'
    must be converted to the integers 0x0..0x9, 0xA..0xF, 0xA..0xF, resp. The
    conversion is done by subtracting the offset (0x30, 0x37, and 0x57)
    between the ASCII value of the character and the desired integer value.

    @return codepoint (0x0000..0xFFFF) or -1 in case of an error (e.g. EOF or
            non-hex character)
    */
    int get_codepoint()
    {
        // this function only makes sense after reading `\u`
        JSON_ASSERT(current == 'u');

        // contiguous input: decode all 4 hex digits directly from the buffer
        int fast_codepoint = 0;
        if (get_codepoint_bulk(std::integral_constant<bool, bulk_scan> {}, fast_codepoint))
        {
            return fast_codepoint;
        }

        int codepoint = 0;

        const auto factors = { 12u, 8u, 4u, 0u };
        for (const auto factor : factors)
        {
            get();

            if (current >= '0' && current <= '9')
            {
                codepoint += static_cast<int>((static_cast<unsigned int>(current) - 0x30u) << factor);
            }
            else if (current >= 'A' && current <= 'F')
            {
                codepoint += static_cast<int>((static_cast<unsigned int>(current) - 0x37u) << factor);
            }
            else if (current >= 'a' && current <= 'f')
            {
                codepoint += static_cast<int>((static_cast<unsigned int>(current) - 0x57u) << factor);
            }
            else
            {
                return -1;
            }
        }

        JSON_ASSERT(0x0000 <= codepoint && codepoint <= 0xFFFF);
        return codepoint;
    }

    /// the code point of the surrogate pair @a high (U+D800..U+DBFF) and @a low (U+DC00..U+DFFF)
    static constexpr int combine_surrogates(const int high, const int low) noexcept
    {
        return static_cast<int>(
                   // high surrogate occupies the most significant 22 bits
                   (static_cast<unsigned int>(high) << 10u)
                   // low surrogate occupies the least significant 15 bits
                   + static_cast<unsigned int>(low)
                   // there is still the 0xD800, 0xDC00, and 0x10000 noise
                   // in the result, so we have to subtract with:
                   // (0xD800 << 10) + DC00 - 0x10000 = 0x35FDC00
                   - 0x35FDC00u);
    }

    /*!
    @brief check if the next byte(s) are inside a given range

    Adds the current byte and, for each passed range, reads a new byte and
    checks if it is inside the range. If a violation was detected, set up an
    error message and return false. Otherwise, return true.

    @param[in] keep    whether the bytes are added to token_buffer (false for
                       accept(), see scan())
    @param[in] ranges  list of integers; interpreted as list of pairs of
                       inclusive lower and upper bound, respectively

    @pre The passed list @a ranges must have 2, 4, or 6 elements; that is,
         1, 2, or 3 pairs. This precondition is enforced by an assertion.

    @return true if and only if no range violation was detected
    */
    template<bool Keep>
    bool next_byte_in_range(std::integral_constant<bool, Keep> keep, std::initializer_list<char_int_type> ranges)
    {
        JSON_ASSERT(ranges.size() == 2 || ranges.size() == 4 || ranges.size() == 6);
        add_string_char(keep, current);

        for (auto range = ranges.begin(); range != ranges.end(); ++range)
        {
            get();
            if (JSON_HEDLEY_LIKELY(*range <= current && current <= *(++range))) // NOLINT(bugprone-inc-dec-in-conditions)
            {
                add_string_char(keep, current);
            }
            else
            {
                error_message = "invalid string: ill-formed UTF-8 byte";
                error_cause = error_kind::string_ill_formed_utf8;
                return false;
            }
        }

        return true;
    }

    /// contiguous input: bulk-append the run of ordinary characters and complete
    /// well-formed UTF-8 sequences starting at the current read position (only
    /// skip it if @a keep is false), then
    /// read the first byte that needs individual handling (the closing quote, an
    /// escape, a control character, or an ill-formed UTF-8 byte) like get().
    /// That byte is taken from the buffer that was just scanned. Through get(),
    /// Apple Clang merged this read with the other get() calls of the scan
    /// function, which load the read position again right after it was stored
    /// (3% of json::accept() on jeopardy.json on Apple M1).
    template<bool Keep>
    char_int_type get_after_string_run(std::true_type /*bulk*/, std::integral_constant<bool, Keep> keep)
    {
        // scan_string() is entered from scan_after_whitespace(), whose current
        // was read by skip_whitespace() (its first get() clears a pending
        // unget), and nothing in scan_string() calls unget()
        JSON_ASSERT(!next_unget);
        const std::size_t remaining = ia.bulk_remaining();
        if (remaining == 0)
        {
            return get();
        }
        const auto* const raw = ia.bulk_data();
        const auto* const data = reinterpret_cast<const unsigned char*>(raw);

        const std::size_t pos = lexer_string_bulk_run(data, remaining);
        if (pos != 0)
        {
            append_string_run(keep, data, pos);
            bulk_consume(reinterpret_cast<const char*>(data), pos);
        }
        if (pos == remaining)
        {
            return get(); // end of the contiguous input
        }
        // what get() does, with the byte at hand
        advance_position();
        ia.bulk_skip(1);
        current = char_traits<char_type>::to_int_type(raw[pos]);
        return track_after_read();
    }

    /// consume @a n characters at @a data (the adapter's bulk_data()) and do
    /// the bookkeeping get() would have done for them; the characters are
    /// never newlines
    void bulk_consume(const char* data, std::size_t n)
    {
        bulk_track_position(n, std::integral_constant<bool, lazy_position> {});
        bulk_track_token(data, n, std::integral_constant<bool, lazy_token_string> {});
        ia.bulk_skip(n);
    }

    /// seekable adapter: the position is derived from the adapter
    void bulk_track_position(std::size_t /*n*/, std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: count the characters
    void bulk_track_position(std::size_t n, std::false_type /*lazy*/) noexcept
    {
        position.chars_read_total += n;
        position.chars_read_current_line += n;
    }

    /// the token is obtained from the adapter
    void bulk_track_token(const char* /*data*/, std::size_t /*n*/, std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: capture the characters
    void bulk_track_token(const char* data, std::size_t n, std::false_type /*lazy*/)
    {
        for (std::size_t i = 0; i < n; ++i)
        {
            token_string.push_back(static_cast<char_type>(data[i]));
        }
    }

    /// streaming input: no bulk fast path
    template<bool Keep>
    char_int_type get_after_string_run(std::false_type /*bulk*/, std::integral_constant<bool, Keep> /*keep*/)
    {
        return get();
    }

    /*!
    @brief scan a string literal

    This function scans a string according to Sect. 7 of RFC 8259. While
    scanning, bytes are escaped and copied into buffer token_buffer. Then the
    function returns successfully, token_buffer is *not* null-terminated (as it
    may contain \0 bytes), and token_buffer.size() is the number of bytes in the
    string.

    @param[in] keep  whether the string is copied into token_buffer; if false
                     (accept(), see scan()), it is only checked, with the same
                     errors, and token_buffer stays empty

    @return token_type::value_string if string could be successfully scanned,
            token_type::parse_error otherwise

    @note In case of errors, variable error_message contains a textual
          description.
    */
    template<bool Keep>
    token_type scan_string(std::integral_constant<bool, Keep> keep)
    {
        // reset token_buffer (ignore opening quote)
        reset();

        // we entered the function by reading an open quote
        JSON_ASSERT(current == '\"');

        while (true)
        {
            // bulk-consume ordinary characters from contiguous input, then
            // get the next character, the one that ends the run
            switch (get_after_string_run(std::integral_constant<bool, bulk_scan>(), keep))
            {
                // end of file while parsing the string
                case char_traits<char_type>::eof():
                {
                    error_message = "invalid string: missing closing quote";
                    error_cause = error_kind::string;
                    return token_type::parse_error;
                }

                // closing quote
                case '\"':
                {
                    return token_type::value_string;
                }

                // escapes
                case '\\':
                {
                    // one table lookup for the simple escapes instead of a
                    // switch, whose jump mispredicts in text made of escapes
                    const char_int_type escape = get();
                    unsigned char simple = 0;
                    if (JSON_HEDLEY_LIKELY(escape != char_traits<char_type>::eof()))
                    {
                        // a byte: the adapters deliver UTF-8 code units
                        simple = simple_escape(static_cast<unsigned char>(escape));
                    }
                    if (simple != 0)
                    {
                        add_string_char(keep, simple);
                    }
                    else if (JSON_HEDLEY_LIKELY(escape == 'u'))
                    {
                        const int codepoint1 = get_codepoint();
                        int codepoint = codepoint1; // start with codepoint1

                        if (JSON_HEDLEY_UNLIKELY(codepoint1 == -1))
                        {
                            error_message = "invalid string: '\\u' must be followed by 4 hex digits";
                            error_cause = error_kind::string_invalid_escape;
                            return token_type::parse_error;
                        }

                        // check if code point is a high surrogate
                        if (0xD800 <= codepoint1 && codepoint1 <= 0xDBFF)
                        {
                            // expect next \uxxxx entry
                            if (JSON_HEDLEY_LIKELY(get() == '\\'))
                            {
                                if (JSON_HEDLEY_UNLIKELY(get() != 'u'))
                                {
                                    // current is the character escaped by the backslash
                                    error_message = "invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF";
                                    error_cause = error_kind::string_invalid_escape;
                                    string_error_resume = resume_kind::escaped_character;
                                    return token_type::parse_error;
                                }

                                const int codepoint2 = get_codepoint();

                                if (JSON_HEDLEY_UNLIKELY(codepoint2 == -1))
                                {
                                    error_message = "invalid string: '\\u' must be followed by 4 hex digits";
                                    error_cause = error_kind::string_invalid_escape;
                                    return token_type::parse_error;
                                }

                                // check if codepoint2 is a low surrogate
                                if (JSON_HEDLEY_LIKELY(0xDC00 <= codepoint2 && codepoint2 <= 0xDFFF))
                                {
                                    // overwrite codepoint
                                    codepoint = combine_surrogates(codepoint1, codepoint2);
                                }
                                else
                                {
                                    // the second escape was read completely and is a
                                    // code point of its own
                                    error_message = "invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF";
                                    error_cause = error_kind::string_invalid_escape;
                                    string_error_resume = resume_kind::after_escape;
                                    string_error_codepoint = codepoint2;
                                    return token_type::parse_error;
                                }
                            }
                            else
                            {
                                error_message = "invalid string: surrogate U+D800..U+DBFF must be followed by U+DC00..U+DFFF";
                                error_cause = error_kind::string_invalid_escape;
                                return token_type::parse_error;
                            }
                        }
                        else
                        {
                            if (JSON_HEDLEY_UNLIKELY(0xDC00 <= codepoint1 && codepoint1 <= 0xDFFF))
                            {
                                // the escape was read completely
                                error_message = "invalid string: surrogate U+DC00..U+DFFF must follow U+D800..U+DBFF";
                                error_cause = error_kind::string_invalid_escape;
                                string_error_resume = resume_kind::after_escape;
                                return token_type::parse_error;
                            }
                        }

                        // the result of the above calculation yields a proper codepoint
                        JSON_ASSERT(0x00 <= codepoint && codepoint <= 0x10FFFF);

                        // translate codepoint into bytes
                        add_codepoint(keep, codepoint);
                    }
                    else
                    {
                        error_message = "invalid string: forbidden character after backslash";
                        error_cause = error_kind::string;
                        return token_type::parse_error;
                    }

                    break;
                }

                // invalid control characters
                case 0x00:
                case 0x01:
                case 0x02:
                case 0x03:
                case 0x04:
                case 0x05:
                case 0x06:
                case 0x07:
                case 0x08:
                case 0x09:
                case 0x0A:
                case 0x0B:
                case 0x0C:
                case 0x0D:
                case 0x0E:
                case 0x0F:
                case 0x10:
                case 0x11:
                case 0x12:
                case 0x13:
                case 0x14:
                case 0x15:
                case 0x16:
                case 0x17:
                case 0x18:
                case 0x19:
                case 0x1A:
                case 0x1B:
                case 0x1C:
                case 0x1D:
                case 0x1E:
                case 0x1F:
                {
                    static const std::array<const char*, 32> control_character_messages = {{
                            "invalid string: control character U+0000 (NUL) must be escaped to \\u0000",
                            "invalid string: control character U+0001 (SOH) must be escaped to \\u0001",
                            "invalid string: control character U+0002 (STX) must be escaped to \\u0002",
                            "invalid string: control character U+0003 (ETX) must be escaped to \\u0003",
                            "invalid string: control character U+0004 (EOT) must be escaped to \\u0004",
                            "invalid string: control character U+0005 (ENQ) must be escaped to \\u0005",
                            "invalid string: control character U+0006 (ACK) must be escaped to \\u0006",
                            "invalid string: control character U+0007 (BEL) must be escaped to \\u0007",
                            "invalid string: control character U+0008 (BS) must be escaped to \\u0008 or \\b",
                            "invalid string: control character U+0009 (HT) must be escaped to \\u0009 or \\t",
                            "invalid string: control character U+000A (LF) must be escaped to \\u000A or \\n",
                            "invalid string: control character U+000B (VT) must be escaped to \\u000B",
                            "invalid string: control character U+000C (FF) must be escaped to \\u000C or \\f",
                            "invalid string: control character U+000D (CR) must be escaped to \\u000D or \\r",
                            "invalid string: control character U+000E (SO) must be escaped to \\u000E",
                            "invalid string: control character U+000F (SI) must be escaped to \\u000F",
                            "invalid string: control character U+0010 (DLE) must be escaped to \\u0010",
                            "invalid string: control character U+0011 (DC1) must be escaped to \\u0011",
                            "invalid string: control character U+0012 (DC2) must be escaped to \\u0012",
                            "invalid string: control character U+0013 (DC3) must be escaped to \\u0013",
                            "invalid string: control character U+0014 (DC4) must be escaped to \\u0014",
                            "invalid string: control character U+0015 (NAK) must be escaped to \\u0015",
                            "invalid string: control character U+0016 (SYN) must be escaped to \\u0016",
                            "invalid string: control character U+0017 (ETB) must be escaped to \\u0017",
                            "invalid string: control character U+0018 (CAN) must be escaped to \\u0018",
                            "invalid string: control character U+0019 (EM) must be escaped to \\u0019",
                            "invalid string: control character U+001A (SUB) must be escaped to \\u001A",
                            "invalid string: control character U+001B (ESC) must be escaped to \\u001B",
                            "invalid string: control character U+001C (FS) must be escaped to \\u001C",
                            "invalid string: control character U+001D (GS) must be escaped to \\u001D",
                            "invalid string: control character U+001E (RS) must be escaped to \\u001E",
                            "invalid string: control character U+001F (US) must be escaped to \\u001F"
                        }
                    };
                    error_message = control_character_messages[static_cast<std::size_t>(current)];
                    error_cause = error_kind::string;
                    return token_type::parse_error;
                }

                // U+0020..U+007F (except U+0022 (quote) and U+005C (backspace))
                case 0x20:
                case 0x21:
                case 0x23:
                case 0x24:
                case 0x25:
                case 0x26:
                case 0x27:
                case 0x28:
                case 0x29:
                case 0x2A:
                case 0x2B:
                case 0x2C:
                case 0x2D:
                case 0x2E:
                case 0x2F:
                case 0x30:
                case 0x31:
                case 0x32:
                case 0x33:
                case 0x34:
                case 0x35:
                case 0x36:
                case 0x37:
                case 0x38:
                case 0x39:
                case 0x3A:
                case 0x3B:
                case 0x3C:
                case 0x3D:
                case 0x3E:
                case 0x3F:
                case 0x40:
                case 0x41:
                case 0x42:
                case 0x43:
                case 0x44:
                case 0x45:
                case 0x46:
                case 0x47:
                case 0x48:
                case 0x49:
                case 0x4A:
                case 0x4B:
                case 0x4C:
                case 0x4D:
                case 0x4E:
                case 0x4F:
                case 0x50:
                case 0x51:
                case 0x52:
                case 0x53:
                case 0x54:
                case 0x55:
                case 0x56:
                case 0x57:
                case 0x58:
                case 0x59:
                case 0x5A:
                case 0x5B:
                case 0x5D:
                case 0x5E:
                case 0x5F:
                case 0x60:
                case 0x61:
                case 0x62:
                case 0x63:
                case 0x64:
                case 0x65:
                case 0x66:
                case 0x67:
                case 0x68:
                case 0x69:
                case 0x6A:
                case 0x6B:
                case 0x6C:
                case 0x6D:
                case 0x6E:
                case 0x6F:
                case 0x70:
                case 0x71:
                case 0x72:
                case 0x73:
                case 0x74:
                case 0x75:
                case 0x76:
                case 0x77:
                case 0x78:
                case 0x79:
                case 0x7A:
                case 0x7B:
                case 0x7C:
                case 0x7D:
                case 0x7E:
                case 0x7F:
                {
                    add_string_char(keep, current);
                    break;
                }

                // U+0080..U+07FF: bytes C2..DF 80..BF
                case 0xC2:
                case 0xC3:
                case 0xC4:
                case 0xC5:
                case 0xC6:
                case 0xC7:
                case 0xC8:
                case 0xC9:
                case 0xCA:
                case 0xCB:
                case 0xCC:
                case 0xCD:
                case 0xCE:
                case 0xCF:
                case 0xD0:
                case 0xD1:
                case 0xD2:
                case 0xD3:
                case 0xD4:
                case 0xD5:
                case 0xD6:
                case 0xD7:
                case 0xD8:
                case 0xD9:
                case 0xDA:
                case 0xDB:
                case 0xDC:
                case 0xDD:
                case 0xDE:
                case 0xDF:
                {
                    if (JSON_HEDLEY_UNLIKELY(!next_byte_in_range(keep, {0x80, 0xBF})))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // U+0800..U+0FFF: bytes E0 A0..BF 80..BF
                case 0xE0:
                {
                    if (JSON_HEDLEY_UNLIKELY(!(next_byte_in_range(keep, {0xA0, 0xBF, 0x80, 0xBF}))))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // U+1000..U+CFFF: bytes E1..EC 80..BF 80..BF
                // U+E000..U+FFFF: bytes EE..EF 80..BF 80..BF
                case 0xE1:
                case 0xE2:
                case 0xE3:
                case 0xE4:
                case 0xE5:
                case 0xE6:
                case 0xE7:
                case 0xE8:
                case 0xE9:
                case 0xEA:
                case 0xEB:
                case 0xEC:
                case 0xEE:
                case 0xEF:
                {
                    if (JSON_HEDLEY_UNLIKELY(!(next_byte_in_range(keep, {0x80, 0xBF, 0x80, 0xBF}))))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // U+D000..U+D7FF: bytes ED 80..9F 80..BF
                case 0xED:
                {
                    if (JSON_HEDLEY_UNLIKELY(!(next_byte_in_range(keep, {0x80, 0x9F, 0x80, 0xBF}))))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // U+10000..U+3FFFF F0 90..BF 80..BF 80..BF
                case 0xF0:
                {
                    if (JSON_HEDLEY_UNLIKELY(!(next_byte_in_range(keep, {0x90, 0xBF, 0x80, 0xBF, 0x80, 0xBF}))))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // U+40000..U+FFFFF F1..F3 80..BF 80..BF 80..BF
                case 0xF1:
                case 0xF2:
                case 0xF3:
                {
                    if (JSON_HEDLEY_UNLIKELY(!(next_byte_in_range(keep, {0x80, 0xBF, 0x80, 0xBF, 0x80, 0xBF}))))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // U+100000..U+10FFFF F4 80..8F 80..BF 80..BF
                case 0xF4:
                {
                    if (JSON_HEDLEY_UNLIKELY(!(next_byte_in_range(keep, {0x80, 0x8F, 0x80, 0xBF, 0x80, 0xBF}))))
                    {
                        return token_type::parse_error;
                    }
                    break;
                }

                // the remaining bytes (80..C1 and F5..FF) are ill-formed
                default:
                {
                    error_message = "invalid string: ill-formed UTF-8 byte";
                    error_cause = error_kind::string_ill_formed_utf8;
                    return token_type::parse_error;
                }
            }
        }
    }

    /*!
     * @brief scan a comment
     * @return whether comment could be scanned successfully
     */
    bool scan_comment()
    {
        switch (get())
        {
            // single-line comments skip input until a newline or EOF is read
            case '/':
            {
                while (true)
                {
                    switch (get())
                    {
                        case '\n':
                        case '\r':
                        case char_traits<char_type>::eof():
                            return true;

#if !JSON_STRICT_NUL_HANDLING
                        case '\0':
                            // a NUL byte is the end of the input (see scan()),
                            // so leave it for scan() to see
                            unget();
                            return true;
#endif

                        default:
                            break;
                    }
                }

                JSON_HEDLEY_UNREACHABLE();
            }

            // multi-line comments skip input until */ is read
            case '*':
            {
                while (true)
                {
                    switch (get())
                    {
#if !JSON_STRICT_NUL_HANDLING
                        case '\0':
#endif
                        case char_traits<char_type>::eof():
                        {
                            error_message = "invalid comment; missing closing '*/'";
                            error_cause = error_kind::unclosed_comment;
                            return false;
                        }

                        case '*':
                        {
                            switch (get())
                            {
                                case '/':
                                    return true;

                                default:
                                {
                                    unget();
                                    continue;
                                }
                            }
                        }

                        default:
                            continue;
                    }
                }

                JSON_HEDLEY_UNREACHABLE();
            }

            // unexpected character after reading '/'
            default:
            {
                error_message = "invalid comment; expecting '/' or '*' after '/'";
                error_cause = error_kind::other;
                return false;
            }
        }
    }

    /*!
    @brief scan a number literal

    This function scans a string according to Sect. 6 of RFC 8259.

    The function is realized with a deterministic finite state machine derived
    from the grammar described in RFC 8259. Starting in state "init", the
    input is read and used to determined the next state. Only state "done"
    accepts the number. State "error" is a trap state to model errors. In the
    table below, "anything" means any character but the ones listed before.

    state    | 0        | 1-9      | e E      | +       | -       | .        | anything
    ---------|----------|----------|----------|---------|---------|----------|-----------
    init     | zero     | any1     | [error]  | [error] | minus   | [error]  | [error]
    minus    | zero     | any1     | [error]  | [error] | [error] | [error]  | [error]
    zero     | done     | done     | exponent | done    | done    | decimal1 | done
    any1     | any1     | any1     | exponent | done    | done    | decimal1 | done
    decimal1 | decimal2 | decimal2 | [error]  | [error] | [error] | [error]  | [error]
    decimal2 | decimal2 | decimal2 | exponent | done    | done    | done     | done
    exponent | any2     | any2     | [error]  | sign    | sign    | [error]  | [error]
    sign     | any2     | any2     | [error]  | [error] | [error] | [error]  | [error]
    any2     | any2     | any2     | done     | done    | done    | done     | done

    The state machine is realized with one label per state (prefixed with
    "scan_number_") and `goto` statements between them. The state machine
    contains cycles, but any cycle can be left when EOF is read. Therefore,
    the function is guaranteed to terminate.

    During scanning, the read bytes are stored in token_buffer. This string is
    then converted to a signed integer, an unsigned integer, or a
    floating-point number.

    @return token_type::value_unsigned, token_type::value_integer, or
            token_type::value_float if number could be successfully scanned,
            token_type::parse_error otherwise

    @note The scanner is independent of the current locale: token_buffer
          always holds `.`. The conversion of float and double does not use
          the locale either. Only the std::strtold fallback of
          convert_number() for long double formats other than binary64
          depends on it, and it looks up the decimal point right before
          converting (see detail::convert_float_locale_aware()).
    */
    token_type scan_number()  // lgtm [cpp/use-of-goto] `goto` is used in this function to implement the number-parsing state machine described above. By design, any finite input will eventually reach the "done" state or return token_type::parse_error. In each intermediate state, 1 byte of the input is appended to the token_buffer vector, and only the already initialized variables token_buffer, number_type, and error_message are manipulated.
    {
        // reset token_buffer to store the number's bytes
        reset();

        // the type of the parsed number; initially set to unsigned; will be
        // changed if minus sign, decimal point, or exponent is read
        token_type number_type = token_type::value_unsigned;

        // offset just past the last mantissa byte in token_buffer (i.e. the
        // index of 'e'/'E', or the whole token when there is no exponent).
        // convert_number() uses it to split the token; npos means
        // "not seen an exponent yet" and is resolved at scan_number_done
        std::size_t mantissa_end = std::string::npos;

        // state (init): we just found out we need to scan a number
        switch (current)
        {
            case '-':
            {
                add(current);
                goto scan_number_minus;
            }

            case '0':
            {
                add(current);
                goto scan_number_zero;
            }

            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_any1;
            }

            // all other characters are rejected outside scan_number()
            default:            // LCOV_EXCL_LINE
                JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
        }

scan_number_minus:
        // state: we just parsed a leading minus sign
        number_type = token_type::value_integer;
        switch (get())
        {
            case '0':
            {
                add(current);
                goto scan_number_zero;
            }

            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_any1;
            }

            default:
            {
                error_message = "invalid number; expected digit after '-'";
                error_cause = error_kind::number;
                return token_type::parse_error;
            }
        }

scan_number_zero:
        // state: we just parse a zero (maybe with a leading minus sign)
        switch (get())
        {
            case '.':
            {
                add(current);
                decimal_point_position = token_buffer.size() - 1;
                goto scan_number_decimal1;
            }

            case 'e':
            case 'E':
            {
                add(current);
                goto scan_number_exponent;
            }

            default:
                goto scan_number_done;
        }

scan_number_any1:
        // state: we just parsed a number 0-9 (maybe with a leading minus sign)
        switch (get())
        {
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_any1;
            }

            case '.':
            {
                add(current);
                decimal_point_position = token_buffer.size() - 1;
                goto scan_number_decimal1;
            }

            case 'e':
            case 'E':
            {
                add(current);
                goto scan_number_exponent;
            }

            default:
                goto scan_number_done;
        }

scan_number_decimal1:
        // state: we just parsed a decimal point
        number_type = token_type::value_float;
        switch (get())
        {
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_decimal2;
            }

            default:
            {
                error_message = "invalid number; expected digit after '.'";
                error_cause = error_kind::number;
                return token_type::parse_error;
            }
        }

scan_number_decimal2:
        // we just parsed at least one number after a decimal point
        switch (get())
        {
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_decimal2;
            }

            case 'e':
            case 'E':
            {
                add(current);
                goto scan_number_exponent;
            }

            default:
                goto scan_number_done;
        }

scan_number_exponent:
        // we just parsed an exponent
        number_type = token_type::value_float;
        // this label is reached only right after the 'e'/'E' was appended (from
        // the zero, any1, and decimal2 states), so the mantissa ends before it
        mantissa_end = token_buffer.size() - 1;
        switch (get())
        {
            case '+':
            case '-':
            {
                add(current);
                goto scan_number_sign;
            }

            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_any2;
            }

            default:
            {
                error_message =
                    "invalid number; expected '+', '-', or digit after exponent";
                error_cause = error_kind::number;
                return token_type::parse_error;
            }
        }

scan_number_sign:
        // we just parsed an exponent sign
        switch (get())
        {
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_any2;
            }

            default:
            {
                error_message = "invalid number; expected digit after exponent sign";
                error_cause = error_kind::number;
                return token_type::parse_error;
            }
        }

scan_number_any2:
        // we just parsed a number after the exponent or exponent sign
        switch (get())
        {
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
            {
                add(current);
                goto scan_number_any2;
            }

            default:
                goto scan_number_done;
        }

scan_number_done:
        // unget the character after the number (we only read it to know that
        // we are done scanning a number)
        unget();

        // no exponent was scanned: the mantissa spans the whole token
        if (mantissa_end == std::string::npos)
        {
            mantissa_end = token_buffer.size();
        }

        return convert_number(number_type, mantissa_end);
    }

    /*!
    @brief convert an already-validated integer token to its value

    The digit sequence in [first, last) has been validated by the caller, so a
    dedicated parser can avoid the locale/errno overhead of std::strtoull.

    @return the token type on success; token_type::uninitialized if @a
            number_type is not an integer type or the value does not fit, in
            which case the caller falls back to the floating-point conversion
            (matching the previous std::strtoull/std::strtoll behavior)
    */
    token_type convert_integer(token_type number_type, const char* first, const char* last)
    {
        if (number_type == token_type::value_unsigned)
        {
            if (parse_integer_unsigned(first, last, value_unsigned))
            {
                return token_type::value_unsigned;
            }
        }
        else // value_integer (the callers handle value_float themselves)
        {
            if (parse_integer_signed(first, last, value_integer))
            {
                return token_type::value_integer;
            }
        }

        return token_type::uninitialized;
    }

    /*!
    @brief convert the number text in token_buffer to its value and token type

    The digit sequence in token_buffer has already been validated (by the
    scan_number() state machine or by the contiguous fast path) and holds '.'
    as decimal point, independent of the locale. Integers are parsed first and fall
    back to floating point on overflow. This is shared so both scanners produce
    identical results.

    @param[in] mantissa_end  offset just past the last mantissa byte in
                             token_buffer (the index of 'e'/'E', or
                             token_buffer.size() when there is no exponent);
                             with decimal_point_position, it locates the parts
                             of a float token without scanning it again
    */
    token_type convert_number(token_type number_type, std::size_t mantissa_end)
    {
        // accept() only needs to know whether the input is valid, so it sets
        // discard_values (see json.hpp), and an integer token whose
        // digit count shows that it fits is reported without calling
        // convert_integer(). A number with up to 18 digits always fits into
        // both std::uint64_t and std::int64_t (18 nines is about 1e18, below
        // INT64_MAX, which is about 9.2e18). Longer tokens take the exact path
        // below, including the fallback to floating point when the value does
        // not fit.
        //
        // With a narrower number_unsigned_t/number_integer_t (e.g.
        // std::uint32_t), the exact path would reclassify some of these tokens
        // as (finite) floats, while this check reports integers. That does not
        // change the result of accept(): it always parses through
        // json_sax_acceptor, whose number callbacks discard their argument and
        // return true, and the parser rejects neither integers nor finite
        // floats. value_unsigned/value_integer are left unset here, so a caller
        // that reads the converted value must not set discard_values.
        //
        // On contiguous input, scan_number_bulk_contiguous() converts integer
        // tokens itself and does not pass them to this function, unless
        // JSON_DIAGNOSTIC_POSITIONS is enabled. This check is therefore only
        // reached for input without bulk access (e.g. streams), with
        // JSON_DIAGNOSTIC_POSITIONS, or when scan_number_bulk_contiguous()
        // falls back to scan_number().
        if (discard_values())
        {
            constexpr std::size_t safe_digit_count = 18;
            if (number_type == token_type::value_unsigned && token_buffer.size() <= safe_digit_count)
            {
                return token_type::value_unsigned;
            }
            if (number_type == token_type::value_integer && token_buffer.size() - 1 <= safe_digit_count)
            {
                return token_type::value_integer;
            }
        }

        const char* const num_begin = token_buffer.data();
        const char* const num_end = num_begin + token_buffer.size();

        if (number_type != token_type::value_float)
        {
            const token_type integer_result = convert_integer(number_type, num_begin, num_end);
            if (integer_result != token_type::uninitialized)
            {
                return integer_result;
            }
        }

        // this code is reached if we parse a floating-point number or if an
        // integer conversion above overflowed. float and double (and long
        // double where it is binary64) are converted by the library itself,
        // correctly rounded and independent of the locale; other long double
        // formats use std::from_chars when available, otherwise the
        // locale-aware strtold.
        if (convert_float_fast(num_begin, num_end, decimal_point_position, mantissa_end, value_float))
        {
            return token_type::value_float;
        }

        convert_float_locale_aware(token_buffer, decimal_point_position, value_float);
        return token_type::value_float;
    }

    /*!
    @brief contiguous fast path for scanning a number

    Parses the whole number token straight from the input buffer, avoiding the
    per-character get()/add() of scan_number(). On success it fills token_buffer
    (as scan_number() does) and
    returns the token type. On anything it does not fully recognize as a
    well-formed number it makes no state change and returns
    token_type::uninitialized, so the caller falls back to scan_number(), which
    then produces the exact diagnostic. @a current is the first digit or the
    leading minus (already read); the remaining bytes are taken from the adapter.
    */
    token_type scan_number_bulk_contiguous()
    {
        // called right after scan_after_whitespace() read current (see
        // get_after_string_run()), so no unget is pending
        JSON_ASSERT(!next_unget);
        const std::size_t rem = ia.bulk_remaining();
        if (rem == 0)
        {
            // the first digit is the last input byte; let scan_number() finish
            return token_type::uninitialized;
        }
        // the byte before the next unread one is current (contiguous input)
        const char* const data = reinterpret_cast<const char*>(ia.bulk_data()) - 1;
        const std::size_t avail = rem + 1;

        // validate + classify the number extent (mirrors scan_number()'s grammar)
        // and accumulate the mantissa digits on the way, so that tokens with up
        // to 19 digits need no second pass for their value
        std::size_t i = 0;
        std::size_t dot_index = std::string::npos;
        token_type number_type = token_type::value_unsigned;
        std::uint64_t w = 0;
        if (data[0] == '-')
        {
            number_type = token_type::value_integer;
            i = 1; // avail >= 2: rem == 0 returned above
        }
        const std::size_t integer_begin = i;
        if (data[i] == '0')
        {
            ++i;
        }
        else if (data[i] >= '1' && data[i] <= '9')
        {
            i = accumulate_digits(data, i, avail, w);
        }
        else
        {
            return token_type::uninitialized;
        }
        std::size_t digit_count = i - integer_begin;
        std::size_t fraction_digits = 0;
        if (i < avail && data[i] == '.')
        {
            number_type = token_type::value_float;
            dot_index = i;
            ++i;
            if (i >= avail || !(data[i] >= '0' && data[i] <= '9'))
            {
                return token_type::uninitialized;
            }
            const std::size_t fraction_begin = i;
            i = accumulate_digits(data, i, avail, w);
            fraction_digits = i - fraction_begin;
            digit_count += fraction_digits;
        }
        // the mantissa ends here, whether or not an exponent part follows
        const std::size_t mantissa_end = i;
        std::int64_t exponent = 0;
        if (i < avail && (data[i] == 'e' || data[i] == 'E'))
        {
            number_type = token_type::value_float;
            ++i;
            bool negative_exponent = false;
            if (i < avail && (data[i] == '+' || data[i] == '-'))
            {
                negative_exponent = data[i] == '-';
                ++i;
            }
            if (i >= avail || !(data[i] >= '0' && data[i] <= '9'))
            {
                return token_type::uninitialized;
            }
            // saturated far beyond every range, see parse_float_exponent()
            constexpr std::int64_t saturation = 100000000000000000; // 10^17
            while (i < avail && data[i] >= '0' && data[i] <= '9')
            {
                if (exponent < saturation)
                {
                    exponent = (exponent * 10) + (data[i] - '0');
                }
                ++i;
            }
            exponent = negative_exponent ? -exponent : exponent;
        }
        const std::size_t len = i;
        if (number_may_continue(len == avail, std::integral_constant<bool, bulk_window> {}))
        {
            return token_type::uninitialized;
        }

        // reset() records where this token starts (for diagnostics), so it has
        // to run before the input position advances below
        reset();

        // An integer token needs no token_buffer: the SAX callbacks for
        // number_integer/number_unsigned take only the value, and the overflow
        // diagnostic rebuilds the text from the input. Convert straight from the
        // input buffer and leave token_buffer empty. (JSON_DIAGNOSTIC_POSITIONS
        // derives a number's start position from get_string().size(), so there
        // the token still has to be materialized.)
#if !JSON_DIAGNOSTIC_POSITIONS
        if (number_type != token_type::value_float)
        {
            // up to 18 digits always fit into std::uint64_t and std::int64_t
            const token_type integer_result = (digit_count <= 18)
                                              ? store_integer(number_type, w)
                                              : convert_integer(number_type, data, data + len);
            if (JSON_HEDLEY_LIKELY(integer_result != token_type::uninitialized))
            {
                bulk_consume(data + 1, len - 1);
                read_number_terminator(std::integral_constant<bool, bulk_window> {});
                return integer_result;
            }
            // The value does not fit an integer, so this token converts as a
            // float. Recording that here keeps convert_number() below from
            // repeating the integer attempt that just failed.
            number_type = token_type::value_float;
        }
#endif

        decimal_point_position = dot_index;

        bulk_consume(data + 1, len - 1);
        read_number_terminator(std::integral_constant<bool, bulk_window> {});

        // a float whose digits all fit into w converts from the accumulated
        // value; longer ones (and other float formats) take the general path
        if (number_type == token_type::value_float && digit_count <= 19)
        {
            float_significand s;
            s.w = w;
            s.exponent = exponent - static_cast<std::int64_t>(fraction_digits);
            s.negative = data[0] == '-';
            if (convert_accumulated_float(s, std::integral_constant<bool, has_native_float_format<number_float_t>::value> {}))
            {
                // the token text is only copied into token_buffer when
                // get_string() asks for it; the library's own SAX handlers
                // ignore it. A window into a stream may be refilled by the
                // next read, so there the text is copied right away.
                if (bulk_window)
                {
                    token_buffer.append(reinterpret_cast<const typename string_t::value_type*>(data), len);
                }
                else
                {
                    pending_number_text = data;
                    pending_number_length = len;
                }
                return token_type::value_float;
            }
        }

        // materialize the token exactly as scan_number() would. reset() already
        // cleared token_buffer, so append() fills it (assign() is avoided
        // because custom string_t types need not provide it)
        token_buffer.append(reinterpret_cast<const typename string_t::value_type*>(data), len);
        return convert_number(number_type, mantissa_end);
    }

    /// window adapter: a number that reaches the end of the window may continue
    /// after it, so scan_number() has to read it character by character
    static constexpr bool number_may_continue(bool at_end, std::true_type /*window*/) noexcept
    {
        return at_end;
    }

    /// the end of the block is the end of the input, which ends the number
    static constexpr bool number_may_continue(bool /*at_end*/, std::false_type /*window*/) noexcept
    {
        return false;
    }

    /// window adapter: read the character after a bulk-scanned number and unget
    /// it, as scan_number() does. The adapter is a stream that is handed back to
    /// the user, who must find the same input consumed either way.
    void read_number_terminator(std::true_type /*window*/)
    {
        get();
        unget();
    }

    /// the input is not handed back, so the terminator can stay unread
    void read_number_terminator(std::false_type /*window*/) const noexcept {}

    /// binary32/binary64: the value of a float token from its accumulated
    /// significand (see scan_number_bulk_contiguous())
    bool convert_accumulated_float(const float_significand& s, std::true_type /*native*/) noexcept
    {
        // accept() only needs to know that the value is finite (see the parser):
        // w < 10^19, so a value below 10^max_exponent10 cannot overflow, and a
        // value that underflows is a finite number as well. Only a token that
        // may overflow has to be converted to find out.
        if (JSON_HEDLEY_UNLIKELY(discard_values() && s.exponent + 19 <= std::numeric_limits<number_float_t>::max_exponent10))
        {
            value_float = 0;
            return true;
        }
        value_float = decimal_to_float<number_float_t>(s);
        return true;
    }

    /// other formats (e.g. x87 long double): not instantiated for them, as
    /// decimal_to_float() only supports binary32/binary64
    static bool convert_accumulated_float(const float_significand& /*s*/, std::false_type /*native*/) noexcept
    {
        return false;
    }

    /// the value of an integer token with at most 18 digits, accumulated in @a w
    token_type store_integer(token_type number_type, std::uint64_t w) noexcept
    {
        if (number_type == token_type::value_unsigned)
        {
            value_unsigned = static_cast<number_unsigned_t>(w);
            // reject values that do not round-trip into a narrower type
            return (static_cast<std::uint64_t>(value_unsigned) == w) ? token_type::value_unsigned : token_type::uninitialized;
        }
        const std::int64_t x = -static_cast<std::int64_t>(w);
        value_integer = static_cast<number_integer_t>(x);
        return (static_cast<std::int64_t>(value_integer) == x) ? token_type::value_integer : token_type::uninitialized;
    }

    /// contiguous input: try the number fast path, else the byte-path scanner
    token_type scan_number_dispatch(std::true_type /*bulk*/)
    {
        const token_type t = scan_number_bulk_contiguous();
        return (t != token_type::uninitialized) ? t : scan_number();
    }

    /// streaming input: always use the byte-path scanner
    token_type scan_number_dispatch(std::false_type /*bulk*/)
    {
        return scan_number();
    }

    /*!
    @param[in] rest         the literal text after its first character, which
                            is current (its length is a template parameter, so
                            that the comparison of the contiguous fast path is
                            a fixed-size load, not a call of memcmp)
    @param[in] return_type  the token type to return on success
    */
    template<std::size_t N>
    JSON_HEDLEY_NEVER_INLINE token_type scan_literal(const char (&rest)[N], token_type return_type) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        constexpr std::size_t length = N - 1;
        if (scan_literal_bulk(rest, length, std::integral_constant<bool, bulk_scan> {}))
        {
            return return_type;
        }
        for (std::size_t i = 0; i < length; ++i)
        {
            if (JSON_HEDLEY_UNLIKELY(char_traits<char_type>::to_char_type(get()) != static_cast<char_type>(rest[i])))
            {
                error_message = "invalid literal";
                error_cause = error_kind::other;
                return token_type::parse_error;
            }
        }
        return return_type;
    }

    /// contiguous input: compare the rest of a literal at once; false (and
    /// nothing consumed) if it does not match, so that the byte path reports
    /// the error at the right character
    JSON_HEDLEY_ALWAYS_INLINE bool scan_literal_bulk(const char* rest, const std::size_t length, std::true_type /*bulk*/)
    {
        // called right after scan_after_whitespace() read current (see
        // get_after_string_run()), so no unget is pending
        JSON_ASSERT(!next_unget);
        if (ia.bulk_remaining() < length
                || std::memcmp(ia.bulk_data(), rest, length) != 0)
        {
            return false;
        }
        bulk_consume(reinterpret_cast<const char*>(ia.bulk_data()), length);
        current = static_cast<char_int_type>(static_cast<unsigned char>(rest[length - 1]));
        return true;
    }

    /// streaming input: no bulk fast path
    bool scan_literal_bulk(const char* /*rest*/, const std::size_t /*length*/, std::false_type /*bulk*/) const noexcept
    {
        return false;
    }

    /////////////////////
    // input management
    /////////////////////

    /// reset token_buffer; current character is beginning of token
    void reset() noexcept
    {
        token_buffer.clear();
        pending_number_text = nullptr;
        decimal_point_position = std::string::npos;

#if JSON_DIAGNOSTIC_POSITIONS
        // the first character of the token has already been read, hence the -1
        token_start_position = get_chars_read_total() - 1;
#endif

        note_token_start(std::integral_constant<bool, lazy_token_string> {});
    }

    /// seekable adapter: remember where the current token starts so it can be
    /// reconstructed from the input on error; current has already been
    /// consumed, hence the -1
    void note_token_start(std::true_type /*lazy*/)
    {
        note_token_start_lazy(std::integral_constant<bool, adapter_token> {});
    }

    void note_token_start_lazy(std::false_type /*adapter_token*/) noexcept
    {
        token_string_start = ia.get_consumed_count() - 1;
    }

    /// token-tracking adapter: start tracking the token at the first character
    void begin_token(std::true_type /*adapter_token*/) noexcept
    {
        ia.begin_token();
    }

    void begin_token(std::false_type /*adapter_token*/) const noexcept {}

    /// token-tracking adapter: the token starts with the current character
    void note_token_start_lazy(std::true_type /*adapter_token*/)
    {
        ia.mark_token_start(current);
    }

    /// streaming adapter: start copying the token eagerly, beginning with the
    /// already-read first character
    void note_token_start(std::false_type /*lazy*/) noexcept
    {
        token_string.clear();
        token_string.push_back(char_traits<char_type>::to_char_type(current));
    }

    /*
    @brief get next character from the input

    This function provides the interface to the used input adapter. It does
    not throw in case the input reached EOF, but returns a
    `char_traits<char>::eof()` in that case.  Stores the scanned characters
    for use in error messages.

    @return character read from the input
    */
    char_int_type get()
    {
        advance_position();

        if (next_unget)
        {
            // only reset the next_unget variable and work with current
            next_unget = false;
        }
        else
        {
            current = ia.get_character();
        }

        return track_after_read();
    }

    /// shared head of get() / get_ignoring_pending_unget(): bump the
    /// per-character position counters (line-count-on-'\n' bookkeeping is
    /// handled afterwards, in track_after_read(), once `current` is known)
    void advance_position() noexcept
    {
        advance_position_impl(std::integral_constant<bool, lazy_position> {});
    }

    /// seekable adapter: the position is derived from the adapter on demand
    void advance_position_impl(std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: count the character
    void advance_position_impl(std::false_type /*lazy*/) noexcept
    {
        ++position.chars_read_total;
        ++position.chars_read_current_line;
    }

    /// shared tail of get() / get_ignoring_pending_unget(): capture the
    /// character for error messages (if needed) and update line/column
    /// bookkeeping for the character now in `current`
    char_int_type track_after_read()
    {
        // seekable adapters reconstruct the token lazily on error (see
        // get_token_string), so the eager per-character copy is skipped
        capture_char(std::integral_constant<bool, lazy_token_string> {});
        track_newline(std::integral_constant<bool, lazy_position> {});
        return current;
    }

    /// seekable adapter: lines are counted on demand in get_position()
    void track_newline(std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: start a new line after reading a newline
    void track_newline(std::false_type /*lazy*/) noexcept
    {
        if (current == '\n')
        {
            ++position.lines_read;
            // remember the column the newline was read at: chars_read_current_line
            // is about to be cleared, and a matching unget() cannot reconstruct it
            chars_read_before_newline = position.chars_read_current_line;
            position.chars_read_current_line = 0;
        }
    }

    /*!
    @brief like get(), but for call sites that can prove no unget() is pending

    get() has to check the `next_unget` flag on every call, because a
    previous token may have ended with unget() (e.g. scan_number() always
    ungets the character that terminated the number, so the next call to
    scan() can see it again). skip_whitespace() reads that first,
    possibly-ungotten character via a plain get(), but every further
    character it reads is guaranteed to be a fresh read: nothing between
    those calls invokes unget(). This variant skips the (otherwise always
    false) next_unget branch for those calls; it is not a general
    replacement for get().
    */
    char_int_type get_ignoring_pending_unget()
    {
        JSON_ASSERT(!next_unget);

        advance_position();
        current = ia.get_character();

        return track_after_read();
    }

    /// seekable adapter: nothing to capture, the token is rebuilt on error
    void capture_char(std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: copy the scanned character into token_string
    void capture_char(std::false_type /*lazy*/)
    {
        if (JSON_HEDLEY_LIKELY(current != char_traits<char_type>::eof()))
        {
            token_string.push_back(char_traits<char_type>::to_char_type(current));
        }
    }

    /*!
    @brief unget current character (read it again on next get)

    We implement unget by setting variable next_unget to true. The input is not
    changed - we just simulate ungetting by modifying chars_read_total,
    chars_read_current_line, and token_string. The next call to get() will
    behave as if the unget character is read again. With lazy_position, the
    pending next_unget is all get_chars_read_total() needs.
    */
    void unget()
    {
        next_unget = true;
        unget_position(std::integral_constant<bool, lazy_position> {});
        uncapture_char(std::integral_constant<bool, lazy_token_string> {});
    }

    /// seekable adapter: get_chars_read_total() accounts for next_unget
    void unget_position(std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: step the counters back over the ungotten character
    void unget_position(std::false_type /*lazy*/) noexcept
    {
        --position.chars_read_total;

        // in case we "unget" a newline, we have to also decrement the lines_read
        // and restore the column that get() cleared when it saw the newline;
        // chars_read_current_line == 0 can only mean the last get() read one
        if (position.chars_read_current_line == 0)
        {
            if (position.lines_read > 0)
            {
                --position.lines_read;
            }

            // chars_read_before_newline counts the newline itself, which is the
            // character being ungotten, hence the -1
            position.chars_read_current_line = (chars_read_before_newline > 0)
                                               ? chars_read_before_newline - 1
                                               : 0;
        }
        else
        {
            --position.chars_read_current_line;
        }
    }

    /// adapter without lookahead: nothing to do (see release_lookahead)
    void release_lookahead_impl(std::false_type /*can_release*/) const noexcept {}

    /// adapter with lookahead: leave the character in the input instead
    void release_lookahead_impl(std::true_type /*can_release*/)
    {
        if (next_unget)
        {
            // the character is read from the input again rather than replayed
            // from current, so the adapter must not step over it
            next_unget = false;
            ia.release_lookahead();
        }
    }

    /// seekable adapter: nothing was captured, so nothing to undo
    void uncapture_char(std::true_type /*lazy*/) const noexcept {}

    /// streaming adapter: drop the character copied by the matching get()
    void uncapture_char(std::false_type /*lazy*/)
    {
        if (JSON_HEDLEY_LIKELY(current != char_traits<char_type>::eof()))
        {
            JSON_ASSERT(!token_string.empty());
            token_string.pop_back();
        }
    }

    /// add a character to token_buffer
    void add(char_int_type c)
    {
        token_buffer.push_back(static_cast<typename string_t::value_type>(c));
    }

    /// add a character of a string token; accept() checks the string but does
    /// not keep its value (@a keep is false)
    void add_string_char(std::true_type /*keep*/, char_int_type c)
    {
        token_buffer.push_back(static_cast<typename string_t::value_type>(c));
    }

    static void add_string_char(std::false_type /*keep*/, char_int_type /*c*/) noexcept {}

    /// add the UTF-8 bytes of a code point from a \\u escape to a string token
    void add_codepoint(std::true_type /*keep*/, int codepoint)
    {
        encode_utf8(static_cast<std::uint32_t>(codepoint), [this](std::uint32_t byte)
        {
            add(static_cast<char_int_type>(byte));
        });
    }

    static void add_codepoint(std::false_type /*keep*/, int /*codepoint*/) noexcept {}

    /// append a run of ordinary string characters (see get_after_string_run())
    void append_string_run(std::true_type /*keep*/, const unsigned char* data, std::size_t n)
    {
        token_buffer.append(reinterpret_cast<const typename string_t::value_type*>(data), n);
    }

    static void append_string_run(std::false_type /*keep*/, const unsigned char* /*data*/, std::size_t /*n*/) noexcept {}

  public:
    /////////////////////
    // value getters
    /////////////////////

    /// return integer value
    constexpr number_integer_t get_number_integer() const noexcept
    {
        return value_integer;
    }

    /// return unsigned integer value
    constexpr number_unsigned_t get_number_unsigned() const noexcept
    {
        return value_unsigned;
    }

    /// return floating-point value
    constexpr number_float_t get_number_float() const noexcept
    {
        return value_float;
    }

    /// return current string value
    string_t& get_string()
    {
        if (pending_number_text != nullptr)
        {
            token_buffer.append(reinterpret_cast<const typename string_t::value_type*>(pending_number_text), pending_number_length);
            pending_number_text = nullptr;
        }
        // a number token holds '.' regardless of the locale (#4084)
        return token_buffer;
    }

    /// the value of a string token (key or string), which never has pending
    /// number text, so get_string()'s check is not needed
    string_t& get_string_token() noexcept
    {
        JSON_ASSERT(pending_number_text == nullptr);
        return token_buffer;
    }

    /// the text of a float token for a SAX handler that ignores it (the
    /// library's own handlers): empty, without copying the token
    const string_t& get_ignored_number_text() const noexcept
    {
        return token_buffer;
    }

    /////////////////////
    // diagnostics
    /////////////////////

    /*!
    @brief return the number of characters read so far

    Unlike get_position(), this is O(1) for all adapters, so it may be called
    for every value (JSON_DIAGNOSTIC_POSITIONS).
    */
    std::size_t get_chars_read_total() const noexcept
    {
        return get_chars_read_total_impl(std::integral_constant<bool, lazy_position> {});
    }

    /// return position of last read token
    position_t get_position() const
    {
        return get_position_impl(std::integral_constant<bool, lazy_position> {});
    }

    /*!
    @brief pass a pending simulated unget on to the input

    unget() only rewinds the lexer's own bookkeeping, so the character that
    terminated the last token (e.g. the character after a number) would still
    be stepped over when the input adapter is done. Callers that hand the
    input back to the user afterwards - operator>> and non-strict sax_parse -
    call this once when scanning is done, so that the input is positioned
    right after the value.

    Adapters without lookahead (see input_adapter_supports_lookahead) are not
    handed back to the user, so this is a no-op for them. Without
    JSON_PRECISE_STREAM_POSITION, no adapter has lookahead, so this is always a
    no-op and the terminating character stays consumed.

    Scanning may continue after this call: @a next_unget is cleared, and the
    character is read from the input again instead of being replayed from
    @a current. A pending unget of EOF needs no special case, because reaching
    EOF leaves no lookahead to release.
    */
    void release_lookahead()
    {
        release_lookahead_impl(std::integral_constant<bool, can_release_lookahead> {});
    }

#if JSON_DIAGNOSTIC_POSITIONS
    /// return the offset of the first character of the last read token; unlike
    /// the token's parsed value, this accounts for escape sequences
    constexpr std::size_t get_token_start_position() const noexcept
    {
        return token_start_position;
    }
#endif

  private:
    /// seekable adapter: every get() either read from the adapter (including
    /// reads at EOF, which get() counts as characters as well) or replayed an
    /// ungotten character, so the count is the adapter's read count minus a
    /// still pending unget
    std::size_t get_chars_read_total_impl(std::true_type /*lazy*/) const noexcept
    {
        return ia.get_read_count() - (next_unget ? 1u : 0u);
    }

    /// streaming adapter: the counter is maintained by get() and unget()
    std::size_t get_chars_read_total_impl(std::false_type /*lazy*/) const noexcept
    {
        return position.chars_read_total;
    }

    /// seekable adapter: count the lines in the consumed input. Only the
    /// input consumed since the previous call is scanned, so a parse that
    /// reports many errors (a SAX parser recovering from them) stays linear
    /// in the input instead of rescanning it for every error.
    position_t get_position_impl(std::true_type /*lazy*/) const
    {
        position_t result;
        result.chars_read_total = get_chars_read_total();
        // reads at EOF count as characters but are not part of the input
        const std::size_t consumed = (std::min)(result.chars_read_total, ia.get_consumed_count());
        if (JSON_HEDLEY_UNLIKELY(consumed < position_cache.consumed))
        {
            // the consumed input never shrinks; recount from the start if it did
            position_cache = {};
        }
        position_cache.lines += ia.count_consumed_lines(position_cache.consumed, consumed, position_cache.line_start);
        position_cache.consumed = consumed;
        result.lines_read = position_cache.lines;
        result.chars_read_current_line = result.chars_read_total - position_cache.line_start;
        return result;
    }

    /// streaming adapter: the position is maintained by get() and unget()
    position_t get_position_impl(std::false_type /*lazy*/) const noexcept
    {
        return position;
    }

  public:
    /// seekable adapter: rebuild the last read token from the input on demand
    const std::vector<char_type>& collect_token_chars(std::vector<char_type>& out, std::true_type /*lazy*/) const
    {
        return collect_token_chars_lazy(out, std::integral_constant<bool, adapter_token> {});
    }

    /// token-tracking adapter: the adapter hands out everything read since
    /// mark_token_start(), except a pending unget (see below)
    const std::vector<char_type>& collect_token_chars_lazy(std::vector<char_type>& out, std::true_type /*adapter_token*/) const
    {
        const bool pending_real_unget = next_unget && current != char_traits<char_type>::eof();
        ia.copy_token(out, pending_real_unget);
        return out;
    }

    const std::vector<char_type>& collect_token_chars_lazy(std::vector<char_type>& out, std::false_type /*adapter_token*/) const
    {
        // a pending unget of a real (non-EOF) character means that character
        // was consumed from the input but is not part of the token; EOF is
        // never consumed, so it must not be subtracted (mirrors unget())
        const bool pending_real_unget = next_unget && current != char_traits<char_type>::eof();
        const std::size_t stop = ia.get_consumed_count() - (pending_real_unget ? 1u : 0u);
        if (JSON_HEDLEY_LIKELY(stop >= token_string_start))
        {
            // only the beginning and the end of a long token are shown (see
            // get_token_string), so copy only these
            constexpr std::size_t head = token_text_buffer<char_type>::head();
            constexpr std::size_t tail = token_text_buffer<char_type>::tail();
            if (stop - token_string_start > head + tail)
            {
                ia.copy_consumed_range(token_string_start, token_string_start + head, out);
                ia.copy_consumed_range(stop - tail, stop, out);
            }
            else
            {
                ia.copy_consumed_range(token_string_start, stop, out);
            }
        }
        return out;
    }

    /// streaming adapter: the token was copied eagerly while scanning
    const std::vector<char_type>& collect_token_chars(std::vector<char_type>& out, std::false_type /*lazy*/) const
    {
        token_string.copy_to(out);
        return out;
    }

    /// return the last read token (for errors only).  Will never contain EOF
    /// (an arbitrary value that is not a valid char value, often -1), because
    /// 255 may legitimately occur.  May contain NUL, which should be escaped.
    std::string get_token_string() const
    {
        std::vector<char_type> reconstructed;
        const std::vector<char_type>& chars = collect_token_chars(reconstructed, std::integral_constant<bool, lazy_token_string> {});

        // a long token is shown by its first and its last head() characters;
        // the buffers that keep it while it is read keep no more than these
        // and a few more (see token_text_buffer)
        constexpr std::size_t shown = token_text_buffer<char_type>::head();
        std::string result;
        if (chars.size() > 2 * shown)
        {
            // the lexer reads bytes (wide characters arrive as UTF-8), so
            // move both cuts to character boundaries to keep the message
            // valid UTF-8; this only shortens the two parts
            const auto head_end = chars.begin() + static_cast<std::ptrdiff_t>(length_without_partial_utf8_at_end(chars.data(), shown));
            const auto tail_begin = chars.end() - static_cast<std::ptrdiff_t>(shown);
            append_escaped(result, chars.begin(), head_end);
            result += "...";
            append_escaped(result, tail_begin + static_cast<std::ptrdiff_t>(partial_utf8_length_at_start(&*tail_begin)), chars.end());
        }
        else
        {
            append_escaped(result, chars.begin(), chars.end());
        }
        return result;
    }

  private:
    /// whether @a c is a UTF-8 continuation byte
    static bool is_utf8_continuation(const char_type c) noexcept
    {
        return (static_cast<unsigned char>(c) & 0xC0u) == 0x80u;
    }

    /*!
    @brief the length of the first @a n characters at @a data without a UTF-8
           character that begins there but does not end there

    Looks only at the last 4 of these characters: in valid UTF-8, at most 3
    bytes of a character can be before the cut.
    */
    static std::size_t length_without_partial_utf8_at_end(const char_type* data, const std::size_t n) noexcept
    {
        std::size_t lead = n - 1;
        while (lead > n - 4 && is_utf8_continuation(data[lead]))
        {
            --lead;
        }
        const auto c = static_cast<unsigned char>(data[lead]);
        std::size_t length = 1;
        if (c >= 0xF0u)
        {
            length = 4;
        }
        else if (c >= 0xE0u)
        {
            length = 3;
        }
        else if (c >= 0xC0u)
        {
            length = 2;
        }
        return lead + length > n ? lead : n;
    }

    /// the number of UTF-8 continuation bytes (at most 3) at the start of @a data, which
    /// belong to a character that begins before it
    static std::size_t partial_utf8_length_at_start(const char_type* data) noexcept
    {
        std::size_t skip = 0;
        while (skip < 3 && is_utf8_continuation(data[skip]))
        {
            ++skip;
        }
        return skip;
    }

    /// append the characters [first, last) to @a result, escaping control characters
    template<typename Iterator>
    static void append_escaped(std::string& result, Iterator first, Iterator last)
    {
        for (; first != last; ++first)
        {
            const auto c = *first;
            if (static_cast<unsigned char>(c) <= '\x1F')
            {
                // escape control characters
                std::array<char, 9> cs{{}};
                static_cast<void>((std::snprintf)(cs.data(), cs.size(), "<U+%.4X>", static_cast<unsigned char>(c))); // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
                result += cs.data();
            }
            else
            {
                // add character as is
                result.push_back(static_cast<std::string::value_type>(c));
            }
        }
    }

  public:

    /// return syntax error message
    JSON_HEDLEY_RETURNS_NON_NULL
    constexpr const char* get_error_message() const noexcept
    {
        return error_message;
    }

    /////////////////////
    // actual scanner
    /////////////////////

    /*!
    @brief skip the UTF-8 byte order mark
    @return true iff there is no BOM or the correct BOM has been skipped
    */
    bool skip_bom()
    {
        if (get() == 0xEF)
        {
            // check if we completely parse the BOM
            return get() == 0xBB && get() == 0xBF;
        }

        // the first character is not the beginning of the BOM; unget it to
        // process is later
        unget();
        return true;
    }

    /// whether `current` is one of the four JSON whitespace characters
    bool current_is_whitespace() const noexcept
    {
        return current == ' ' || current == '\t' || current == '\n' || current == '\r';
    }

    void skip_whitespace()
    {
        // the first character may be a pending unget() left over from the
        // previous token (see get_ignoring_pending_unget()); every
        // subsequent character read by this loop is guaranteed fresh, since
        // nothing below calls unget()
        get();

        if (!current_is_whitespace())
        {
            return;
        }

        // this is written as an if-guarded do-while (rather than a plain
        // while loop) because that shape is what lets both GCC and Clang
        // keep the input adapter's read pointer in a register across
        // iterations; the equivalent while-loop measurably defeated that
        // optimization in testing, turning long whitespace runs (e.g. the
        // indentation of pretty-printed JSON) from a register-only loop
        // into one that reloads the pointer from memory every character
        do
        {
            if (current == '\n')
            {
                skip_indentation(std::integral_constant<bool, bulk_scan> {});
            }
            get_ignoring_pending_unget();
        }
        while (current_is_whitespace());
    }

    /*!
    @brief contiguous input: skip the space indentation that follows a newline
           8 bytes at a time

    Pretty-printed JSON indents every line with a run of spaces, which the loop
    in skip_whitespace() would otherwise read one character at a time. The
    spaces are skipped 8 bytes at a time; the last 7 bytes of the input and any
    other whitespace are left to that loop. Skipping bypasses get();
    bulk_consume() does its bookkeeping.
    */
    void skip_indentation(std::true_type /*bulk*/)
    {
        JSON_ASSERT(!next_unget);
        const std::size_t remaining = ia.bulk_remaining();
        if (remaining < 8)
        {
            return;
        }
        const char* const data = reinterpret_cast<const char*>(ia.bulk_data());
        std::size_t pos = 0;
        for (; pos + 8 <= remaining; pos += 8)
        {
            // little-endian, so the first byte is the lowest
            const std::uint64_t non_space = read_eight_bytes(data + pos) ^ 0x2020202020202020ull;
            if (non_space != 0)
            {
                // skip the spaces before the first other byte of this word
                pos += static_cast<std::size_t>(count_trailing_zeros(non_space)) / 8;
                break;
            }
        }
        bulk_consume(data, pos);
    }

    /// streaming input: no bulk fast path
    void skip_indentation(std::false_type /*bulk*/) const noexcept {}

    token_type scan()
    {
        // initially, skip the BOM
        if (get_chars_read_total() == 0 && !skip_bom())
        {
            error_message = "invalid BOM; must be 0xEF 0xBB 0xBF if given";
            error_cause = error_kind::other;
            return token_type::parse_error;
        }

        // read the next character and ignore whitespace
        skip_whitespace();

        return scan_after_whitespace();
    }

    /*!
    @brief scan the next token when the caller expects a separator (':' or
           ',') most of the time

    After an object key the next token is almost always ':', after a value
    inside an object or array almost always ','. Testing for that character
    first is a compare and a well-predicted branch, where the switch in
    scan_after_whitespace() is an indirect jump through a table. Anything else
    goes through the switch, so the result is the same as scan()'s.

    May only be called after scan() has run once (the BOM check is skipped).
    */
    token_type scan_expecting(token_type expected_type)
    {
        JSON_ASSERT(expected_type == token_type::name_separator || expected_type == token_type::value_separator);
        JSON_ASSERT(get_chars_read_total() > 0);
        const char_int_type expected_char = static_cast<unsigned char>((expected_type == token_type::name_separator) ? ':' : ',');
        skip_whitespace();
        if (JSON_HEDLEY_LIKELY(current == expected_char))
        {
            return expected_type;
        }
        return scan_after_whitespace();
    }

  private:
    /// the part of scan() after the leading whitespace: skip comments and
    /// scan the token that starts with current
    token_type scan_after_whitespace()
    {
        // ignore comments
        while (ignore_comments && current == '/')
        {
            if (!scan_comment())
            {
                return token_type::parse_error;
            }

            // skip following whitespace
            skip_whitespace();
        }

        switch (current)
        {
            // structural characters
            case '[':
                return token_type::begin_array;
            case ']':
                return token_type::end_array;
            case '{':
                return token_type::begin_object;
            case '}':
                return token_type::end_object;
            case ':':
                return token_type::name_separator;
            case ',':
                return token_type::value_separator;

            // literals
            // (the text after the first character; no local arrays, which
            // would give this function a stack canary on every token)
            case 't':
                return scan_literal("rue", token_type::literal_true);
            case 'f':
                return scan_literal("alse", token_type::literal_false);
            case 'n':
                return scan_literal("ull", token_type::literal_null);

            // string
            case '\"':
                // accept() (DiscardValues) checks strings without copying them
                // into token_buffer
                return scan_string(keep_strings {});

            // number
            case '-':
            case '0':
            case '1':
            case '2':
            case '3':
            case '4':
            case '5':
            case '6':
            case '7':
            case '8':
            case '9':
                return scan_number_dispatch(std::integral_constant<bool, bulk_scan> {});

#if !JSON_STRICT_NUL_HANDLING
            case '\0':
#endif
            // end of input; by default, a null byte is also treated as end of
            // input for backwards compatibility (see JSON_STRICT_NUL_HANDLING
            // to opt into rejecting a null byte in the input instead)
            case char_traits<char_type>::eof():
                return token_type::end_of_input;

            // error
            default:
                error_message = "invalid literal";
                error_cause = error_kind::other;
                return token_type::parse_error;
        }
    }

  public:
    /////////////////////
    // error recovery
    /////////////////////

    /*!
    @brief make the best of the token that scan() rejected

    Called by the parser after scan() returned token_type::parse_error and the
    SAX parser asked to recover from the error (see #3989). Keeps what can be
    read of the token and skips the rest:

    - A string keeps its characters. An unknown escape stands for the escaped
      character itself (as in JavaScript), an invalid Unicode escape and ill-formed
      UTF-8 become U+FFFD, and a control character is kept. A line break or the
      end of the input ends a string that lacks its closing quote.
    - A number keeps its longest valid prefix, e.g. `1` for `1.` or `1e+`.
    - A block comment that is not closed runs to the end of the input.
    - Anything else is skipped.

    The rest of an invalid token is skipped up to the next delimiter
    (whitespace, a structural character, or a quote). A delimiter that the
    invalid token consumed is returned to the input, so that the next scan()
    reads it.

    @return token_type::value_string or a number token type if a string or a
            number could be read, token_type::end_of_input for a block comment
            that is not closed, token_type::uninitialized otherwise
    */
    token_type recover_token()
    {
        const resume_kind resume = string_error_resume;
        const int codepoint = string_error_codepoint;
        string_error_resume = resume_kind::character;
        string_error_codepoint = -1;

        const error_kind cause = error_cause;
        error_cause = error_kind::other;

        switch (cause)
        {
            case error_kind::string:
            case error_kind::string_invalid_escape:
            case error_kind::string_ill_formed_utf8:
                return recover_string(cause, resume, codepoint);

            case error_kind::number:
                return recover_number();

            case error_kind::unclosed_comment:
                // the comment runs to the end of the input
                return token_type::end_of_input;

            case error_kind::other:
            default:
                skip_to_delimiter();
                return token_type::uninitialized;
        }
    }

    /*!
    @brief return the token that scan() read last to the input, so that the
           next scan() reads it again

    Called by the parser when recovering from an error. The token must be a
    single character (',', ':', '[', ']', '{', or '}') or the end of the
    input, and scan() must have read it last.
    */
    void unget_token()
    {
        JSON_ASSERT(!next_unget);
        unget();
    }

    /*!
    @brief let the token string for the next error begin at the current character

    The token string of an error reaches back to the beginning of the last
    string or number. After an error, the parser calls this function so that
    the next error does not report (and, with many errors, copy) everything
    read since then.

    @param[in] after_number  whether the last token was a number. scan_number()
               puts back the character that ends the number, but the bulk path
               does not read it: the current character then still belongs to
               the number, and the token string begins at the next one.
    */
    void restart_token_string(const bool after_number)
    {
        const bool with_current = !next_unget && !after_number && current != char_traits<char_type>::eof();
        restart_token_string_impl(with_current, std::integral_constant<bool, lazy_token_string> {});
    }

  private:
    /// how recover_string() continues after the error scan_string() reported
    enum class resume_kind : std::uint8_t
    {
        /// current is the next character of the string (or the end of input)
        character,
        /// current is the character escaped by the preceding backslash
        escaped_character,
        /// current is the last character of a complete escape
        after_escape
    };

    /// what kind of token scan() rejected, which decides how recover_token() repairs it
    enum class error_kind : std::uint8_t
    {
        /// anything not listed below; skipped up to the next delimiter
        other,
        /// a string
        string,
        /// a string with an invalid Unicode escape, which becomes U+FFFD
        string_invalid_escape,
        /// a string with ill-formed UTF-8, which becomes U+FFFD
        string_ill_formed_utf8,
        /// a number
        number,
        /// a block comment that is not closed
        unclosed_comment
    };

    /// whether current ends an invalid token (see recover_token())
    bool current_is_delimiter() const noexcept
    {
        switch (current)
        {
            case ' ':
            case '\t':
            case '\n':
            case '\r':
            case '[':
            case ']':
            case '{':
            case '}':
            case ',':
            case ':':
            case '\"':
#if !JSON_STRICT_NUL_HANDLING
            case '\0':
#endif
            case char_traits<char_type>::eof():
                return true;

            case '/':
                return ignore_comments;

            default:
                return false;
        }
    }

    /// skip the rest of an invalid token and return its delimiter to the input
    void skip_to_delimiter()
    {
        while (!current_is_delimiter())
        {
            get();
        }

        if (current != char_traits<char_type>::eof())
        {
            unget();
        }
    }

    /// append U+FFFD REPLACEMENT CHARACTER to token_buffer
    void add_replacement_character()
    {
        add_codepoint(0xFFFD);
    }

    /// append the UTF-8 encoding of @a codepoint (not a surrogate) to token_buffer
    void add_codepoint(const int codepoint)
    {
        JSON_ASSERT(0x00 <= codepoint && codepoint <= 0x10FFFF);
        encode_utf8(static_cast<std::uint32_t>(codepoint), [this](std::uint32_t byte)
        {
            add(static_cast<char_int_type>(byte));
        });
    }

    /// append a code point read from a Unicode escape; a surrogate becomes U+FFFD
    void add_escaped_codepoint(const int codepoint)
    {
        if (0xD800 <= codepoint && codepoint <= 0xDFFF)
        {
            add_replacement_character();
        }
        else
        {
            add_codepoint(codepoint);
        }
    }

    /*!
    @brief remove an incomplete UTF-8 sequence from the end of token_buffer

    next_byte_in_range() adds the bytes of a sequence as it checks them, so
    when it rejects a byte, the beginning of the sequence is already in
    token_buffer, which otherwise holds only complete sequences.

    @return whether an incomplete sequence was removed
    */
    bool remove_incomplete_utf8_sequence()
    {
        std::size_t lead = token_buffer.size();
        std::size_t continuation_bytes = 0;
        while (lead > 0 && continuation_bytes < 3
                && (static_cast<unsigned char>(token_buffer[lead - 1]) & 0xC0u) == 0x80u)
        {
            --lead;
            ++continuation_bytes;
        }
        if (lead == 0)
        {
            return false;
        }

        const auto lead_byte = static_cast<unsigned char>(token_buffer[lead - 1]);
        std::size_t expected = 0;
        if (lead_byte >= 0xF0)
        {
            expected = 3;
        }
        else if (lead_byte >= 0xE0)
        {
            expected = 2;
        }
        else if (lead_byte >= 0xC0)
        {
            expected = 1;
        }
        if (continuation_bytes >= expected)
        {
            return false;
        }

        token_buffer.resize(lead - 1);
        return true;
    }

    /*!
    @brief read the UTF-8 sequence that begins with current, which is not ASCII
    @return whether the next character must be read; false if current still
            needs to be handled, because it does not belong to the sequence
    */
    bool recover_utf8_sequence()
    {
        // the number of continuation bytes and the range of the first one;
        // see the ranges in scan_string()
        std::size_t count = 0;
        char_int_type low = 0x80;
        char_int_type high = 0xBF;
        if (current >= 0xC2 && current <= 0xDF)
        {
            count = 1;
        }
        else if (current >= 0xE0 && current <= 0xEF)
        {
            count = 2;
            low = (current == 0xE0) ? 0xA0 : 0x80;
            high = (current == 0xED) ? 0x9F : 0xBF;
        }
        else if (current >= 0xF0 && current <= 0xF4)
        {
            count = 3;
            low = (current == 0xF0) ? 0x90 : 0x80;
            high = (current == 0xF4) ? 0x8F : 0xBF;
        }
        else
        {
            // an ill-formed byte
            add_replacement_character();
            return true;
        }

        const std::size_t start = token_buffer.size();
        add(current);
        for (std::size_t i = 0; i < count; ++i)
        {
            get();
            if (current < low || current > high)
            {
                token_buffer.resize(start);
                add_replacement_character();
                return false;
            }
            add(current);
            low = 0x80;
            high = 0xBF;
        }
        return true;
    }

    /*!
    @brief read the low surrogate that must follow the high surrogate @a high
    @return whether the next character must be read; false if current still
            needs to be handled
    */
    bool recover_low_surrogate(int high)
    {
        while (true)
        {
            if (get() != '\\')
            {
                add_replacement_character();
                return false;
            }
            if (get() != 'u')
            {
                add_replacement_character();
                // not 'u', so this does not come back here
                return recover_escape();
            }

            const int low = get_codepoint();
            if (low == -1)
            {
                add_replacement_character();
                return false;
            }
            if (0xDC00 <= low && low <= 0xDFFF)
            {
                add_codepoint(combine_surrogates(high, low));
                return true;
            }

            // high has no low surrogate
            add_replacement_character();
            if (low < 0xD800 || low > 0xDBFF)
            {
                add_codepoint(low);
                return true;
            }
            // another high surrogate
            high = low;
        }
    }

    /*!
    @brief read the escape whose backslash was read; current is the escaped character
    @return whether the next character must be read; false if current still
            needs to be handled
    */
    bool recover_escape()
    {
        switch (current)
        {
            case '\"':
                add('\"');
                return true;
            case '\\':
                add('\\');
                return true;
            case '/':
                add('/');
                return true;
            case 'b':
                add('\b');
                return true;
            case 'f':
                add('\f');
                return true;
            case 'n':
                add('\n');
                return true;
            case 'r':
                add('\r');
                return true;
            case 't':
                add('\t');
                return true;

            case 'u':
            {
                const int codepoint = get_codepoint();
                if (codepoint == -1)
                {
                    add_replacement_character();
                    return false;
                }
                if (0xD800 <= codepoint && codepoint <= 0xDBFF)
                {
                    return recover_low_surrogate(codepoint);
                }
                add_escaped_codepoint(codepoint);
                return true;
            }

            // an unknown escape stands for the escaped character
            default:
                return false;
        }
    }

    /*!
    @brief read the rest of a string after scan_string() rejected it

    token_buffer holds what scan_string() read before the error. See
    recover_token() for how errors are repaired.

    @param[in] cause      the kind of error scan_string() reported
    @param[in] resume     how to continue, see resume_kind
    @param[in] codepoint  for a high surrogate followed by an escape of another
                          code point: that code point; -1 otherwise
    */
    token_type recover_string(const error_kind cause, const resume_kind resume, const int codepoint)
    {
        // whether the next character must be read before it can be handled
        bool fetch = false;

        if (cause == error_kind::string_invalid_escape
                || (cause == error_kind::string_ill_formed_utf8 && remove_incomplete_utf8_sequence()))
        {
            add_replacement_character();
        }

        switch (resume)
        {
            case resume_kind::escaped_character:
                fetch = recover_escape();
                break;
            case resume_kind::after_escape:
                if (0xD800 <= codepoint && codepoint <= 0xDBFF)
                {
                    fetch = recover_low_surrogate(codepoint);
                }
                else
                {
                    if (codepoint != -1)
                    {
                        add_escaped_codepoint(codepoint);
                    }
                    fetch = true;
                }
                break;
            case resume_kind::character:
            default:
                break;
        }

        while (true)
        {
            if (fetch)
            {
                get();
            }
            fetch = true;

            switch (current)
            {
                case '\"':
                // a line break or the end of the input ends a string that
                // lacks its closing quote
                case '\n':
                case '\r':
                case char_traits<char_type>::eof():
                    return token_type::value_string;

#if !JSON_STRICT_NUL_HANDLING
                case '\0':
                    // the end of the input, see scan()
                    unget();
                    return token_type::value_string;
#endif

                case '\\':
                    get();
                    fetch = recover_escape();
                    break;

                default:
                    if (current < 0x80)
                    {
                        // including control characters
                        add(current);
                    }
                    else
                    {
                        fetch = recover_utf8_sequence();
                    }
                    break;
            }
        }
    }

    /*!
    @brief keep the longest valid prefix of a number that scan_number() rejected

    token_buffer holds the characters scan_number() accepted before the error,
    so the prefix ends at its last digit.
    */
    token_type recover_number()
    {
        // only size(), operator[], and resize() are used, which every string
        // type the library supports provides
        std::size_t length = token_buffer.size();
        while (length != 0 && (token_buffer[length - 1] < '0' || token_buffer[length - 1] > '9'))
        {
            --length;
        }
        token_buffer.resize(length);

        if (length == 0)
        {
            skip_to_delimiter();
            return token_type::uninitialized;
        }

        if (decimal_point_position >= length)
        {
            decimal_point_position = std::string::npos;
        }

        std::size_t exponent = std::string::npos;
        for (std::size_t i = 0; i < length; ++i)
        {
            if (token_buffer[i] == 'e' || token_buffer[i] == 'E')
            {
                exponent = i;
                break;
            }
        }
        const std::size_t mantissa_end = (exponent == std::string::npos) ? length : exponent;
        token_type number_type = token_type::value_unsigned;
        if (decimal_point_position != std::string::npos || exponent != std::string::npos)
        {
            number_type = token_type::value_float;
        }
        else if (token_buffer[0] == '-')
        {
            number_type = token_type::value_integer;
        }

        const token_type result = convert_number(number_type, mantissa_end);
        skip_to_delimiter();
        return result;
    }

    /// seekable or token-tracking adapter: the token string begins at current
    /// (@a with_current) or at the next character to be read
    void restart_token_string_impl(const bool with_current, std::true_type /*lazy*/)
    {
        restart_token_string_lazy(with_current, std::integral_constant<bool, adapter_token> {});
    }

    /// seekable adapter: current was consumed, also if it was put back
    void restart_token_string_lazy(const bool with_current, std::false_type /*adapter_token*/) noexcept
    {
        const std::size_t consumed = ia.get_consumed_count();
        const bool put_back = next_unget && current != char_traits<char_type>::eof();
        token_string_start = (consumed > 0 && (with_current || put_back)) ? consumed - 1 : consumed;
    }

    /// token-tracking adapter: the token begins with current, or with the next
    /// character if current was put back or is the end of input
    void restart_token_string_lazy(const bool with_current, std::true_type /*adapter_token*/)
    {
        if (with_current)
        {
            ia.mark_token_start(current);
        }
        else
        {
            ia.begin_token();
        }
    }

    /// streaming adapter: the token string begins at current; a character
    /// that was put back is copied again when it is read again
    void restart_token_string_impl(const bool with_current, std::false_type /*lazy*/)
    {
        token_string.clear();
        if (with_current)
        {
            token_string.push_back(char_traits<char_type>::to_char_type(current));
        }
    }

    /// input adapter
    InputAdapterType ia;

    /// whether comments should be ignored (true) or signaled as errors (false)
    const bool ignore_comments = false;

    /// the current character
    char_int_type current = char_traits<char_type>::eof();

    /// whether the next get() call should just return current
    bool next_unget = false;

    /// the text of the current float token in the input, not yet copied into
    /// token_buffer (see get_string()), or nullptr
    const char* pending_number_text = nullptr;
    std::size_t pending_number_length = 0;

    /// the start position of the current token
    position_t position {};

    /// the value chars_read_current_line had when the last newline was read, so
    /// that unget() can restore the column instead of leaving it at 0
    std::size_t chars_read_before_newline = 0;

    /// seekable adapter: what get_position() counted last, so that the next
    /// call only scans the input consumed since
    struct position_cache_t
    {
        /// consumed characters scanned so far
        std::size_t consumed = 0;
        /// newlines among them
        std::size_t lines = 0;
        /// index after the last of these newlines
        std::size_t line_start = 0;
    };
    mutable position_cache_t position_cache {};

    /// raw input token string for error messages; only populated for streaming
    /// adapters (seekable adapters reconstruct it lazily via token_string_start)
    token_text_buffer<char_type> token_string {};

    /// start offset of the current token within the input, used to reconstruct
    /// the last read token on error for seekable adapters (see collect_token_chars)
    std::size_t token_string_start = 0;

#if JSON_DIAGNOSTIC_POSITIONS
    /// start offset of the current token within the input, used to report
    /// diagnostic positions (see reset())
    std::size_t token_start_position = 0;
#endif

    /// buffer for variable-length tokens (numbers, strings)
    string_t token_buffer {};

    /// a description of occurred lexer errors
    const char* error_message = "";

    /// what kind of token scan() rejected; set together with error_message
    error_kind error_cause = error_kind::other;
    /// how recover_token() continues a string that scan_string() rejected;
    /// set only on the error paths that need more than error_message
    resume_kind string_error_resume = resume_kind::character;
    /// the code point of the second escape when a high surrogate is followed
    /// by an escape that is not a low surrogate; -1 otherwise
    int string_error_codepoint = -1;

    // number values
    number_integer_t value_integer = 0;
    number_unsigned_t value_unsigned = 0;
    number_float_t value_float = 0;

    /// the position of the decimal point in token_buffer
    std::size_t decimal_point_position = std::string::npos;

    /// whether the caller only needs the token types and never looks at the
    /// values of number and string tokens; DiscardValues, set only by accept(), which parses
    /// through json_sax_acceptor. When set, convert_number() skips converting
    /// integer tokens whose digit count guarantees that they fit into 64 bits
    /// (see there), floats are converted only when they may overflow (see
    /// convert_accumulated_float()), and strings are checked without being
    /// copied into token_buffer (see scan())
    static bool discard_values() noexcept
    {
        return DiscardValues;
    }

    /// the tag of scan_string(): whether string tokens are kept
    using keep_strings = typename std::conditional<DiscardValues, std::false_type, std::true_type>::type;
};

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
