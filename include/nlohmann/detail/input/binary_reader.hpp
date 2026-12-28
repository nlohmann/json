//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <array> // array
#include <cmath> // ldexp
#include <cstddef> // size_t
#include <cstdint> // uint8_t, uint16_t, uint32_t, uint64_t, uintmax_t
#include <cstring> // memcpy
#include <iterator> // back_inserter
#include <limits> // numeric_limits
#include <string> // char_traits, string
#include <type_traits> // false_type, integral_constant, is_convertible, is_integral, is_same, remove_cv, remove_reference, true_type
#include <utility> // make_pair, move
#include <vector> // vector
#ifdef __cpp_lib_byteswap
    #include <bit>  //byteswap
#endif

#include <nlohmann/detail/bit_ops.hpp>
#include <nlohmann/detail/exceptions.hpp>
#include <nlohmann/detail/input/input_adapters.hpp>
#include <nlohmann/detail/input/json_sax.hpp>
#include <nlohmann/detail/input/lexer.hpp>
#include <nlohmann/detail/input/string_scan.hpp>
#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/meta/is_sax.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/output/error_handler.hpp>
#include <nlohmann/detail/string_concat.hpp>
#include <nlohmann/detail/string_utils.hpp>
#include <nlohmann/detail/value_t.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

/// how to treat CBOR tags
enum class cbor_tag_handler_t
{
    error,   ///< throw a parse_error exception in case of a tag
    ignore,  ///< ignore tags
    store    ///< store tagged byte strings (for bytes 0xd8..0xdb) as binary values with the tag as subtype; other tagged values are read as if the tag were ignored
};

/*!
@brief determine system byte order

@return true if and only if system's byte order is little endian

@note from https://stackoverflow.com/a/1001328/266378
*/
inline bool little_endianness(int num = 1) noexcept
{
    return *reinterpret_cast<char*>(&num) == 1;
}

/*!
@brief largest element count accepted for a UBJSON container of a valueless type

An element of type 'Z' (null), 'T' (true) or 'F' (false) is encoded by its
type marker alone, so an optimized container of one of those types has no
payload at all and its declared count is the only thing that decides how much
is allocated: `[$Z#L` followed by a large count turns some ten bytes of input
into that many values (see #2793, which reports 35 GB and 150 seconds). Every
other type costs at least one byte per element and is bounded by the end of
the input.

This is a sanity bound rather than a security boundary, and it is far above
any container met in practice. @ref binary_writer falls back to the
unoptimized encoding for longer containers, and for containers that together
with the ones before them would exceed @ref valueless_elements_base, so that a
value serialized by this library can always be read back.

@sa https://github.com/nlohmann/json/issues/2793
*/
JSON_INLINE_VARIABLE constexpr std::size_t max_valueless_container_size = 1 << 20;

/*!
@param[in] byte  a byte
@return whether @a byte begins a well-formed CBOR data item (RFC 8949,
        Section 3): its additional information is not reserved, and the
        indefinite length is only used for strings, arrays, and maps
*/
inline bool is_cbor_item_head(const unsigned int byte) noexcept
{
    const unsigned int major_type = byte >> 5u;
    const unsigned int additional_information = byte & 0x1Fu;
    if (additional_information < 28)
    {
        return true;
    }
    return additional_information == 31 && major_type >= 2 && major_type <= 5;
}

/*!
@brief number of elements of valueless UBJSON containers accepted on top of
       @ref valueless_elements_per_byte

The limit @ref max_valueless_container_size applies to each container on its
own, so on its own it lets 9 bytes announce 1048576 values, and every further
8 bytes (a row of an optimized array of arrays) another 1048576. The elements
of all containers of a valueless type in one input are therefore added up, and
the sum must stay below this base
plus @ref valueless_elements_per_byte for every byte read so far. The base is
the per-container limit, so a container that was accepted on its own before
the sum was introduced is still accepted at the start of an input.
*/
JSON_INLINE_VARIABLE constexpr std::size_t valueless_elements_base = max_valueless_container_size;

/// the value of JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE as a std::size_t:
/// saturated at the largest one, not truncated, for a value that is wider
template<typename T>
constexpr std::size_t valueless_elements_rate(const T value) noexcept
{
    return static_cast<std::uintmax_t>(value) > (std::numeric_limits<std::size_t>::max)()
           ? (std::numeric_limits<std::size_t>::max)()
           : static_cast<std::size_t>(value);
}

/*!
@brief number of elements of valueless UBJSON containers accepted per byte of
       input, in addition to @ref valueless_elements_base

This is the value of the macro JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE (4 by
default), see docs/mkdocs/docs/api/macros/json_ubjson_valueless_elements_per_byte.md.

An element of a value that has a payload costs at least one byte of input, but
an element of a valueless type costs none, so these are the only elements whose
number the input does not bound. They are accepted at this rate per byte read,
which bounds the memory they take in a DOM: a value takes 16 bytes there, so
the arrays at the limit take about 20 times this rate bytes of memory per byte
of input (16 for the value, the rest is allocator rounding and the arrays
themselves; measured on macOS, DOM, with containers of 9 times the rate
elements: 25 bytes per byte at a rate of 1, 81 at 4, 312 at 16, 1226 at 64 and
5493 at 256), plus about 33 MB for the first elements of the base (16 bytes for
each of the 1048576 elements, and a vector that grows by reallocation, as only
16384 elements are reserved upfront, needs the old and the new storage at once).

The bound is meant for input written by other encoders and by versions before
3.13.0, which wrote long arrays of this type optimized without a limit: input
written by @ref binary_writer never needs more than the base, because the
writer falls back to the unoptimized form once the arrays written so far and
the next one add up to more than that, whatever the rate is.

Range: a positive integer. A value that is not one is a compile-time error (a
reader with a rate of 0 would accept nothing beyond the base, and a negative or
fractional rate has no meaning). A value that does not fit into std::size_t is
used as the largest std::size_t: the rate is so high then that the bound is
out of reach anyway, and a project can use one spelling (for example
`0xFFFFFFFFFFFFFFFFu`) for 32 and 64 bit targets. The type of the value must
be an integer type that is not wider than std::uintmax_t and not bool or a
character type. A rate of at least 2^20 / 8 = 131072 effectively switches the
whole-input bound off: an array of more than 32767 elements needs a count of
type `l`, so its shortest header is `$Z#l` and four bytes (8 bytes) inside an
optimized array of arrays (9 bytes, `[$Z#l`, at the top level), and a shorter
header (`$Z#I` and two bytes) announces at most 32767. Every container thus has
at most (rate * header bytes) elements, which never exceeds the limit. With a
rate of 131071 an input that is refused exists (rows of 1048576 elements gain
8 elements each); the per-container limit still applies.

The value must be the same in every translation unit of a program (it is
compiled into member functions of binary_reader, which are inline), and it is
not part of the ABI tag of the namespace.
*/
JSON_INLINE_VARIABLE constexpr std::size_t valueless_elements_per_byte =
    // a value that does not fit into std::size_t is the largest one (see above);
    // the comparison is made in the widest unsigned type, so that nothing is
    // truncated before it is made. A function template, so that the casts are
    // not "useless" (-Wuseless-cast) where the macro already has the type
    valueless_elements_rate((JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE));

/// the type of the macro's value is char8_t (C++20)
template<typename T>
#if defined(__cpp_char8_t)
struct valueless_elements_rate_is_char8 : std::is_same<T, char8_t> {};
#else
struct valueless_elements_rate_is_char8 : std::false_type {};
#endif

/// the type of the macro's value is a character or boolean type
template<typename T>
struct valueless_elements_rate_is_char_or_bool
    : disjunction<std::is_same<T, bool>, std::is_same<T, char>, std::is_same<T, signed char>,
      std::is_same<T, unsigned char>, std::is_same<T, wchar_t>, std::is_same<T, char16_t>,
      std::is_same<T, char32_t>, valueless_elements_rate_is_char8<T>>
{};

// these messages are what a user sees for a wrong value of the macro. The
// integer test comes first because a fractional value would also fail the
// positivity test; a value wider than std::uintmax_t would be truncated by
// the conversion above, so it is rejected
static_assert(std::is_integral<typename std::remove_reference<decltype((JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE))>::type>::value
              && !valueless_elements_rate_is_char_or_bool<typename std::remove_cv<typename std::remove_reference<decltype((JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE))>::type>::type>::value,
              "JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE must be an integer (not bool or a character type)");
static_assert(sizeof(decltype((JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE))) <= sizeof(std::uintmax_t),
              "JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE must not be wider than std::uintmax_t");
static_assert((JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE) > 0,
              "JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE must be a positive integer");

/*!
@brief the number of bytes read up to which
       @ref valueless_elements_base plus @ref valueless_elements_per_byte times
       that number can be computed in std::size_t

For more bytes than this the limit of the valueless elements is the largest
std::size_t, which is saturation: the sum is not computed, because it would wrap
around, which happens for a rate that is large (the largest std::size_t as the
rate wraps already at the first byte) or an input that is large (more than
about a billion bytes for the default rate with a 32-bit std::size_t). It is a
constant of the build, so no division is made while reading.
*/
JSON_INLINE_VARIABLE constexpr std::size_t valueless_elements_saturation_chars =
    ((std::numeric_limits<std::size_t>::max)() - valueless_elements_base) / (valueless_elements_per_byte == 0 ? 1 : valueless_elements_per_byte);
///////////////////
// binary reader //
///////////////////

/*!
@brief deserialization of BJData, BON8, BSON, CBOR, MessagePack, and UBJSON values

@tparam AllowRecovery  whether the SAX parser may ask to recover from errors by
        returning true from parse_error() (see #3989). The functions that read
        into a JSON value use false, because their SAX parsers never do, and
        then the code that recovers is not compiled.
*/
template<typename BasicJsonType, typename InputAdapterType, typename SAX = json_sax_dom_binary_parser<BasicJsonType, InputAdapterType>, bool AllowRecovery = false>
class binary_reader
{
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    using number_float_t = typename BasicJsonType::number_float_t;
    using string_t = typename BasicJsonType::string_t;
    using binary_t = typename BasicJsonType::binary_t;
    using json_sax_t = SAX;
    using char_type = typename InputAdapterType::char_type;
    using char_int_type = typename char_traits<char_type>::int_type;

    /// whether the input is a contiguous block of bytes that can be inspected
    /// and consumed in bulk (as in the lexer); used by @ref get_bon8_string_bulk
    static constexpr bool bulk_scan =
        input_adapter_supports_bulk_scan<InputAdapterType>(is_detected<detect_supports_bulk_scan, InputAdapterType> {});

    /// selects the stubs that take the place of the code that recovers from
    /// errors when @a Recover (AllowRecovery) is false
    template<bool Recover>
    using unless_recovering_t = enable_if_t<negation<std::integral_constant<bool, Recover>>::value, int>;

  public:
    /*!
    @brief create a binary reader

    @param[in] adapter  input adapter to read from
    @param[in] format   the binary format to parse
    @param[in] error_handler_  how to treat text strings and object keys that
               are not well-formed UTF-8; none of the supported formats
               requires a decoder to reject those, so the default is to
               @ref error_handler_t::keep them unchanged, as every binary
               reader did before this parameter existed
    */
    explicit binary_reader(InputAdapterType&& adapter, const input_format_t format = input_format_t::json,
                           const error_handler_t error_handler_ = error_handler_t::keep) noexcept
        : ia(std::move(adapter)), input_format(format), error_handler(error_handler_)
    {
        (void)detail::is_sax_static_asserts<SAX, BasicJsonType> {};
    }

    // make class move-only
    binary_reader(const binary_reader&) = delete;
    binary_reader(binary_reader&&) = default; // NOLINT(hicpp-noexcept-move,performance-noexcept-move-constructor)
    binary_reader& operator=(const binary_reader&) = delete;
    binary_reader& operator=(binary_reader&&) = default; // NOLINT(hicpp-noexcept-move,performance-noexcept-move-constructor)
    ~binary_reader() = default;

    /*!
    @brief parse in the format the constructor was given

    @param[in] sax_    a SAX event processor
    @param[in] strict  whether to expect the input to be consumed completed
    @param[in] tag_handler  how to treat CBOR tags

    @return whether parsing was successful: the input was read without errors,
            and no SAX event returned false
    */
    JSON_HEDLEY_NON_NULL(2)
    bool sax_parse(json_sax_t* sax_,
                   const bool strict = true,
                   const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
    {
        sax = sax_;
        container_stack.clear();
        bon8_pushback_size = 0;
        close_requested = false;
        error_repaired = false;
        key_pending = false;
        skip_requested = false;
        ndarray_open = 0;
        // the position is only known to the DOM parser while this reader lives
        const position_binding binding(bound_parser(sax, std::is_convertible<SAX*, json_sax_dom_error_state*> {}), &chars_read);
        bool result = false;

        switch (input_format)
        {
            case input_format_t::bson:
                result = parse_bson_internal();
                break;

            case input_format_t::cbor:
                result = parse_cbor_internal(tag_handler);
                break;

            case input_format_t::msgpack:
                result = parse_msgpack_internal();
                break;

            case input_format_t::ubjson:
            case input_format_t::bjdata:
                result = parse_ubjson_internal();
                break;

            case input_format_t::bon8:
                result = parse_bon8_internal();
                break;

            case input_format_t::json: // LCOV_EXCL_LINE
            default:            // LCOV_EXCL_LINE
                JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
        }

        // BON8: a string ends at the first byte that cannot continue it. If
        // that byte follows the value, the reader has already taken it from
        // the input and holds it in bon8_pushback. Without the end-of-input
        // check below it would be dropped, and the next read would start
        // behind it, so report the missing 0xFF instead.
        if (result && !strict && input_format == input_format_t::bon8 && bon8_pushback_size != 0)
        {
            get_bon8();
            return last_byte_error(exception_id::unexpected_end_of_input, "string at the end of the value is not terminated by 0xFF", "value", "");
        }

        // strict mode: next byte must be EOF
        if (result && strict)
        {
            if (input_format == input_format_t::ubjson || input_format == input_format_t::bjdata)
            {
                get_ignore_noop();
            }
            else if (input_format == input_format_t::bon8)
            {
                // a string that ends a container hands back the byte after it
                get_bon8();
            }
            else
            {
                get();
            }

            if (JSON_HEDLEY_UNLIKELY(current != char_traits<char_type>::eof()))
            {
                return last_byte_error(exception_id::unexpected_end_of_input, "expected end of input", "value", "");
            }
        }

        if (!result)
        {
            close_open_containers();
        }

        return result && !error_repaired;
    }

  private:
    /// the DOM parser of @a s whose reserved storage is bounded by the input
    /// read so far; nullptr for any other SAX parser, which does not reserve,
    /// and for one that derives from a DOM parser privately or protectedly
    /// (or ambiguously), which the reader cannot reach
    static json_sax_dom_error_state* bound_parser(SAX* s, std::true_type /*is a DOM parser*/) noexcept
    {
        return s;
    }

    static json_sax_dom_error_state* bound_parser(SAX* /*s*/, std::false_type /*is a DOM parser*/) noexcept
    {
        return nullptr;
    }

    /*!
    @brief tells a DOM parser where to find the number of characters read
           while sax_parse() runs, and puts back what it knew before when
           sax_parse() returns or throws

    The reader is a local of the caller and is gone then, so the parser must
    not keep its position. A parser that was bound by a reader that is still
    running (a parse inside a parse) gets that binding back; that reader is
    still alive, as it encloses this one.
    */
    class position_binding
    {
      public:
        position_binding(json_sax_dom_error_state* parser_, const std::size_t* position) noexcept
            : parser(parser_), saved()
        {
            if (parser != nullptr)
            {
                saved = parser->get_reserve_state();
                parser->set_input_position(position);
            }
        }

        position_binding(const position_binding&) = delete;
        position_binding(position_binding&&) = delete;
        position_binding& operator=(const position_binding&) = delete;
        position_binding& operator=(position_binding&&) = delete;

        ~position_binding()
        {
            if (parser != nullptr)
            {
                parser->set_reserve_state(saved);
            }
        }

      private:
        json_sax_dom_error_state* parser;
        json_sax_dom_error_state::reserve_state saved;
    };

    ////////////////////////
    // nested containers  //
    ////////////////////////

    /*!
    @brief a container that has been opened and not closed yet

    The binary readers do not call themselves once per nesting level. Like
    @ref parser::sax_parse_internal, which does the same for JSON text, they
    keep the containers they are inside of on a heap-allocated stack, so that
    the native call stack does not grow with the nesting depth of the input
    and a deeply nested value is bounded by memory rather than by the stack
    (see #5104).

    The members are ordered by decreasing alignment, which is the ordering that
    keeps a struct from growing as members are added to it.
    */
    struct container_frame
    {
        container_frame(const std::size_t remaining_, const bool is_object_,
                        const char_int_type type_marker_ = 0) noexcept
            : remaining(remaining_), type_marker(type_marker_), is_object(is_object_) {}

        /// number of elements that have not been read yet, or npos when the
        /// container is not sized and ends at a marker instead
        std::size_t remaining;
        /// BSON: value of chars_read before this document's size prefix, which
        /// check_bson_document_size() needs once the document has been read
        std::size_t start_position = 0;
        /// UBJSON/BJData: the type marker of an optimized container, so that
        /// its elements are read without one of their own; 0 otherwise
        char_int_type type_marker;
        /// BSON: the position right after this document, according to the
        /// size it declares
        std::size_t end_position = 0;
        /// BSON: the size this document declares, in bytes
        std::int32_t declared_size = 0;
        /// whether to close this container with end_object() or end_array()
        bool is_object;
        /// BSON, when recovering: the declared size was reported as wrong, so
        /// the document ends at its terminator, within the enclosing document
        bool size_repaired = false;
    };

    /*!
    @brief open a nested array or object

    Emits the SAX start event and records the container. This is the only
    place the binary readers start a container, so a check that rejects one
    can be made here and is then guaranteed to run before the start event.

    @param[in] is_object  whether an object (true) or an array (false) begins
    @param[in] len        number of elements the container declares

    @return whether the SAX parser accepted the start event
    */
    bool enter_container(const bool is_object, const std::size_t len,
                         const char_int_type type_marker = 0)
    {
        if (JSON_HEDLEY_UNLIKELY(is_object ? !sax->start_object(len) : !sax->start_array(len)))
        {
            return false;
        }

        container_stack.emplace_back(len, is_object, type_marker);
        return true;
    }

    /// @copydoc enter_container
    bool enter_array(const std::size_t len, const char_int_type type_marker = 0)
    {
        return enter_container(/*is_object*/false, len, type_marker);
    }

    /// @copydoc enter_container
    bool enter_object(const std::size_t len, const char_int_type type_marker = 0)
    {
        return enter_container(/*is_object*/true, len, type_marker);
    }

    /*!
    @brief close the innermost open array or object

    Pops the container opened by the matching @ref enter_container call and
    emits the SAX end event. Every format-specific driver otherwise repeated
    the same pop-then-dispatch sequence at its own close site.

    @return whether the SAX parser accepted the end event
    */
    bool leave_container()
    {
        const bool is_object = container_stack.back().is_object;
        container_stack.pop_back();
        return is_object ? sax->end_object() : sax->end_array();
    }

    /*!
    @brief close the innermost open container and report whether that
           completed the value being read

    The value begun by the driver is complete once its container is not
    inside another one.

    @param[out] value_complete  whether no container is left open
    @return whether the SAX parser accepted the end event
    */
    bool leave_container_and_check(bool& value_complete)
    {
        if (JSON_HEDLEY_UNLIKELY(!leave_container()))
        {
            return false;
        }
        value_complete = container_stack.empty();
        return true;
    }

    //////////
    // BSON //
    //////////

    /*!
    @brief Validate a BSON document's declared size against the bytes read.

    A BSON document starts with an int32 that counts its own total length in
    bytes, including that prefix and the trailing 0x00. The reader is driven
    by the terminator rather than the declared length, so without this check a
    nested document could declare a length that disagrees with where its
    terminator actually falls and quietly hand the bytes in between to the
    enclosing document. A well-formed document is at least 5 bytes (the prefix
    plus the terminator); open_bson_document() rejects a smaller size before
    it is stored, so @a document_size is never negative here.

    When recovering from errors, a document whose size does not match is
    accepted: its terminator was found, so everything in it has been read. A
    size that was already reported as wrong (see @ref repair_bson_document_size)
    is not reported again.

    @param[in] document_start  value of chars_read before the size prefix
    @param[in] document_size   the declared document size
    @return whether the declared size matches the number of bytes read, or
            the mismatch is repaired
    */
    bool check_bson_document_size(const std::size_t document_start, const std::int32_t document_size, const bool size_repaired)
    {
        if (JSON_HEDLEY_UNLIKELY(!size_repaired && static_cast<std::size_t>(document_size) != chars_read - document_start))
        {
            static_cast<void>(bson_document_size_error(document_size, chars_read - document_start));
            return repair_requested();
        }
        return true;
    }

    /*!
    @brief whether the rest of the innermost BSON document can be skipped

    A BSON document declares its size, so the reader can continue after it
    even if an element in it cannot be read. This requires a size that ends
    the document after the current position.
    */
    bool can_skip_to_bson_document_end() const noexcept
    {
        const container_frame& top = container_stack.back();
        return !top.size_repaired && top.declared_size >= 5 && top.start_position + static_cast<std::size_t>(top.declared_size) - 1 >= chars_read;
    }

    /*!
    @brief skip the rest of a BSON document after an element that could not be
           read

    Called by @ref resync. Passes null for the element and skips to the
    document's terminator, which the reading loop reads next. The elements
    after the one that could not be read are lost.

    @pre @ref can_skip_to_bson_document_end
    @return whether reading continues
    */
    bool skip_to_bson_document_end()
    {
        const container_frame& top = container_stack.back();
        const std::size_t terminator = top.start_position + static_cast<std::size_t>(top.declared_size) - 1;
        return skip_bytes(terminator - chars_read, "document") && sax->null();
    }

    /*!
    @brief skip a BSON element of a type the library does not read

    Called after its error was reported. The BSON specification defines the
    size of the value of every element type, so when recovering, the value is
    skipped and null passed instead. A type the specification does not define,
    or a string length that cannot be right, loses the end of the element; the
    rest of the document is then skipped (see @ref resync).

    @param[in] element_type  the element's type
    @return whether the value was skipped and null passed instead
    */
    template<bool Recover = AllowRecovery, enable_if_t<Recover, int> = 0>
    bool skip_unsupported_bson_element(const char_int_type element_type)
    {
        // the number of bytes to skip, or -1 if the value is read differently
        std::int64_t size = -1;
        switch (element_type)
        {
            case 0x06: // undefined (deprecated)
            case 0x7F: // max key
            case 0xFF: // min key
                size = 0;
                break;

            case 0x07: // ObjectId
                size = 12;
                break;

            case 0x09: // UTC datetime
                size = 8;
                break;

            case 0x13: // 128-bit decimal floating point
                size = 16;
                break;

            case 0x0B: // regular expression: two C strings
            case 0x0C: // DBPointer (deprecated): string and 12 bytes
            case 0x0D: // JavaScript code: string
            case 0x0E: // symbol (deprecated): string
            case 0x0F: // JavaScript code with scope: size of it all, string, document
                break;

            default: // a type the specification does not define
                skip_requested = true;
                return false;
        }

        if (!repair_requested())
        {
            return false;
        }

        if (element_type == 0x0B)
        {
            string_t ignored;
            return get_bson_cstr(ignored) && get_bson_cstr(ignored) && sax->null();
        }

        if (size < 0)
        {
            std::int32_t len{};
            if (!get_number<std::int32_t, true>(len))
            {
                return false;
            }
            // the size of code with scope counts the size itself
            size = (element_type == 0x0F) ? static_cast<std::int64_t>(len) - 4 : len;
            if (element_type == 0x0C)
            {
                size += 12;
            }
            if (JSON_HEDLEY_UNLIKELY(size < 0 || (element_type != 0x0F && len < 1)))
            {
                // the end of the element is lost after all: undo the repair,
                // so that resync() skips the rest of the document or reading
                // stops
                close_requested = true;
                skip_requested = true;
                return false;
            }
        }

        return skip_bytes(static_cast<std::uint64_t>(size), "value") && sax->null();
    }

    /// @copydoc skip_unsupported_bson_element
    template<bool Recover = AllowRecovery, unless_recovering_t<Recover> = 0>
    JSON_INTERNAL_ALWAYS_INLINE
    constexpr std::false_type skip_unsupported_bson_element(const char_int_type /*element_type*/) const noexcept
    {
        return {};
    }

    /*!
    @brief Reads in a BSON-object and passes it to the SAX-parser.
    @return whether a valid BSON-value was passed to the SAX parser
    */
    bool open_bson_document(const bool is_object)
    {
        // recorded before the size prefix is read, because
        // check_bson_document_size() measures the document from here
        const std::size_t document_start = chars_read;
        std::int32_t document_size{};
        if (!get_number<std::int32_t, true>(document_size))
        {
            return false;
        }

        // the smallest document is the size prefix and the terminator
        bool size_repaired = false;
        std::size_t document_end = 0;
        if (JSON_HEDLEY_UNLIKELY(document_size < 5))
        {
            static_cast<void>(bson_document_size_error("document size ", document_size, " is less than 5"));
            if (!repair_requested())
            {
                return false;
            }
            size_repaired = true;
        }
        else
        {
            // the declared size bounds where the document ends: an embedded
            // document must end before the terminator of the document that contains it
            const auto unsigned_size = static_cast<std::size_t>(document_size);
            document_end = unsigned_size > (std::numeric_limits<std::size_t>::max)() - document_start
                           ? (std::numeric_limits<std::size_t>::max)()
                           : document_start + unsigned_size;
            if (JSON_HEDLEY_UNLIKELY(!container_stack.empty() && document_end >= container_stack.back().end_position))
            {
                static_cast<void>(bson_document_size_error("document size ", document_size, " exceeds the size of the enclosing document"));
                if (!repair_requested())
                {
                    return false;
                }
                size_repaired = true;
            }
        }
        if (size_repaired)
        {
            document_end = enclosing_bson_document_end();
        }

        if (JSON_HEDLEY_UNLIKELY(!enter_container(is_object, detail::unknown_size())))
        {
            return false;
        }

        container_frame& frame = container_stack.back();
        frame.start_position = document_start;
        frame.end_position = document_end;
        frame.declared_size = document_size;
        frame.size_repaired = size_repaired;
        return true;
    }

    /*!
    @brief where a BSON document whose size is wrong ends at the latest

    When recovering, such a document is read up to its terminator, which must
    come before the terminator of the document that contains it.

    @return the end of the innermost open document, or the largest position if
            no document is open
    */
    std::size_t enclosing_bson_document_end() const noexcept
    {
        return container_stack.empty() ? (std::numeric_limits<std::size_t>::max)() : container_stack.back().end_position;
    }

    /*!
    @brief read a BSON document and everything nested inside it

    Reads elements until the document that was begun here is complete,
    resuming the enclosing document each time an embedded one ends, so that
    the nesting depth of the input costs heap rather than native stack
    (see #5104).

    @return whether reading the document succeeded
    */
    bool parse_bson_internal()
    {
        if (JSON_HEDLEY_UNLIKELY(!open_bson_document(/*is_object*/true)))
        {
            return false;
        }

        // the key currently being read; hoisted out of the loop so that its
        // capacity is reused across elements and across nesting levels
        string_t key;

        while (true)
        {
            const auto element_type = get();

            if (element_type == 0) // end of the innermost document
            {
                // a copy, not a reference: it must stay valid across the
                // pop_back() inside leave_container() below, which destroys
                // the container_stack element it would otherwise alias
                const container_frame top = container_stack.back();

                if (JSON_HEDLEY_UNLIKELY(!check_bson_document_size(top.start_position, top.declared_size, top.size_repaired)))
                {
                    return false;
                }

                if (JSON_HEDLEY_UNLIKELY(!leave_container()))
                {
                    return false;
                }
                // the document begun here is complete once it is not inside one
                if (container_stack.empty())
                {
                    return true;
                }
                continue;
            }

            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("element list")))
            {
                return false;
            }

            // an element needs at least its name's terminator, and the
            // document its own terminator, within the declared size
            if (JSON_HEDLEY_UNLIKELY(chars_read + 2 > container_stack.back().end_position))
            {
                static_cast<void>(bson_document_size_error("document size ", container_stack.back().declared_size, " is too small for its content"));
                if (!repair_requested())
                {
                    return false;
                }
                // read on up to the terminator, within the enclosing document
                const std::size_t depth = container_stack.size();
                container_stack.back().size_repaired = true;
                container_stack.back().end_position = depth > 1 ? container_stack[depth - 2].end_position : (std::numeric_limits<std::size_t>::max)();
            }

            const std::size_t element_type_parse_position = chars_read;
            // an array's elements are named "0", "1", ... in the wire format,
            // and those names are not passed on: they are skipped, and only
            // checked if error_handler_t::strict must reject ill-formed UTF-8
            const bool is_object = container_stack.back().is_object;
            key.clear();
            if (JSON_HEDLEY_UNLIKELY(!(is_object || error_handler != error_handler_t::strict
                                       ? get_bson_cstr(key, is_object)
                                       : check_bson_cstr(key, std::integral_constant<bool, bulk_scan> {}))))
            {
                return false;
            }

            if (is_object && !sax->key(key))
            {
                return false;
            }

            if (JSON_HEDLEY_UNLIKELY(!parse_bson_element_internal(element_type, element_type_parse_position)))
            {
                if (!resync())
                {
                    return value_failed();
                }
            }
        }
    }

    /*!
    @brief Parses a C-style string from the BSON input.
    @param[in,out] result  A reference to the string variable where the read
                            string is to be stored.
    @param[in] store  whether the characters are needed; if not (the names of
                      an array's elements), they are skipped and @a result may
                      be left unchanged, and they are not checked against
                      @ref error_handler (@ref check_bson_cstr checks them)
    @return `true` if the \\x00-byte indicating the end of the string was
             encountered before the EOF; false` indicates an unexpected EOF.
    */
    bool get_bson_cstr(string_t& result, const bool store = true)
    {
        if (get_bson_cstr_bulk(result, store, std::integral_constant<bool, bulk_scan> {}))
        {
            return !store || check_string_utf8(result, "key");
        }

        auto out = std::back_inserter(result);
        while (true)
        {
            get();
            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("cstring")))
            {
                return false;
            }
            if (current == 0x00)
            {
                return !store || check_string_utf8(result, "key");
            }
            *out++ = static_cast<typename string_t::value_type>(current);
        }
    }

    /*!
    @brief read a C-style string from contiguous input in one step

    @param[in,out] result  the string to append to
    @param[in] store  whether to append the characters to @a result
    @return whether the string was read; if the input has no \\x00-byte, nothing
            is read, and @ref get_bson_cstr reports the end of the input
    */
    bool get_bson_cstr_bulk(string_t& result, const bool store, std::true_type /*bulk*/)
    {
        const std::size_t remaining = ia.bulk_remaining();
        if (remaining == 0)
        {
            return false;
        }
        const auto* const data = reinterpret_cast<const unsigned char*>(ia.bulk_data());
        const std::size_t length = find_zero_byte(data, remaining);
        if (length == remaining)
        {
            return false;
        }
        if (store)
        {
            result.append(reinterpret_cast<const typename string_t::value_type*>(data), length);
        }
        // consume the string and its \x00-byte, as the byte-wise path does
        ia.bulk_skip(length + 1);
        chars_read += length + 1;
        current = 0x00;
        return true;
    }

    /*!
    @brief skip a C-style string that error_handler_t::strict must check

    The names of an array's elements are not passed on. On contiguous input,
    a well-formed name is checked in place and skipped without being copied.
    Otherwise (no \\x00-byte in the input that can be scanned, or ill-formed
    UTF-8), it is read by @ref get_bson_cstr, which reports the error.

    @param[in,out] result  an empty string, which may receive the name
    @return whether the name was read and is well-formed
    */
    bool check_bson_cstr(string_t& result, std::true_type /*bulk*/)
    {
        const std::size_t remaining = ia.bulk_remaining();
        if (remaining != 0)
        {
            const auto* const data = reinterpret_cast<const unsigned char*>(ia.bulk_data());
            const std::size_t length = find_zero_byte(data, remaining);
            if (length != remaining && JSON_HEDLEY_LIKELY(valid_utf8_string(data, length)))
            {
                // consume the string and its \x00-byte, as get_bson_cstr does
                ia.bulk_skip(length + 1);
                chars_read += length + 1;
                current = 0x00;
                return true;
            }
        }
        return get_bson_cstr(result);
    }

    /// input that is not contiguous: the name is read and checked byte by byte
    bool check_bson_cstr(string_t& result, std::false_type /*bulk*/)
    {
        return get_bson_cstr(result);
    }

    /// input that is not contiguous: C-style strings are read byte by byte
    bool get_bson_cstr_bulk(string_t& /*result*/, const bool /*store*/, std::false_type /*bulk*/) const noexcept
    {
        return false;
    }

    /*!
    @brief Parses a zero-terminated string of length @a len from the BSON
           input.
    @param[in] len  The length (including the zero-byte at the end) of the
                    string to be read.
    @param[in,out] result  A reference to the string variable where the read
                            string is to be stored.
    @tparam NumberType The type of the length @a len
    @pre len >= 1
    @return `true` if the string was successfully parsed
    */
    template<typename NumberType>
    bool get_bson_string(const NumberType len, string_t& result)
    {
        if (JSON_HEDLEY_UNLIKELY(len < 1))
        {
            // the end of the element is lost (see resync)
            skip_requested = true;
            return bson_length_error("string length must be at least 1, is ", len, "string");
        }

        if (JSON_HEDLEY_UNLIKELY(!get_string(len - static_cast<NumberType>(1), result)))
        {
            return false;
        }

        if (JSON_HEDLEY_UNLIKELY(get() != 0x00))
        {
            static_cast<void>(last_byte_error(exception_id::unexpected_byte, "BSON string is not null-terminated", "string"));
            // when recovering, a byte in place of the terminator is dropped;
            // the end of the input is not
            return current != char_traits<char_type>::eof() && repair_requested();
        }

        return check_string_utf8(result, "string");
    }

    /*!
    @brief Parses a byte array input of length @a len from the BSON input.
    @param[in] len  The length of the byte array to be read.
    @param[in,out] result  A reference to the binary variable where the read
                            array is to be stored.
    @tparam NumberType The type of the length @a len
    @pre len >= 0
    @return `true` if the byte array was successfully parsed
    */
    template<typename NumberType>
    bool get_bson_binary(const NumberType len, binary_t& result)
    {
        if (JSON_HEDLEY_UNLIKELY(len < 0))
        {
            // the end of the element is lost (see resync)
            skip_requested = true;
            return bson_length_error("byte array length cannot be negative, is ", len, "binary");
        }

        // All BSON binary values have a subtype
        std::uint8_t subtype{};
        if (JSON_HEDLEY_UNLIKELY(!get_number<std::uint8_t>(subtype)))
        {
            return false;
        }
        result.set_subtype(subtype);

        // the "old binary" subtype 0x02 starts with an int32 that repeats the
        // size of the payload following it; the payload does not include it
        if (subtype == 0x02)
        {
            return get_bson_old_binary(len, result);
        }

        return get_binary(len, result);
    }

    /*!
    @brief Parses the payload of a BSON binary value with subtype 0x02.
    @param[in] len  The length of the binary value, including the inner int32.
    @param[in,out] result  A reference to the binary variable where the payload
                           (without the inner int32) is to be stored.
    @pre len >= 0
    @return `true` if the inner length was present and matches @a len
    */
    template<typename NumberType>
    bool get_bson_old_binary(const NumberType len, binary_t& result)
    {
        if (JSON_HEDLEY_UNLIKELY(len < 4))
        {
            return bson_length_error("length of binary subtype 0x02 must be at least 4, is ", len, "binary");
        }

        std::int32_t inner_length{};
        if (JSON_HEDLEY_UNLIKELY((!get_number<std::int32_t, true>(inner_length))))
        {
            return false;
        }

        if (JSON_HEDLEY_UNLIKELY(static_cast<std::int64_t>(inner_length) != static_cast<std::int64_t>(len) - 4))
        {
            return bson_length_error("inner length of binary subtype 0x02 does not match the payload size; inner length is ", inner_length, "binary");
        }

        return get_binary(inner_length, result);
    }

    /*!
    @brief Read a BSON document element of the given @a element_type.
    @param[in] element_type The BSON element type, c.f. http://bsonspec.org/spec.html
    @param[in] element_type_parse_position The position in the input stream,
               where the `element_type` was read.
    @warning Not all BSON element types are supported yet. An unsupported
             @a element_type will give rise to a parse_error.114:
             Unsupported BSON record type 0x...
    @return whether a valid BSON-object/array was passed to the SAX parser
    */
    bool parse_bson_element_internal(const char_int_type element_type,
                                     const std::size_t element_type_parse_position)
    {
        switch (element_type)
        {
            case 0x01: // double
            {
                double number{};
                return get_number<double, true>(number) && emit_float(number);
            }

            case 0x02: // string
            {
                std::int32_t len{};
                string_t value;
                return get_number<std::int32_t, true>(len) && get_bson_string(len, value) && sax->string(value);
            }

            case 0x03: // object
            {
                return open_bson_document(/*is_object*/true);
            }

            case 0x04: // array
            {
                return open_bson_document(/*is_object*/false);
            }

            case 0x05: // binary
            {
                std::int32_t len{};
                binary_t value;
                return get_number<std::int32_t, true>(len) && get_bson_binary(len, value) && sax->binary(value);
            }

            case 0x08: // boolean
            {
                std::uint8_t value{};
                return get_number<std::uint8_t>(value) && sax->boolean(value != 0);
            }

            case 0x0A: // null
            {
                return sax->null();
            }

            case 0x10: // int32
            {
                std::int32_t value{};
                return get_number<std::int32_t, true>(value) && emit_signed(value);
            }

            case 0x12: // int64
            {
                std::int64_t value{};
                return get_number<std::int64_t, true>(value) && emit_signed(value);
            }

            case 0x11: // uint64
            {
                std::uint64_t value{};
                return get_number<std::uint64_t, true>(value) && emit_unsigned(value);
            }

            default: // anything else is not supported (yet)
            {
                static_cast<void>(bson_unsupported_type_error(element_type_parse_position, element_type));
                return skip_unsupported_bson_element(element_type);
            }
        }
    }

    //////////
    // CBOR //
    //////////

    template<typename NumberType>
    bool get_cbor_negative_integer()
    {
        NumberType number{};
        return get_number(number) && emit_cbor_negative_integer(number);
    }

    /// pass the CBOR negative integer -1 - @a number to the SAX parser
    template<typename NumberType>
    bool emit_cbor_negative_integer(const NumberType number)
    {
        // the value is -1 - number, which fits into number_integer_t
        // whenever number does; the outer cast undoes the integral promotion
        // for number_integer_t types narrower than int
        if (JSON_HEDLEY_LIKELY(value_in_range_of<number_integer_t>(number)))
        {
            return sax->number_integer(conditional_static_cast<number_integer_t>(static_cast<number_integer_t>(-1) - static_cast<number_integer_t>(number)));
        }

        // like the lexer does for JSON text, store a value too small for
        // number_integer_t as number_float_t; compute it as long double so
        // that emit_float sees a finite value and can detect an overflow of
        // number_float_t
        return emit_float(static_cast<long double>(-1) - static_cast<long double>(number));
    }

    /*!
    @param[in] get_char  whether a new character should be retrieved from the
                         input (true) or whether the last read character should
                         be considered instead (false)
    @param[in] tag_handler how CBOR tags should be treated
    @param[out] tag_pending whether a tag was parsed and its value follows
    @param[out] item_read whether the tagged value's initial byte is already in current

    @return whether a valid CBOR value was passed to the SAX parser
    */
    bool parse_cbor_value(const bool get_char,
                          const cbor_tag_handler_t tag_handler,
                          bool& tag_pending,
                          bool& item_read)
    {
        tag_pending = false;
        item_read = false;

        switch (get_char ? get() : current)
        {
            // EOF
            case char_traits<char_type>::eof():
                return unexpect_eof("value");

            // Integer 0x00..0x17 (0..23)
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
                return sax->number_unsigned(static_cast<number_unsigned_t>(current));

            case 0x18: // Unsigned integer (one-byte uint8_t follows)
            {
                std::uint8_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0x19: // Unsigned integer (two-byte uint16_t follows)
            {
                std::uint16_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0x1A: // Unsigned integer (four-byte uint32_t follows)
            {
                std::uint32_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0x1B: // Unsigned integer (eight-byte uint64_t follows)
            {
                std::uint64_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            // Negative integer -1-0x00..-1-0x17 (-1..-24)
            case 0x20:
            case 0x21:
            case 0x22:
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
                return sax->number_integer(static_cast<std::int8_t>(0x20 - 1 - current));

            case 0x38: // Negative integer (one-byte uint8_t follows)
                return get_cbor_negative_integer<std::uint8_t>();

            case 0x39: // Negative integer -1-n (two-byte uint16_t follows)
                return get_cbor_negative_integer<std::uint16_t>();

            case 0x3A: // Negative integer -1-n (four-byte uint32_t follows)
                return get_cbor_negative_integer<std::uint32_t>();

            case 0x3B: // Negative integer -1-n (eight-byte uint64_t follows)
                return get_cbor_negative_integer<std::uint64_t>();

            // Binary data (0x00..0x17 bytes follow)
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
            case 0x58: // Binary data (one-byte uint8_t for n follows)
            case 0x59: // Binary data (two-byte uint16_t for n follow)
            case 0x5A: // Binary data (four-byte uint32_t for n follow)
            case 0x5B: // Binary data (eight-byte uint64_t for n follow)
            case 0x5F: // Binary data (indefinite length)
            {
                binary_t b;
                return get_cbor_binary(b) && sax->binary(b);
            }

            // UTF-8 string (0x00..0x17 bytes follow)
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
            case 0x78: // UTF-8 string (one-byte uint8_t for n follows)
            case 0x79: // UTF-8 string (two-byte uint16_t for n follow)
            case 0x7A: // UTF-8 string (four-byte uint32_t for n follow)
            case 0x7B: // UTF-8 string (eight-byte uint64_t for n follow)
            case 0x7F: // UTF-8 string (indefinite length)
            {
                string_t s;
                return get_cbor_string(s) && sax->string(s);
            }

            // array (0x00..0x17 data items follow)
            case 0x80:
            case 0x81:
            case 0x82:
            case 0x83:
            case 0x84:
            case 0x85:
            case 0x86:
            case 0x87:
            case 0x88:
            case 0x89:
            case 0x8A:
            case 0x8B:
            case 0x8C:
            case 0x8D:
            case 0x8E:
            case 0x8F:
            case 0x90:
            case 0x91:
            case 0x92:
            case 0x93:
            case 0x94:
            case 0x95:
            case 0x96:
            case 0x97:
                return enter_cbor_array(conditional_static_cast<std::size_t>(static_cast<unsigned int>(current) & 0x1Fu));

            case 0x98: // array (one-byte uint8_t for n follows)
            case 0x99: // array (two-byte uint16_t for n follow)
            case 0x9A: // array (four-byte uint32_t for n follow)
            case 0x9B: // array (eight-byte uint64_t for n follow)
            {
                std::uint64_t len{};
                std::size_t size{};
                return get_cbor_argument(len) && get_container_size(len, size, "array") && enter_cbor_array(size);
            }

            case 0x9F: // array (indefinite length)
                return enter_array(detail::unknown_size());

            // map (0x00..0x17 pairs of data items follow)
            case 0xA0:
            case 0xA1:
            case 0xA2:
            case 0xA3:
            case 0xA4:
            case 0xA5:
            case 0xA6:
            case 0xA7:
            case 0xA8:
            case 0xA9:
            case 0xAA:
            case 0xAB:
            case 0xAC:
            case 0xAD:
            case 0xAE:
            case 0xAF:
            case 0xB0:
            case 0xB1:
            case 0xB2:
            case 0xB3:
            case 0xB4:
            case 0xB5:
            case 0xB6:
            case 0xB7:
                return enter_object(conditional_static_cast<std::size_t>(static_cast<unsigned int>(current) & 0x1Fu));

            case 0xB8: // map (one-byte uint8_t for n follows)
            case 0xB9: // map (two-byte uint16_t for n follow)
            case 0xBA: // map (four-byte uint32_t for n follow)
            case 0xBB: // map (eight-byte uint64_t for n follow)
            {
                std::uint64_t len{};
                std::size_t size{};
                return get_cbor_argument(len) && get_container_size(len, size, "map") && enter_object(size);
            }

            case 0xBF: // map (indefinite length)
                return enter_object(detail::unknown_size());

            case 0xC0: // tagged item (tag value 0-23, in the head itself)
            case 0xC1:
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
            {
                if (tag_handler == cbor_tag_handler_t::error)
                {
                    static_cast<void>(unexpected_byte("invalid byte", "value"));
                    if (!repair_requested())
                    {
                        return false;
                    }
                    // when recovering, the tag is ignored, as RFC 8949,
                    // Section 6.1 suggests for converting to JSON
                }

                // ignore and store: the tag value is already in the head, so
                // there is nothing left to read here; the tagged value that
                // follows is read by the loop in parse_cbor_internal() rather
                // than by recursing here
                tag_pending = true;
                return true;
            }

            case 0xD8: // tagged item (1 byte follows)
            case 0xD9: // tagged item (2 bytes follow)
            case 0xDA: // tagged item (4 bytes follow)
            case 0xDB: // tagged item (8 bytes follow)
            {
                switch (tag_handler)
                {
                    case cbor_tag_handler_t::error:
                    {
                        static_cast<void>(unexpected_byte("invalid byte", "value"));
                        if (!repair_requested())
                        {
                            return false;
                        }
                        // when recovering, the tag is ignored, as RFC 8949,
                        // Section 6.1 suggests for converting to JSON
                        return parse_cbor_value(false, cbor_tag_handler_t::ignore, tag_pending, item_read);
                    }

                    case cbor_tag_handler_t::ignore:
                    {
                        // ignore the tag's binary subtype argument
                        std::uint64_t subtype_to_ignore{};
                        if (!get_cbor_argument(subtype_to_ignore))
                        {
                            return false;
                        }
                        // the tagged value follows; it is read by the loop in
                        // parse_cbor_internal() rather than by recursing here
                        tag_pending = true;
                        return true;
                    }

                    case cbor_tag_handler_t::store:
                    {
                        // use binary subtype and store in a binary container
                        std::uint64_t subtype{};
                        if (!get_cbor_argument(subtype))
                        {
                            return false;
                        }
                        binary_t b;
                        b.set_subtype(detail::conditional_static_cast<typename binary_t::subtype_type>(subtype));

                        get();
                        // a byte string (the heads accepted by get_cbor_binary) keeps the tag as subtype
                        if ((current >= 0x40 && current <= 0x5B) || current == 0x5F)
                        {
                            return get_cbor_binary(b) && sax->binary(b);
                        }

                        // not a byte string: the tagged value, whose first byte
                        // was just read, is read by the caller like for ignore
                        tag_pending = true;
                        item_read = true;
                        return true;
                    }

                    default:                 // LCOV_EXCL_LINE
                        JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
                        return false;        // LCOV_EXCL_LINE
                }
            }

            case 0xF4: // false
                return sax->boolean(false);

            case 0xF5: // true
                return sax->boolean(true);

            case 0xF6: // null
                return sax->null();

            case 0xF9: // Half-Precision Float (two-byte IEEE 754)
                return get_half_float(false);

            case 0xFA: // Single-Precision Float (four-byte IEEE 754)
                return get_cbor_float<float>();

            case 0xFB: // Double-Precision Float (eight-byte IEEE 754)
                return get_cbor_float<double>();

            default: // anything else (0xFF is handled inside the other types)
            {
                // the simple values other than false, true, and null (0xE0..0xF3,
                // 0xF7 for undefined, and 0xF8 followed by a byte) are complete
                const bool simple_value = (current >= 0xE0 && current <= 0xF3) || current == 0xF7 || current == 0xF8;
                static_cast<void>(unexpected_byte("invalid byte", "value"));
                if (!simple_value || !repair_requested())
                {
                    return false;
                }
                // when recovering, a simple value becomes null, as RFC 8949,
                // Section 6.1 suggests for converting to JSON
                std::uint8_t ignored{};
                return (current != 0xF8 || get_number(ignored)) && sax->null();
            }
        }
    }

    /// read a single- or double-precision float
    template<typename NumberType>
    bool get_cbor_float()
    {
        NumberType number{};
        return get_number(number) && emit_float(number);
    }

    /*!
    @brief reports a nested indefinite-length CBOR string or byte array
    @param[in] type_name  name of the rejected string type
    @param[in] context  parsing context for the error message
    @return false, so that the caller stops reading
    */
    JSON_HEDLEY_NEVER_INLINE
    bool cbor_indefinite_string_error(const char* type_name, const char* context)
    {
        return last_byte_error(exception_id::invalid_string_or_size, concat("indefinite-length ", type_name, " is not allowed inside indefinite-length ", type_name, "; last byte: 0x", get_token_string()), context);
    }

    /*!
    @brief report an object key that is not a string

    @param[in] found  description of what was found instead of a string key
    @return false
    */
    bool unsupported_key_type(const char* found)
    {
        return last_byte_error(exception_id::invalid_string_or_size, "only string keys are supported, but found ", "object key", found);
    }

    /*!
    @brief read the length of a CBOR string or byte array and then its bytes

    @tparam NumberType    the type of the length field
    @tparam ContainerType the destination container (string_t or binary_t)
    @param[in] context  further context information (for diagnostics)
    @param[out] result  container the bytes are appended to

    @return whether reading completed
    */
    template<typename NumberType, typename ContainerType>
    bool get_cbor_sized_bytes(const char* context, ContainerType& result)
    {
        NumberType len{};
        return get_number(len) && get_bytes(len, context, result);
    }

    /*!
    @brief reads a definite-length CBOR string

    Reads everything @ref get_cbor_string accepts except the indefinite-length
    form, which that function handles itself. The bytes are appended to @a
    result, so consecutive chunks of an indefinite-length string can be read
    into the same string.

    @param[out] result  string the bytes are appended to
    @param[in] inside_indefinite  whether the bytes belong to an indefinite-length string

    @return whether string creation completed

    @pre @a current is not EOF
    */
    bool get_cbor_string_chunk(string_t& result, const bool inside_indefinite)
    {
        switch (current)
        {
            // UTF-8 string (0x00..0x17 bytes follow)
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
            {
                return get_string(static_cast<unsigned int>(current) & 0x1Fu, result);
            }

            case 0x78: // UTF-8 string (one-byte uint8_t for n follows)
            {
                return get_cbor_sized_bytes<std::uint8_t>("string", result);
            }

            case 0x79: // UTF-8 string (two-byte uint16_t for n follow)
            {
                return get_cbor_sized_bytes<std::uint16_t>("string", result);
            }

            case 0x7A: // UTF-8 string (four-byte uint32_t for n follow)
            {
                return get_cbor_sized_bytes<std::uint32_t>("string", result);
            }

            case 0x7B: // UTF-8 string (eight-byte uint64_t for n follow)
            {
                return get_cbor_sized_bytes<std::uint64_t>("string", result);
            }

            default:
            {
                return last_byte_error(exception_id::invalid_string_or_size, "expected length specification (0x60-0x7B)", "string", inside_indefinite ? "" : " or indefinite string type (0x7F)");
            }
        }
    }

    /*!
    @brief reads a CBOR string

    This function first reads starting bytes to determine the expected
    string length and then copies this number of bytes into a string.
    Additionally, CBOR's strings with indefinite lengths are supported.

    @param[out] result  created string

    @return whether string creation completed
    */
    bool get_cbor_string(string_t& result, const char* context = "string")
    {
        // read chunks iteratively, but reject a second indefinite-length
        // level as required by RFC 8949, Section 3.2.3
        bool indefinite = false;

        // the chunk currently being validated; only used for the chunks of an
        // indefinite-length string when the UTF-8 check can do something
        string_t chunk;

        while (true)
        {
            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("string")))
            {
                return false;
            }

            if (current == 0x7F) // UTF-8 string (indefinite length)
            {
                if (JSON_HEDLEY_UNLIKELY(indefinite))
                {
                    return cbor_indefinite_string_error("string", "string");
                }
                indefinite = true;
                get();
                continue;
            }

            // a break marker closes the indefinite-length string; outside
            // of one it falls through to the error below. Every chunk has
            // been checked on its own, so there is nothing left to check.
            if (indefinite && current == 0xFF)
            {
                return true;
            }

            if (!indefinite)
            {
                return get_cbor_string_chunk(result, false) && check_string_utf8(result, context);
            }

            if (error_handler == error_handler_t::keep)
            {
                // nothing to check: read the chunk directly into the result
                if (JSON_HEDLEY_UNLIKELY(!get_cbor_string_chunk(result, true)))
                {
                    return false;
                }
            }
            else
            {
                // RFC 8949, Section 3.2.3: each chunk is a text string of its
                // own and must be valid UTF-8 by itself, i.e., a code point
                // cannot be spread over two chunks
                chunk.clear();
                if (JSON_HEDLEY_UNLIKELY(!get_cbor_string_chunk(chunk, true) || !check_string_utf8(chunk, context)))
                {
                    return false;
                }
                result.append(chunk.data(), chunk.size());
            }

            get();
        }
    }

    /*!
    @brief skips the tags in front of a CBOR object key

    A tag may wrap any data item, so it may also wrap a key. Like in front of a
    value, the tags are skipped for the handlers ignore and store; with the
    handler error they are left to @ref get_cbor_object_key, which rejects the
    key. The tag loop is iterative, so the number of tags is not limited by the
    recursion depth.

    @param[in] tag_handler  how CBOR tags should be treated

    @return whether the tags could be skipped (false on EOF in a tag argument)

    @pre @a current is the first byte of the key
    */
    bool skip_cbor_key_tags(const cbor_tag_handler_t tag_handler)
    {
        if (tag_handler == cbor_tag_handler_t::error)
        {
            return true;
        }

        // 0xC0..0xDB: tag with the tag number in the head (0xC0..0xD7) or in
        // the 1, 2, 4, or 8 bytes that follow (0xD8..0xDB)
        while (current >= 0xC0 && current <= 0xDB)
        {
            if (current >= 0xD8)
            {
                std::uint64_t tag_to_ignore{};
                if (JSON_HEDLEY_UNLIKELY(!get_cbor_argument(tag_to_ignore)))
                {
                    return false;
                }
            }
            get();
        }
        return true;
    }

    /*!
    @brief reads a CBOR object key

    RFC 8949 allows any data item as a map key, but only strings have a
    counterpart in JSON. A key of any other type is rejected with a message
    naming that type, rather than the one @ref get_cbor_string gives for a
    malformed string. When recovering, a key that is a complete item is
    skipped with its value (see @ref skip_member).

    @param[out] result  created key

    @return whether key creation completed
    */
    bool get_cbor_object_key(string_t& result)
    {
        // EOF and major type 3 (text string) are left to get_cbor_string
        if (current == char_traits<char_type>::eof() || (static_cast<unsigned int>(current) & 0xE0u) == 0x60u)
        {
            return get_cbor_string(result, "key");
        }

        const char* found = nullptr;
        switch (static_cast<unsigned int>(current) >> 5u)
        {
            case 0:
                found = "an unsigned integer";
                break;
            case 1:
                found = "a negative integer";
                break;
            case 2:
                found = "a byte string";
                break;
            case 4:
                found = "an array";
                break;
            case 5:
                found = "a map";
                break;
            case 6:
                found = "a tag";
                break;
            default: // major type 7
                switch (current)
                {
                    case 0xF4:
                    case 0xF5:
                        found = "a boolean";
                        break;
                    case 0xF6:
                        found = "null";
                        break;
                    case 0xF7:
                        found = "undefined";
                        break;
                    case 0xF9:
                    case 0xFA:
                    case 0xFB:
                        found = "a floating-point number";
                        break;
                    case 0xFF:
                        found = "a break stop code";
                        break;
                    default:
                        found = "a simple value";
                        break;
                }
                break;
        }

        // a key that begins an item is skipped with its value when recovering
        // (see resync); a break stop code or a reserved byte begins none
        skip_requested = is_cbor_item_head(static_cast<unsigned int>(current));
        return unsupported_key_type(found);
    }

    /*!
    @brief reads a definite-length CBOR byte array

    Reads everything @ref get_cbor_binary accepts except the indefinite-length
    form, which that function handles itself. The bytes are appended to @a
    result, so consecutive chunks of an indefinite-length byte array can be
    read into the same byte array.

    @param[out] result  byte array the bytes are appended to
    @param[in] inside_indefinite  whether the bytes belong to an indefinite-length string

    @return whether byte array creation completed

    @pre @a current is not EOF
    */
    bool get_cbor_binary_chunk(binary_t& result, const bool inside_indefinite)
    {
        switch (current)
        {
            // Binary data (0x00..0x17 bytes follow)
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
            {
                return get_binary(static_cast<unsigned int>(current) & 0x1Fu, result);
            }

            case 0x58: // Binary data (one-byte uint8_t for n follows)
            {
                return get_cbor_sized_bytes<std::uint8_t>("binary", result);
            }

            case 0x59: // Binary data (two-byte uint16_t for n follow)
            {
                return get_cbor_sized_bytes<std::uint16_t>("binary", result);
            }

            case 0x5A: // Binary data (four-byte uint32_t for n follow)
            {
                return get_cbor_sized_bytes<std::uint32_t>("binary", result);
            }

            case 0x5B: // Binary data (eight-byte uint64_t for n follow)
            {
                return get_cbor_sized_bytes<std::uint64_t>("binary", result);
            }

            default:
            {
                return last_byte_error(exception_id::invalid_string_or_size, "expected length specification (0x40-0x5B)", "binary", inside_indefinite ? "" : " or indefinite binary array type (0x5F)");
            }
        }
    }

    /*!
    @brief reads a CBOR byte array

    This function first reads starting bytes to determine the expected
    byte array length and then copies this number of bytes into the byte array.
    Additionally, CBOR's byte arrays with indefinite lengths are supported.

    @param[out] result  created byte array

    @return whether byte array creation completed
    */
    bool get_cbor_binary(binary_t& result)
    {
        // read chunks iteratively, but reject a second indefinite-length
        // level as required by RFC 8949, Section 3.2.3
        bool indefinite = false;

        while (true)
        {
            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("binary")))
            {
                return false;
            }

            if (current == 0x5F) // Binary data (indefinite length)
            {
                if (JSON_HEDLEY_UNLIKELY(indefinite))
                {
                    return cbor_indefinite_string_error("binary array", "binary");
                }
                indefinite = true;
                get();
                continue;
            }

            // a break marker closes the indefinite-length string; outside
            // of one it falls through to the error below
            if (indefinite && current == 0xFF)
            {
                return true;
            }

            if (JSON_HEDLEY_UNLIKELY(!get_cbor_binary_chunk(result, indefinite)))
            {
                return false;
            }

            if (!indefinite)
            {
                return true;
            }

            get();
        }
    }

    /*!
    @brief read a CBOR argument (additional information 24-27) of the width
           @ref current announces

    The lower 5 bits of @a current (0x18-0x1B) select a 1/2/4/8-byte
    big-endian unsigned integer that follows the head byte; this is shared by
    every major type that uses this encoding (unsigned/negative integers,
    strings, arrays, maps, tags). Reading always goes through @ref get_number,
    so EOF is reported the same way as before this helper existed.

    @param[out] value  the decoded argument
    @return whether reading succeeded
    */
    bool get_cbor_argument(std::uint64_t& value)
    {
        switch (current & 0x1F)
        {
            case 0x18: // 1 byte
            {
                std::uint8_t n{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(n)))
                {
                    return false;
                }
                value = n;
                return true;
            }

            case 0x19: // 2 bytes
            {
                std::uint16_t n{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(n)))
                {
                    return false;
                }
                value = n;
                return true;
            }

            case 0x1A: // 4 bytes
            {
                std::uint32_t n{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(n)))
                {
                    return false;
                }
                value = n;
                return true;
            }

            case 0x1B: // 8 bytes
            {
                std::uint64_t n{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(n)))
                {
                    return false;
                }
                value = n;
                return true;
            }

            default:                 // LCOV_EXCL_LINE
                JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
                return false;        // LCOV_EXCL_LINE
        }
    }

    /*!
    @brief narrow a definite CBOR or MessagePack array/map length to std::size_t

    A definite length is rejected if it does not fit in std::size_t or if it
    equals detail::unknown_size(), which is reserved to mark an indefinite-
    length container and would otherwise make the length read as indefinite.
    Both cases exceed any container's max_size(), so no representable input
    is affected.

    @param[in]  len      the declared length
    @param[out] result   the length narrowed to std::size_t
    @param[in]  context  "array" or "map", for the error message
    @return whether the length is usable
    */
    bool get_container_size(const std::uint64_t len, std::size_t& result, const char* context)
    {
        if (JSON_HEDLEY_UNLIKELY(!value_in_range_of<std::size_t>(len) || len == detail::unknown_size()))
        {
            return container_size_error(context);
        }
        result = conditional_static_cast<std::size_t>(len);
        return true;
    }

    /*!
    @brief read a big-endian number of type @a NumberType at @a data
    */
    template<typename NumberType>
    NumberType load_big_endian(const unsigned char* data) const noexcept
    {
        NumberType result{};
        std::memcpy(&result, data, sizeof(NumberType));
        if (is_little_endian)
        {
            byte_swap(result);
        }
        return result;
    }

    /*!
    @brief move past a value of @a size bytes, starting with @a head, that a
           bulk run reads, as get() and get_number() would

    Called before the value is passed on, so that an error reported while
    passing it on (see @ref emit_float) has the position and the last byte
    that reading the value byte by byte gives.
    */
    void bulk_advance(const std::size_t size, const unsigned char head)
    {
        ia.bulk_skip(size);
        chars_read += size;
        current = head;
    }

    /*!
    @brief read the integers, floats, booleans, and nulls that follow in a
           definite-length array, without the per-element bookkeeping of
           @ref parse_cbor_internal

    Stops at the end of the array, at any other kind of value, and when fewer
    than 9 bytes (the longest of these values) are left in the input, leaving
    those to @ref parse_cbor_value, which reads them the same way.

    Out of line, so that @ref parse_cbor_value stays small enough to be inlined.

    The array is the one on top of @ref container_stack; its count of
    elements not yet read is updated.

    @return whether the SAX parser accepted the values
    */
    JSON_HEDLEY_NEVER_INLINE
    bool parse_cbor_scalar_run(std::true_type /*bulk*/)
    {
        // nothing pushes onto the stack while the run reads scalars
        std::size_t& remaining = container_stack.back().remaining;
        while (remaining != 0 && ia.bulk_remaining() >= 9)
        {
            const auto* const data = reinterpret_cast<const unsigned char*>(ia.bulk_data());
            const unsigned char head = data[0];
            bool accepted = false;
            switch (head)
            {
                case 0x18:
                    bulk_advance(2, head);
                    accepted = emit_unsigned(data[1]);
                    break;
                case 0x19:
                    bulk_advance(3, head);
                    accepted = emit_unsigned(load_big_endian<std::uint16_t>(data + 1));
                    break;
                case 0x1A:
                    bulk_advance(5, head);
                    accepted = emit_unsigned(load_big_endian<std::uint32_t>(data + 1));
                    break;
                case 0x1B:
                    bulk_advance(9, head);
                    accepted = emit_unsigned(load_big_endian<std::uint64_t>(data + 1));
                    break;
                case 0x38:
                    bulk_advance(2, head);
                    accepted = emit_cbor_negative_integer(data[1]);
                    break;
                case 0x39:
                    bulk_advance(3, head);
                    accepted = emit_cbor_negative_integer(load_big_endian<std::uint16_t>(data + 1));
                    break;
                case 0x3A:
                    bulk_advance(5, head);
                    accepted = emit_cbor_negative_integer(load_big_endian<std::uint32_t>(data + 1));
                    break;
                case 0x3B:
                    bulk_advance(9, head);
                    accepted = emit_cbor_negative_integer(load_big_endian<std::uint64_t>(data + 1));
                    break;
                case 0xF4:
                    bulk_advance(1, head);
                    accepted = sax->boolean(false);
                    break;
                case 0xF5:
                    bulk_advance(1, head);
                    accepted = sax->boolean(true);
                    break;
                case 0xF6:
                    bulk_advance(1, head);
                    accepted = sax->null();
                    break;
                case 0xFA:
                    bulk_advance(5, head);
                    accepted = emit_float(load_big_endian<float>(data + 1));
                    break;
                case 0xFB:
                    bulk_advance(9, head);
                    accepted = emit_float(load_big_endian<double>(data + 1));
                    break;
                default:
                    if (head <= 0x17)
                    {
                        bulk_advance(1, head);
                        accepted = sax->number_unsigned(static_cast<number_unsigned_t>(head));
                    }
                    else if (head >= 0x20 && head <= 0x37)
                    {
                        bulk_advance(1, head);
                        accepted = sax->number_integer(static_cast<std::int8_t>(0x20 - 1 - head));
                    }
                    else
                    {
                        // any other value is read by parse_cbor_value
                        return true;
                    }
                    break;
            }
            --remaining;
            if (JSON_HEDLEY_UNLIKELY(!accepted))
            {
                return false;
            }
        }
        return true;
    }

    /*!
    @brief open a definite-length array and read the scalars it begins with
           (see @ref parse_cbor_scalar_run)

    Only the start of an array is tried, which covers arrays of numbers
    (e.g. coordinates) but costs arrays of other values only one call, not one
    per element. An array of one element is not tried at all: that element is
    mostly an object or an array (`[[...]]`, the single ring of a GeoJSON
    polygon), for which the call would find no scalar, while a single scalar,
    which the run would read faster, is rare. The benchmarks
    `FromBinaryShape/nested` and `FromBinaryShape/singles` show both sides.

    @param[in] len  the number of elements
    @return whether the SAX parser accepted the array and the values read
    */
    bool enter_cbor_array(const std::size_t len)
    {
        return enter_array(len) && (len <= 1 || parse_cbor_scalar_run(std::integral_constant<bool, bulk_scan> {}));
    }

    /// input that is not contiguous: every value is read by parse_cbor_value
    bool parse_cbor_scalar_run(std::false_type /*bulk*/) const noexcept
    {
        return true;
    }

    /*!
    @brief read a CBOR value and everything nested inside it

    Reads values until the one that was begun here is complete, resuming the
    enclosing container after each element, so that the nesting depth of the
    input costs heap rather than native stack (see #5104).

    @param[in] tag_handler how CBOR tags should be treated

    @return whether reading the value succeeded
    */
    bool parse_cbor_internal(const cbor_tag_handler_t tag_handler)
    {
        // whether the next value starts at a fresh byte or at the one already
        // read into `current`
        bool fetch = true;

        // the key currently being read; hoisted out of the loop so that its
        // capacity is reused across elements and across nesting levels
        string_t key;

        while (true)
        {
            if (!container_stack.empty())
            {
                // a copy, not a reference: it must stay valid across the
                // pop_back() below, which destroys the container_stack element
                // it would otherwise alias
                const container_frame top = container_stack.back();
                const bool is_object = top.is_object;
                bool at_end = false;

                if (top.remaining != npos)
                {
                    // definite length: the container ends once its elements
                    // have been read
                    at_end = (top.remaining == 0);
                    if (!at_end)
                    {
                        // claim the element about to be read
                        --container_stack.back().remaining;
                        if (is_object)
                        {
                            get();
                        }
                    }
                    fetch = true;
                }
                else
                {
                    // indefinite length: the container ends at a break marker.
                    // Testing for it consumes a byte, which is the first byte
                    // of the next element when it is not one.
                    at_end = (get() == 0xFF);
                    fetch = is_object;
                }

                if (at_end)
                {
                    bool value_complete = false;
                    if (JSON_HEDLEY_UNLIKELY(!leave_container_and_check(value_complete)))
                    {
                        return false;
                    }
                    if (value_complete)
                    {
                        return true;
                    }
                    continue;
                }

                if (is_object)
                {
                    if (JSON_HEDLEY_UNLIKELY(!skip_cbor_key_tags(tag_handler)))
                    {
                        return false;
                    }
                    key.clear();
                    if (JSON_HEDLEY_UNLIKELY(!get_cbor_object_key(key)))
                    {
                        if (!resync())
                        {
                            return false;
                        }
                        continue;
                    }
                    if (JSON_HEDLEY_UNLIKELY(!sax->key(key)))
                    {
                        return false;
                    }
                    fetch = true;
                }
            }

            // a tag is not a value of its own: read on until the tagged value
            bool tag_pending = false;
            bool item_read = false;
            do
            {
                if (JSON_HEDLEY_UNLIKELY(!parse_cbor_value(fetch, tag_handler, tag_pending, item_read)))
                {
                    return value_failed();
                }
                fetch = !item_read;
            }
            while (tag_pending);

            // a value that opened a container left it on the stack; one that
            // did not, and that was not inside a container, was the whole value
            if (container_stack.empty())
            {
                return true;
            }
        }
    }

    /*!
    @brief skip the head of a CBOR data item, and its content unless it holds
           other items (see @ref skip_items)

    @param[in] first  whether the item's first byte has been read
    @param[in] break_allowed  whether the item may be a break stop code, which
                              ends an indefinite-length item
    @param[out] children  the number of items nested in the item, or npos if
                          they end at a break stop code
    @param[out] is_break  whether the item was a break stop code

    @return whether the item was read
    */
    bool skip_cbor_item_head(const bool first, const bool break_allowed, std::size_t& children, bool& is_break)
    {
        if (!first)
        {
            get();
        }
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("value")))
        {
            return false;
        }

        if (current == 0xFF && break_allowed)
        {
            is_break = true;
            return true;
        }

        if (JSON_HEDLEY_UNLIKELY(!is_cbor_item_head(static_cast<unsigned int>(current))))
        {
            return unexpected_byte("invalid byte", "value");
        }

        const auto major_type = static_cast<unsigned int>(current) >> 5u;
        std::uint64_t argument = static_cast<unsigned int>(current) & 0x1Fu;
        switch (argument)
        {
            case 24:
            {
                std::uint8_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                argument = number;
                break;
            }

            case 25:
            {
                std::uint16_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                argument = number;
                break;
            }

            case 26:
            {
                std::uint32_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                argument = number;
                break;
            }

            case 27:
            {
                if (JSON_HEDLEY_UNLIKELY(!get_number(argument)))
                {
                    return false;
                }
                break;
            }

            case 31: // indefinite length: chunks or elements until a break
                children = npos;
                return true;

            default:
                break;
        }

        switch (major_type)
        {
            case 2: // byte string
            case 3: // text string
                return skip_bytes(argument, major_type == 2 ? "binary" : "string");

            case 4: // array
                children = item_count(argument, false);
                return true;

            case 5: // map
                children = item_count(argument, true);
                return true;

            case 6: // tag: the tagged item follows
                children = 1;
                return true;

            default: // integers, simple values, and floats end with their argument
                return true;
        }
    }

    /////////////
    // MsgPack //
    /////////////

    /*!
    @brief read one MessagePack value

    Reads a single value and passes it to the SAX parser. A value that begins
    a container is not read to its end: the container is opened with
    @ref enter_container and its elements are read by
    @ref parse_msgpack_internal, so that nesting does not consume native stack.

    @return whether reading the value succeeded
    */
    bool parse_msgpack_value()
    {
        switch (get())
        {
            // EOF
            case char_traits<char_type>::eof():
                return unexpect_eof("value");

            // positive fixint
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
            case 0x20:
            case 0x21:
            case 0x22:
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
            case 0x5C:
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
                return sax->number_unsigned(static_cast<number_unsigned_t>(current));

            // fixmap
            case 0x80:
            case 0x81:
            case 0x82:
            case 0x83:
            case 0x84:
            case 0x85:
            case 0x86:
            case 0x87:
            case 0x88:
            case 0x89:
            case 0x8A:
            case 0x8B:
            case 0x8C:
            case 0x8D:
            case 0x8E:
            case 0x8F:
                return enter_object(conditional_static_cast<std::size_t>(static_cast<unsigned int>(current) & 0x0Fu));

            // fixarray
            case 0x90:
            case 0x91:
            case 0x92:
            case 0x93:
            case 0x94:
            case 0x95:
            case 0x96:
            case 0x97:
            case 0x98:
            case 0x99:
            case 0x9A:
            case 0x9B:
            case 0x9C:
            case 0x9D:
            case 0x9E:
            case 0x9F:
                return enter_msgpack_array(conditional_static_cast<std::size_t>(static_cast<unsigned int>(current) & 0x0Fu));

            // fixstr
            case 0xA0:
            case 0xA1:
            case 0xA2:
            case 0xA3:
            case 0xA4:
            case 0xA5:
            case 0xA6:
            case 0xA7:
            case 0xA8:
            case 0xA9:
            case 0xAA:
            case 0xAB:
            case 0xAC:
            case 0xAD:
            case 0xAE:
            case 0xAF:
            case 0xB0:
            case 0xB1:
            case 0xB2:
            case 0xB3:
            case 0xB4:
            case 0xB5:
            case 0xB6:
            case 0xB7:
            case 0xB8:
            case 0xB9:
            case 0xBA:
            case 0xBB:
            case 0xBC:
            case 0xBD:
            case 0xBE:
            case 0xBF:
            case 0xD9: // str 8
            case 0xDA: // str 16
            case 0xDB: // str 32
            {
                string_t s;
                return get_msgpack_string(s) && sax->string(s);
            }

            case 0xC0: // nil
                return sax->null();

            case 0xC2: // false
                return sax->boolean(false);

            case 0xC3: // true
                return sax->boolean(true);

            case 0xC4: // bin 8
            case 0xC5: // bin 16
            case 0xC6: // bin 32
            case 0xC7: // ext 8
            case 0xC8: // ext 16
            case 0xC9: // ext 32
            case 0xD4: // fixext 1
            case 0xD5: // fixext 2
            case 0xD6: // fixext 4
            case 0xD7: // fixext 8
            case 0xD8: // fixext 16
            {
                binary_t b;
                return get_msgpack_binary(b) && sax->binary(b);
            }

            case 0xCA: // float 32
            {
                float number{};
                return get_number(number) && emit_float(number);
            }

            case 0xCB: // float 64
            {
                double number{};
                return get_number(number) && emit_float(number);
            }

            case 0xCC: // uint 8
            {
                std::uint8_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0xCD: // uint 16
            {
                std::uint16_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0xCE: // uint 32
            {
                std::uint32_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0xCF: // uint 64
            {
                std::uint64_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 0xD0: // int 8
            {
                std::int8_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 0xD1: // int 16
            {
                std::int16_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 0xD2: // int 32
            {
                std::int32_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 0xD3: // int 64
            {
                std::int64_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 0xDC: // array 16
            {
                std::uint16_t len{};
                return get_number(len) && enter_msgpack_array(static_cast<std::size_t>(len));
            }

            case 0xDD: // array 32
            {
                std::uint32_t len{};
                std::size_t size{};
                return get_number(len) && get_container_size(len, size, "array") && enter_msgpack_array(size);
            }

            case 0xDE: // map 16
            {
                std::uint16_t len{};
                return get_number(len) && enter_object(static_cast<std::size_t>(len));
            }

            case 0xDF: // map 32
            {
                std::uint32_t len{};
                std::size_t size{};
                return get_number(len) && get_container_size(len, size, "map") && enter_object(size);
            }

            // negative fixint
            case 0xE0:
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
            case 0xED:
            case 0xEE:
            case 0xEF:
            case 0xF0:
            case 0xF1:
            case 0xF2:
            case 0xF3:
            case 0xF4:
            case 0xF5:
            case 0xF6:
            case 0xF7:
            case 0xF8:
            case 0xF9:
            case 0xFA:
            case 0xFB:
            case 0xFC:
            case 0xFD:
            case 0xFE:
            case 0xFF:
                return sax->number_integer(static_cast<std::int8_t>(current));

            default: // anything else
            {
                return unexpected_byte("invalid byte", "value");
            }
        }
    }

    /*!
    @brief reads a MessagePack string

    This function first reads starting bytes to determine the expected
    string length and then copies this number of bytes into a string.

    @param[out] result  created string

    @return whether string creation completed
    */
    bool get_msgpack_string(string_t& result, const char* context = "string")
    {
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("string")))
        {
            return false;
        }

        switch (current)
        {
            // fixstr
            case 0xA0:
            case 0xA1:
            case 0xA2:
            case 0xA3:
            case 0xA4:
            case 0xA5:
            case 0xA6:
            case 0xA7:
            case 0xA8:
            case 0xA9:
            case 0xAA:
            case 0xAB:
            case 0xAC:
            case 0xAD:
            case 0xAE:
            case 0xAF:
            case 0xB0:
            case 0xB1:
            case 0xB2:
            case 0xB3:
            case 0xB4:
            case 0xB5:
            case 0xB6:
            case 0xB7:
            case 0xB8:
            case 0xB9:
            case 0xBA:
            case 0xBB:
            case 0xBC:
            case 0xBD:
            case 0xBE:
            case 0xBF:
            {
                return get_string(static_cast<unsigned int>(current) & 0x1Fu, result) && check_string_utf8(result, context);
            }

            case 0xD9: // str 8
            {
                return get_string_with_length<std::uint8_t>(result, context);
            }

            case 0xDA: // str 16
            {
                return get_string_with_length<std::uint16_t>(result, context);
            }

            case 0xDB: // str 32
            {
                return get_string_with_length<std::uint32_t>(result, context);
            }

            default:
            {
                return last_byte_error(exception_id::invalid_string_or_size, "expected length specification (0xA0-0xBF, 0xD9-0xDB)", "string", "");
            }
        }
    }

    /*!
    @brief reads a MessagePack object key

    The MessagePack specification allows any type as a map key, but only
    strings have a counterpart in JSON. A key of any other type is rejected
    with a message naming that type, rather than the one @ref
    get_msgpack_string gives for a malformed string. When recovering, the key
    is skipped with its value (see @ref skip_member).

    @param[out] result  created key

    @return whether key creation completed
    */
    bool get_msgpack_object_key(string_t& result)
    {
        const char* found = nullptr;
        switch (current)
        {
            case 0xC0:
                found = "nil";
                break;
            case 0xC2:
            case 0xC3:
                found = "a boolean";
                break;
            case 0xCA:
            case 0xCB:
                found = "a float";
                break;
            case 0xC4:
            case 0xC5:
            case 0xC6:
                found = "a bin";
                break;
            case 0xC7:
            case 0xC8:
            case 0xC9:
            case 0xD4:
            case 0xD5:
            case 0xD6:
            case 0xD7:
            case 0xD8:
                found = "an ext";
                break;
            case 0xCC:
            case 0xCD:
            case 0xCE:
            case 0xCF:
            case 0xD0:
            case 0xD1:
            case 0xD2:
            case 0xD3:
                found = "an integer";
                break;
            case 0xDC:
            case 0xDD:
                found = "an array";
                break;
            case 0xDE:
            case 0xDF:
                found = "a map";
                break;
            default:
                // fixint, fixmap, and fixarray; strings, EOF, and the unused
                // byte 0xC1 are left to get_msgpack_string
                if (current == char_traits<char_type>::eof())
                {
                    return get_msgpack_string(result, "key");
                }
                if (current <= 0x7F || current >= 0xE0)
                {
                    found = "an integer";
                }
                else if (current <= 0x8F)
                {
                    found = "a map";
                }
                else if (current <= 0x9F)
                {
                    found = "an array";
                }
                else
                {
                    return get_msgpack_string(result, "key");
                }
                break;
        }

        // the key is skipped with its value when recovering (see resync)
        skip_requested = true;
        return unsupported_key_type(found);
    }

    /*!
    @brief reads a MessagePack byte array

    This function first reads starting bytes to determine the expected
    byte array length and then copies this number of bytes into a byte array.

    @param[out] result  created byte array

    @return whether byte array creation completed
    */
    bool get_msgpack_binary(binary_t& result)
    {
        // helper function to set the subtype
        auto assign_and_return_true = [&result](std::int8_t subtype)
        {
            result.set_subtype(static_cast<std::uint8_t>(subtype));
            return true;
        };

        switch (current)
        {
            case 0xC4: // bin 8
            {
                std::uint8_t len{};
                return get_number(len) &&
                       get_binary(len, result);
            }

            case 0xC5: // bin 16
            {
                std::uint16_t len{};
                return get_number(len) &&
                       get_binary(len, result);
            }

            case 0xC6: // bin 32
            {
                std::uint32_t len{};
                return get_number(len) &&
                       get_binary(len, result);
            }

            case 0xC7: // ext 8
            {
                std::uint8_t len{};
                std::int8_t subtype{};
                return get_number(len) &&
                       get_number(subtype) &&
                       get_binary(len, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xC8: // ext 16
            {
                std::uint16_t len{};
                std::int8_t subtype{};
                return get_number(len) &&
                       get_number(subtype) &&
                       get_binary(len, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xC9: // ext 32
            {
                std::uint32_t len{};
                std::int8_t subtype{};
                return get_number(len) &&
                       get_number(subtype) &&
                       get_binary(len, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xD4: // fixext 1
            {
                std::int8_t subtype{};
                return get_number(subtype) &&
                       get_binary(1, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xD5: // fixext 2
            {
                std::int8_t subtype{};
                return get_number(subtype) &&
                       get_binary(2, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xD6: // fixext 4
            {
                std::int8_t subtype{};
                return get_number(subtype) &&
                       get_binary(4, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xD7: // fixext 8
            {
                std::int8_t subtype{};
                return get_number(subtype) &&
                       get_binary(8, result) &&
                       assign_and_return_true(subtype);
            }

            case 0xD8: // fixext 16
            {
                std::int8_t subtype{};
                return get_number(subtype) &&
                       get_binary(16, result) &&
                       assign_and_return_true(subtype);
            }

            default:           // LCOV_EXCL_LINE
                return false;  // LCOV_EXCL_LINE
        }
    }

    /*!
    @brief read the integers, floats, booleans, and nils that follow in a
           MessagePack array, without the per-element bookkeeping of
           @ref parse_msgpack_internal

    Stops at the end of the array, at any other kind of value, and when fewer
    than 9 bytes (the longest of these values) are left in the input, leaving
    those to @ref parse_msgpack_value, which reads them the same way.

    Out of line, so that @ref parse_msgpack_value stays small enough to be inlined.

    The array is the one on top of @ref container_stack; its count of
    elements not yet read is updated.

    @return whether the SAX parser accepted the values
    */
    JSON_HEDLEY_NEVER_INLINE
    bool parse_msgpack_scalar_run(std::true_type /*bulk*/)
    {
        // nothing pushes onto the stack while the run reads scalars
        std::size_t& remaining = container_stack.back().remaining;
        while (remaining != 0 && ia.bulk_remaining() >= 9)
        {
            const auto* const data = reinterpret_cast<const unsigned char*>(ia.bulk_data());
            const unsigned char head = data[0];
            bool accepted = false;
            switch (head)
            {
                case 0xC0: // nil
                    bulk_advance(1, head);
                    accepted = sax->null();
                    break;
                case 0xC2: // false
                    bulk_advance(1, head);
                    accepted = sax->boolean(false);
                    break;
                case 0xC3: // true
                    bulk_advance(1, head);
                    accepted = sax->boolean(true);
                    break;
                case 0xCA: // float 32
                    bulk_advance(5, head);
                    accepted = emit_float(load_big_endian<float>(data + 1));
                    break;
                case 0xCB: // float 64
                    bulk_advance(9, head);
                    accepted = emit_float(load_big_endian<double>(data + 1));
                    break;
                case 0xCC: // uint 8
                    bulk_advance(2, head);
                    accepted = emit_unsigned(data[1]);
                    break;
                case 0xCD: // uint 16
                    bulk_advance(3, head);
                    accepted = emit_unsigned(load_big_endian<std::uint16_t>(data + 1));
                    break;
                case 0xCE: // uint 32
                    bulk_advance(5, head);
                    accepted = emit_unsigned(load_big_endian<std::uint32_t>(data + 1));
                    break;
                case 0xCF: // uint 64
                    bulk_advance(9, head);
                    accepted = emit_unsigned(load_big_endian<std::uint64_t>(data + 1));
                    break;
                case 0xD0: // int 8
                    bulk_advance(2, head);
                    accepted = emit_signed(static_cast<std::int8_t>(data[1]));
                    break;
                case 0xD1: // int 16
                    bulk_advance(3, head);
                    accepted = emit_signed(load_big_endian<std::int16_t>(data + 1));
                    break;
                case 0xD2: // int 32
                    bulk_advance(5, head);
                    accepted = emit_signed(load_big_endian<std::int32_t>(data + 1));
                    break;
                case 0xD3: // int 64
                    bulk_advance(9, head);
                    accepted = emit_signed(load_big_endian<std::int64_t>(data + 1));
                    break;
                default:
                    if (head <= 0x7F)
                    {
                        // positive fixint
                        bulk_advance(1, head);
                        accepted = sax->number_unsigned(static_cast<number_unsigned_t>(head));
                    }
                    else if (head >= 0xE0)
                    {
                        // negative fixint
                        bulk_advance(1, head);
                        accepted = sax->number_integer(static_cast<std::int8_t>(head));
                    }
                    else
                    {
                        // any other value is read by parse_msgpack_value
                        return true;
                    }
                    break;
            }
            --remaining;
            if (JSON_HEDLEY_UNLIKELY(!accepted))
            {
                return false;
            }
        }
        return true;
    }

    /*!
    @brief open a MessagePack array and read the scalars it begins with (see
           @ref parse_msgpack_scalar_run)

    An array of one element is not tried, for the reason given at
    @ref enter_cbor_array.

    @param[in] len  the number of elements
    @return whether the SAX parser accepted the array and the values read
    */
    bool enter_msgpack_array(const std::size_t len)
    {
        return enter_array(len) && (len <= 1 || parse_msgpack_scalar_run(std::integral_constant<bool, bulk_scan> {}));
    }

    /// input that is not contiguous: every value is read by parse_msgpack_value
    bool parse_msgpack_scalar_run(std::false_type /*bulk*/) const noexcept
    {
        return true;
    }

    /*!
    @brief read a MessagePack value and everything nested inside it

    Reads values until the one that was begun here is complete, resuming the
    enclosing container each time an element ends, so that the nesting depth
    of the input costs heap rather than native stack (see #5104).

    @return whether reading the value succeeded
    */
    bool parse_msgpack_internal()
    {
        // the key currently being read; hoisted out of the loop so that its
        // capacity is reused across elements and across nesting levels
        string_t key;

        while (true)
        {
            if (!container_stack.empty())
            {
                // copied out before anything can push onto the stack and
                // invalidate a reference into it
                const bool is_object = container_stack.back().is_object;

                if (container_stack.back().remaining == 0)
                {
                    bool value_complete = false;
                    if (JSON_HEDLEY_UNLIKELY(!leave_container_and_check(value_complete)))
                    {
                        return false;
                    }
                    if (value_complete)
                    {
                        return true;
                    }
                    continue;
                }

                // claim the element about to be read
                --container_stack.back().remaining;

                if (is_object)
                {
                    get();
                    key.clear();
                    if (JSON_HEDLEY_UNLIKELY(!get_msgpack_object_key(key)))
                    {
                        if (!resync())
                        {
                            return false;
                        }
                        continue;
                    }
                    if (JSON_HEDLEY_UNLIKELY(!sax->key(key)))
                    {
                        return false;
                    }
                }
            }

            if (JSON_HEDLEY_UNLIKELY(!parse_msgpack_value()))
            {
                return value_failed();
            }

            // a value that opened a container left it on the stack; one that
            // did not, and that was not inside a container, was the whole value
            if (container_stack.empty())
            {
                return true;
            }
        }
    }

    /*!
    @brief skip the head of a MessagePack item, and its content unless it
           holds other items (see @ref skip_items)

    @param[in] first  whether the item's first byte has been read
    @param[out] children  the number of items nested in the item

    @return whether the item was read
    */
    bool skip_msgpack_item_head(const bool first, std::size_t& children)
    {
        if (!first)
        {
            get();
        }
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("value")))
        {
            return false;
        }

        // positive and negative fixint
        if (current <= 0x7F || current >= 0xE0)
        {
            return true;
        }

        // fixmap, fixarray, and fixstr
        if (current <= 0x8F)
        {
            children = item_count(static_cast<unsigned int>(current) & 0x0Fu, true);
            return true;
        }
        if (current <= 0x9F)
        {
            children = static_cast<unsigned int>(current) & 0x0Fu;
            return true;
        }
        if (current <= 0xBF)
        {
            return skip_bytes(static_cast<unsigned int>(current) & 0x1Fu, "string");
        }

        const auto head = current;
        const char* context = (head >= 0xD9) ? "string" : "binary";
        switch (head)
        {
            case 0xC0: // nil
            case 0xC2: // false
            case 0xC3: // true
                return true;

            case 0xC4: // bin 8
            case 0xC7: // ext 8
            case 0xD9: // str 8
            {
                std::uint8_t len{};
                return get_number(len) && skip_bytes(len + (head == 0xC7 ? 1u : 0u), context);
            }

            case 0xC5: // bin 16
            case 0xC8: // ext 16
            case 0xDA: // str 16
            {
                std::uint16_t len{};
                return get_number(len) && skip_bytes(len + (head == 0xC8 ? 1u : 0u), context);
            }

            case 0xC6: // bin 32
            case 0xC9: // ext 32
            case 0xDB: // str 32
            {
                std::uint32_t len{};
                return get_number(len) && skip_bytes(static_cast<std::uint64_t>(len) + (head == 0xC9 ? 1u : 0u), context);
            }

            case 0xCC: // uint 8
            case 0xD0: // int 8
                return skip_bytes(1, "number");

            case 0xCD: // uint 16
            case 0xD1: // int 16
                return skip_bytes(2, "number");

            case 0xCA: // float 32
            case 0xCE: // uint 32
            case 0xD2: // int 32
                return skip_bytes(4, "number");

            case 0xCB: // float 64
            case 0xCF: // uint 64
            case 0xD3: // int 64
                return skip_bytes(8, "number");

            case 0xD4: // fixext 1
                return skip_bytes(2, "binary");

            case 0xD5: // fixext 2
                return skip_bytes(3, "binary");

            case 0xD6: // fixext 4
                return skip_bytes(5, "binary");

            case 0xD7: // fixext 8
                return skip_bytes(9, "binary");

            case 0xD8: // fixext 16
                return skip_bytes(17, "binary");

            case 0xDC: // array 16
            case 0xDE: // map 16
            {
                std::uint16_t len{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(len)))
                {
                    return false;
                }
                children = item_count(len, head == 0xDE);
                return true;
            }

            case 0xDD: // array 32
            case 0xDF: // map 32
            {
                std::uint32_t len{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(len)))
                {
                    return false;
                }
                children = item_count(len, head == 0xDF);
                return true;
            }

            default: // 0xC1, which is never used
            {
                return unexpected_byte("invalid byte", "value");
            }
        }
    }

    ////////////
    // UBJSON //
    ////////////

    /*!
    @return whether a valid UBJSON value was passed to the SAX parser
    */
    bool parse_ubjson_internal()
    {
        // the key currently being read; hoisted out of the loop so that its
        // capacity is reused across elements and across nesting levels
        string_t key;

        // the type marker of the value to read next
        char_int_type prefix = get_ignore_noop();

        while (true)
        {
            const std::size_t depth = container_stack.size();

            if (JSON_HEDLEY_UNLIKELY(!get_ubjson_value(prefix)))
            {
                return value_failed();
            }

            // the value begun here is complete once it is not inside anything
            if (container_stack.empty())
            {
                return true;
            }

            // a value was completed rather than a container opened; a
            // container that ends at a marker needs the next byte to test
            if (container_stack.size() == depth && container_stack.back().remaining == npos)
            {
                get_ignore_noop();
            }

            // advance to the next element, closing the containers that ended.
            // top is a copy, not a reference: it must stay valid across the
            // pop_back() below, which destroys the container_stack element it
            // would otherwise alias.
            for (;;)
            {
                const container_frame top = container_stack.back();

                if (top.remaining != npos)
                {
                    if (top.remaining != 0)
                    {
                        --container_stack.back().remaining;
                        if (top.is_object)
                        {
                            key.clear();
                            if (JSON_HEDLEY_UNLIKELY(!get_ubjson_string(key, true, "key") || !sax->key(key)))
                            {
                                return false;
                            }
                        }
                        // an optimized container gives its elements no marker
                        prefix = (top.type_marker != 0) ? top.type_marker : get_ignore_noop();
                        break;
                    }
                }
                // the end marker is compared against a literal rather than
                // against a conditional expression, because char_int_type is
                // unsigned for some input adapters and MSVC then reports the
                // comparison as a signed/unsigned mismatch
                else if (top.is_object ? (current != '}') : (current != ']'))
                {
                    // a container that ends at a marker is never optimized, so
                    // every element carries its own marker; for an object the
                    // byte tested above is the first byte of the key
                    if (top.is_object)
                    {
                        key.clear();
                        if (JSON_HEDLEY_UNLIKELY(!get_ubjson_string(key, false, "key") || !sax->key(key)))
                        {
                            return false;
                        }
                        prefix = get_ignore_noop();
                    }
                    else
                    {
                        prefix = current;
                    }
                    break;
                }

                if (JSON_HEDLEY_UNLIKELY(!leave_container()))
                {
                    return false;
                }
                if (container_stack.empty())
                {
                    return true;
                }
                // the container that just ended was an element of the one
                // below it, which may need the next byte for its own test
                if (container_stack.back().remaining == npos)
                {
                    get_ignore_noop();
                }
            }
        }
    }

    /*!
    @brief reject a negative UBJSON/BJData string length

    String and key lengths are written with signed integer markers (i, I, l,
    L). A negative value is malformed; without this check get_string() would
    silently treat it as an empty string and leave the following bytes to be
    misread as the next value. This mirrors the non-negative check the
    optimized-container count path already performs in get_ubjson_size_value.

    @param[in] len  the string length read from the input
    @return whether the length is valid (non-negative)
    */
    template<typename NumberType>
    bool check_ubjson_string_length(const NumberType len)
    {
        if (JSON_HEDLEY_UNLIKELY(len < 0))
        {
            return last_byte_error(exception_id::invalid_string_or_size, "string length must not be negative", "string");
        }
        return true;
    }

    /*!
    @brief reads a UBJSON string

    This function is either called after reading the 'S' byte explicitly
    indicating a string, or in case of an object key where the 'S' byte can be
    left out.

    @param[out] result   created string
    @param[in] get_char  whether a new character should be retrieved from the
                         input (true, default) or whether the last read
                         character should be considered instead

    @return whether string creation completed
    */
    bool get_ubjson_string(string_t& result, const bool get_char = true, const char* context = "string")
    {
        if (get_char)
        {
            // no get_ignore_noop() here: the byte read next must be a string
            // length type specification, and a no-op ('N') is not valid in
            // that position. No-ops at positions where a value may appear are
            // already consumed by the callers via get_ignore_noop().
            get();
        }

        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("value")))
        {
            return false;
        }

        switch (current)
        {
            case 'U':
            {
                return get_string_with_length<std::uint8_t>(result, context);
            }

            case 'i':
            {
                std::int8_t len{};
                return get_number(len) && check_ubjson_string_length(len) && get_string(len, result) && check_string_utf8(result, context);
            }

            case 'I':
            {
                std::int16_t len{};
                return get_number(len) && check_ubjson_string_length(len) && get_string(len, result) && check_string_utf8(result, context);
            }

            case 'l':
            {
                std::int32_t len{};
                return get_number(len) && check_ubjson_string_length(len) && get_string(len, result) && check_string_utf8(result, context);
            }

            case 'L':
            {
                std::int64_t len{};
                return get_number(len) && check_ubjson_string_length(len) && get_string(len, result) && check_string_utf8(result, context);
            }

            case 'u':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                return get_string_with_length<std::uint16_t>(result, context);
            }

            case 'm':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                return get_string_with_length<std::uint32_t>(result, context);
            }

            case 'M':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                return get_string_with_length<std::uint64_t>(result, context);
            }

            default:
                break;
        }
        return length_type_error("", "string");
    }

    /*!
    @param[out] dim  an integer vector storing the ND array dimensions
    @return whether reading ND array size vector is successful
    */
    bool get_ubjson_ndarray_size(std::vector<size_t>& dim)
    {
        std::pair<std::size_t, char_int_type> size_and_type;
        size_t dimlen = 0;
        bool no_ndarray = true;

        if (JSON_HEDLEY_UNLIKELY(!get_ubjson_size_type(size_and_type, no_ndarray)))
        {
            return false;
        }

        if (size_and_type.first != npos)
        {
            if (size_and_type.second != 0)
            {
                for (std::size_t i = 0; i < size_and_type.first; ++i)
                {
                    if (JSON_HEDLEY_UNLIKELY(!get_ubjson_size_value(dimlen, no_ndarray, size_and_type.second)))
                    {
                        return false;
                    }
                    dim.push_back(dimlen);
                }
            }
            else
            {
                for (std::size_t i = 0; i < size_and_type.first; ++i)
                {
                    if (JSON_HEDLEY_UNLIKELY(!get_ubjson_size_value(dimlen, no_ndarray)))
                    {
                        return false;
                    }
                    dim.push_back(dimlen);
                }
            }
        }
        else
        {
            while (current != ']')
            {
                if (JSON_HEDLEY_UNLIKELY(!get_ubjson_size_value(dimlen, no_ndarray, current)))
                {
                    return false;
                }
                dim.push_back(dimlen);
                get_ignore_noop();
            }
        }
        return true;
    }

    /*!
    @brief store the count of an optimized container (or the length of a string)

    A count equal to npos is rejected: npos marks a container whose count is
    not known, so a count of that value would be read as "no count" (compare
    get_container_size()). No container can hold that many elements.

    @param[in]  count   the count read from the input
    @param[out] result  set to @a count unless it is rejected
    @return whether @a count is usable
    */
    bool store_ubjson_count(const std::size_t count, std::size_t& result)
    {
        if (JSON_HEDLEY_UNLIKELY(count == npos))
        {
            return out_of_range_error(exception_id::container_too_large, "integer value overflow", "size");
        }
        result = count;
        return true;
    }

    /*!
    @brief read a UBJSON/BJData optimized-container count of a signed marker
           type ('i', 'I', 'l', 'L') and narrow it to std::size_t

    Every signed count marker rejects a negative value the same way (error
    113); the value_in_range_of check additionally needed for 'L' is only
    ever live when @a SignedType is std::int64_t on a target where
    std::size_t is narrower (e.g. 32-bit), since 'i'/'I'/'l' can never exceed
    std::size_t there.

    @tparam SignedType  std::int8_t, std::int16_t, std::int32_t or std::int64_t
    @param[out] result  the count narrowed to std::size_t
    @return whether reading and validating succeeded
    */
    template<typename SignedType>
    bool get_ubjson_signed_count(std::size_t& result)
    {
        SignedType number{};
        if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
        {
            return false;
        }
        if (JSON_HEDLEY_UNLIKELY(number < 0))
        {
            return last_byte_error(exception_id::invalid_string_or_size, "count in an optimized container must be positive", "size");
        }
        if (JSON_HEDLEY_UNLIKELY(!value_in_range_of<std::size_t>(number)))
        {
            return out_of_range_error(exception_id::container_too_large, "integer value overflow", "size");
        }
        return store_ubjson_count(static_cast<std::size_t>(number), result); // NOLINT(bugprone-signed-char-misuse,cert-str34-c): number is not a char
    }

    /*!
    @param[out] result  determined size
    @param[in,out] is_ndarray  for input, `true` means already inside an ndarray vector
                               or ndarray dimension is not allowed; `false` means ndarray
                               is allowed; for output, `true` means an ndarray is found;
                               is_ndarray can only return `true` when its initial value
                               is `false`
    @param[in] prefix  type marker if already read, otherwise set to 0
    @param[in] ndarray_dtype  the element type marker of the enclosing bjdata ndarray if
                              already known (it precedes the dimension vector read here),
                              otherwise 0; used to emit the "_ArrayType_" annotation key
                              before "_ArraySize_" if a dimension vector turns out to
                              describe an ndarray
    @param[in] in_object      whether the size belongs to a BJData object, which does not
                              support ND-array dimension vectors

    @return whether size determination completed
    */
    bool get_ubjson_size_value(std::size_t& result, bool& is_ndarray, char_int_type prefix = 0, char_int_type ndarray_dtype = 0, bool in_object = false)
    {
        if (prefix == 0)
        {
            prefix = get_ignore_noop();
        }

        switch (prefix)
        {
            case 'U':
            {
                std::uint8_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                result = static_cast<std::size_t>(number);
                return true;
            }

            case 'i':
                return get_ubjson_signed_count<std::int8_t>(result);

            case 'I':
                return get_ubjson_signed_count<std::int16_t>(result);

            case 'l':
                return get_ubjson_signed_count<std::int32_t>(result);

            case 'L':
                return get_ubjson_signed_count<std::int64_t>(result);

            case 'u':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint16_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                result = static_cast<std::size_t>(number);
                return true;
            }

            case 'm':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint32_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                return store_ubjson_count(conditional_static_cast<std::size_t>(number), result);
            }

            case 'M':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint64_t number{};
                if (JSON_HEDLEY_UNLIKELY(!get_number(number)))
                {
                    return false;
                }
                if (!value_in_range_of<std::size_t>(number))
                {
                    return out_of_range_error(exception_id::container_too_large, "integer value overflow", "size");
                }
                return store_ubjson_count(detail::conditional_static_cast<std::size_t>(number), result);
            }

            case '[':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                if (is_ndarray) // ndarray dimensional vector can only contain integers and cannot embed another array
                {
                    return last_byte_error(exception_id::invalid_string_or_size, "ndarray dimensional vector is not allowed", "size");
                }
                if (in_object)
                {
                    return last_byte_error(exception_id::unexpected_byte, "BJData object does not support ND-array size in optimized format", "object");
                }
                std::vector<size_t> dim;
                if (JSON_HEDLEY_UNLIKELY(!get_ubjson_ndarray_size(dim)))
                {
                    return false;
                }
                if (dim.size() == 1 || (dim.size() == 2 && dim.at(0) == 1)) // return normal array size if 1D row vector
                {
                    result = dim.at(dim.size() - 1);
                    return true;
                }
                if (!dim.empty())  // if ndarray, convert to an object in JData annotated array format
                {
                    for (auto i : dim) // test if any dimension in an ndarray is 0, if so, return a 1D empty container
                    {
                        if ( i == 0 )
                        {
                            result = 0;
                            return true;
                        }
                    }

                    if (ndarray_dtype == 0)
                    {
                        return last_byte_error(exception_id::unexpected_byte, "ndarray requires both type and size", "size");
                    }

                    result = 1;
                    for (auto i : dim)
                    {
                        // Pre-multiplication overflow check: since the loop above
                        // already rejected any zero dimension, i is always > 0
                        // here, so result > SIZE_MAX/i means result*i would
                        // overflow. This check must happen before multiplication
                        // since overflow detection after the fact is unreliable,
                        // as modular arithmetic can produce any value, not just 0
                        // or SIZE_MAX.
                        if (JSON_HEDLEY_UNLIKELY(result > (std::numeric_limits<std::size_t>::max)() / i))
                        {
                            return out_of_range_error(exception_id::container_too_large, "excessive ndarray size caused overflow", "size");
                        }
                        result *= i;
                        // the pre-check above already rules out result becoming 0
                        // by overflow; the only value it cannot rule out is an
                        // exact match with npos, the sentinel reserved for an
                        // unknown-size container (see get_ubjson_size_type())
                        if (result == npos)
                        {
                            return out_of_range_error(exception_id::container_too_large, "excessive ndarray size caused overflow", "size");
                        }
                    }

                    if (JSON_HEDLEY_UNLIKELY(!sax->start_object(3)))
                    {
                        return false;
                    }
                    // the object is open from here on (see close_open_containers)
                    ndarray_open = 1;

                    // the element type precedes the dimension vector (see get_ubjson_size_type)
                    // and is passed down as ndarray_dtype (non-zero here, since untyped
                    // ndarrays are rejected above); emit it here so the annotation keys
                    // follow the documented _ArrayType_, _ArraySize_, _ArrayData_ order
                    const char* type_name = bjd_type_name(ndarray_dtype);
                    JSON_ASSERT(type_name != nullptr);

                    string_t type_key = "_ArrayType_";
                    string_t type = type_name; // sax->string() takes a reference
                    if (JSON_HEDLEY_UNLIKELY(!sax->key(type_key) || !sax->string(type)))
                    {
                        return false;
                    }

                    string_t key = "_ArraySize_";
                    if (JSON_HEDLEY_UNLIKELY(!sax->key(key) || !sax->start_array(dim.size())))
                    {
                        return false;
                    }
                    ndarray_open = 2;
                    for (auto i : dim)
                    {
                        if (JSON_HEDLEY_UNLIKELY(!emit_unsigned(i)))
                        {
                            return false;
                        }
                    }
                    is_ndarray = true;
                    ndarray_open = 1;
                    return sax->end_array();
                }
                result = 0;
                return true;
            }

            default:
                break;
        }
        return length_type_error(" after '#'", "size");
    }

    /*!
    @brief determine the type and size for a container

    In the optimized UBJSON format, a type and a size can be provided to allow
    for a more compact representation.

    @param[out] result  pair of the size and the type
    @param[in] inside_ndarray  whether the parser is parsing an ND array dimensional vector
    @param[in] is_object       whether the container is an object (which forbids ND-array sizes)

    @return whether pair creation completed
    */
    bool get_ubjson_size_type(std::pair<std::size_t, char_int_type>& result, bool inside_ndarray = false, bool is_object = false)
    {
        result.first = npos; // size
        result.second = 0; // type
        // seed the flag with the caller's context: inside an ndarray dimension
        // vector another ndarray is not allowed, and get_ubjson_size_value()
        // rejects it up front instead of reading it and reporting afterwards.
        // Seeding it with `false` made every '#' of a "[#[#[..." chain descend
        // another level, which overflowed the stack (see #5104).
        bool is_ndarray = inside_ndarray;

        get_ignore_noop();

        if (current == '$')
        {
            result.second = get();  // must not ignore 'N', because 'N' maybe the type
            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("type")))
            {
                return false;
            }

            // validate the type marker up front: otherwise it would only be
            // checked when an element is read, and a container with count 0
            // would accept any marker
            if (JSON_HEDLEY_UNLIKELY(!is_valid_optimized_type(result.second)))
            {
                return optimized_type_error();
            }

            get_ignore_noop();
            if (JSON_HEDLEY_UNLIKELY(current != '#'))
            {
                if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("value")))
                {
                    return false;
                }
                return last_byte_error(exception_id::unexpected_byte, "expected '#' after type information", "size", "");
            }

            const bool is_error = get_ubjson_size_value(result.first, is_ndarray, 0, result.second, is_object);
            // an ndarray was read here only if the flag flipped; when it was
            // seeded true, get_ubjson_size_value() already rejected the nested
            // dimension vector
            if (is_ndarray && !inside_ndarray)
            {
                result.second |= (1 << 8); // use bit 8 to indicate ndarray, all UBJSON and BJData markers should be ASCII letters
            }
            return is_error;
        }

        if (current == '#')
        {
            return get_ubjson_size_value(result.first, is_ndarray, 0, 0, is_object);
        }

        return true;
    }

    /*!
    @param prefix  the previously read or set type prefix
    @return whether value creation completed
    */
    bool get_ubjson_value(const char_int_type prefix)
    {
        switch (prefix)
        {
            case char_traits<char_type>::eof():  // EOF
                return unexpect_eof("value");

            case 'T':  // true
                return sax->boolean(true);
            case 'F':  // false
                return sax->boolean(false);

            case 'Z':  // null
                return sax->null();

            case 'B':  // byte
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint8_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 'U':
            {
                std::uint8_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 'i':
            {
                std::int8_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 'I':
            {
                std::int16_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 'l':
            {
                std::int32_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 'L':
            {
                std::int64_t number{};
                return get_number(number) && emit_signed(number);
            }

            case 'u':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint16_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 'm':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint32_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 'M':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                std::uint64_t number{};
                return get_number(number) && emit_unsigned(number);
            }

            case 'h':
            {
                if (input_format != input_format_t::bjdata)
                {
                    break;
                }
                return get_half_float(true);
            }

            case 'd':
            {
                float number{};
                return get_number(number) && emit_float(number);
            }

            case 'D':
            {
                double number{};
                return get_number(number) && emit_float(number);
            }

            case 'H':
            {
                return get_ubjson_high_precision_number();
            }

            case 'C':  // char
            {
                get();
                if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("char")))
                {
                    return false;
                }
                if (JSON_HEDLEY_UNLIKELY(current > 127))
                {
                    static_cast<void>(last_byte_error(exception_id::invalid_string_or_size, "byte after 'C' must be in range 0x00..0x7F", "char", ""));
                    if (!repair_requested())
                    {
                        return false;
                    }
                    // when recovering, the character becomes U+FFFD, as with
                    // error_handler_t::replace
                    string_t replacement = sanitize_utf8(string_t(1, static_cast<typename string_t::value_type>(current)), error_handler_t::replace);
                    return sax->string(replacement);
                }
                string_t s(1, static_cast<typename string_t::value_type>(current));
                return sax->string(s);
            }

            case 'S':  // string
            {
                string_t s;
                return get_ubjson_string(s) && sax->string(s);
            }

            case '[':  // array
                return get_ubjson_array();

            case '{':  // object
                return get_ubjson_object();

            default: // anything else
                break;
        }
        return unexpected_byte("invalid byte", "value");
    }

    /*!
    @brief read the elements of an optimized array of numbers (type marker
           @a type) that are in the input, in one loop, without the
           per-element bookkeeping of @ref parse_ubjson_internal

    Values are emitted as @ref get_ubjson_value emits them. Types other than
    the fixed-size integers and floats are left to @ref get_ubjson_value, as
    are the elements the input ends before.

    @param[in,out] remaining  the number of elements not yet read
    @param[in] type  the type marker of the elements
    @return whether the SAX parser accepted the values
    */
    JSON_HEDLEY_NEVER_INLINE
    bool parse_ubjson_typed_run(std::size_t& remaining, const char_int_type type, std::true_type /*bulk*/)
    {
        switch (type)
        {
            case 'U':
                return parse_ubjson_typed_run<std::uint8_t>(remaining);
            case 'i':
                return parse_ubjson_typed_run<std::int8_t>(remaining);
            case 'I':
                return parse_ubjson_typed_run<std::int16_t>(remaining);
            case 'l':
                return parse_ubjson_typed_run<std::int32_t>(remaining);
            case 'L':
                return parse_ubjson_typed_run<std::int64_t>(remaining);
            case 'u':
                return parse_ubjson_typed_run<std::uint16_t>(remaining);
            case 'm':
                return parse_ubjson_typed_run<std::uint32_t>(remaining);
            case 'M':
                return parse_ubjson_typed_run<std::uint64_t>(remaining);
            case 'd':
                return parse_ubjson_typed_run<float>(remaining);
            case 'D':
                return parse_ubjson_typed_run<double>(remaining);
            default:
                return true;
        }
    }

    /// input that is not contiguous: every element is read by get_ubjson_value
    bool parse_ubjson_typed_run(std::size_t& /*remaining*/, const char_int_type /*type*/, std::false_type /*bulk*/) const noexcept
    {
        return true;
    }

    template<typename NumberType>
    bool parse_ubjson_typed_run(std::size_t& remaining)
    {
        constexpr std::size_t size = sizeof(NumberType);
        const std::size_t count = (std::min)(remaining, ia.bulk_remaining() / size);
        if (count == 0)
        {
            return true;
        }
        const auto* const data = reinterpret_cast<const unsigned char*>(ia.bulk_data());
        // UBJSON stores numbers big-endian, BJData little-endian
        const bool swap = is_little_endian != (input_format == input_format_t::bjdata);
        const std::size_t start = chars_read;
        std::size_t read = 0;
        bool accepted = true;
        while (read < count && accepted)
        {
            NumberType number{};
            std::memcpy(&number, data + (read * size), size);
            if (swap)
            {
                byte_swap(number);
            }
            ++read;
            // where passing the value on can report an error (see
            // emit_float), the position is that after the value, as if it
            // was read by get_number()
            set_chars_read(start + (read * size), std::integral_constant<bool, may_overflow_number_float<NumberType>()> {});
            accepted = emit_ubjson_number(number);
        }
        // get_number() does not change current
        ia.bulk_skip(read * size);
        chars_read = start + (read * size);
        remaining -= read;
        return accepted;
    }

    /*!
    @brief whether a value of type @a NumberType can be finite and still
           overflow number_float_t, which @ref emit_float reports as an error

    False for the default number types, so that the loop in @ref
    parse_ubjson_typed_run need not track the position per value.
    */
    template<typename NumberType>
    static constexpr bool may_overflow_number_float() noexcept
    {
        return static_cast<long double>((std::numeric_limits<number_float_t>::max)()) < static_cast<long double>((std::numeric_limits<NumberType>::max)());
    }

    void set_chars_read(const std::size_t position, std::true_type /*track*/) noexcept
    {
        chars_read = position;
    }

    void set_chars_read(const std::size_t /*position*/, std::false_type /*track*/) const noexcept {}

    template<typename NumberType, enable_if_t<std::is_floating_point<NumberType>::value, int> = 0>
    bool emit_ubjson_number(const NumberType number)
    {
        return emit_float(number);
    }

    template < typename NumberType, enable_if_t < std::is_integral<NumberType>::value&& std::is_signed<NumberType>::value, int > = 0 >
    bool emit_ubjson_number(const NumberType number)
    {
        return emit_signed(number);
    }

    template < typename NumberType, enable_if_t < std::is_integral<NumberType>::value&& !std::is_signed<NumberType>::value, int > = 0 >
    bool emit_ubjson_number(const NumberType number)
    {
        return emit_unsigned(number);
    }

    /*!
    @brief add the elements of a container of a valueless type to the total of
           the input and check the total against the input read so far

    A container of type 'Z', 'T' or 'F' has no payload, so its elements are the
    only ones for which the input does not bound the count. The check is made
    once per container, not per element.

    @param[in] count  number of elements the container declares; at most
                      @ref max_valueless_container_size
    @return false if the total is more than @ref valueless_elements_base plus
            @ref valueless_elements_per_byte for every byte read so far; the
            total is not changed then
    */
    bool charge_valueless_elements(const std::size_t count) noexcept
    {
        // limit = base + rate * chars_read, saturating at the largest size_t
        // instead of wrapping around, which would make a huge rate or input
        // reject everything. valueless_elements never exceeds the limit of an
        // earlier call, and the limit does not decrease, so the difference
        // below cannot underflow.
        const std::size_t limit = chars_read <= valueless_elements_saturation_chars
                                  ? valueless_elements_base + (valueless_elements_per_byte * chars_read)
                                  : (std::numeric_limits<std::size_t>::max)();
        if (JSON_HEDLEY_UNLIKELY(count > limit - valueless_elements))
        {
            return false;
        }
        valueless_elements += count;
        return true;
    }

    /*!
    @return whether array creation completed
    */
    bool get_ubjson_array()
    {
        std::pair<std::size_t, char_int_type> size_and_type;
        if (JSON_HEDLEY_UNLIKELY(!get_ubjson_size_type(size_and_type)))
        {
            return false;
        }

        // if bit-8 of size_and_type.second is set to 1, encode bjdata ndarray as an object in JData annotated array format (https://github.com/NeuroJSON/jdata):
        // {"_ArrayType_" : "typeid", "_ArraySize_" : [n1, n2, ...], "_ArrayData_" : [v1, v2, ...]}

        if ((size_and_type.second & (1 << 8)) != 0)
        {
            size_and_type.second &= ~(static_cast<char_int_type>(1) << 8);  // use bit 8 to indicate ndarray, here we remove the bit to restore the type marker

            // the "_ArrayType_" and "_ArraySize_" annotation keys were already emitted by
            // get_ubjson_size_value() (the type marker is known before the dimension vector
            // that determines size_and_type.first is read, so it is emitted first there to
            // match the documented _ArrayType_, _ArraySize_, _ArrayData_ key order)
            // 'C' elements are read as unsigned bytes, but BJData limits a char to 0..127
            const bool nd_is_char = size_and_type.second == 'C';
            if (size_and_type.second == 'C' || size_and_type.second == 'B')
            {
                size_and_type.second = 'U';
            }

            string_t key = "_ArrayData_";
            if (JSON_HEDLEY_UNLIKELY(!sax->key(key) || !sax->start_array(size_and_type.first) ))
            {
                return false;
            }
            ndarray_open = 2;

            // the numbers that are in the input, in one loop; the rest (if
            // the input ends early) one by one below
            std::size_t remaining = size_and_type.first;
            if (!nd_is_char && JSON_HEDLEY_UNLIKELY(!parse_ubjson_typed_run(remaining, size_and_type.second, std::integral_constant<bool, bulk_scan> {})))
            {
                return false;
            }

            for (std::size_t i = size_and_type.first - remaining; i < size_and_type.first; ++i)
            {
                if (nd_is_char)
                {
                    get();
                    if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("char")))
                    {
                        return false;
                    }
                    if (JSON_HEDLEY_UNLIKELY(current > 127))
                    {
                        return last_byte_error(exception_id::invalid_string_or_size, "byte after 'C' must be in range 0x00..0x7F", "char", "");
                    }
                    if (JSON_HEDLEY_UNLIKELY(!sax->number_unsigned(static_cast<number_unsigned_t>(current))))
                    {
                        return false;
                    }
                    continue;
                }

                if (JSON_HEDLEY_UNLIKELY(!get_ubjson_value(size_and_type.second)))
                {
                    return false;
                }
            }

            ndarray_open = 0;
            return (sax->end_array() && sax->end_object());
        }

        // If BJData type marker is 'B' decode as binary
        if (size_and_type.first != npos && size_and_type.second == 'B')
        {
            binary_t result;
            return get_binary(size_and_type.first, result) && sax->binary(result);
        }

        if (size_and_type.first != npos)
        {
            // reading an element of a valueless type consumes no input, so the
            // declared count alone decides how much is allocated; the check is
            // made before the start event so that no container is opened that
            // is then abandoned. See @ref max_valueless_container_size.
            if (JSON_HEDLEY_UNLIKELY(size_and_type.second == 'Z' || size_and_type.second == 'T' || size_and_type.second == 'F'))
            {
                if (JSON_HEDLEY_UNLIKELY(size_and_type.first > max_valueless_container_size))
                {
                    return out_of_range_error(exception_id::container_too_large, "excessive array size", "size");
                }
                if (JSON_HEDLEY_UNLIKELY(!charge_valueless_elements(size_and_type.first)))
                {
                    return out_of_range_error(exception_id::container_too_large, "excessive number of elements without payload", "size");
                }
            }

            // a no-op is not a value, so an array of them is empty whatever
            // count it declares: the SAX parser is told so, instead of being
            // made to reserve storage for a count that no input backs
            const std::size_t announced = size_and_type.second == 'N' ? 0 : size_and_type.first;
            if (JSON_HEDLEY_UNLIKELY(!enter_array(announced, size_and_type.second)))
            {
                return false;
            }

            return size_and_type.second == 0
                   || parse_ubjson_typed_run(container_stack.back().remaining, size_and_type.second, std::integral_constant<bool, bulk_scan> {});
        }

        return enter_array(detail::unknown_size());
    }

    /*!
    @return whether object creation completed
    */
    bool get_ubjson_object()
    {
        std::pair<std::size_t, char_int_type> size_and_type;
        if (JSON_HEDLEY_UNLIKELY(!get_ubjson_size_type(size_and_type, false, true)))
        {
            return false;
        }

        if (size_and_type.first != npos)
        {
            return enter_object(size_and_type.first, size_and_type.second);
        }

        return enter_object(detail::unknown_size());
    }

    // Note, UBJSON has no binary type of its own; BJData, which shares this
    // reader, decodes optimized 'B' arrays as binary in get_ubjson_array().

    bool get_ubjson_high_precision_number()
    {
        // get the size of the following number string
        std::size_t size{};
        bool no_ndarray = true;
        auto res = get_ubjson_size_value(size, no_ndarray);
        if (JSON_HEDLEY_UNLIKELY(!res))
        {
            return res;
        }

        // get number string
        std::vector<char> number_vector;
        for (std::size_t i = 0; i < size; ++i)
        {
            get();
            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("number")))
            {
                return false;
            }
            // the lexer would stop at a NUL and accept the digits before it
            if (JSON_HEDLEY_UNLIKELY(current == '\0'))
            {
                static_cast<void>(report_error(chars_read, "00", parse_error::create(exception_id::invalid_high_precision_number, chars_read,
                                               exception_message("invalid number text; last byte: 0x00", "high-precision number"), nullptr)));
                // when recovering, the number ends at the NUL, as it would in
                // JSON text, and the rest of its bytes are skipped
                return recover_high_precision_number(number_vector, size - i - 1);
            }
            // the lexer would skip a UTF-8 byte order mark (0xEF 0xBB 0xBF) at
            // the start and accept the digits after it; no number starts with 0xEF
            if (JSON_HEDLEY_UNLIKELY(i == 0 && current == 0xEF))
            {
                static_cast<void>(report_error(chars_read, "EF", parse_error::create(exception_id::invalid_high_precision_number, chars_read,
                                               exception_message("invalid number text; last byte: 0xEF", "high-precision number"), nullptr)));
                // when recovering, there is no number to keep, and the rest of
                // its bytes are skipped
                return recover_high_precision_number(number_vector, size - i - 1);
            }
            number_vector.push_back(static_cast<char>(current));
        }

        // parse number string
        using ia_type = decltype(detail::input_adapter(number_vector));
        auto number_lexer = detail::lexer<BasicJsonType, ia_type>(detail::input_adapter(number_vector), false);
        const auto result_number = number_lexer.scan();
        const auto number_string = number_lexer.get_token_string();
        // the number as the lexer read it, for SAX number_float(): unlike
        // get_token_string(), which is meant for error messages and shortens
        // long tokens, it is complete; the next scan() replaces it
        const string_t number_text = number_lexer.get_string();
        const auto result_remainder = number_lexer.scan();

        using token_type = typename detail::lexer_base<BasicJsonType>::token_type;

        if (JSON_HEDLEY_UNLIKELY(result_remainder != token_type::end_of_input))
        {
            static_cast<void>(report_error(chars_read, number_string, parse_error::create(exception_id::invalid_high_precision_number, chars_read,
                                           exception_message(concat("invalid number text: ", number_lexer.get_token_string()), "high-precision number"), nullptr)));
            return recover_high_precision_number(number_vector);
        }

        switch (result_number)
        {
            case token_type::value_integer:
                return sax->number_integer(number_lexer.get_number_integer());
            case token_type::value_unsigned:
                return sax->number_unsigned(number_lexer.get_number_unsigned());
            case token_type::value_float:
            {
                const auto parsed_float = number_lexer.get_number_float();
                if (JSON_HEDLEY_UNLIKELY(!std::isfinite(parsed_float)))
                {
                    // when recovering, the number is passed as infinity with
                    // its text, as it is in JSON text
                    static_cast<void>(report_error(
                                          chars_read,
                                          number_string,
                                          out_of_range::create(exception_id::number_overflow, concat("number overflow parsing '", number_string, '\''), nullptr)));
                    if (!repair_requested())
                    {
                        return false;
                    }
                }
                return sax->number_float(parsed_float, number_text);
            }
            case token_type::uninitialized:
            case token_type::literal_true:
            case token_type::literal_false:
            case token_type::literal_null:
            case token_type::value_string:
            case token_type::begin_array:
            case token_type::begin_object:
            case token_type::end_array:
            case token_type::end_object:
            case token_type::name_separator:
            case token_type::value_separator:
            case token_type::parse_error:
            case token_type::end_of_input:
            case token_type::literal_or_value:
            default:
                static_cast<void>(report_error(chars_read, number_string, parse_error::create(exception_id::invalid_high_precision_number, chars_read,
                                               exception_message(concat("invalid number text: ", number_lexer.get_token_string()), "high-precision number"), nullptr)));
                return recover_high_precision_number(number_vector);
        }
    }

    /*!
    @brief pass what can be read of an invalid high-precision number

    Called after the number's error was reported. If the SAX parser asked to
    recover, keeps the longest beginning of the text that is a number, like the
    parser for JSON text, or passes null if there is none.

    @param[in] number_vector  the number's text
    @param[in] remaining      the number of bytes of the number that are not
                              read yet; they are skipped
    @return whether the SAX parser asked to recover and accepted the value
    */
    template<bool Recover = AllowRecovery, enable_if_t<Recover, int> = 0>
    bool recover_high_precision_number(const std::vector<char>& number_vector, const std::size_t remaining = 0)
    {
        if (!repair_requested() || !skip_bytes(remaining, "number"))
        {
            return false;
        }

        using ia_type = decltype(detail::input_adapter(number_vector));
        auto number_lexer = detail::lexer<BasicJsonType, ia_type>(detail::input_adapter(number_vector), false);
        using token_type = typename detail::lexer_base<BasicJsonType>::token_type;

        auto token = number_lexer.scan();
        if (token == token_type::parse_error)
        {
            token = number_lexer.recover_token();
        }

        switch (token)
        {
            case token_type::value_integer:
                return sax->number_integer(number_lexer.get_number_integer());
            case token_type::value_unsigned:
                return sax->number_unsigned(number_lexer.get_number_unsigned());
            case token_type::value_float:
                return sax->number_float(number_lexer.get_number_float(), number_lexer.get_string());
            case token_type::uninitialized:
            case token_type::literal_true:
            case token_type::literal_false:
            case token_type::literal_null:
            case token_type::value_string:
            case token_type::begin_array:
            case token_type::begin_object:
            case token_type::end_array:
            case token_type::end_object:
            case token_type::name_separator:
            case token_type::value_separator:
            case token_type::parse_error:
            case token_type::end_of_input:
            case token_type::literal_or_value:
            default:
                return sax->null();
        }
    }

    /// @copydoc recover_high_precision_number
    template<bool Recover = AllowRecovery, unless_recovering_t<Recover> = 0>
    JSON_INTERNAL_ALWAYS_INLINE
    constexpr std::false_type recover_high_precision_number(const std::vector<char>& /*number_vector*/, const std::size_t /*remaining*/ = 0) const noexcept
    {
        return {};
    }

    //////////
    // BON8 //
    //////////

    /*!
    @brief get the next byte of a BON8 value

    A BON8 string has no length prefix and no mandatory terminator: it ends at
    the first byte that cannot continue it, which is already the first byte (or,
    for an integer that begins with a UTF-8 lead byte, the first two bytes) of
    whatever follows. The string reader hands those bytes back with
    @ref unget_bon8, and every BON8 read goes through this function so that
    they are seen again.

    @return character read from the input
    */
    char_int_type get_bon8()
    {
        if (bon8_pushback_size != 0)
        {
            ++chars_read;
            return current = bon8_pushback[--bon8_pushback_size];
        }
        return get();
    }

    /*!
    @brief hand a byte back so that the next @ref get_bon8 returns it again

    @param[in] c  the byte to hand back; bytes handed back are returned in
                  reverse order
    */
    void unget_bon8(const char_int_type c)
    {
        // At most two bytes are ever handed back: a byte is only handed back
        // right after it was read with get_bon8(), and the only place that
        // hands back two bytes (a lead byte and the byte after it) read both
        // of them in a row, which emptied the buffer first. This is an
        // invariant of the reader rather than a property of the input, so
        // an assertion suffices (the fuzzers are built with assertions).
        JSON_ASSERT(bon8_pushback_size < bon8_pushback.size());
        bon8_pushback[bon8_pushback_size++] = c;
        --chars_read;
    }

    /*!
    @param[in] c  a byte
    @return whether @a c is a UTF-8 continuation byte (0x80..0xBF)
    */
    static constexpr bool is_bon8_continuation(const char_int_type c) noexcept
    {
        return 0x80 <= c && c <= 0xBF;
    }

    /*!
    @brief read a BON8 value and everything nested inside it

    Reads values until the one that was begun here is complete, resuming the
    enclosing container after each element, so that the nesting depth of the
    input costs heap rather than native stack (see #5104).

    @return whether reading the value succeeded
    */
    bool parse_bon8_internal()
    {
        // the key currently being read; hoisted out of the loop so that its
        // capacity is reused across elements and across nesting levels
        string_t key;

        while (true)
        {
            if (!container_stack.empty())
            {
                // a copy, not a reference: it must stay valid across the
                // pop_back() below, which destroys the container_stack element
                // it would otherwise alias
                const container_frame top = container_stack.back();
                bool at_end = false;

                if (top.remaining != npos)
                {
                    // counted container (0x80..0x84, 0x86..0x8A): it ends once
                    // its elements have been read
                    at_end = (top.remaining == 0);
                    if (!at_end)
                    {
                        // claim the element about to be read
                        --container_stack.back().remaining;
                    }
                }
                else
                {
                    // container 0x85 or 0x8B: it ends at an end-of-container
                    // marker (0xFE); any other byte begins the next element
                    at_end = (get_bon8() == 0xFE);
                    if (!at_end)
                    {
                        unget_bon8(current);
                    }
                }

                if (at_end)
                {
                    bool value_complete = false;
                    if (JSON_HEDLEY_UNLIKELY(!leave_container_and_check(value_complete)))
                    {
                        return false;
                    }
                    if (value_complete)
                    {
                        return true;
                    }
                    continue;
                }

                if (top.is_object)
                {
                    key.clear();
                    if (JSON_HEDLEY_UNLIKELY(!get_bon8_key(key)))
                    {
                        if (!resync())
                        {
                            return false;
                        }
                        continue;
                    }
                    if (JSON_HEDLEY_UNLIKELY(!sax->key(key)))
                    {
                        return false;
                    }
                }
            }

            if (JSON_HEDLEY_UNLIKELY(!parse_bon8_value()))
            {
                return value_failed();
            }

            // a value that opened a container left it on the stack; one that
            // did not, and that was not inside a container, was the whole value
            if (container_stack.empty())
            {
                return true;
            }
        }
    }

    /*!
    @brief read one BON8 value

    Reads a single value and passes it to the SAX parser. A value that begins
    a container is not read to its end: the container is opened with
    @ref enter_container and its elements are read by
    @ref parse_bon8_internal, so that nesting does not consume native stack.

    @return whether reading the value succeeded
    */
    bool parse_bon8_value()
    {
        const auto byte = get_bon8();

        if (byte == char_traits<char_type>::eof())
        {
            return unexpect_eof("value");
        }

        // string: ASCII character
        if (byte <= 0x7F)
        {
            string_t s;
            unget_bon8(byte);
            return get_bon8_string(s) && sax->string(s);
        }

        // array with 0..4 elements
        if (byte <= 0x84)
        {
            return enter_array(static_cast<std::size_t>(byte - 0x80));
        }

        // array terminated by 0xFE
        if (byte == 0x85)
        {
            return enter_array(npos);
        }

        // object with 0..4 members
        if (byte <= 0x8A)
        {
            return enter_object(static_cast<std::size_t>(byte - 0x86));
        }

        switch (byte)
        {
            case 0x8B: // object terminated by 0xFE
                return enter_object(npos);

            case 0x8C: // int32
            {
                std::int32_t number{};
                return get_number(number) && emit_bon8_integer(number);
            }

            case 0x8D: // int64
            {
                std::int64_t number{};
                return get_number(number) && emit_bon8_integer(number);
            }

            case 0x8E: // binary32
            {
                float number{};
                return get_number(number) && emit_float(number);
            }

            case 0x8F: // binary64
            {
                double number{};
                return get_number(number) && emit_float(number);
            }

            case 0xF8:
                return sax->boolean(false);

            case 0xF9:
                return sax->boolean(true);

            case 0xFA:
                return sax->null();

            case 0xFB:
                return sax->number_float(static_cast<number_float_t>(-1.0), no_source);

            case 0xFC:
                return sax->number_float(static_cast<number_float_t>(0.0), no_source);

            case 0xFD:
                return sax->number_float(static_cast<number_float_t>(1.0), no_source);

            case 0xFF: // empty string
            {
                string_t s;
                return sax->string(s);
            }

            default:
                break;
        }

        // integer 0..39
        if (byte <= 0xB7)
        {
            return sax->number_unsigned(static_cast<number_unsigned_t>(byte - 0x90));
        }

        // integer -1..-10
        if (byte <= 0xC1)
        {
            return sax->number_integer(conditional_static_cast<number_integer_t>(-1 - static_cast<number_integer_t>(byte - 0xB8)));
        }

        // 0xC2..0xF7: a UTF-8 lead byte begins a string if a continuation
        // byte follows and an integer otherwise
        if (byte <= 0xF7)
        {
            const auto second = get_bon8();
            if (is_bon8_continuation(second))
            {
                string_t s;
                unget_bon8(second);
                unget_bon8(byte);
                return get_bon8_string(s) && sax->string(s);
            }
            return get_bon8_integer(byte, second);
        }

        // 0xFE: end of container where a value is expected
        return unexpected_byte("invalid byte", "value");
    }

    /*!
    @brief pass an integer to the SAX parser

    Non-negative integers are passed as unsigned, negative integers as signed
    numbers, like the other binary formats do. A value that does not fit the
    number type is passed as described for @ref emit_unsigned and
    @ref emit_signed.

    @param[in] number  the integer
    @return whether the SAX parser accepted the value
    */
    bool emit_bon8_integer(const std::int64_t number)
    {
        if (number >= 0)
        {
            return emit_unsigned(static_cast<std::uint64_t>(number));
        }
        return emit_signed(number);
    }

    /*!
    @brief read an integer encoded in 2..4 bytes

    The first byte is a UTF-8 lead byte (0xC2..0xF7) that is followed by a
    byte that is not a continuation byte: 0x00..0x7F for positive and
    0xC0..0xFF for negative integers. The lead byte's low bits and the second
    byte's low 7 (positive) or 6 (negative) bits are the most significant bits
    of the value; 3- and 4-byte integers add one or two full bytes. Each range
    starts where the shorter one ends, so no value has two encodings of the
    same length.

    @param[in] lead    the first byte (0xC2..0xF7)
    @param[in] second  the second byte
    @return whether reading the integer succeeded
    */
    bool get_bon8_integer(const char_int_type lead, const char_int_type second)
    {
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("number")))
        {
            return false;
        }

        const bool negative = second >= 0xC0;
        auto value = static_cast<std::int64_t>(negative ? (second & 0x3F) : second);
        std::int64_t offset = 0;
        int extra_bytes = 0;

        if (lead <= 0xDF)
        {
            value |= static_cast<std::int64_t>(lead - 0xC2) << (negative ? 6 : 7);
            offset = negative ? 11 : 40;
        }
        else if (lead <= 0xEF)
        {
            value |= static_cast<std::int64_t>(lead & 0x0F) << (negative ? 6 : 7);
            offset = negative ? 1931 : 3880;
            extra_bytes = 1;
        }
        else
        {
            value |= static_cast<std::int64_t>(lead & 0x07) << (negative ? 6 : 7);
            offset = negative ? 264075 : 528168;
            extra_bytes = 2;
        }

        for (int i = 0; i < extra_bytes; ++i)
        {
            if (JSON_HEDLEY_UNLIKELY(get_bon8() == char_traits<char_type>::eof()))
            {
                return unexpect_eof("number");
            }
            value = (value << 8) | static_cast<std::int64_t>(current);
        }

        return emit_bon8_integer(negative ? -(value + offset) : value + offset);
    }

    /*!
    @brief read an object key

    A key must be a string, so its first byte must be an ASCII character, a
    UTF-8 lead byte followed by a continuation byte, or 0xFF (empty string).

    @param[out] result  the key
    @return whether reading the key succeeded
    */
    bool get_bon8_key(string_t& result)
    {
        const auto byte = get_bon8();

        if (byte == char_traits<char_type>::eof())
        {
            return unexpect_eof("key");
        }

        if (byte == 0xFF)
        {
            return true;
        }

        if (byte <= 0x7F)
        {
            unget_bon8(byte);
            return get_bon8_string(result);
        }

        if (0xC2 <= byte && byte <= 0xF7)
        {
            const auto second = get_bon8();
            if (second == char_traits<char_type>::eof())
            {
                // the input ends inside a character or an integer
                return unexpect_eof("key");
            }
            unget_bon8(second);
            if (is_bon8_continuation(second))
            {
                unget_bon8(byte);
                return get_bon8_string(result);
            }
            // an integer: report its first byte rather than the one after it
            current = byte;
        }

        // an end-of-container marker is no value; any other byte begins one,
        // and the member is skipped when recovering (see skip_member)
        skip_requested = byte != 0xFE;
        return unexpected_byte("expected a string; last byte", "key");
    }

    /*!
    @brief skip a BON8 value, except the elements of a container (see @ref
           skip_items)

    @param[in] first  whether the value's first byte has been read
    @param[in] end_allowed  whether the byte may be an end-of-container marker
    @param[out] children  the number of values nested in the value, or npos if
                          they end at an end-of-container marker
    @param[out] is_end  whether the byte was an end-of-container marker

    @return whether the value was read
    */
    bool skip_bon8_item_head(const bool first, const bool end_allowed, std::size_t& children, bool& is_end)
    {
        const auto byte = first ? current : get_bon8();

        if (byte == char_traits<char_type>::eof())
        {
            return unexpect_eof("value");
        }

        if (byte == 0xFE && end_allowed)
        {
            is_end = true;
            return true;
        }

        // string: ASCII character
        if (byte <= 0x7F)
        {
            string_t ignored;
            unget_bon8(byte);
            return get_bon8_string(ignored);
        }

        // arrays and objects
        if (byte <= 0x84)
        {
            children = static_cast<std::size_t>(byte - 0x80);
            return true;
        }
        if (byte == 0x85 || byte == 0x8B)
        {
            children = npos;
            return true;
        }
        if (byte <= 0x8A)
        {
            children = item_count(static_cast<std::uint64_t>(byte - 0x86), true);
            return true;
        }

        switch (byte)
        {
            case 0x8C: // int32
            case 0x8E: // binary32
                return skip_bon8_bytes(4);

            case 0x8D: // int64
            case 0x8F: // binary64
                return skip_bon8_bytes(8);

            case 0xFE: // end of container where a value is expected
                return unexpected_byte("invalid byte", "value");

            default:
                break;
        }

        // integers 0..39 and -1..-10, and the values 0xF8..0xFD and 0xFF
        if (byte <= 0xC1 || byte >= 0xF8)
        {
            return true;
        }

        // 0xC2..0xF7: a UTF-8 lead byte begins a string if a continuation
        // byte follows and an integer of 2..4 bytes otherwise
        const auto second = get_bon8();
        if (is_bon8_continuation(second))
        {
            string_t ignored;
            unget_bon8(second);
            unget_bon8(byte);
            return get_bon8_string(ignored);
        }
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("number")))
        {
            return false;
        }
        if (byte <= 0xDF)
        {
            return skip_bon8_bytes(0);
        }
        return skip_bon8_bytes((byte <= 0xEF) ? 1 : 2);
    }

    /*!
    @param[in] len  the number of bytes to skip
    @return whether the input had that many bytes
    */
    bool skip_bon8_bytes(int len)
    {
        for (; len != 0; --len)
        {
            if (JSON_HEDLEY_UNLIKELY(get_bon8() == char_traits<char_type>::eof()))
            {
                return unexpect_eof("number");
            }
        }
        return true;
    }

    /*!
    @brief append the run of valid UTF-8 at the read position to a string

    For contiguous input, the ASCII characters and complete well-formed UTF-8
    sequences at the read position are appended to @a result in one step. The
    byte that stops the run (an end-of-string marker, the first byte of the
    next value, or an ill-formed byte) is left for @ref get_bon8_string, so
    that strings end and errors are reported exactly as without this step.

    @param[in,out] result  the string to append to
    */
    void get_bon8_string_bulk(string_t& result, std::true_type /*bulk*/)
    {
        // bytes handed back must be read through get_bon8() first
        if (bon8_pushback_size != 0)
        {
            return;
        }
        const std::size_t remaining = ia.bulk_remaining();
        if (remaining == 0)
        {
            return;
        }
        const auto* const data = reinterpret_cast<const unsigned char*>(ia.bulk_data());
        const std::size_t length = valid_utf8_prefix(data, remaining);
        if (length != 0)
        {
            result.append(reinterpret_cast<const typename string_t::value_type*>(data), length);
            ia.bulk_skip(length);
            chars_read += length;
        }
    }

    /// input that is not contiguous: strings are read byte by byte
    void get_bon8_string_bulk(string_t& /*result*/, std::false_type /*bulk*/) const noexcept {}

    /*!
    @brief read a string

    Reads UTF-8 characters until an end-of-string marker (0xFF), which is
    consumed, or a byte that cannot continue the string, which is handed back
    to be read as the start of the next value. The string must be valid UTF-8,
    and it must not end at the end of the input: the last string of a message
    is always terminated by 0xFF.

    @param[out] result  the string
    @return whether reading the string succeeded
    */
    bool get_bon8_string(string_t& result)
    {
        while (true)
        {
            get_bon8_string_bulk(result, std::integral_constant<bool, bulk_scan> {});

            const auto byte = get_bon8();

            if (byte == char_traits<char_type>::eof())
            {
                return unexpect_eof("string");
            }

            // end of string
            if (byte == 0xFF)
            {
                return true;
            }

            // ASCII character
            if (byte <= 0x7F)
            {
                result.push_back(static_cast<typename string_t::value_type>(byte));
                continue;
            }

            // a byte that cannot begin a character ends the string and begins
            // the next value
            if (byte < 0xC2 || byte > 0xF7)
            {
                unget_bon8(byte);
                return true;
            }

            // a lead byte ends the string if no continuation byte follows: it
            // is then the first byte of an integer
            const auto second = get_bon8();
            if (second == char_traits<char_type>::eof())
            {
                // the input ends inside a character or an integer: either
                // way, the message is incomplete
                return unexpect_eof("string");
            }
            if (!is_bon8_continuation(second))
            {
                unget_bon8(second);
                unget_bon8(byte);
                return true;
            }

            // the valid range of the second byte excludes overlong forms,
            // surrogates, and code points above U+10FFFF
            // (RFC 3629, section 4)
            int continuation_bytes = 0;
            bool valid_second = true;
            if (byte <= 0xDF)
            {
                continuation_bytes = 1;
            }
            else if (byte <= 0xEF)
            {
                continuation_bytes = 2;
                valid_second = (byte != 0xE0 || second >= 0xA0) && (byte != 0xED || second <= 0x9F);
            }
            else
            {
                continuation_bytes = 3;
                valid_second = byte <= 0xF4 && (byte != 0xF0 || second >= 0x90) && (byte != 0xF4 || second <= 0x8F);
            }

            if (JSON_HEDLEY_UNLIKELY(!valid_second))
            {
                return unexpected_byte("invalid UTF-8 byte", "string");
            }

            result.push_back(static_cast<typename string_t::value_type>(byte));
            result.push_back(static_cast<typename string_t::value_type>(second));

            for (int i = 1; i < continuation_bytes; ++i)
            {
                if (JSON_HEDLEY_UNLIKELY(get_bon8() == char_traits<char_type>::eof()))
                {
                    return unexpect_eof("string");
                }
                if (JSON_HEDLEY_UNLIKELY(!is_bon8_continuation(current)))
                {
                    return unexpected_byte("invalid UTF-8 byte", "string");
                }
                result.push_back(static_cast<typename string_t::value_type>(current));
            }
        }
    }

    ///////////////////////
    // Utility functions //
    ///////////////////////

    /*!
    @brief get next character from the input

    This function provides the interface to the used input adapter. It does
    not throw in case the input reached EOF, but returns a -'ve valued
    `char_traits<char_type>::eof()` in that case.

    @return character read from the input

    @note always inlined: GCC otherwise stops inlining the stream adapter's
          get_character() into parse_cbor_internal once that function grows
          (+0.45 % instructions for CBOR from a std::istringstream with GCC 13)
    */
    JSON_HEDLEY_ALWAYS_INLINE
    char_int_type get()
    {
        ++chars_read;
        return current = ia.get_character();
    }

    /*!
    @brief get_to read into a primitive type

    This function provides the interface to the used input adapter. It does
    not throw in case the input reached EOF, but returns false instead

    @return bool, whether the read was successful
    */
    template<class T>
    bool get_to(T& dest, const char* context)
    {
        // false positive: new_chars_read is read on the next lines
        // @infer-ignore DEAD_STORE
        auto new_chars_read = ia.get_elements(&dest);
        chars_read += new_chars_read;
        if (JSON_HEDLEY_UNLIKELY(new_chars_read < sizeof(T)))
        {
            // in case of failure, advance position by 1 to report the failing location
            ++chars_read;
            static_cast<void>(report_eof(context));
            return false;
        }
        return true;
    }

    /*!
    @return character read from the input after ignoring all 'N' entries
    */
    char_int_type get_ignore_noop()
    {
        do
        {
            get();
        }
        while (current == 'N');

        return current;
    }

    /// reverse the byte order of a double with a single byteswap(): GCC does
    /// not merge the byte-wise swap of the generic version into one
    static void byte_swap(double& number) noexcept
    {
        static_assert(sizeof(double) == sizeof(std::uint64_t), "double must have 64 bits");
        std::uint64_t bits{};
        std::memcpy(&bits, &number, sizeof(bits));
        bits = byteswap(bits);
        std::memcpy(&number, &bits, sizeof(bits));
    }

    /// reverse the byte order of a float with a single byteswap()
    static void byte_swap(float& number) noexcept
    {
        static_assert(sizeof(float) == sizeof(std::uint32_t), "float must have 32 bits");
        std::uint32_t bits{};
        std::memcpy(&bits, &number, sizeof(bits));
        bits = byteswap(bits);
        std::memcpy(&number, &bits, sizeof(bits));
    }

    template<class NumberType>
    static void byte_swap(NumberType& number)
    {
        constexpr std::size_t sz = sizeof(number);
#ifdef __cpp_lib_byteswap
        if constexpr (sz == 1)
        {
            return;
        }
        else if constexpr(std::is_integral_v<NumberType>)
        {
            number = std::byteswap(number);
            return;
        }
        else
        {
#endif
            auto* ptr = reinterpret_cast<std::uint8_t*>(&number);
            for (std::size_t i = 0; i < sz / 2; ++i)
            {
                std::swap(ptr[i], ptr[sz - i - 1]);
            }
#ifdef __cpp_lib_byteswap
        }
#endif
    }

    /*!
    @brief read a number from the input

    @tparam NumberType the type of the number
    @param[out] result  number of type @a NumberType

    @return whether conversion completed

    @note This function needs to respect the system's endianness, because
          bytes in CBOR, MessagePack, UBJSON, and BON8 are stored in network
          order (big endian) and therefore need reordering on little endian
          systems. On the other hand, BSON and BJData use little endian and
          should reorder on big endian systems.
    */
    template<typename NumberType, bool InputIsLittleEndian = false>
    bool get_number(NumberType& result)
    {
        // read in the original format

        if (JSON_HEDLEY_UNLIKELY(!get_to(result, "number")))
        {
            return false;
        }
        if (is_little_endian != (InputIsLittleEndian || input_format == input_format_t::bjdata))
        {
            byte_swap(result);
        }
        return true;
    }

    /*!
    @brief pass a signed integer read from the input to the SAX parser

    Like the lexer does for JSON text, a value that does not fit into
    number_integer_t is passed as number_unsigned_t if it is non-negative and
    fits there, and as number_float_t otherwise. With the default number
    types, every integer the binary formats can encode fits, so this only
    matters for narrower custom number types.

    @tparam NumberType a signed integer type
    @param[in] number  the integer
    @return whether the SAX parser accepted the value

    @throw out_of_range.406 if @a number overflows number_float_t (see
           @ref emit_float)
    */
    template<typename NumberType>
    bool emit_signed(const NumberType number)
    {
        if (JSON_HEDLEY_LIKELY(value_in_range_of<number_integer_t>(number)))
        {
            return sax->number_integer(static_cast<number_integer_t>(number));
        }
        if (value_in_range_of<number_unsigned_t>(number))
        {
            return sax->number_unsigned(static_cast<number_unsigned_t>(number));
        }
        // std::isfinite has no integer overloads in MSVC's <cmath>
        return emit_float(static_cast<long double>(number));
    }

    /*!
    @brief pass an unsigned integer read from the input to the SAX parser

    Like the lexer does for JSON text, a value that does not fit into
    number_unsigned_t is passed as number_float_t.

    @tparam NumberType an unsigned integer type
    @param[in] number  the integer
    @return whether the SAX parser accepted the value

    @throw out_of_range.406 if @a number overflows number_float_t (see
           @ref emit_float)
    */
    template<typename NumberType>
    bool emit_unsigned(const NumberType number)
    {
        if (JSON_HEDLEY_LIKELY(value_in_range_of<number_unsigned_t>(number)))
        {
            return sax->number_unsigned(static_cast<number_unsigned_t>(number));
        }
        // std::isfinite has no integer overloads in MSVC's <cmath>
        return emit_float(static_cast<long double>(number));
    }

    /*!
    @brief pass a floating-point number read from the input to the SAX parser

    Like the lexer does for JSON text, a finite value that overflows
    number_float_t is rejected instead of silently becoming infinity. Infinity
    and NaN in the input are passed on unchanged. Integers only overflow if
    number_float_t cannot represent 2^64, e.g., a half-precision type.

    @tparam NumberType a floating-point type (emit_signed and emit_unsigned
                       convert integers to long double first)
    @param[in] number  the number
    @return whether the SAX parser accepted the value

    @throw out_of_range.406 if a finite @a number overflows number_float_t
    */
    template<typename NumberType>
    bool emit_float(const NumberType number)
    {
        const auto result = static_cast<number_float_t>(number);
        if (JSON_HEDLEY_UNLIKELY(std::isfinite(number) && !std::isfinite(result)))
        {
            static_cast<void>(out_of_range_error(exception_id::number_overflow, "number overflow", "value"));
            // when recovering, the number becomes infinity, as in JSON text
            if (!repair_requested())
            {
                return false;
            }
        }
        return sax->number_float(result, no_source);
    }

    /*!
    @brief read and decode an IEEE 754 half-precision (16-bit) float

    Used by CBOR (big endian) and BJData (little endian); the two formats
    only differ in the byte order of the two bytes that make up the half.
    @param[in] little_endian whether the two bytes are little endian (BJData)
                             or big endian (CBOR)

    @return whether reading and decoding succeeded
    */
    bool get_half_float(const bool little_endian)
    {
        const auto byte1_raw = get();
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("number")))
        {
            return false;
        }
        const auto byte2_raw = get();
        if (JSON_HEDLEY_UNLIKELY(!unexpect_eof("number")))
        {
            return false;
        }

        const auto byte1 = static_cast<unsigned char>(byte1_raw);
        const auto byte2 = static_cast<unsigned char>(byte2_raw);

        // Code from RFC 8949, Appendix D, Figure 3:
        // As half-precision floating-point numbers were only added
        // to IEEE 754 in 2008, today's programming platforms often
        // still only have limited support for them. It is very
        // easy to include at least decoding support for them even
        // without such support. An example of a small decoder for
        // half-precision floating-point numbers in the C language
        // is shown in Fig. 3.
        const auto half = little_endian
                          ? static_cast<unsigned int>((byte2 << 8u) + byte1)
                          : static_cast<unsigned int>((byte1 << 8u) + byte2);
        const double val = [&half]
        {
            const int exp = (half >> 10u) & 0x1Fu;
            const unsigned int mant = half & 0x3FFu;
            JSON_ASSERT(exp <= 31);
            JSON_ASSERT(mant <= 1023);
            switch (exp)
            {
                case 0:
                    return std::ldexp(mant, -24);
                case 31:
                    return (mant == 0)
                    ? std::numeric_limits<double>::infinity()
                    : std::numeric_limits<double>::quiet_NaN();
                default:
                    return std::ldexp(mant + 1024, exp - 25);
            }
        }();
        return sax->number_float((half & 0x8000u) != 0
                                 ? static_cast<number_float_t>(-val)
                                 : static_cast<number_float_t>(val), no_source);
    }

    /*!
    @brief create a string by reading characters from the input

    @tparam NumberType the type of the number
    @param[in] len number of characters to read
    @param[out] result string created by reading @a len bytes

    @return whether string creation completed

    @note We can not reserve @a len bytes for the result, because @a len
          may be too large. Usually, @ref unexpect_eof() detects the end of
          the input before we run out of string memory.
    */
    template<typename NumberType>
    bool get_string(const NumberType len,
                    string_t& result)
    {
        // Strings are taken as is by default: none of CBOR (RFC 8949 §3.1
        // leaves the choice to the decoder), MessagePack (whose spec
        // explicitly allows a str object to contain an invalid byte
        // sequence), UBJSON, BJData, or BSON requires a decoder to reject
        // ill-formed UTF-8. Checking (and, with @ref error_handler_t::strict,
        // rejecting, or with `replace`/`ignore`, sanitizing) is opt-in via
        // @ref error_handler, applied by @ref check_string_utf8 at the call
        // site to the whole string or, for an indefinite-length CBOR string,
        // to each chunk on its own (RFC 8949, Section 3.2.3).
        return get_bytes(len, "string", result);
    }

    /// whether @a s is valid UTF-8: ASCII eight bytes at a time, the rest
    /// sequence by sequence (as the binary writers check strings)
    static bool is_valid_utf8_string(const string_t& s, std::true_type /*is_byte*/) noexcept
    {
        return valid_utf8_string(reinterpret_cast<const unsigned char*>(s.data()), s.size());
    }

    /// whether @a s, of a character type wider than a byte, is valid UTF-8
    static bool is_valid_utf8_string(const string_t& s, std::false_type /*is_byte*/) noexcept
    {
        return is_valid_utf8(s);
    }

    /*!
    @brief validate a decoded text string (value or object key) against @ref error_handler

    None of the binary formats requires a decoder to reject ill-formed UTF-8
    in a text string (see @ref get_string), so by default
    (@ref error_handler_t::keep) this does nothing. A stricter
    @ref error_handler opts into the same well-formedness check @ref
    serializer::dump_escaped_impl applies when dumping a string:
    @ref error_handler_t::strict rejects ill-formed input with
    parse_error.113 (honoring `allow_exceptions` via @a sax), while
    @ref error_handler_t::replace / @ref error_handler_t::ignore sanitize
    @a result in place, using the exact same rules.

    @param[in,out] result  the already assembled string to check
    @param[in] context     further context information (for diagnostics)
    @return whether @a result is acceptable (always true for `keep`)
    */
    bool check_string_utf8(string_t& result, const char* context)
    {
        return error_handler == error_handler_t::keep || check_string_utf8_handler(result, context);
    }

    /// @ref check_string_utf8 for an error handler other than @ref
    /// error_handler_t::keep; out of line, so that reading strings without a
    /// check does not pay for the code of the check
    JSON_HEDLEY_NEVER_INLINE
    bool check_string_utf8_handler(string_t& result, const char* context)
    {
        if (is_valid_utf8_string(result, std::integral_constant<bool, sizeof(typename string_t::value_type) == 1>()))
        {
            return true;
        }

        if (error_handler == error_handler_t::strict)
        {
            static_cast<void>(last_byte_error(exception_id::invalid_string_or_size, "invalid string: ill-formed UTF-8 byte", context));
            // when recovering, the string is repaired as with
            // error_handler_t::replace
            if (!repair_requested())
            {
                return false;
            }
            result = sanitize_utf8(result, error_handler_t::replace);
            return true;
        }

        result = sanitize_utf8(result, error_handler);
        return true;
    }

    /*!
    @brief read a length of type @a NumberType, then a string of that many bytes

    @tparam NumberType  the type of the length field
    @param[out] result  string the bytes are appended to
    @param[in] context  further context information (for diagnostics)

    @return whether reading and validating the string succeeded
    */
    template<typename NumberType>
    bool get_string_with_length(string_t& result, const char* context)
    {
        NumberType len{};
        return get_number(len) && get_string(len, result) && check_string_utf8(result, context);
    }

    /*!
    @brief create a byte array by reading bytes from the input

    @tparam NumberType the type of the number
    @param[in] len number of bytes to read
    @param[out] result byte array created by reading @a len bytes

    @return whether byte array creation completed

    @note We can not reserve @a len bytes for the result, because @a len
          may be too large. Usually, @ref unexpect_eof() detects the end of
          the input before we run out of memory.
    */
    template<typename NumberType>
    bool get_binary(const NumberType len,
                    binary_t& result)
    {
        return get_bytes(len, "binary", result);
    }

    /*!
    @brief read @a len bytes from the input into a string or byte container

    @tparam NumberType    the type of the length
    @tparam ContainerType the destination container (string_t or binary_t)
    @param[in] len      number of bytes to read
    @param[in] context  further context information (for diagnostics)
    @param[out] result  container the bytes are appended to

    @return whether reading completed

    @note We cannot reserve @a len bytes for the result up front, because
          @a len may be far larger than the actual input. Instead we read in
          bounded chunks, so the peak allocation is capped regardless of the
          claimed length while the per-byte loop is replaced by block copies
          (a std::memcpy for contiguous inputs). @ref unexpect_eof() still
          detects a premature end of input.
    */
    template<typename NumberType, typename ContainerType>
    bool get_bytes(NumberType len,
                   const char* context,
                   ContainerType& result)
    {
        // a string that is in the block of input as a whole is appended from
        // it, without the zero-filling resize() below
        constexpr bool from_block = bulk_scan && std::is_same<ContainerType, string_t>::value;
        if (append_from_block(len, result, std::integral_constant<bool, from_block> {}))
        {
            return true;
        }

        // upper bound on the number of bytes read (and allocated) per chunk
        constexpr std::size_t chunk_size = 4096;

        while (len > 0)
        {
            // number of bytes to read this iteration: min(chunk_size, len),
            // computed without truncating chunk_size to a narrow NumberType
            const std::size_t wanted = (static_cast<std::uintmax_t>(len) < static_cast<std::uintmax_t>(chunk_size))
                                       ? static_cast<std::size_t>(len)
                                       : chunk_size;
            const std::size_t old_size = result.size();
            result.resize(old_size + wanted);
            // resize() is required to make size() exactly old_size + wanted;
            // that is the room get_elements() is allowed to write into
            JSON_ASSERT(result.size() == old_size + wanted);
            // false positive: bytes_read is read on the next lines
            // @infer-ignore DEAD_STORE
            const std::size_t bytes_read = ia.get_elements(&result[old_size], wanted);
            chars_read += bytes_read;
            if (JSON_HEDLEY_UNLIKELY(bytes_read < wanted))
            {
                // premature end of input: shrink to what was actually read and
                // report the failure at the first missing byte (same position
                // accounting as get_to() for partial number reads)
                result.resize(old_size + bytes_read);
                ++chars_read;
                current = char_traits<char_type>::eof();
                return unexpect_eof(context);
            }
            // a full chunk was read; get_elements() never returns more than requested
            JSON_ASSERT(bytes_read == wanted);
            len = static_cast<NumberType>(len - static_cast<NumberType>(wanted));
        }
        return true;
    }

    /// append the @a len bytes at the current position to @a result, if the
    /// input holds them in one block; false (with nothing read) otherwise
    template<typename NumberType>
    bool append_from_block(const NumberType len, string_t& result, std::true_type /*block*/)
    {
        if (len <= 0)
        {
            return false;
        }
        // (len > 0, so the unsigned type holds it; casting a signed char
        // straight to std::size_t would trip bugprone-signed-char-misuse)
        const auto ulen = static_cast<typename std::make_unsigned<NumberType>::type>(len);
        const std::size_t remaining = ia.bulk_remaining();
        if (static_cast<std::uintmax_t>(ulen) > static_cast<std::uintmax_t>(remaining))
        {
            return false; // (the loop reports the premature end)
        }
        const auto n = static_cast<std::size_t>(ulen);
        result.append(reinterpret_cast<const typename string_t::value_type*>(ia.bulk_data()), n);
        ia.bulk_skip(n);
        chars_read += n;
        return true;
    }

    template<typename NumberType, typename ContainerType>
    static bool append_from_block(const NumberType /*len*/, ContainerType& /*result*/, std::false_type /*block*/) noexcept
    {
        return false;
    }

    /*!
    @brief report an error to the SAX parser and remember its answer

    After most errors, it is unknown where the item that was being read ends:
    the input ended, a byte is not a valid type marker, or a size cannot be
    right. The binary formats have no delimiters to find the next item by, so
    reading stops, whatever the SAX parser's parse_error() returns. If it asks
    to recover, the value read so far is completed before @ref sax_parse
    returns (see @ref close_open_containers and #3989). Where the end of the
    item is known, the caller can repair the item instead (see @ref
    repair_requested and @ref resync).

    @return false, so that the caller stops reading
    */
    template<typename Exception>
    JSON_INTERNAL_ALWAYS_INLINE
    bool report_error(const std::size_t position, const std::string& last_token, const Exception& ex)
    {
        close_requested = sax->parse_error(position, last_token, ex);
        return false;
    }

    // The functions below have a second variant for readers that do not
    // recover. It only returns, so that the code that recovers is not even
    // referenced there, and unoptimized builds do not emit it either.

    /*!
    @brief whether to repair an item whose error was just reported

    Some items are complete, but cannot be passed on as they are: a CBOR tag or
    simple value, a string that is not valid UTF-8, or a BSON element of a type
    the library does not read. If the SAX parser asked to recover from the
    error, the caller replaces the item and reads on after it (RFC 8949,
    Section 5.3).

    @return whether the caller repairs the item and reads on
    */
    template<bool Recover = AllowRecovery, enable_if_t<Recover, int> = 0>
    bool repair_requested() noexcept
    {
        if (!close_requested)
        {
            return false;
        }
        // reading goes on, but sax_parse() returns false
        close_requested = false;
        error_repaired = true;
        return true;
    }

    /// @copydoc repair_requested
    template<bool Recover = AllowRecovery, unless_recovering_t<Recover> = 0>
    JSON_INTERNAL_ALWAYS_INLINE
    constexpr std::false_type repair_requested() const noexcept
    {
        return {};
    }

    /*!
    @brief stop after the value of an array element or object member could not
           be read

    A value that could not be read has passed no event, except the object that
    a BJData ndarray begins with, so the key of an object member still waits
    for its value; @ref close_open_containers passes null for it.

    @return false, so that the caller stops reading
    */
    template<bool Recover = AllowRecovery, enable_if_t<Recover, int> = 0>
    bool value_failed() noexcept
    {
        key_pending = !container_stack.empty() && container_stack.back().is_object && ndarray_open == 0;
        return false;
    }

    /// @copydoc value_failed
    template<bool Recover = AllowRecovery, unless_recovering_t<Recover> = 0>
    JSON_INTERNAL_ALWAYS_INLINE
    constexpr std::false_type value_failed() const noexcept
    {
        return {};
    }

    /*!
    @brief complete the value read before an error

    Does nothing unless the SAX parser's parse_error() asked to recover from the
    error that stopped reading. Otherwise passes null for a key that waits for
    its value and closes the arrays and objects that are still open, innermost
    first, until an event returns false.
    */
    template<bool Recover = AllowRecovery, enable_if_t<Recover, int> = 0>
    void close_open_containers()
    {
        if (!close_requested)
        {
            return;
        }

        if (key_pending && !sax->null())
        {
            return;
        }

        // the object of a BJData ndarray and the array inside it are not on
        // the stack, as their elements are always read in one go
        if (ndarray_open == 2 && !sax->end_array())
        {
            return;
        }
        if (ndarray_open != 0 && !sax->end_object())
        {
            return;
        }

        while (!container_stack.empty())
        {
            const bool is_object = container_stack.back().is_object;
            container_stack.pop_back();
            if (is_object ? !sax->end_object() : !sax->end_array())
            {
                return;
            }
        }
    }

    /// @copydoc close_open_containers
    template<bool Recover = AllowRecovery, unless_recovering_t<Recover> = 0>
    JSON_INTERNAL_ALWAYS_INLINE
    void close_open_containers() const noexcept {}

    /*!
    @brief skip an item whose error was just reported, if its end can be found

    Called after reading an object key or a BSON element failed. The error
    sites set @ref skip_requested for an item that can be skipped:
    - an object key that is a complete item, but not a string: the key, whose
      first byte has been read, and the value after it are skipped, like the
      parser for JSON text skips a member without a key;
    - a BSON element whose end is lost: it gets null, and the rest of its
      document is skipped (see @ref skip_to_bson_document_end).

    @return whether the SAX parser asked to recover, the item was skipped, and
            reading continues
    */
    template<bool Recover = AllowRecovery, enable_if_t<Recover, int> = 0>
    bool resync()
    {
        if (!skip_requested)
        {
            return false;
        }
        skip_requested = false;

        if (input_format == input_format_t::bson)
        {
            // without a usable document size, reading stops
            return can_skip_to_bson_document_end() && repair_requested() && skip_to_bson_document_end();
        }
        return repair_requested() && skip_items(2);
    }

    /// @copydoc resync
    template<bool Recover = AllowRecovery, unless_recovering_t<Recover> = 0>
    JSON_INTERNAL_ALWAYS_INLINE
    constexpr std::false_type resync() const noexcept
    {
        return {};
    }

    /*!
    @brief skip complete items without passing them to the SAX parser

    Reads the items with their nested items, keeping one count of items left to
    skip per nesting level, so that deeply nested items cost heap rather than
    native stack.

    @param[in] count  the number of items to skip; the first byte of the first
                      one has been read

    @return whether the items were skipped
    */
    bool skip_items(const std::size_t count)
    {
        // items left to skip on each level, or npos for a level that ends at
        // a marker
        std::vector<std::size_t> levels(1, count);
        bool first = true;

        while (!levels.empty())
        {
            if (levels.back() == 0)
            {
                levels.pop_back();
                continue;
            }

            // the number of items nested in the item, or npos if they end at
            // a marker
            std::size_t children = 0;
            bool end_marker = false;
            const bool marker_allowed = levels.back() == npos;
            switch (input_format)
            {
                case input_format_t::cbor:
                    if (!skip_cbor_item_head(first, marker_allowed, children, end_marker))
                    {
                        return false;
                    }
                    break;

                case input_format_t::msgpack:
                    if (!skip_msgpack_item_head(first, children))
                    {
                        return false;
                    }
                    break;

                case input_format_t::bon8:
                    if (!skip_bon8_item_head(first, marker_allowed, children, end_marker))
                    {
                        return false;
                    }
                    break;

                // the other formats have no object keys that are skipped
                case input_format_t::json:   // LCOV_EXCL_LINE
                case input_format_t::bson:   // LCOV_EXCL_LINE
                case input_format_t::ubjson: // LCOV_EXCL_LINE
                case input_format_t::bjdata: // LCOV_EXCL_LINE
                default:                     // LCOV_EXCL_LINE
                    JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
                    return false;       // LCOV_EXCL_LINE
            }
            first = false;

            if (end_marker)
            {
                levels.pop_back();
                continue;
            }

            if (levels.back() != npos)
            {
                --levels.back();
            }
            if (children != 0)
            {
                levels.push_back(children);
            }
        }

        return true;
    }

    /*!
    @brief the number of items a container of @a len elements holds

    @param[in] len    the declared number of elements
    @param[in] pairs  whether the container is an object, whose elements are
                      pairs of items
    @return the number of items, capped below npos, which marks a container
            that ends at a marker; the input ends before a capped count is
            reached
    */
    static std::size_t item_count(const std::uint64_t len, const bool pairs) noexcept
    {
        const std::uint64_t max_len = conditional_static_cast<std::uint64_t>(npos - 1) / (pairs ? 2u : 1u);
        const std::uint64_t capped = (len < max_len) ? len : max_len;
        return conditional_static_cast<std::size_t>(pairs ? 2 * capped : capped);
    }

    /*!
    @brief skip bytes of an item that is not passed on

    @param[in] len      the number of bytes to skip
    @param[in] context  further context information (for diagnostics)
    @return whether the input had that many bytes
    */
    bool skip_bytes(std::uint64_t len, const char* context)
    {
        for (; len != 0; --len)
        {
            get();
            if (JSON_HEDLEY_UNLIKELY(!unexpect_eof(context)))
            {
                return false;
            }
        }
        return true;
    }

    /*!
    @param[in] context  further context information (for diagnostics)
    @return whether the last read character is not EOF
    */
    JSON_HEDLEY_NON_NULL(2)
    bool unexpect_eof(const char* context)
    {
        if (JSON_HEDLEY_UNLIKELY(current == char_traits<char_type>::eof()))
        {
            return report_eof(context);
        }
        return true;
    }

    /*!
    @brief reports an unexpected end of input (out of line to keep the exception
           construction out of the hot reading functions)
    @param[in] context  further context information (for diagnostics)
    @return false, so that the caller stops reading (see report_error)
    */
    JSON_HEDLEY_NON_NULL(2)
    JSON_HEDLEY_NEVER_INLINE
    bool report_eof(const char* context)
    {
        return report_error(chars_read, "<end of file>",
                            parse_error::create(exception_id::unexpected_end_of_input, chars_read, exception_message("unexpected end of input", context), nullptr));
    }

    /*!
    @brief reports an out_of_range error at the last read byte (out of line)
    */
    JSON_HEDLEY_NEVER_INLINE
    bool out_of_range_error(const exception_id id_, const char* detail, const char* context)
    {
        return report_error(chars_read, get_token_string(), out_of_range::create(id_, exception_message(detail, context), nullptr));
    }

    JSON_HEDLEY_NEVER_INLINE
    bool container_size_error(const char* what)
    {
        return report_error(chars_read, get_token_string(), out_of_range::create(exception_id::container_too_large,
                            exception_message(concat("excessive ", what, " size"), "size"), nullptr));
    }

    JSON_HEDLEY_NEVER_INLINE
    bool optimized_type_error()
    {
        return last_byte_error(exception_id::unexpected_byte, concat("marker 0x", get_token_string(), " is not a permitted optimized array type"), "type");
    }

    template<typename NumberType>
    JSON_HEDLEY_NEVER_INLINE
    bool bson_length_error(const char* prefix, const NumberType len, const char* context)
    {
        return last_byte_error(exception_id::unexpected_byte, concat(prefix, std::to_string(len)), context);
    }

    JSON_HEDLEY_NEVER_INLINE
    bool bson_document_size_error(const std::int32_t document_size, const std::size_t bytes_read)
    {
        return last_byte_error(exception_id::unexpected_byte, concat("document size ", std::to_string(document_size), " does not match the number of bytes read (", std::to_string(bytes_read), ")"), "document");
    }

    JSON_HEDLEY_NEVER_INLINE
    bool bson_document_size_error(const char* prefix, const std::int32_t document_size, const char* suffix)
    {
        return last_byte_error(exception_id::unexpected_byte, concat(prefix, std::to_string(document_size), suffix), "document");
    }

    JSON_HEDLEY_NEVER_INLINE
    bool bson_unsupported_type_error(const std::size_t position, const char_int_type element_type)
    {
        const std::string cr_str = hex_byte(static_cast<std::uint8_t>(element_type));
        return report_error(position, cr_str,
                            parse_error::create(exception_id::bson_unsupported_type, position, concat("Unsupported BSON record type 0x", cr_str), nullptr));
    }

    /*!
    @brief reports a parse error at the last read byte
    @param[in] id_      the id of the parse_error exception
    @param[in] detail   a detailed error message
    @param[in] context  further context information
    @param[in] tail     optional text appended to the detail, followed by "; last byte: 0x<token>"
    @return false, so that the caller stops reading (see report_error)
    */
    JSON_HEDLEY_NEVER_INLINE
    bool last_byte_error(const exception_id id_, const std::string& detail, const char* context, const char* tail = nullptr)
    {
        // with a tail, the message reads "<detail><tail>; last byte: 0x<token>"
        return report_error(chars_read, get_token_string(), parse_error::create(id_, chars_read,
                            exception_message(tail == nullptr ? detail : concat(detail, tail, "; last byte: 0x", get_token_string()), context), nullptr));
    }

    /*!
    @brief reports the last read byte as unexpected (parse_error.112)
    @param[in] detail   what is wrong with the byte, e.g. "invalid byte"
    @param[in] context  further context information
    @return false, so that the caller stops reading (see report_error)
    */
    JSON_HEDLEY_NEVER_INLINE
    bool unexpected_byte(const char* detail, const char* context)
    {
        return last_byte_error(exception_id::unexpected_byte, concat(detail, ": 0x", get_token_string()), context);
    }

    /*!
    @brief reports that the last read byte is not a UBJSON/BJData length type (parse_error.113)
    @param[in] position  where the length type was expected, e.g. " after '#'"
    @param[in] context   further context information
    @return false, so that the caller stops reading (see report_error)
    */
    JSON_HEDLEY_NEVER_INLINE
    bool length_type_error(const char* position, const char* context)
    {
        const char* types = input_format == input_format_t::bjdata ? "U, i, u, I, m, l, M, L" : "U, i, I, l, L";
        return last_byte_error(exception_id::invalid_string_or_size,
                               concat("expected length type specification (", types, ")", position, "; last byte: 0x", get_token_string()), context);
    }

    /*!
    @return a string representation of the last read byte
    */
    std::string get_token_string() const
    {
        return hex_byte(static_cast<std::uint8_t>(current));
    }

    /*!
    @param[in] detail   a detailed error message
    @param[in] context  further context information
    @return a message string to use in the parse_error exceptions
    */
    std::string exception_message(const std::string& detail,
                                  const std::string& context) const
    {
        std::string error_msg = "syntax error while parsing ";
        error_msg += input_format_name(input_format);

        return concat(error_msg, ' ', context, ": ", detail);
    }

  private:
    static JSON_INLINE_VARIABLE constexpr std::size_t npos = detail::unknown_size();

    /// input adapter
    InputAdapterType ia;

    /// the current character
    char_int_type current = char_traits<char_type>::eof();

    /// the number of characters read
    std::size_t chars_read = 0;

    /// UBJSON: the sum of the element counts of the containers of a valueless
    /// type read so far; see @ref charge_valueless_elements
    std::size_t valueless_elements = 0;

    /// whether we can assume little endianness
    const bool is_little_endian = little_endianness();

    /// input format
    const input_format_t input_format = input_format_t::json;

    /// how to treat text strings/object keys that are not well-formed UTF-8
    const error_handler_t error_handler = error_handler_t::keep;

    /// the SAX parser
    json_sax_t* sax = nullptr;

    /// the (empty) source text of every number_float event: binary formats
    /// have none, and a string_t built for each float would cost more
    const string_t no_source{};

    /// the containers that have been opened and not closed yet; see @ref container_frame
    std::vector<container_frame> container_stack{};

    /// BON8: bytes read past the end of a string, returned again by @ref get_bon8
    std::array<char_int_type, 2> bon8_pushback{{}};
    /// BON8: number of bytes in @ref bon8_pushback
    std::size_t bon8_pushback_size = 0;

    /// whether the SAX parser asked to recover from the error that stopped
    /// reading, so that @ref close_open_containers completes the value
    bool close_requested = false;
    /// whether an error was repaired, so that @ref sax_parse returns false
    bool error_repaired = false;
    /// whether an object key waits for the value that could not be read
    bool key_pending = false;
    /// whether the item that could not be read is skipped: an object member
    /// whose key is not a string, or the rest of a BSON document
    bool skip_requested = false;
    /// BJData: the containers of an ndarray's annotated array format that are
    /// open: none, its object, or its object and an array inside it
    std::uint8_t ndarray_open = 0;

  JSON_PRIVATE_UNLESS_TESTED:
    /*!
    @brief check whether @a marker is a type marker that may follow '$'
    UBJSON: Z N T F i U I l L d D H C S [ {; BJData: the numeric markers and C.
    The markers BJData excludes (F H N S T Z [ {) are the ones
    binary_writer::is_bjdata_excluded_type_marker() lists; keep the two in sync.
    */
    bool is_valid_optimized_type(const char_int_type marker) const noexcept
    {
        switch (marker)
        {
            case 'i':
            case 'U':
            case 'I':
            case 'l':
            case 'L':
            case 'd':
            case 'D':
            case 'C':
                return true;
            case 'Z':
            case 'N':
            case 'T':
            case 'F':
            case 'H':
            case 'S':
            case '[':
            case '{':
                return input_format != input_format_t::bjdata;
            case 'B':
            case 'u':
            case 'm':
            case 'M':
            case 'h':
                return input_format == input_format_t::bjdata;
            default:
                return false;
        }
    }

    /*!
    @brief look up the ND-array element type name for a BJData dtype marker
    @return the type name ("uint8", "int8", ...), or nullptr if @a marker does
            not name a known dtype

    A C++11 `constexpr` function cannot contain a `switch`, so this is a
    plain (non-constexpr) switch instead.
    */
    static const char* bjd_type_name(const char_int_type marker)
    {
        switch (marker)
        {
            case 'B':
                return "byte";
            case 'C':
                return "char";
            case 'D':
                return "double";
            case 'I':
                return "int16";
            case 'L':
                return "int64";
            case 'M':
                return "uint64";
            case 'U':
                return "uint8";
            case 'd':
                return "single";
            case 'h':
                return "half";
            case 'i':
                return "int8";
            case 'l':
                return "int32";
            case 'm':
                return "uint32";
            case 'u':
                return "uint16";
            default:
                return nullptr;
        }
    }
};

#ifndef JSON_HAS_CPP_17
    template<typename BasicJsonType, typename InputAdapterType, typename SAX, bool AllowRecovery>
    constexpr std::size_t binary_reader<BasicJsonType, InputAdapterType, SAX, AllowRecovery>::npos;
#endif

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
