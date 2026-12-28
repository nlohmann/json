//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm> // copy, none_of, min, search
#include <array> // array
#include <clocale> // localeconv, lconv
#include <cmath> // isfinite
#include <cstddef> // size_t, ptrdiff_t
#include <cstdint> // uint8_t
#include <cstdio> // snprintf
#include <cstring> // memcpy, memset
#include <iterator> // next
#include <limits> // numeric_limits
#include <string> // string, char_traits
#include <type_traits> // is_same
#include <vector> // vector

#include <nlohmann/detail/conversions/to_chars.hpp>
#include <nlohmann/detail/exceptions.hpp>
#include <nlohmann/detail/input/string_scan.hpp>
#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/meta/cpp_future.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/output/error_handler.hpp>
#include <nlohmann/detail/output/output_adapters.hpp>
#include <nlohmann/detail/output/text_at.hpp>
#include <nlohmann/detail/recursion_depth_limit.hpp>
#include <nlohmann/detail/string_concat.hpp>
#include <nlohmann/detail/string_utils.hpp>
#include <nlohmann/detail/value_t.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

///////////////////
// serialization //
///////////////////

template<typename BasicJsonType>
class serializer
{
    using string_t = typename BasicJsonType::string_t;
    using number_float_t = typename BasicJsonType::number_float_t;
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    /// type of the absolute value of an integer: number_unsigned_t, or its
    /// unsigned counterpart if it is signed (it may be number_integer_t, #2573)
    using number_magnitude_t = typename std::conditional <
                               std::is_integral<number_unsigned_t>::value && std::is_signed<number_unsigned_t>::value,
                               std::make_unsigned<number_unsigned_t>,
                               std::enable_if<true, number_unsigned_t >>::type::type;
    using binary_char_t = typename BasicJsonType::binary_t::value_type;

  public:
    /*!
    @param[in] s  output adapter to serialize to; not owned by the serializer,
                  so it must outlive it (it lives at the call site)
    @param[in] ichar  indentation character to use
    @param[in] pretty_print_  whether the output shall be pretty-printed
    @param[in] ensure_ascii_ If @a ensure_ascii_ is true, all non-ASCII
    characters in the output are escaped with `\\uXXXX` sequences, and the
    result consists of ASCII characters only.
    @param[in] indent_step_  the indent level
    @param[in] error_handler_  how to react on decoding errors

    None of @a pretty_print_, @a ensure_ascii_ and @a indent_step_ change over
    the life of the serializer, so they are captured once here instead of
    being threaded through every call to @ref dump, @ref dump_container and
    @ref dump_iteratively.
    */
    serializer(output_adapter_protocol<char>& s, const char ichar,
               const bool pretty_print_ = false,
               const bool ensure_ascii_ = false,
               const std::size_t indent_step_ = 0,
               error_handler_t error_handler_ = error_handler_t::strict)
        : o(&s)
        , number_buffer() // NOLINT(readability-redundant-member-init)
        , string_buffer() // NOLINT(readability-redundant-member-init)
        , indent_char(ichar)
        , indent_chars(0x0101010101010101ull * static_cast<unsigned char>(ichar))
        , pretty_print(pretty_print_)
        , ensure_ascii(ensure_ascii_)
        , indent_step(indent_step_)
        , error_handler(error_handler_)
        , write_buffer() // NOLINT(readability-redundant-member-init)
    {}

    // deleted because of pointer members
    serializer(const serializer&) = delete;
    serializer& operator=(const serializer&) = delete;
    serializer(serializer&&) = delete;
    serializer& operator=(serializer&&) = delete;
    ~serializer() = default;

    /*!
    @brief internal implementation of the serialization function

    This function is called by the public member function dump and organizes
    the serialization internally. The indentation level is propagated as
    additional parameter. Arrays and objects are serialized without recursion,
    however deeply they are nested.

    - strings and object keys are escaped using @ref dump_escaped
    - integer numbers are converted using a digit-pair lookup table (@ref dump_integer)
    - floating-point numbers are converted to a string using @ref dump_float, which
      uses `to_chars` for IEEE-754 types and `snprintf` otherwise
    - binary values are serialized as objects containing the subtype and the
      byte array

    @param[in] val               value to serialize
    @param[in] current_indent    the current indent level (only used internally)
    */
    void dump(const BasicJsonType& val,
              const std::size_t current_indent = 0)
    {
        dump_element(val, current_indent, 0);
        flush();
    }

  JSON_PRIVATE_UNLESS_TESTED:
    /*!
    @brief serialize the object or array @a val

    Writes into the serializer's internal @ref write_buffer instead of issuing
    a virtual call per token; the public @ref dump flushes the buffer once the
    top-level value has been serialized. Scalars are written by @ref dump_scalar,
    which @ref dump_element calls without entering this function.

    Serializing a container descends into its elements, so a value nested deeply
    enough used to exhaust the call stack and terminate the process with no
    exception to catch. The descent is bounded here: once @ref recursion_depth_limit
    levels have been entered, @ref dump_iteratively writes out what is left
    without the call stack. A value nested less deeply than that - all but a
    vanishing minority - is written by exactly the code that always wrote it.

    @sa https://github.com/nlohmann/json/issues/5387
    */
    void dump_container(const BasicJsonType& val,
                        const std::size_t current_indent,
                        const std::size_t depth)
    {
        JSON_ASSERT(val.m_data.m_type == value_t::object || val.m_data.m_type == value_t::array);

        if (JSON_HEDLEY_UNLIKELY(depth >= recursion_depth_limit()))
        {
            dump_iteratively(val, current_indent);
            return;
        }

        if (val.m_data.m_type == value_t::object)
        {
            if (val.m_data.m_value.object->empty())
            {
                put_literal("{}");
                return;
            }

            if (pretty_print)
            {
                // variable to hold indentation for recursive calls
                const auto new_indent = next_indent(current_indent, indent_step);

                put_literal_indent("{\n", new_indent);

                // first n-1 elements
                auto i = val.m_data.m_value.object->cbegin();
                const std::size_t separators = val.m_data.m_value.object->size() - 1;
                for (std::size_t cnt = 0; cnt < separators; ++cnt, ++i)
                {
                    put_object_key<4>(i->first);
                    dump_element(i->second, new_indent, depth + 1);
                    put_literal_indent(",\n", new_indent);
                }

                // last element
                JSON_ASSERT(i != val.m_data.m_value.object->cend());
                JSON_ASSERT(std::next(i) == val.m_data.m_value.object->cend());
                put_object_key<4>(i->first);
                dump_element(i->second, new_indent, depth + 1);

                put_literal_indent("\n", current_indent);
                put_char('}');
            }
            else
            {
                put_char('{');

                // first n-1 elements
                auto i = val.m_data.m_value.object->cbegin();
                const std::size_t separators = val.m_data.m_value.object->size() - 1;
                for (std::size_t cnt = 0; cnt < separators; ++cnt, ++i)
                {
                    put_object_key<3>(i->first);
                    dump_element(i->second, 0, depth + 1);
                    put_separator();
                }

                // last element
                JSON_ASSERT(i != val.m_data.m_value.object->cend());
                JSON_ASSERT(std::next(i) == val.m_data.m_value.object->cend());
                put_object_key<3>(i->first);
                dump_element(i->second, 0, depth + 1);

                put_char('}');
            }
            return;
        }

        if (val.m_data.m_value.array->empty())
        {
            put_literal("[]");
            return;
        }

        if (pretty_print)
        {
            // variable to hold indentation for recursive calls
            const auto new_indent = next_indent(current_indent, indent_step);

            put_literal_indent("[\n", new_indent);

            // first n-1 elements
            // (last is kept: after the calls, the compiler has to read the array again)
            const auto last = val.m_data.m_value.array->cend() - 1;
            for (auto i = val.m_data.m_value.array->cbegin(); i != last; ++i)
            {
                dump_element(*i, new_indent, depth + 1);
                put_literal_indent(",\n", new_indent);
            }

            // last element
            JSON_ASSERT(!val.m_data.m_value.array->empty());
            dump_element(*last, new_indent, depth + 1);

            put_literal_indent("\n", current_indent);
            put_char(']');
        }
        else
        {
            put_char('[');

            // first n-1 elements
            const auto last = val.m_data.m_value.array->cend() - 1;
            for (auto i = val.m_data.m_value.array->cbegin(); i != last; ++i)
            {
                dump_element(*i, 0, depth + 1);
                put_separator();
            }

            // last element
            JSON_ASSERT(!val.m_data.m_value.array->empty());
            dump_element(*last, 0, depth + 1);

            put_char(']');
        }
    }

  private:
    /*!
    @brief serialize an element of a container

    Most elements are scalars, which need none of the state dump_container() keeps
    for a container; writing them from here spares each the entry and exit of
    that function.
    */
    JSON_INTERNAL_SERIALIZER_INLINE void dump_element(const BasicJsonType& val,
            const std::size_t current_indent,
            const std::size_t depth)
    {
        if (val.m_data.m_type == value_t::object || val.m_data.m_type == value_t::array)
        {
            dump_container(val, current_indent, depth);
        }
        else
        {
            dump_scalar(val, current_indent);
        }
    }

    /*!
    @brief write out @a val and everything below it without the call stack

    Emits the same bytes as @ref dump_container, keeping the containers it has
    entered on an explicit stack instead of descending into them. Only reached
    for values nested deeper than @ref recursion_depth_limit, which is why it is not
    written for speed: walking every value this way measured up to 20% slower on
    object-heavy documents than letting the compiler drive the descent.
    */
    void dump_iteratively(const BasicJsonType& val,
                          const std::size_t current_indent = 0)
    {
        // Scalars, empty containers and binary values are written by dump_value
        // alone, so nothing is allocated for them: only a container with
        // elements is ever pushed.
        std::vector<dump_frame> stack;

        dump_value(val, current_indent, stack);

        while (!stack.empty())
        {
            dump_frame& frame = stack.back();

            if (frame.value->m_data.m_type == value_t::object)
            {
                const auto* object = frame.value->m_data.m_value.object;

                if (frame.object_it == object->cend())
                {
                    if (pretty_print)
                    {
                        put_literal_indent("\n", frame.current_indent);
                    }

                    put_char('}');
                    stack.pop_back();
                    continue;
                }

                // the separator goes in front of every element but the first,
                // which puts exactly one between each pair and none at the end
                if (frame.object_it != object->cbegin())
                {
                    if (pretty_print)
                    {
                        put_literal(",\n");
                    }
                    else
                    {
                        put_char(',');
                    }
                }

                if (pretty_print)
                {
                    put_indent(frame.child_indent);
                }

                if (pretty_print)
                {
                    put_object_key<4>(frame.object_it->first);
                }
                else
                {
                    put_object_key<3>(frame.object_it->first);
                }

                const BasicJsonType& element = frame.object_it->second;
                ++frame.object_it;

                // read everything needed from the frame before this: entering a
                // container pushes another one and can move them all
                const std::size_t element_indent = frame.child_indent;
                dump_value(element, element_indent, stack);
            }
            else
            {
                const auto* array = frame.value->m_data.m_value.array;

                if (frame.array_it == array->cend())
                {
                    if (pretty_print)
                    {
                        put_literal_indent("\n", frame.current_indent);
                    }

                    put_char(']');
                    stack.pop_back();
                    continue;
                }

                if (frame.array_it != array->cbegin())
                {
                    if (pretty_print)
                    {
                        put_literal(",\n");
                    }
                    else
                    {
                        put_char(',');
                    }
                }

                if (pretty_print)
                {
                    put_indent(frame.child_indent);
                }

                const BasicJsonType& element = *frame.array_it;
                ++frame.array_it;

                // see above
                const std::size_t element_indent = frame.child_indent;
                dump_value(element, element_indent, stack);
            }
        }
    }

  private:
    /// @brief a container that has been opened but not closed yet
    struct dump_frame
    {
        dump_frame(const BasicJsonType* value_, const std::size_t current_indent_,
                   const std::size_t child_indent_) noexcept
            : value(value_)
            , current_indent(current_indent_)
            , child_indent(child_indent_)
        {}

        /// the object or array being serialized
        const BasicJsonType* value;
        /// the element to serialize next; which of the two is live follows from
        /// the type of @a value. They are kept side by side rather than in a
        /// union, which would need its special members written out by hand, see
        /// detail/iterators/internal_iterator.hpp
        typename BasicJsonType::object_t::const_iterator object_it{};
        typename BasicJsonType::array_t::const_iterator array_it{};
        /// the indentation of the container itself, used by its closing bracket
        std::size_t current_indent;
        /// the indentation of the container's elements
        std::size_t child_indent;
    };

    /*!
    @brief serialize the value @a val, but not the elements of a container

    An object or array with elements is opened and pushed onto @a stack for
    @ref dump_iteratively to walk; everything else - including a binary value,
    which looks like an object but has no elements to descend into - is written
    out in full by @ref dump_scalar.
    */
    void dump_value(const BasicJsonType& val,
                    const std::size_t current_indent,
                    std::vector<dump_frame>& stack)
    {
        switch (val.m_data.m_type)
        {
            case value_t::object:
            {
                if (val.m_data.m_value.object->empty())
                {
                    put_literal("{}");
                    return;
                }

                std::size_t child_indent = current_indent;

                if (pretty_print)
                {
                    put_literal("{\n");
                    child_indent = next_indent(current_indent, indent_step);
                }
                else
                {
                    put_char('{');
                }

                stack.emplace_back(&val, current_indent, child_indent);
                stack.back().object_it = val.m_data.m_value.object->cbegin();
                return;
            }

            case value_t::array:
            {
                if (val.m_data.m_value.array->empty())
                {
                    put_literal("[]");
                    return;
                }

                std::size_t child_indent = current_indent;

                if (pretty_print)
                {
                    put_literal("[\n");
                    child_indent = next_indent(current_indent, indent_step);
                }
                else
                {
                    put_char('[');
                }

                stack.emplace_back(&val, current_indent, child_indent);
                stack.back().array_it = val.m_data.m_value.array->cbegin();
                return;
            }

            case value_t::string:
            case value_t::binary:
            case value_t::boolean:
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::number_float:
            case value_t::discarded:
            case value_t::null:
            default:
                dump_scalar(val, current_indent);
                return;
        }
    }

    /*!
    @brief serialize the value @a val, which is neither an object nor an array

    Shared by @ref dump_element and @ref dump_value, so that a value is written
    the same way however deeply it is nested. A binary value is written out here
    in full: it looks like an object, but has no elements to descend into.

    @param[in] val             value to serialize; not an object or array
    @param[in] current_indent  the indentation of @a val, used for a
                               pretty-printed binary value
    */
    void dump_scalar(const BasicJsonType& val, const std::size_t current_indent)
    {
        switch (val.m_data.m_type)
        {
            case value_t::string:
            {
                dump_string_value(*val.m_data.m_value.string);
                return;
            }

            case value_t::binary:
            {
                dump_binary_value(current_indent, *val.m_data.m_value.binary);
                return;
            }

            case value_t::boolean:
            {
                dump_boolean_value(val.m_data.m_value.boolean);
                return;
            }

            case value_t::number_integer:
            {
                dump_signed_value(val.m_data.m_value.number_integer);
                return;
            }

            case value_t::number_unsigned:
            {
                dump_unsigned_value(val.m_data.m_value.number_unsigned);
                return;
            }

            case value_t::number_float:
            {
                dump_float_value(val.m_data.m_value.number_float);
                return;
            }

            case value_t::discarded:
            {
                dump_discarded_value();
                return;
            }

            case value_t::null:
            {
                dump_null_value();
                return;
            }

            case value_t::object: // LCOV_EXCL_LINE
            case value_t::array:  // LCOV_EXCL_LINE
            default:            // LCOV_EXCL_LINE
                JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
        }
    }

    /// @brief append a string literal if it fits into the write buffer
    template<std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE bool try_put_literal(const char (&s)[N]) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        constexpr std::size_t length = N - 1;
        const std::size_t pos = write_buffer_pos;
        if (JSON_HEDLEY_UNLIKELY(pos + length > write_buffer.size()))
        {
            return false;
        }
        std::memcpy(write_buffer.data() + pos, s, length);
        write_buffer_pos = pos + length;
        return true;
    }

    // The literals are written by functions of their own too, so that
    // dump_scalar() consists of tail calls only and needs no stack frame. They
    // need none either, as a full write buffer is left to another function.
    JSON_HEDLEY_NEVER_INLINE void dump_boolean_value(const bool b)
    {
        if (JSON_HEDLEY_UNLIKELY(!(b ? try_put_literal("true") : try_put_literal("false"))))
        {
            dump_boolean_after_flush(b);
        }
    }

    JSON_HEDLEY_NEVER_INLINE void dump_boolean_after_flush(const bool b)
    {
        if (b)
        {
            put_literal("true");
        }
        else
        {
            put_literal("false");
        }
    }

    JSON_HEDLEY_NEVER_INLINE void dump_null_value()
    {
        if (JSON_HEDLEY_UNLIKELY(!try_put_literal("null")))
        {
            dump_null_after_flush();
        }
    }

    JSON_HEDLEY_NEVER_INLINE void dump_null_after_flush()
    {
        put_literal("null");
    }

    JSON_HEDLEY_NEVER_INLINE void dump_discarded_value()
    {
        put_literal("<discarded>");
    }

    /// @brief write the string @a s in quotes; kept out of line, so that the
    /// other scalars do not pay for its register needs (and the other way round)
    JSON_HEDLEY_NEVER_INLINE void dump_string_value(const string_t& s)
    {
#if JSON_LITTLE_ENDIAN_TARGET
        if (s.size() <= short_string_max)
        {
            if (put_short_quoted<2>(s))
            {
                return;
            }
        }
#if JSON_SCAN_VECTOR
        else if (write_buffer_pos + s.size() + 2 <= write_buffer.size())
        {
            // a longer string is copied 16 bytes at a time while they need no
            // escaping and no check, in one pass instead of a scan and a copy;
            // the first block that does and everything after it go through
            // dump_escaped()
            const std::size_t n = s.size();
            const std::size_t pos = write_buffer_pos;
            char* const d = write_buffer.data() + pos;
            const char* const p = s.data();
            d[0] = '"';
            const std::size_t k = copy_plain_prefix(d + 1, p, n);
            if (k == n)
            {
                d[1 + n] = '"';
                write_buffer_pos = pos + n + 2;
                return;
            }
            write_buffer_pos = pos + 1 + k;
            dump_escaped(s, k);
            put_char('"');
            return;
        }
#endif
#endif
        put_char('"');
        dump_escaped(s);
        put_char('"');
    }

    // The numbers, and the rest of what dump_scalar() writes, are left to
    // functions of their own as well: a single function holding all of them
    // saves and restores every register any of them needs, on every call. Now
    // dump_scalar() only dispatches, and each writer pays for what it uses.
    JSON_HEDLEY_NEVER_INLINE void dump_signed_value(const number_integer_t x)
    {
        dump_integer(x);
    }

    JSON_HEDLEY_NEVER_INLINE void dump_unsigned_value(const number_unsigned_t x)
    {
        dump_integer(x);
    }

    JSON_HEDLEY_NEVER_INLINE void dump_float_value(const number_float_t x)
    {
        dump_float(x);
    }

    JSON_HEDLEY_NEVER_INLINE void dump_binary_value(const std::size_t current_indent, const typename BasicJsonType::binary_t& binary)
    {
        if (pretty_print)
        {
            // variable to hold indentation for the bytes
            const auto new_indent = next_indent(current_indent, indent_step);

            put_literal_indent("{\n", new_indent);
            put_literal("\"bytes\": [");

            if (!binary.empty())
            {
                dump_bytes(binary, ", ", is_plain_byte<typename std::decay<decltype(binary.back())>::type> {});
            }

            put_literal_indent("],\n", new_indent);

            put_literal("\"subtype\": ");
            if (binary.has_subtype())
            {
                dump_subtype(binary.subtype());
            }
            else
            {
                put_literal("null");
            }
            put_literal_indent("\n", current_indent);
            put_char('}');
        }
        else
        {
            put_literal("{\"bytes\":[");

            if (!binary.empty())
            {
                dump_bytes(binary, ",", is_plain_byte<typename std::decay<decltype(binary.back())>::type> {});
            }

            put_literal("],\"subtype\":");
            if (binary.has_subtype())
            {
                dump_subtype(binary.subtype());
                put_char('}');
            }
            else
            {
                put_literal("null}");
            }
        }
    }

    /*!
    @brief the indentation level to use for the children of the current value

    A very large @a indent_step can wrap the unsigned accumulation on deep
    nesting, which would silently truncate the indentation. Far harder to reach
    now that the accumulator is a std::size_t, but still reachable where that is
    32 bits wide.
    */
    static std::size_t next_indent(const std::size_t current_indent, const std::size_t indent_step)
    {
        const std::size_t new_indent = current_indent + indent_step;
        JSON_ASSERT(new_indent >= current_indent);
        return new_indent;
    }

  private:
    /// a string literal of N - 1 characters
    template<std::size_t N>
    using char_literal = const char (&)[N]; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)

    /// what follows the characters of a string value
    static char_literal<2> quoted_tail(std::integral_constant<std::size_t, 2> /*unused*/) noexcept
    {
        return "\"";
    }

    /// what follows the characters of an object key
    static char_literal<3> quoted_tail(std::integral_constant<std::size_t, 3> /*unused*/) noexcept
    {
        return "\":";
    }

    /// what follows the characters of an object key when pretty-printing
    static char_literal<4> quoted_tail(std::integral_constant<std::size_t, 4> /*unused*/) noexcept
    {
        return "\": ";
    }

    /*!
    @brief append the object key @a s in quotes, followed by a colon

    @tparam N  3, or 4 for a space after the colon (pretty-printing): the size
               of the literal quoted_tail() returns. The callers pass it because
               each of them already sits on the pretty-printing or the compact
               path; choosing it here would test @ref pretty_print once more for
               every key. It is no function argument, as the literal would be
               read through a pointer then where the call is not inlined.

    Most keys are short and plain and are written in one go by
    put_short_quoted(); everything else takes the general path.
    */
    template<std::size_t N>
    void put_object_key(const string_t& s)
    {
#if JSON_LITTLE_ENDIAN_TARGET
        if (put_short_quoted<N>(s))
        {
            return;
        }
#endif
        put_char('"');
        dump_escaped(s);
        put_literal(quoted_tail(std::integral_constant<std::size_t, N> {}));
    }

    // put_short_quoted() assembles words from little-endian loads
#if JSON_LITTLE_ENDIAN_TARGET
    /// the longest string put_short_quoted() takes
    static constexpr std::size_t short_string_max = plain_short_max;

    /*!
    @brief write `"`, @a s and quoted_tail() if @a s is short and needs no escaping

    A string of up to 16 (32 with vector instructions) printable ASCII
    characters (no quote, backslash, or DEL) is copied by copy_plain_short().
    Returns false, having changed nothing, if @a s does not qualify or the
    write buffer lacks the room.
    */
    template<std::size_t N>
    bool put_short_quoted(const string_t& s)
    {
        const std::size_t n = s.size();
        // (the position in a local: after a store through a char pointer, the
        // compiler has to read the member again; the same in the functions below)
        const std::size_t pos = write_buffer_pos;
        if (n > short_string_max || pos + n + N > write_buffer.size())
        {
            return false;
        }

        char* const d = write_buffer.data() + pos + 1;
        if (!copy_plain_short(d, s.data(), n))
        {
            return false;
        }
        d[-1] = '"';
        std::memcpy(d + n, quoted_tail(std::integral_constant<std::size_t, N> {}), N - 1);
        write_buffer_pos = pos + n + N;
        return true;
    }
#endif

  JSON_PRIVATE_UNLESS_TESTED:
    /*!
    @brief dump escaped string

    Escape a string by replacing certain special characters by a sequence of an
    escape character (backslash) and another character and other control
    characters by a sequence of "\u" followed by a four-digit hex
    representation. The escaped string is appended to @ref write_buffer.

    @param[in] s      the string to escape
    @param[in] start  where to start in @a s: the bytes before it are plain
                      ASCII and already written

    Complexity: Linear in the length of string @a s.

    @note kept out of line: with the short-string attempts in front of it gone
          from here, compilers would otherwise inline it into @ref put_object_key
          and then no longer into the loops that call that
    */
    JSON_HEDLEY_NEVER_INLINE void dump_escaped(const string_t& s, const std::size_t start = 0)
    {
        // Short strings of printable ASCII - most object keys and many values -
        // are checked byte by byte against a table and then copied in one go.
        // For them, this is cheaper than starting the vector scanner below,
        // whose setup costs more than such a string takes to scan. The same
        // check serves both values of ensure_ascii.
        //
        // Where put_short_quoted() exists and takes strings of up to 32 bytes,
        // the callers have tried it already, and repeating the attempt only
        // costs time for strings that need escaping or are not ASCII.
#if !JSON_LITTLE_ENDIAN_TARGET || !JSON_SCAN_VECTOR
        if (start == 0 && s.size() <= 32)
        {
            const auto& copyable = ascii_copyable();
            const auto* const data = reinterpret_cast<const unsigned char*>(s.data());
            const std::size_t n = s.size();
            std::size_t k = 0;
            while (k + 4 <= n && copyable[data[k]] != 0 && copyable[data[k + 1]] != 0
                    && copyable[data[k + 2]] != 0 && copyable[data[k + 3]] != 0)
            {
                k += 4;
            }
            while (k < n && copyable[data[k]] != 0)
            {
                ++k;
            }
            if (k == n)
            {
                put_string(s, 0, n);
                return;
            }
        }
#endif

        // dispatch once here rather than test the flag inside the loop: it does
        // not change while a string is written, and folding it lets each of the
        // two scanners be inlined into a loop of its own
        if (ensure_ascii)
        {
            dump_escaped_impl<true>(s, start);
        }
        else
        {
            dump_escaped_impl<false>(s, start);
        }
    }

    /// write out the bytes pending in @ref string_buffer and reset @a bytes
    JSON_INTERNAL_SERIALIZER_INLINE void emit_pending(std::size_t& bytes)
    {
        if (bytes != 0)
        {
            put_buffer(string_buffer, bytes);
            bytes = 0;
        }
    }

    /// write buffer and reset index if fewer than 13 bytes are left, as this
    /// is the maximal number of bytes to be written ("\uxxxx\uxxxx\0") for one
    /// code point
    JSON_INTERNAL_SERIALIZER_INLINE void reserve_string_buffer(std::size_t& bytes)
    {
        if (string_buffer.size() - bytes < 13)
        {
            put_buffer(string_buffer, bytes);
            bytes = 0;
        }
    }

    /*!
    @brief worker for @ref dump_escaped

    @a ensure_ascii is a template parameter here so that the branch on it is
    resolved once, outside the loop; see @ref dump_escaped.
    */
#ifdef JSON_HEDLEY_MSVC_VERSION
#pragma warning(push)
    // EnsureAscii is a template parameter; C++11 has no if constexpr
#pragma warning(disable : 4127) // conditional expression is constant
#endif
    template<bool EnsureAscii>
    void dump_escaped_impl(const string_t& s, const std::size_t start)
    {
        std::uint32_t codepoint{};
        std::uint8_t state = UTF8_ACCEPT;
        std::size_t bytes = 0;  // number of bytes written to string_buffer

        // number of bytes written at the point of the last valid byte
        std::size_t bytes_after_last_accept = 0;
        std::size_t undumped_chars = 0;

        for (std::size_t i = start; i < s.size(); ++i)
        {
            // Fast path: at a character boundary (state == UTF8_ACCEPT),
            // bulk-copy the longest run of bytes that need no escaping using a
            // SWAR scanner shared with the lexer's contiguous path. The scanner
            // stops exactly at the first byte dump_escaped would handle
            // individually, so that byte is left to the byte-at-a-time path
            // below, keeping escaping output and error diagnostics unchanged.
            //
            // - EnsureAscii == false: string_bulk_run() copies ordinary bytes
            //   and complete well-formed UTF-8, stopping at a quote, backslash,
            //   control character (< 0x20), or ill-formed/truncated sequence.
            // - EnsureAscii == true: only printable ASCII may be copied
            //   verbatim; find_ascii_copyable_run() additionally stops at 0x7F
            //   and every non-ASCII byte (>= 0x80), which must be \u-escaped.
            if (state == UTF8_ACCEPT)
            {
                const auto* const data = reinterpret_cast<const unsigned char*>(s.data());
                // A run can only be non-empty when the very first byte is one
                // the scanner may copy, so test that single byte before paying
                // for the scan. Without it, text whose characters all have to be
                // escaped - CJK under ensure_ascii, where every byte is >= 0x80 -
                // runs the scanner once per character only to be told zero.
                std::size_t run = 0;
                if (!EnsureAscii)
                {
                    run = string_bulk_run(data + i, s.size() - i);
                }
                else if (is_ascii_copyable(data[i]))
                {
                    run = find_ascii_copyable_run(data + i, s.size() - i);
                }
                if (run != 0)
                {
                    // emit any bytes still pending in string_buffer first to
                    // preserve output order, then write the run directly
                    emit_pending(bytes);
                    put_run(s, i, run);
                    bytes_after_last_accept = 0;
                    undumped_chars = 0;
                    i += run;
                    if (i >= s.size())
                    {
                        break;
                    }
                }

                // A byte below 0x60 is a complete code point and needs no
                // UTF-8 decoding. The scanner stops only at a control
                // character, a quote, or a backslash in that range, so look up
                // its escape sequence and write all 8 bytes of the table entry
                // straight into the write buffer; only the length stored in the
                // last byte of the entry is kept.
                if (data[i] < 0x60)
                {
                    // emit any bytes still pending in string_buffer first to
                    // preserve output order
                    emit_pending(bytes);
                    // deliberately not put_buffer(): a fixed 8-byte memcpy
                    // has no asserts and no write-through branch, which
                    // matters on the hot path
                    const auto& escape = ascii_escapes()[data[i]];
                    if (JSON_HEDLEY_UNLIKELY(write_buffer_pos + escape.size() > write_buffer.size()))
                    {
                        flush();
                    }
                    std::memcpy(write_buffer.data() + write_buffer_pos, escape.data(), escape.size());
                    write_buffer_pos += static_cast<std::size_t>(escape[7]);
                    bytes_after_last_accept = 0;
                    undumped_chars = 0;
                    continue;
                }
            }

            const auto byte = static_cast<std::uint8_t>(s[i]);

            if (EnsureAscii && state == UTF8_ACCEPT && byte >= 0x80)
            {
                // a run of well-formed multi-byte characters is escaped
                // straight into the write buffer; an ill-formed sequence
                // ends the run and is left to the byte-at-a-time path
                if (bytes != 0)
                {
                    put_buffer(string_buffer, bytes);
                    bytes = 0;
                    bytes_after_last_accept = 0;
                }
                const std::size_t escaped = write_u_escapes(reinterpret_cast<const unsigned char*>(s.data()) + i, s.size() - i);
                if (escaped != 0)
                {
                    bytes_after_last_accept = 0;
                    undumped_chars = 0;
                    i += escaped - 1;
                    continue;
                }
            }

            switch (decode(state, codepoint, byte))
            {
                case UTF8_ACCEPT:  // decode found a new code point
                {
                    // the code point is at least 0x60 (smaller ones are handled
                    // above) and is not printable ASCII (which the scanner
                    // copies). Under EnsureAscii it is DEL (0x7F): every
                    // well-formed multi-byte character is escaped by
                    // write_u_escapes() above, so decode() only ever accepts a
                    // single byte here, and nothing of it was buffered
                    if (EnsureAscii)
                    {
                        JSON_ASSERT(codepoint == 0x7F);
                        JSON_ASSERT(bytes == bytes_after_last_accept);
                        write_u_escape(bytes, static_cast<std::uint16_t>(codepoint));
                    }
                    else
                    {
                        // copy byte to buffer (all previous bytes of the
                        // sequence have been copied in the default case below)
                        string_buffer[bytes++] = s[i]; // LCOV_EXCL_LINE (well-formed sequences are copied in runs)
                    }

                    reserve_string_buffer(bytes);

                    // remember the byte position of this accept
                    bytes_after_last_accept = bytes;
                    undumped_chars = 0;
                    break;
                }

                case UTF8_REJECT:  // decode found invalid UTF-8 byte
                {
                    switch (error_handler)
                    {
                        case error_handler_t::strict:
                        {
                            JSON_THROW(type_error::create(exception_id::invalid_utf8, concat("invalid UTF-8 byte at index ", std::to_string(i), ": 0x", detail::hex_byte(byte)), nullptr));
                        }

                        case error_handler_t::ignore:
                        case error_handler_t::replace:
                        {
                            // in case we saw this character the first time, we
                            // would like to read it again, because the byte
                            // may be OK for itself, but just not OK for the
                            // previous sequence
                            if (undumped_chars > 0)
                            {
                                --i;
                            }

                            // reset length buffer to the last accepted index;
                            // thus removing/ignoring the invalid characters
                            bytes = bytes_after_last_accept;

                            if (error_handler == error_handler_t::replace)
                            {
                                // add a replacement character
                                if (EnsureAscii)
                                {
                                    string_buffer[bytes++] = '\\';
                                    string_buffer[bytes++] = 'u';
                                    string_buffer[bytes++] = 'f';
                                    string_buffer[bytes++] = 'f';
                                    string_buffer[bytes++] = 'f';
                                    string_buffer[bytes++] = 'd';
                                }
                                else
                                {
                                    string_buffer[bytes++] = '\xEF';
                                    string_buffer[bytes++] = '\xBF';
                                    string_buffer[bytes++] = '\xBD';
                                }

                                reserve_string_buffer(bytes);

                                bytes_after_last_accept = bytes;
                            }

                            undumped_chars = 0;

                            // continue processing the string
                            state = UTF8_ACCEPT;
                            break;
                        }

                        case error_handler_t::keep:
                        {
                            // the bytes of this (now abandoned) ill-formed
                            // sequence seen so far are already buffered below
                            // and are kept unchanged in the output
                            if (undumped_chars > 0)
                            {
                                // the byte that ended the sequence may be OK
                                // for itself (e.g., a quote that must still be
                                // escaped, or the lead byte of a well-formed
                                // code point), so read it again
                                --i;
                            }
                            else
                            {
                                // a byte that cannot start a sequence (e.g.,
                                // 0xFF or a stray continuation byte) is kept
                                // as well
                                string_buffer[bytes++] = s[i];
                            }

                            reserve_string_buffer(bytes);

                            bytes_after_last_accept = bytes;
                            undumped_chars = 0;

                            // continue processing the string
                            state = UTF8_ACCEPT;
                            break;
                        }

                        default:            // LCOV_EXCL_LINE
                            JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
                    }
                    break;
                }

                default:  // decode found yet incomplete multibyte code point
                {
                    if (!EnsureAscii || error_handler == error_handler_t::keep)
                    {
                        // code point will not be escaped (or will be kept as
                        // is if it turns out to be ill-formed) - copy byte to
                        // buffer; dropped again above if it decodes to a
                        // well-formed code point that needs \u-escaping
                        string_buffer[bytes++] = s[i];
                    }
                    ++undumped_chars;
                    break;
                }
            }
        }

        // we finished processing the string
        if (JSON_HEDLEY_LIKELY(state == UTF8_ACCEPT))
        {
            // write buffer
            if (bytes > 0)
            {
                put_buffer(string_buffer, bytes);
            }
        }
        else
        {
            // we finish reading, but do not accept: string was incomplete
            switch (error_handler)
            {
                case error_handler_t::strict:
                {
                    JSON_THROW(type_error::create(exception_id::invalid_utf8, concat("incomplete UTF-8 string; last byte: 0x", detail::hex_byte(static_cast<std::uint8_t>(s[s.size() - 1]))), nullptr));
                }

                case error_handler_t::ignore:
                {
                    // write all accepted bytes
                    put_buffer(string_buffer, bytes_after_last_accept);
                    break;
                }

                case error_handler_t::replace:
                {
                    // write all accepted bytes
                    put_buffer(string_buffer, bytes_after_last_accept);
                    // add a replacement character
                    if (EnsureAscii)
                    {
                        put_literal("\\ufffd");
                    }
                    else
                    {
                        put_literal("\xEF\xBF\xBD");
                    }
                    break;
                }

                case error_handler_t::keep:
                {
                    // write the ill-formed trailing bytes as is; they were
                    // buffered above regardless of EnsureAscii
                    put_buffer(string_buffer, bytes);
                    break;
                }

                default:            // LCOV_EXCL_LINE
                    JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
            }
        }
    }
#ifdef JSON_HEDLEY_MSVC_VERSION
#pragma warning(pop)
#endif

  private:
    /*!
    @brief append a single character to the write buffer

    Structural characters ('{', '"', ',', ...) previously went straight to the
    output adapter, one virtual call each. Buffering them and flushing in bulk
    turns those many indirect calls into a single memcpy plus an occasional
    flush, which dominates the cost of serializing object/array-heavy values.
    */
    void put_char(char c)
    {
        if (JSON_HEDLEY_UNLIKELY(write_buffer_pos >= write_buffer.size()))
        {
            flush();
        }
        write_buffer[write_buffer_pos++] = c;
    }

    /*!
    @brief append the comma after an element that dump_element() has just written

    Every element ends within write_buffer.size(), and the buffer has one more
    byte, so the room need not be tested. What is written next (an element or a
    key) must test for room with an addition, not by comparing for equality or
    with a subtraction, as the position may be one behind size().
    */
    void put_separator()
    {
        JSON_ASSERT(write_buffer_pos <= write_buffer.size());
        write_buffer.data()[write_buffer_pos++] = ',';
    }

    /*!
    @brief append @a indent indentation characters to the write buffer

    Writes the indentation straight into the buffer instead of copying it out of
    a pre-grown indentation string, so no auxiliary string has to be sized,
    resized, or kept in sync with the deepest nesting level reached.

    An indentation wider than the buffer is emitted by filling the buffer with
    the indentation character once and flushing that same content repeatedly:
    flushing does not disturb what the buffer holds, so re-filling it between
    flushes would be redundant work.

    @note inlined on purpose, as is @ref put_literal: GCC otherwise stops
          inlining both into the pretty-printing loops once @ref dump_escaped
          has grown, which made indented output up to 13% slower
    */
    JSON_INTERNAL_SERIALIZER_INLINE void put_indent(std::size_t indent)
    {
        // closing braces at the outermost level ask for no indentation at all
        if (indent == 0)
        {
            return;
        }

        // the usual indentation, without a call of memset
        if (JSON_HEDLEY_LIKELY(put_short_literal_indent("", indent)))
        {
            return;
        }

        const std::size_t capacity = write_buffer.size();

        // fill whatever room is left in the buffer; this is the whole job
        // whenever the indentation is narrower than the buffer, which is the
        // case for every sane indent_step
        const std::size_t head = (std::min)(indent, capacity - write_buffer_pos);
        std::memset(write_buffer.data() + write_buffer_pos, indent_char, head);
        write_buffer_pos += head;
        indent -= head;

        if (JSON_HEDLEY_LIKELY(indent == 0))
        {
            return;
        }

        // the buffer is full and the remainder spans whole buffer-fulls: flush
        // what is pending, then fill the buffer with the indentation character
        // exactly once and hand the same bytes to the adapter as often as needed
        flush();
        std::memset(write_buffer.data(), indent_char, capacity);

        while (indent >= capacity)
        {
            write_buffer_pos = capacity;
            flush();
            indent -= capacity;
        }

        // the buffer still holds indentation characters throughout, so the tail
        // only has to be claimed, not written again
        write_buffer_pos = indent;
    }

    /*!
    @brief append a string literal and then @a indent indentation characters

    The usual line break and indentation go into the buffer with one check of
    its room and four stores of the indentation, see @ref put_short_literal_indent.
    */
    template<std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE void put_literal_indent(const char (&s)[N], const std::size_t indent) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        if (JSON_HEDLEY_LIKELY(put_short_literal_indent(s, indent)))
        {
            return;
        }
        put_literal(s);
        put_indent(indent);
    }

    /*!
    @brief append a string literal and up to 32 indentation characters in one go

    Four blocks of eight indentation characters are stored unconditionally and
    only the part wanted is claimed, which spares the call of memset. Shared by
    @ref put_indent (with an empty literal, whose copy compiles to nothing) and
    @ref put_literal_indent. Returns false, having written nothing, if
    @a indent is wider or the write buffer lacks the room.
    */
    template<std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE bool put_short_literal_indent(const char (&s)[N], const std::size_t indent) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        constexpr std::size_t length = N - 1;
        const std::size_t pos = write_buffer_pos;
        if (indent > 32 || pos + length + 32 > write_buffer.size())
        {
            return false;
        }
        // (a local copy: the stores below could change the member as far as the
        // compiler knows, and GCC would read it again for each of them)
        const std::uint64_t chars = indent_chars;
        char* const d = write_buffer.data() + pos;
        std::memcpy(d, s, length);
        std::memcpy(d + length, &chars, sizeof(chars));
        std::memcpy(d + length + 8, &chars, sizeof(chars));
        std::memcpy(d + length + 16, &chars, sizeof(chars));
        std::memcpy(d + length + 24, &chars, sizeof(chars));
        write_buffer_pos = pos + length + indent;
        return true;
    }

    /*!
    @brief append a string literal to the write buffer

    The length comes from the array bound rather than a hand-written count, so
    it cannot drift out of sync with the literal. A literal always fits into the
    buffer (checked at compile time), so unlike @ref put_string this needs no
    write-through path for oversized runs.
    */
    template<std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE void put_literal(const char (&s)[N]) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        static_assert(N >= 2, "put_literal expects a non-empty string literal");
        // the array bound counts the terminating NUL, which is not written
        constexpr std::size_t length = N - 1;
        static_assert(length < write_buffer_size, "string literal must fit into the write buffer");

        if (JSON_HEDLEY_UNLIKELY(write_buffer_pos + length > write_buffer.size()))
        {
            flush();
        }
        const std::size_t pos = write_buffer_pos;
        std::memcpy(write_buffer.data() + pos, s, length);
        write_buffer_pos = pos + length;
    }

    /*!
    @brief append the characters of @a str in [@a start, @a start + @a length)

    A run of up to 16 characters with 16 or more in the string from @a start on
    and in the write buffer from its end on is copied as a whole block of 16,
    which spares the call of memcpy with a length known only at run time; the
    surplus characters in the buffer are overwritten by what follows.
    */
    template<typename StringType>
    void put_run(const StringType& str, const std::size_t start, const std::size_t length)
    {
        // a short run is the exception in text without escapes (CJK, accented
        // Latin), for which this keeps the long path the fast one
        if (JSON_HEDLEY_UNLIKELY(length <= 16 && start + 16 <= str.size() && write_buffer_pos + 16 <= write_buffer.size()))
        {
            std::memcpy(write_buffer.data() + write_buffer_pos, str.data() + start, 16);
            write_buffer_pos += length;
            return;
        }
        put_string(str, start, start + length);
    }

    /*!
    @brief append the characters of @a str in [@a start, @a end)

    The only way to append a run of characters: @a str carries its own bound,
    so the range can be checked against it, which a bare pointer plus a count
    could not do. Runs that do not fit the buffer are written straight through
    the output adapter (after flushing what is pending), so large string and
    number payloads are not copied an extra time.
    */
    template<typename StringType>
    void put_string(const StringType& str, std::size_t start, std::size_t end)
    {
        JSON_ASSERT(start <= end);
        JSON_ASSERT(end <= str.size());

        const char* const s = str.data() + start;
        const std::size_t length = end - start;

        if (JSON_HEDLEY_UNLIKELY(length >= write_buffer.size()))
        {
            flush();
            o->write_characters(s, length);
            return;
        }
        if (JSON_HEDLEY_UNLIKELY(write_buffer_pos + length > write_buffer.size()))
        {
            flush();
        }
#if defined(__GNUC__) && !defined(__clang__)
        std::size_t copy_length = length;
        // GCC knows from the test above that the length is below the size of
        // the write buffer, and with that bound it may expand the memcpy into
        // "rep movsq" (seen with -march=x86-64-v3 and -mtune=generic) instead
        // of calling memcpy. For the short runs written here its start-up cost
        // is far above that of the call (dump() with ensure_ascii 80 % slower
        // on Sapphire Rapids), so hide the bound from the optimizer.
        __asm__("" : "+r"(copy_length));
#else
        const std::size_t copy_length = length;
#endif
        std::memcpy(write_buffer.data() + write_buffer_pos, s, copy_length);
        write_buffer_pos += length;
    }

    /*!
    @brief append the first @a length characters of a fixed-size buffer
    */
    template<std::size_t N>
    void put_buffer(const std::array<char, N>& buffer, std::size_t length)
    {
        put_string(buffer, 0, length);
    }

  JSON_PRIVATE_UNLESS_TESTED:
    /*!
    @brief flush the write buffer to the output adapter

    Writing zero characters is a well-defined no-op for every output adapter, so
    the buffered length is passed through unconditionally (no empty-guard branch
    to leave uncovered).

    @note dump_escaped() and dump_integer()/dump_float() write into the internal
    write buffer; callers that invoke them directly (rather than through the
    public dump()) must call flush() before inspecting the output.
    */
    void flush()
    {
        o->write_characters(write_buffer.data(), write_buffer_pos);
        write_buffer_pos = 0;
    }

  private:
    /*!
    @brief count digits

    Count the number of decimal (base 10) digits for an input unsigned integer.

    @param[in] x  unsigned integer number to count its digits
    @return    number of decimal digits
    */
    unsigned int count_digits(number_magnitude_t x) noexcept
    {
        unsigned int n_digits = 1;
        for (;;)
        {
            if (x < 10)
            {
                return n_digits;
            }
            if (x < 100)
            {
                return n_digits + 1;
            }
            if (x < 1000)
            {
                return n_digits + 2;
            }
            if (x < 10000)
            {
                return n_digits + 3;
            }
            x = static_cast<number_magnitude_t>(x / 10000u);
            n_digits += 4;
        }
    }

    /*!
    @brief whether each byte can be written verbatim under either value of ensure_ascii

    Entry c is 1 for printable ASCII other than '"' and '\\' (see
    is_ascii_copyable()) and 0 otherwise. A table lookup per byte is the
    cheapest test for the short strings handled first in dump_escaped().
    */
    static const std::array<std::uint8_t, 256>& ascii_copyable() noexcept
    {
        // constant-initialized from the predicate: no runtime loop, no guard
        static constexpr std::array<std::uint8_t, 256> copyable = make_ascii_copyable(make_index_sequence<256> {});
        return copyable;
    }

    template<std::size_t... Is>
    static constexpr std::array<std::uint8_t, 256> make_ascii_copyable(index_sequence<Is...> /*unused*/) noexcept
    {
        return {{ static_cast<std::uint8_t>(is_ascii_copyable(static_cast<unsigned char>(Is)) ? 1 : 0)... }};
    }

    /*!
    @brief escape the well-formed multi-byte characters at the start of @a data

    Writes the "\\uXXXX" escape of each character (two of them for a character
    above U+FFFF) straight into the write buffer, which is why the caller must
    have written out what is pending in @ref string_buffer. A single plain ASCII
    character between two multi-byte ones is written as well. Stops at any other
    byte below 0x80 and at an ill-formed or truncated sequence, which the caller
    handles.

    @return the number of bytes of @a data that have been escaped
    */
    JSON_HEDLEY_NEVER_INLINE std::size_t write_u_escapes(const unsigned char* data, std::size_t n)
    {
        // the position is kept in a local variable: a store through a char
        // pointer could change the member as well
        char* const buffer = write_buffer.data();
        std::size_t pos = write_buffer_pos;
        std::size_t i = 0;
        for (;;)
        {
            const std::uint32_t w = load_up_to_four(data + i, n - i);
            if ((w & 0x80u) == 0)
            {
                // a single plain character in front of the next one to escape
                // (the space between two words) is not worth leaving the loop
                // (bit 15 is not set at the end of the string)
                const auto c = static_cast<unsigned char>(w & 0xFFu);
                if ((w & 0x8000u) == 0 || !is_ascii_copyable(c) || pos >= write_buffer.size())
                {
                    break;
                }
                buffer[pos++] = static_cast<char>(c);
                ++i;
                continue;
            }

            // the bytes after the lead byte: flipping bit 7 leaves the six bits
            // of a continuation byte, and one test covers several of them
            const std::uint32_t lead = w & 0xFFu;
            const std::uint32_t rest = (w ^ 0x80808080u) >> 8u;
            std::uint32_t codepoint = 0;
            std::size_t length = 0;
            if (lead < 0xE0)
            {
                // C0, C1 and a continuation byte start nothing
                if (lead < 0xC2 || (rest & 0xC0u) != 0)
                {
                    break;
                }
                codepoint = ((lead & 0x1Fu) << 6u) | (rest & 0xFFu);
                length = 2;
            }
            else if (lead < 0xF0)
            {
                codepoint = ((lead & 0x0Fu) << 12u) | ((rest & 0xFFu) << 6u) | ((rest >> 8u) & 0xFFu);
                // no overlong forms (below 0x800) and no surrogates (D800 to DFFF)
                if ((rest & 0xC0C0u) != 0 || (codepoint >> 11u) == 0 || (codepoint >> 11u) == 27)
                {
                    break;
                }
                length = 3;
            }
            else
            {
                // (a lead byte above F4 gives more than 0x10FFFF)
                codepoint = ((lead & 0x0Fu) << 18u) | ((rest & 0xFFu) << 12u) | (((rest >> 8u) & 0xFFu) << 6u) | (rest >> 16u);
                if ((rest & 0xC0C0C0u) != 0 || codepoint < 0x10000 || codepoint > 0x10FFFF)
                {
                    break;
                }
                length = 4;
            }

            // at most two escapes of six bytes each
            if (JSON_HEDLEY_UNLIKELY(pos + 12 > write_buffer.size()))
            {
                write_buffer_pos = pos;
                return write_u_escapes_after_flush(data, n, i);
            }
            if (length == 4)
            {
                put_u_escape(buffer + pos, 0xD7C0u + (codepoint >> 10u));
                pos += 6;
                codepoint = 0xDC00u + (codepoint & 0x3FFu);
            }
            put_u_escape(buffer + pos, codepoint);
            pos += 6;
            i += length;
        }
        write_buffer_pos = pos;
        return i;
    }

    /*!
    @brief make room for @ref write_u_escapes, which has escaped @a done bytes

    Out of line, so that the loop of @ref write_u_escapes contains no call and
    needs no stack frame: most runs are short. The caller continues after the
    @a done bytes if there are any; otherwise the return value must not be 0
    (which means ill-formed), and with an empty buffer it isn't.
    */
    JSON_HEDLEY_PRIVATE JSON_HEDLEY_NEVER_INLINE std::size_t write_u_escapes_after_flush(const unsigned char* data, std::size_t n, std::size_t done)
    {
        flush();
        return done != 0 ? done : write_u_escapes(data, n);
    }

    /// the first four bytes of the @a avail bytes at @a p, the first one lowest,
    /// with zeros for those that do not exist
    static std::uint32_t load_up_to_four(const unsigned char* p, const std::size_t avail) noexcept
    {
        if (JSON_HEDLEY_LIKELY(avail >= 4))
        {
            // (compilers make this one load)
            return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8u)
                   | (static_cast<std::uint32_t>(p[2]) << 16u) | (static_cast<std::uint32_t>(p[3]) << 24u);
        }
        std::uint32_t w = 0;
        if (avail != 0)
        {
            w = p[0];
            if (avail >= 2)
            {
                w |= static_cast<std::uint32_t>(p[1]) << 8u;
            }
            if (avail == 3)
            {
                w |= static_cast<std::uint32_t>(p[2]) << 16u;
            }
        }
        return w;
    }

    /// write the escape sequence of the UTF-16 code unit @a codeunit (six bytes) at @a d
    static void put_u_escape(char* d, const std::uint32_t codeunit) noexcept
    {
        const auto& digits = hex_byte_texts();
        d[0] = '\\';
        d[1] = 'u';
        std::memcpy(d + 2, digits[codeunit >> 8u].data(), 2);
        std::memcpy(d + 4, digits[codeunit & 0xFFu].data(), 2);
    }

    /*!
     * @brief write a lowercase "\\uXXXX" escape sequence into @a string_buffer
     *
     * Branch-free replacement for `snprintf(buf, 7, "\\u%04x", codeunit)` in the
     * string escaping hot path. It writes exactly six characters ('\\', 'u' and
     * four hex digits) at position @a pos of @a string_buffer via a nibble
     * lookup table (@ref hex4_lower), avoiding the format-string parsing and locale machinery of
     * `snprintf`. Advances @a pos by the number of bytes written (6).
     *
     * @param[in] pos       position in @a string_buffer to write at; there must
     *                      be at least 6 bytes of headroom
     * @param[in] codeunit  16-bit value to encode
     */
    void write_u_escape(std::size_t& pos, std::uint16_t codeunit) noexcept
    {
        JSON_ASSERT(string_buffer.size() - pos >= 6);
        string_buffer[pos + 0] = '\\';
        string_buffer[pos + 1] = 'u';
        hex4_lower(codeunit, &string_buffer[pos + 2]);
        pos += 6;
    }

    /*!
    @brief convert a single element of a binary value to its byte value

    The elements of a binary value are dumped as the numbers 0..255, regardless
    of the value type of the configured BinaryType: that type may be signed
    (`char`), unsigned (`std::uint8_t`), or not an integer at all
    (`std::byte`), none of which @ref dump_integer can handle uniformly.
    */
    static std::uint8_t to_byte_value(binary_char_t x) noexcept
    {
        return static_cast<std::uint8_t>(x);
    }

    // templates to avoid warnings about useless casts
    template <typename NumberType, enable_if_t<std::is_signed<NumberType>::value, int> = 0>
    bool is_negative_number(NumberType x)
    {
        return x < 0;
    }

    template < typename NumberType, enable_if_t <std::is_unsigned<NumberType>::value, int > = 0 >
    bool is_negative_number(NumberType /*unused*/)
    {
        return false;
    }

    template<typename ByteType>
    using is_plain_byte = conjunction<std::is_unsigned<ByteType>, std::integral_constant<bool, sizeof(ByteType) == 1>, negation<std::is_same<ByteType, bool>>>;

    /*!
    @brief dump the bytes of a binary value that is not empty, with @a separator between them

    The write position and the end of the loop are local variables here: they
    would be loaded again for every byte otherwise (and the position stored),
    since a write to the buffer could change them for all the compiler knows.
    */
    template<typename Binary, std::size_t N>
    void dump_bytes(const Binary& binary, const char (&separator)[N], std::true_type /*is_plain_byte*/) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        constexpr std::size_t separator_length = N - 1;
        std::size_t pos = write_buffer_pos;
        const auto last = binary.cend() - 1;
        for (auto i = binary.cbegin(); i != last; ++i)
        {
            const auto& text = byte_texts()[static_cast<std::size_t>(*i)]; // (see dump_byte())
            if (JSON_HEDLEY_UNLIKELY(pos + text.size() + separator_length > write_buffer.size()))
            {
                write_buffer_pos = pos;
                flush();
                pos = write_buffer_pos;
            }
            std::memcpy(write_buffer.data() + pos, text.data(), text.size());
            pos += static_cast<std::size_t>(text[3]);
            std::memcpy(write_buffer.data() + pos, separator, separator_length);
            pos += separator_length;
        }
        write_buffer_pos = pos;
        dump_byte(binary.back());
    }

    template<typename Binary, std::size_t N>
    void dump_bytes(const Binary& binary, const char (&separator)[N], std::false_type /*is_plain_byte*/) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        const auto last = binary.cend() - 1;
        for (auto i = binary.cbegin(); i != last; ++i)
        {
            dump_byte(*i);
            put_literal(separator);
        }
        dump_byte(binary.back());
    }

    /*!
    @brief write the decimal representation of the byte @a value

    A binary value's bytes are always in [0, 255], so writing one needs neither
    the digit counting nor the 64-bit arithmetic that @ref dump_integer does for
    an arbitrary number: the digits are copied from a table (@ref byte_texts)
    straight into the write buffer.

    Any byte type that is not a plain unsigned byte is converted to its
    @ref to_byte_value "byte value" and left to @ref dump_integer, so a signed
    or non-integral BinaryType::value_type (`char`, `std::byte`, ...) still
    dumps as 0..255.
    */
    template<typename ByteType>
    void dump_byte(const ByteType value)
    {
        dump_byte(value, is_plain_byte<ByteType> {});
    }

    template<typename ByteType>
    void dump_byte(const ByteType value, std::false_type /*is_plain_byte*/)
    {
        dump_integer(to_byte_value(value));
    }

    template<typename ByteType>
    void dump_byte(const ByteType value, std::true_type /*is_plain_byte*/)
    {
        // (the entry's last byte is its length: stored, but not kept)
        const auto& text = byte_texts()[static_cast<std::size_t>(value)];
        if (JSON_HEDLEY_UNLIKELY(write_buffer_pos + text.size() > write_buffer.size()))
        {
            flush();
        }
        std::memcpy(write_buffer.data() + write_buffer_pos, text.data(), text.size());
        write_buffer_pos += static_cast<std::size_t>(text[3]);
    }

    /*!
    @brief dump the subtype of a binary value

    The subtype is a std::uint64_t, whatever the number types are. @ref
    dump_integer converts its argument to the magnitude type of
    number_unsigned_t, so it writes the subtype only if that type has at least
    64 bits; otherwise (it would truncate the subtype) the digits are written
    one by one.

    @param[in] subtype  the subtype to dump
    */
    void dump_subtype(std::uint64_t subtype)
    {
        dump_subtype(subtype, std::integral_constant<bool, magnitude_has_at_least_64_bits> {});
    }

    void dump_subtype(std::uint64_t subtype, std::true_type /*magnitude has at least 64 bits*/)
    {
        dump_integer(subtype);
    }

    void dump_subtype(std::uint64_t subtype, std::false_type /*magnitude has less than 64 bits*/)
    {
        std::array<char, 20> digits{{}}; // 2^64 - 1 has 20 digits
        std::size_t start = digits.size();
        do
        {
            digits[--start] = static_cast<char>('0' + (subtype % 10));
            subtype /= 10;
        }
        while (subtype != 0);
        put_string(digits, start, digits.size());
    }

    /*!
    @brief dump an integer

    Dump a given integer, appending it to @ref write_buffer (directly: copying
    the digits from another buffer right after writing them waits until the
    stores are done).

    @param[in] x  integer number (signed or unsigned) to dump
    @tparam NumberType either @a number_integer_t or @a number_unsigned_t
    */
    template < typename NumberType, detail::enable_if_t <
                   std::is_integral<NumberType>::value ||
                   std::is_same<NumberType, number_unsigned_t>::value ||
                   std::is_same<NumberType, number_integer_t>::value,
                   int > = 0 >
    JSON_HEDLEY_ALWAYS_INLINE void dump_integer(NumberType x)
    {
        // a single digit needs no conversion ("0" has to be handled here: see
        // write_digits_at())
        if (!is_negative_number(x) && x <= 9)
        {
            put_char(static_cast<char>('0' + static_cast<number_magnitude_t>(x)));
            return;
        }

        // use a pointer to fill the buffer (room for as much as number_buffer holds)
        if (JSON_HEDLEY_UNLIKELY(write_buffer_pos + number_buffer.size() > write_buffer.size()))
        {
            flush();
        }
        auto* buffer_ptr = write_buffer.data() + write_buffer_pos;

        number_magnitude_t abs_value;

        // one byte for the minus sign
        unsigned int n_chars = 0;

        if (is_negative_number(x))
        {
            *buffer_ptr = '-';
            abs_value = remove_sign(static_cast<number_integer_t>(x));
            n_chars = 1;
        }
        else
        {
            abs_value = static_cast<number_magnitude_t>(x);
        }

        // up to 20 digits (all of a 64-bit magnitude): see write_digits_at()
        if (magnitude_fits_64_bits(abs_value, std::integral_constant<bool, magnitude_has_at_most_64_bits>()))
        {
            write_buffer_pos += n_chars + write_digits_at(buffer_ptr + n_chars, static_cast<std::uint64_t>(abs_value));
            return;
        }

        n_chars += count_digits(abs_value);

        // spare 1 byte for '\0'
        JSON_ASSERT(n_chars < number_buffer.size() - 1);

        // jump to the end to generate the string from backward,
        // so we later avoid reversing the result
        buffer_ptr += n_chars;

        // Fast int2ascii implementation inspired by "Fastware" talk by Andrei Alexandrescu
        // See: https://www.youtube.com/watch?v=o4-CwDo2zpg
        while (abs_value >= 100)
        {
            const auto digits_index = static_cast<unsigned>((abs_value % 100));
            abs_value /= 100;
            *(--buffer_ptr) = digits_to_99()[digits_index][1];
            *(--buffer_ptr) = digits_to_99()[digits_index][0];
        }

        if (abs_value >= 10)
        {
            const auto digits_index = static_cast<unsigned>(abs_value);
            *(--buffer_ptr) = digits_to_99()[digits_index][1];
            *(--buffer_ptr) = digits_to_99()[digits_index][0];
        }
        else
        {
            *(--buffer_ptr) = static_cast<char>('0' + abs_value);
        }

        write_buffer_pos += n_chars;
    }

    /*!
    @brief dump a floating-point number

    Dump a given floating-point number, appending it to @ref write_buffer.

    @param[in] x  floating-point number to dump
    */
    void dump_float(number_float_t x)
    {
        // NaN / inf
        if (!std::isfinite(x))
        {
            put_literal("null");
            return;
        }

        // If number_float_t is an IEEE-754 single or double precision number,
        // use to_chars() to produce short numbers which are guaranteed to
        // round-trip, using strtof and strtod, resp. (the shortest digits of
        // Zmij for binary64, the Grisu2 algorithm for binary32).
        //
        // NB: The test below works if <long double> == <double>.
        static constexpr bool is_ieee_single_or_double
            = (std::numeric_limits<number_float_t>::is_iec559 && std::numeric_limits<number_float_t>::digits == 24 && std::numeric_limits<number_float_t>::max_exponent == 128) ||
              (std::numeric_limits<number_float_t>::is_iec559 && std::numeric_limits<number_float_t>::digits == 53 && std::numeric_limits<number_float_t>::max_exponent == 1024);

        dump_float(x, std::integral_constant<bool, is_ieee_single_or_double>());
    }

    void dump_float(number_float_t x, std::true_type /*is_ieee_single_or_double*/)
    {
        // directly into the write buffer: copying the text from number_buffer
        // right after to_chars() wrote it waits until its stores are done
        if (JSON_HEDLEY_UNLIKELY(write_buffer_pos + number_buffer.size() > write_buffer.size()))
        {
            flush();
        }
        auto* begin = write_buffer.data() + write_buffer_pos;
        auto* end = ::nlohmann::detail::to_chars(begin, begin + number_buffer.size(), x);
        write_buffer_pos = static_cast<std::size_t>(end - write_buffer.data());
    }

    JSON_HEDLEY_NON_NULL(1)
    static int snprintf_float(char* buf, std::size_t size, int d, double x)
    {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        return (std::snprintf)(buf, size, "%.*g", d, x);
    }

    JSON_HEDLEY_NON_NULL(1)
    static int snprintf_float(char* buf, std::size_t size, int d, long double x)
    {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
        return (std::snprintf)(buf, size, "%.*Lg", d, x);
    }

    void dump_float(number_float_t x, std::false_type /*is_ieee_single_or_double*/)
    {
        // get the number of digits for a float -> text -> float round-trip
        static constexpr auto d = std::numeric_limits<number_float_t>::max_digits10;

        // the actual conversion
        std::ptrdiff_t len = snprintf_float(number_buffer.data(), number_buffer.size(), d, x);

        // negative value indicates an error
        JSON_ASSERT(len > 0);
        // check if the buffer was large enough
        JSON_ASSERT(static_cast<std::size_t>(len) < number_buffer.size());

        // look up the locale's decimal point now, matching what
        // snprintf_float() just used (see get_decimal_point() in
        // number_parse.hpp); it is a string, which can be longer than one
        // byte (U+066B in ps_AF, #5993).
        // A thousands separator needs no handling: %g never groups digits.
        const auto* loc = std::localeconv();
        JSON_ASSERT(loc != nullptr);
        const char* const decimal_point = (loc->decimal_point == nullptr) ? "" : loc->decimal_point;
        const std::size_t decimal_point_len = std::char_traits<char>::length(decimal_point);

        // convert decimal point to '.'
        if ((decimal_point_len > 1) || (decimal_point_len == 1 && decimal_point[0] != '.'))
        {
            const auto first = number_buffer.begin();
            const auto last = first + len;
            // NOLINTNEXTLINE(readability-qualified-auto,llvm-qualified-auto): std::search returns an iterator, see https://github.com/nlohmann/json/issues/3081
            const auto dec_pos = std::search(first, last, decimal_point, decimal_point + decimal_point_len);
            if (dec_pos != last)
            {
                *dec_pos = '.';
                if (decimal_point_len > 1)
                {
                    // move the fraction and exponent behind the '.' (std::copy
                    // allows the overlap, as the destination is before the source)
                    // NOLINTNEXTLINE(readability-qualified-auto,llvm-qualified-auto): std::copy returns an iterator, see https://github.com/nlohmann/json/issues/3081
                    const auto end = std::copy(dec_pos + static_cast<std::ptrdiff_t>(decimal_point_len), last, dec_pos + 1);
                    *end = '\0';
                    len = end - first;
                }
            }
        }

        put_buffer(number_buffer, static_cast<std::size_t>(len));

        // determine if we need to append ".0"
        const bool value_is_int_like =
            std::none_of(number_buffer.begin(), number_buffer.begin() + len + 1,
                         [](char c)
        {
            return c == '.' || c == 'e';
        });

        if (value_is_int_like)
        {
            put_literal(".0");
        }
    }

    /// whether every number_magnitude_t fits 64 bits
    static constexpr bool magnitude_has_at_most_64_bits = std::numeric_limits<number_magnitude_t>::is_specialized
        && std::numeric_limits<number_magnitude_t>::digits <= 64;

    /// whether every std::uint64_t fits number_magnitude_t (then dump_integer
    /// can write a binary subtype)
    static constexpr bool magnitude_has_at_least_64_bits = std::numeric_limits<number_magnitude_t>::is_specialized
        && std::numeric_limits<number_magnitude_t>::digits >= 64;

    /// whether @a x fits 64 bits: always if number_magnitude_t has at most
    /// 64 bits (selected by type, as the comparison would be reported as
    /// always true), else compared
    static bool magnitude_fits_64_bits(const number_magnitude_t& /*unused*/, std::true_type /*unused*/) noexcept
    {
        return true;
    }

    static bool magnitude_fits_64_bits(const number_magnitude_t& x, std::false_type /*unused*/) noexcept
    {
        return x <= 18446744073709551615u;
    }

    /*
     * Helper function for dump_integer
     *
     * This function takes a negative signed integer and returns its absolute
     * value as an unsigned integer. The plus/minus shuffling is necessary as we
     * cannot directly remove the sign of an arbitrary signed integer as the
     * absolute values of INT_MIN and INT_MAX are usually not the same. See
     * #1708 for details.
     */
    number_magnitude_t remove_sign(number_integer_t x) noexcept
    {
        JSON_ASSERT(x < 0);
        return static_cast<number_magnitude_t>(static_cast<number_magnitude_t>(-(x + 1)) + 1);
    }

  private:
    /// the output of the serializer (non-owning; the adapter lives at the call site)
    output_adapter_protocol<char>* o = nullptr;

    /// a character buffer left uninitialized: the buffers below are written
    /// before they are read (only the part written is ever read), and zeroing
    /// 1.6 KiB took more than half of what dumping a small value costs (the
    /// user-provided constructor keeps the member initialization, which
    /// -Weffc++ asks for, from zeroing them)
    template<std::size_t N>
    struct uninitialized_buffer : std::array<char, N>
    {
        uninitialized_buffer() noexcept {} // NOLINT(modernize-use-equals-default,hicpp-use-equals-default,cppcoreguidelines-pro-type-member-init,hicpp-member-init): see above
    };

    /// a (hopefully) large enough character buffer
    uninitialized_buffer<64> number_buffer;

    /// string buffer
    uninitialized_buffer<512> string_buffer;

    /// the indentation character
    const char indent_char;

    /// eight indentation characters, see put_short_literal_indent()
    const std::uint64_t indent_chars;

    /// whether to pretty-print the output
    const bool pretty_print;

    /// whether to escape non-ASCII characters with \\uXXXX sequences
    const bool ensure_ascii;

    /// the indent level
    const std::size_t indent_step;

    /// error_handler how to react on decoding errors
    const error_handler_t error_handler;

    /// buffer collecting output before it is flushed to the output adapter, so
    /// that the many small structural writes become few bulk writes
    static constexpr std::size_t write_buffer_size = 1024;
    /// one byte more than size() tells: see @ref put_separator
    static constexpr std::size_t write_buffer_capacity = write_buffer_size + 1;
    struct output_buffer : uninitialized_buffer<write_buffer_capacity>
    {
        output_buffer() noexcept {} // NOLINT(modernize-use-equals-default,hicpp-use-equals-default,cppcoreguidelines-pro-type-member-init,hicpp-member-init): defaulted, write_buffer() would write zeros

        static constexpr std::size_t size() noexcept
        {
            return write_buffer_size;
        }
    };
    output_buffer write_buffer;
    /// number of valid bytes currently held in @ref write_buffer
    std::size_t write_buffer_pos = 0;
};

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
