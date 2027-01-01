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
#include <cstdint> // int64_t, uint8_t
#include <map> // map
#include <type_traits> // false_type, is_same
#include <string> // string
#include <tuple> // forward_as_tuple, tuple
#include <utility> // forward, move, piecewise_construct
#include <vector> // vector

#include <nlohmann/json.hpp>
#include <nlohmann/detail/view/document_data.hpp>
#include <nlohmann/detail/view/macro_scope.hpp>
#include <nlohmann/detail/view/node.hpp>
#include <nlohmann/detail/view/number.hpp>
#include <nlohmann/detail/view/scan.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{
namespace view
{

#if JSON_DIAGNOSTIC_POSITIONS
/*!
@brief the source positions of the values materialize() replays

Stands in for the lexer of json_sax_dom_parser, which reads the positions of
the values it stores from these three functions (diagnostic_positions). npos
is a value without a source position. One position_source serves a whole
materialize() call: before each value is handed to the handler, the range of
that value is set (or cleared), overwriting that of the value before.
*/
struct position_source
{
    /// the token, of which diagnostic_positions only reads the length
    struct token
    {
        std::size_t length;
        std::size_t size() const noexcept
        {
            return length;
        }
    };

    std::size_t start = std::string::npos; ///< the first byte of the next value
    std::size_t end = std::string::npos;   ///< one past the next value (start_object/start_array: one past the bracket)

    std::size_t get_chars_read_total() const noexcept
    {
        return end;
    }
    std::size_t get_token_start_position() const noexcept
    {
        return start;
    }
    token get_string() const noexcept
    {
        return token{end - start};
    }

    /// the range [first, last)
    void set(std::size_t first, std::size_t last) noexcept
    {
        start = first;
        end = last;
    }

    /// no range: the next value has no source position
    void clear() noexcept
    {
        start = std::string::npos;
        end = std::string::npos;
    }

    /// one past the closing quote of the string whose opening quote is at
    /// src[quote], or npos (the scan is bounded by size, as images can be
    /// loaded without a check)
    static std::size_t string_end(const char* src, std::size_t size, std::size_t quote) noexcept
    {
        for (std::size_t i = quote + 1; i < size; ++i)
        {
            if (src[i] == '\\')
            {
                ++i;
            }
            else if (src[i] == '"')
            {
                return i + 1;
            }
        }
        return std::string::npos;
    }

    /// one past the closing bracket of the array or object whose last element
    /// ends at src[pos] (or whose opening bracket is at src[pos - 1]), or npos;
    /// in between, there can only be whitespace, comments, and a trailing comma
    /// (the source was validated when it was parsed)
    static std::size_t container_end(const char* src, std::size_t size, std::size_t pos) noexcept
    {
        const auto* const b = reinterpret_cast<const unsigned char*>(src); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast): the text as bytes, as the builder reads it
        const unsigned char* const e = b + size;
        while (pos < size)
        {
            switch (src[pos])
            {
                case ' ':
                case '\t':
                case '\n':
                case '\r':
                case ',':
                    ++pos;
                    break;
                case ']':
                case '}':
                    return pos + 1;
                case '/':
                    if (pos + 1 < size && src[pos + 1] == '/')
                    {
                        pos = static_cast<std::size_t>(skip_line_comment(b + pos + 2, e) - b);
                        break;
                    }
                    if (pos + 1 < size && src[pos + 1] == '*')
                    {
                        // (unterminated: pos is size, which ends the loop)
                        pos = static_cast<std::size_t>(find_block_comment_end(b + pos + 2, e) - b) + 2;
                        break;
                    }
                    return std::string::npos;
                default:
                    return std::string::npos;
            }
        }
        return std::string::npos;
    }

    /// the range of the scalar n of document d
    void set_scalar(const document_data& d, const node& n) noexcept
    {
        if ((n.flags & node_flags::is_new) != 0)
        {
            clear();
            return;
        }
        std::size_t first = std::string::npos;
        std::size_t last = std::string::npos;
        switch (n.kind)
        {
            case node_kind::string:
                if ((n.flags & node_flags::storage) == 0)
                {
                    // off is the first byte after the opening quote
                    if (n.off != 0)
                    {
                        first = n.off - 1;
                        last = n.off + std::size_t{n.len} + 1;
                    }
                }
                else if (NLOHMANN_VIEW_ALWAYS((n.flags & node_flags::storage) == node_flags::escaped) && n.next != 0) // strings of edits are new
                {
                    // next is the offset of the opening quote plus one
                    first = n.next - 1;
                    last = string_end(d.base[0], d.size, first);
                }
                break;
            case node_kind::number_integer:
            case node_kind::number_unsigned:
            case node_kind::number_float:
                if (NLOHMANN_VIEW_ALWAYS((n.flags & node_flags::storage) == 0)) // numbers of edits are new
                {
                    first = n.off;
                    last = n.off + number_length(n);
                }
                break;
            case node_kind::boolean:
                first = n.off;
                last = n.off + ((n.flags & node_flags::is_true) != 0 ? 4u : 5u);
                break;
            case node_kind::null:
                first = n.off;
                last = n.off + 4u;
                break;
            case node_kind::object: // LCOV_EXCL_LINE (only called for scalars)
            case node_kind::array:
            case node_kind::link:
            default:
                break; // LCOV_EXCL_LINE (see object above)
        }
        // (a crafted image can point past the text)
        if (last == std::string::npos || last > d.size)
        {
            clear();
        }
        else
        {
            set(first, last);
        }
    }
};
#endif

/*!
@brief the basic_json value of the subtree at n

The subtree is replayed into the SAX handler that parse() uses to build its
values, so the result is the value parse() would produce: duplicate keys keep
the last value, and with JSON_DIAGNOSTICS the parent pointers are set. It is
iterative, so the nesting depth is limited by memory only, as for parse().

With JSON_DIAGNOSTIC_POSITIONS, the values get their source positions as with
parse(): position_source stands in for the lexer. Values written by edits have
none (npos), and neither has an array or object whose elements changed, or
whose last element has none (the end of its closing bracket is found by
scanning from the end of the last element).
*/
template<typename BasicJsonType, bool Editable>
BasicJsonType materialize_sax(const document_data& d, const node* n)
{
    using string_t = typename BasicJsonType::string_t;
    using input_t = iterator_input_adapter<const char*>;
#if JSON_DIAGNOSTIC_POSITIONS
    using lexer_t = position_source;
#else
    using lexer_t = lexer<BasicJsonType, input_t>; // (the default: unused, as no lexer is passed)
#endif
    using sax_t = json_sax_dom_parser<BasicJsonType, input_t, true, lexer_t>;
    using nav = navigation<Editable>;

    // the open containers: their next element (or key of the next member),
    // their end, and whether they are objects; for the first 16 levels on the
    // stack, else sized once from the document's deepest nesting (for a
    // subtree an upper bound)
    struct frame
    {
        const node* pos;
        const node* end;
        bool object;
#if JSON_DIAGNOSTIC_POSITIONS
        std::size_t start;    ///< the opening bracket (npos: unknown)
        std::size_t last_end; ///< the end of the last element read (npos: unknown)
#endif
    };

#if !JSON_DIAGNOSTIC_POSITIONS
    // a scalar needs neither the handler nor the stack of open containers
    // (with positions, it goes through the handler, which sets them)
    switch (n->kind)
    {
        case node_kind::string:
            return BasicJsonType(string_t(d.str(*n), n->len));
        case node_kind::number_integer:
            return BasicJsonType(static_cast<typename BasicJsonType::number_integer_t>(static_cast<std::int64_t>(integer_bits(*n))));
        case node_kind::number_unsigned:
            return BasicJsonType(static_cast<typename BasicJsonType::number_unsigned_t>(integer_bits(*n)));
        case node_kind::number_float:
            return BasicJsonType(float_value<typename BasicJsonType::number_float_t>(d, *n));
        case node_kind::boolean:
            return BasicJsonType((n->flags & node_flags::is_true) != 0);
        case node_kind::null:
            return BasicJsonType(nullptr);
        case node_kind::link:
            NLOHMANN_VIEW_NEVER_CASE("navigation resolves links");
        case node_kind::object:
        case node_kind::array:
        default:
            break;
    }
#endif

    BasicJsonType result;
#if JSON_DIAGNOSTIC_POSITIONS
    position_source positions;
    sax_t sax(result, true, &positions);
#else
    sax_t sax(result, true);
#endif
    const string_t no_token {};
    // (shallow subtrees on the stack: a call for a small value then allocates only for the value)
    std::array<frame, 16> shallow; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): filled as containers open
    std::vector<frame> deep{};
    frame* open = shallow.data();
    std::size_t capacity = shallow.size();
    if (d.max_depth > capacity)
    {
        deep.resize(d.max_depth);
        open = deep.data();
        capacity = deep.size();
    }
    std::size_t depth = 0;
    for (;;)
    {
#if JSON_DIAGNOSTIC_POSITIONS
        if (!is_container(*n))
        {
            positions.set_scalar(d, *n);
            if (depth != 0)
            {
                open[depth - 1].last_end = positions.end;
            }
        }
#endif
        // false positive: n comes from nav::value(), which never returns null for a valid index
        // @infer-ignore NULLPTR_DEREFERENCE
        switch (n->kind)
        {
            case node_kind::object:
            case node_kind::array:
            {
                const bool object = n->kind == node_kind::object;
#if JSON_DIAGNOSTIC_POSITIONS
                // (moved containers are also new)
                if ((n->flags & node_flags::is_new) != 0 || n->off >= d.size)
                {
                    positions.clear();
                }
                else
                {
                    positions.set(std::size_t{n->off}, std::size_t{n->off} + 1);
                }
#endif
                if (object)
                {
                    sax.start_object(n->len);
                }
                else
                {
                    sax.start_array(n->len);
                }
                if (NLOHMANN_VIEW_UNLIKELY(depth == capacity))
                {
                    // (deeper than the recorded nesting, e.g. after edits; a
                    // vector cannot be assigned from its own elements)
                    if (open == shallow.data())
                    {
                        deep.assign(open, open + depth);
                    }
                    deep.resize(depth * 2);
                    open = deep.data();
                    capacity = deep.size();
                }
                // (with positions: until an element is read, the container's
                // own bracket is the last thing read)
                open[depth++] = frame{nav::first(d, n), nav::end(d, n), object
#if JSON_DIAGNOSTIC_POSITIONS
                                      , positions.start, positions.end
#endif
                                     };
                break;
            }
            case node_kind::string:
            {
                string_t s(d.str(*n), n->len);
                sax.string(s);
                break;
            }
            case node_kind::number_integer:
                sax.number_integer(static_cast<typename BasicJsonType::number_integer_t>(static_cast<std::int64_t>(integer_bits(*n))));
                break;
            case node_kind::number_unsigned:
                sax.number_unsigned(static_cast<typename BasicJsonType::number_unsigned_t>(integer_bits(*n)));
                break;
            case node_kind::number_float:
                sax.number_float(float_value<typename BasicJsonType::number_float_t>(d, *n), no_token);
                break;
            case node_kind::boolean:
                sax.boolean((n->flags & node_flags::is_true) != 0);
                break;
            case node_kind::link:
                NLOHMANN_VIEW_NEVER_CASE("navigation resolves links");
            case node_kind::null:
            default:
                // false positive: the parser's frame stack points into its own storage (never null)
                // @infer-ignore NULLPTR_DEREFERENCE
                sax.null();
                break;
        }

        // the next value: close finished containers, then read the key
        for (;;)
        {
            if (depth == 0)
            {
                return result;
            }
            frame& f = open[depth - 1];
            if (f.pos == f.end)
            {
#if JSON_DIAGNOSTIC_POSITIONS
                if (f.start == std::string::npos || f.last_end == std::string::npos)
                {
                    positions.clear();
                }
                else
                {
                    const std::size_t end = position_source::container_end(d.base[0], d.size, f.last_end);
                    if (end == std::string::npos)
                    {
                        positions.clear();
                    }
                    else
                    {
                        // the closing bracket, as the lexer reports it (end_object()
                        // and end_array() only read its end; the start of the
                        // container was set when it was opened)
                        positions.set(end - 1, end);
                    }
                }
                if (depth > 1)
                {
                    open[depth - 2].last_end = positions.end;
                }
#endif
                if (f.object)
                {
                    sax.end_object();
                }
                else
                {
                    sax.end_array();
                }
                --depth;
                continue;
            }
            const node* entry = f.pos;
            if (f.object)
            {
                string_t key(d.str(*entry), entry->len);
                sax.key(key);
                ++entry;
            }
            n = nav::value(entry);
            f.pos = document_data::after(entry);
            break;
        }
    }
}

#if !JSON_DIAGNOSTICS && !JSON_DIAGNOSTIC_POSITIONS
/// whether materialize() builds the values itself: objects in a std::map with
/// string_t keys (the default; objects in a vector need the key index of the
/// SAX handler)
template<typename ObjectType, typename StringType>
struct is_std_map_of : std::false_type {};

template<typename K, typename V, typename C, typename A, typename StringType>
struct is_std_map_of<std::map<K, V, C, A>, StringType> : std::is_same<K, StringType> {};

template<typename BasicJsonType>
using has_std_map_objects = is_std_map_of<typename BasicJsonType::object_t, typename BasicJsonType::string_t>;

template<typename BasicJsonType>
struct builds_directly : has_std_map_objects<BasicJsonType> {};

template<typename BasicJsonType>
using has_default_base = std::is_same<typename BasicJsonType::json_base_class_t, json_default_base>;

template<typename BasicJsonType>
NLOHMANN_VIEW_ALWAYS_INLINE void destroy_null(BasicJsonType* /*slot*/, std::true_type /*default base*/) noexcept
{
}

template<typename BasicJsonType>
NLOHMANN_VIEW_ALWAYS_INLINE void destroy_null(BasicJsonType* slot, std::false_type /*default base*/) noexcept
{
    slot->~BasicJsonType();
}

/// construct a value over the null value at slot: a custom base class is
/// destroyed first (the default one has nothing to destroy)
template<typename BasicJsonType, typename... Args>
NLOHMANN_VIEW_ALWAYS_INLINE void construct_over_null(BasicJsonType* slot, Args&& ... args)
{
    destroy_null(slot, has_default_base<BasicJsonType> {});
    ::new (static_cast<void*>(slot)) BasicJsonType(std::forward<Args>(args)...);
}

/// construct the value of a leaf node (a scalar or an empty container) over the
/// null value at slot
template<typename BasicJsonType>
NLOHMANN_VIEW_ALWAYS_INLINE void construct_leaf(BasicJsonType* slot, const document_data& d, const node& e)
{
    switch (e.kind)
    {
        case node_kind::string:
        {
            BasicJsonType value(typename BasicJsonType::string_t(d.str(e), e.len));
            construct_over_null(slot, std::move(value));
            break;
        }
        case node_kind::number_integer:
            construct_over_null(slot, static_cast<typename BasicJsonType::number_integer_t>(static_cast<std::int64_t>(integer_bits(e))));
            break;
        case node_kind::number_unsigned:
            construct_over_null(slot, static_cast<typename BasicJsonType::number_unsigned_t>(integer_bits(e)));
            break;
        case node_kind::number_float:
            construct_over_null(slot, float_value<typename BasicJsonType::number_float_t>(d, e));
            break;
        case node_kind::boolean:
            construct_over_null(slot, (e.flags & node_flags::is_true) != 0);
            break;
        case node_kind::object:
            construct_over_null(slot, value_t::object);
            break;
        case node_kind::array:
            construct_over_null(slot, value_t::array);
            break;
        case node_kind::link:
            NLOHMANN_VIEW_NEVER_CASE("navigation resolves links");
        case node_kind::null:
        default:
            break; // (the slot is null)
    }
}

/// the null value of the member with the n bytes at key as its key. The key is made in the map's node: emplace() then
/// searches the map once (operator[], and emplace() with a key in C++17, search in libstdc++ and then compare the key
/// with both neighbors again).
template<typename BasicJsonType, typename ObjectType>
NLOHMANN_VIEW_ALWAYS_INLINE BasicJsonType* member_slot(ObjectType& members, const char* key, std::size_t n)
{
    BasicJsonType* const slot = &members.emplace(std::piecewise_construct, std::forward_as_tuple(key, n), std::tuple<>()).first->second;
    if (NLOHMANN_VIEW_UNLIKELY(!slot->is_null()))
    {
        *slot = nullptr; // (a duplicate key: the last value wins)
    }
    return slot;
}

/// append the value of a leaf node (a scalar or an empty container) to an array
template<typename BasicJsonType, typename ArrayType>
NLOHMANN_VIEW_ALWAYS_INLINE void append_leaf(ArrayType& arr, const document_data& d, const node& e)
{
    switch (e.kind)
    {
        case node_kind::string:
            arr.emplace_back(typename BasicJsonType::string_t(d.str(e), e.len));
            break;
        case node_kind::number_integer:
            arr.emplace_back(static_cast<typename BasicJsonType::number_integer_t>(static_cast<std::int64_t>(integer_bits(e))));
            break;
        case node_kind::number_unsigned:
            arr.emplace_back(static_cast<typename BasicJsonType::number_unsigned_t>(integer_bits(e)));
            break;
        case node_kind::number_float:
            arr.emplace_back(float_value<typename BasicJsonType::number_float_t>(d, e));
            break;
        case node_kind::boolean:
            arr.emplace_back((e.flags & node_flags::is_true) != 0);
            break;
        case node_kind::object:
            arr.emplace_back(value_t::object);
            break;
        case node_kind::array:
            arr.emplace_back(value_t::array);
            break;
        case node_kind::link:
            NLOHMANN_VIEW_NEVER_CASE("navigation resolves links");
        case node_kind::null:
        default:
            arr.emplace_back();
            break;
    }
}

/*!
@brief materialize() without the SAX handler: the values are built in place

Each container gets the place of its elements (the reserved array, the map)
when it opens, and every element is constructed where it stays. The same
value as the replay into json_sax_dom_parser (a duplicate key keeps its last
value).
*/
template<typename BasicJsonType, bool Editable>
BasicJsonType materialize_direct(const document_data& d, const node* n)
{
    static_assert(builds_directly<BasicJsonType>::value, "objects in a std::map keyed by string_t");
    using array_t = typename BasicJsonType::array_t;
    using object_t = typename BasicJsonType::object_t;
    using nav = navigation<Editable>;

    struct frame
    {
        const node* pos;
        const node* end;
        void* container; ///< the array_t or object_t the elements go to
        bool object;
    };

    BasicJsonType result;
    std::array<frame, 16> shallow; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): filled as containers open
    std::vector<frame> deep{};
    frame* open = shallow.data();
    std::size_t capacity = shallow.size();
    if (d.max_depth > capacity)
    {
        deep.resize(d.max_depth);
        open = deep.data();
        capacity = deep.size();
    }
    std::size_t depth = 0;
    BasicJsonType* slot = &result; // the null value to construct the value at n over
    for (;;)
    {
        switch (n->kind)
        {
            case node_kind::object:
            case node_kind::array:
            {
                const bool object = n->kind == node_kind::object;
                void* container = nullptr;
                if (object)
                {
                    construct_over_null(slot, value_t::object);
                    auto& members = slot->template get_ref<object_t&>();
                    container = &members;
                    if (!nav::editable() && n->len != 0 && n->next == (2 * n->len) + 1u)
                    {
                        // (a read-only document) the members are the nodes after the object, and no value has members of its own
                        const node* const last = n + (2 * std::size_t{n->len});
                        for (const node* k = n + 1; k < last; k += 2)
                        {
                            construct_leaf(member_slot<BasicJsonType>(members, d.str(*k), k->len), d, k[1]);
                        }
                        break; // (the enclosing container goes on after the object's nodes)
                    }
                }
                else
                {
                    construct_over_null(slot, value_t::array);
                    auto& arr = slot->template get_ref<array_t&>();
                    detail::reserve_if_possible(arr, n->len, detail::priority_tag<1> {});
                    container = &arr;
                    if (!nav::editable() && n->len != 0 && n->next == n->len + 1u)
                    {
                        // (a read-only document) the elements are the nodes after the array, and none has elements of its own
                        const node* const last = n + n->len;
                        for (const node* e = n + 1; e <= last; ++e)
                        {
                            append_leaf<BasicJsonType>(arr, d, *e);
                        }
                        break; // (the enclosing container goes on after the array's nodes)
                    }
                }
                if (NLOHMANN_VIEW_UNLIKELY(depth == capacity))
                {
                    if (open == shallow.data()) // (a vector cannot be assigned from its own elements)
                    {
                        deep.assign(open, open + depth);
                    }
                    deep.resize(depth * 2);
                    open = deep.data();
                    capacity = deep.size();
                }
                open[depth++] = frame{nav::first(d, n), nav::end(d, n), container, object};
                break;
            }
            case node_kind::link:
                NLOHMANN_VIEW_NEVER_CASE("navigation resolves links");
            case node_kind::string:
            case node_kind::number_integer:
            case node_kind::number_unsigned:
            case node_kind::number_float:
            case node_kind::boolean:
            case node_kind::null:
            default:
                construct_leaf(slot, d, *n);
                break;
        }

        for (;;)
        {
            if (depth == 0)
            {
                return result;
            }
            frame& f = open[depth - 1];
            if (f.pos == f.end)
            {
                --depth;
                continue;
            }
            const node* entry = f.pos;
            if (f.object)
            {
                slot = member_slot<BasicJsonType>(*static_cast<object_t*>(f.container), d.str(*entry), entry->len);
                ++entry;
            }
            else
            {
                auto& elements = *static_cast<array_t*>(f.container);
                elements.emplace_back();
                slot = &elements.back();
            }
            n = nav::value(entry);
            f.pos = document_data::after(entry);
            break;
        }
    }
}

template<typename BasicJsonType, bool Editable>
BasicJsonType materialize_dispatch(const document_data& d, const node* n, std::true_type /*direct*/)
{
    return materialize_direct<BasicJsonType, Editable>(d, n);
}

template<typename BasicJsonType, bool Editable>
BasicJsonType materialize_dispatch(const document_data& d, const node* n, std::false_type /*direct*/)
{
    return materialize_sax<BasicJsonType, Editable>(d, n);
}

template<typename BasicJsonType, bool Editable>
BasicJsonType materialize(const document_data& d, const node* n)
{
    return materialize_dispatch<BasicJsonType, Editable>(d, n, builds_directly<BasicJsonType> {});
}
#else
template<typename BasicJsonType, bool Editable>
BasicJsonType materialize(const document_data& d, const node* n)
{
    return materialize_sax<BasicJsonType, Editable>(d, n);
}
#endif

}  // namespace view
}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
