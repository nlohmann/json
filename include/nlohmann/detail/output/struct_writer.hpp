//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm> // max
#include <array> // array
#include <cstddef> // size_t, nullptr_t
#include <cstdint> // int64_t, uint64_t, uint8_t
#include <cstring> // memcpy, memcmp
#include <deque> // deque
#include <forward_list> // forward_list
#include <functional> // less
#include <list> // list
#include <map> // map
#include <set> // set, multiset
#include <string> // string, char_traits
#include <tuple> // tuple, tuple_size, tuple_element, get
#include <type_traits> // integral_constant, is_*
#include <unordered_map> // unordered_map
#include <unordered_set> // unordered_set, unordered_multiset
#include <utility> // declval, pair
#include <valarray> // valarray
#include <vector> // vector

#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/meta/cpp_future.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/output/text_at.hpp>
#include <nlohmann/detail/value_t.hpp>

#ifdef JSON_HAS_CPP_17
    #include <optional> // optional
    #include <string_view> // string_view
#endif

// The struct writer behind basic_json::write(): it writes a value as JSON text
// straight into a string, without building a basic_json first. Types get a
// write_json() function from NLOHMANN_JSON_TYPE and NLOHMANN_JSON_ENUM; the
// standard types below are written directly; everything else takes today's
// path for that one value (build a BasicJsonType, write that). The output is
// that of dump() with its defaults, with members in declaration order: it
// equals ordered_json(v).dump() byte for byte, and json(v).dump() up to the
// order of keys.
//
// Its speed comes from json_view's serializer: the write position lives in a
// local cursor while one type's members are written, so the compiler keeps it
// in a register (in the writer, every byte stored through a char* could alias
// it), and a member of bounded length needs one room check for key and value.
// The numbers and strings are written by the functions of text_at.hpp, which
// dump() and json_view use as well.

// std::string::resize_and_overwrite (C++23) grows the output without zeroing it
#if defined(__cpp_lib_string_resize_and_overwrite) && __cpp_lib_string_resize_and_overwrite >= 202110L
    #define JSON_WRITER_RESIZE_AND_OVERWRITE 1
#else
    #define JSON_WRITER_RESIZE_AND_OVERWRITE 0
#endif

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

template<typename BasicJsonType> class basic_json_writer;

/// whether @a W is a struct writer (the generated write_json() functions take any)
template<typename W> struct is_json_writer : std::false_type {};
template<typename BasicJsonType> struct is_json_writer<basic_json_writer<BasicJsonType>> : std::true_type {};

// ---- detection --------------------------------------------------------------------

namespace write_json_adl
{
// so that the unqualified calls below are calls: ADL adds the user's functions
void write_json();

template<typename Writer, typename T, typename = void>
struct has_write_json : std::false_type {};
template<typename Writer, typename T>
struct has_write_json<Writer, T, decltype(write_json(std::declval<Writer&>(), std::declval<const T&>()))> : std::true_type {};

template<typename Writer, typename T>
void call(Writer& w, const T& v)
{
    write_json(w, v);
}
}  // namespace write_json_adl

/// whether the conversion of a type goes through the primary adl_serializer:
/// false for a specialization of it or a custom JSONSerializer, which the
/// writer must not bypass (it then takes today's path through them)
template<typename Serializer, typename = void>
struct is_primary_serializer : std::false_type {};
template<typename Serializer>
struct is_primary_serializer<Serializer, typename Serializer::nlohmann_json_primary_adl_serializer> : std::true_type {};

/// the standard containers that to_json() makes an array of, in their order
/// (std::vector<bool> too: its own to_json() writes the same booleans)
template<typename T> struct is_writer_sequence : std::false_type {};
template<typename T, typename A> struct is_writer_sequence<std::vector<T, A>> : std::true_type {};
template<typename T, std::size_t N> struct is_writer_sequence<std::array<T, N>> : std::true_type {};
template<typename T, typename A> struct is_writer_sequence<std::deque<T, A>> : std::true_type {};
template<typename T, typename A> struct is_writer_sequence<std::list<T, A>> : std::true_type {};
template<typename T, typename A> struct is_writer_sequence<std::forward_list<T, A>> : std::true_type {};
template<typename T, typename C, typename A> struct is_writer_sequence<std::set<T, C, A>> : std::true_type {};
template<typename T, typename C, typename A> struct is_writer_sequence<std::multiset<T, C, A>> : std::true_type {};
template<typename T, typename H, typename E, typename A> struct is_writer_sequence<std::unordered_set<T, H, E, A>> : std::true_type {};
template<typename T, typename H, typename E, typename A> struct is_writer_sequence<std::unordered_multiset<T, H, E, A>> : std::true_type {};
template<typename T> struct is_writer_sequence<std::valarray<T>> : std::true_type {};

/// maps with string keys: an object in the map's order (for std::map with the
/// default comparator, key order, which is also the order of json's std::map).
/// Their keys are unique, so the object has no repeated names. (Multimaps,
/// whose keys repeat, take the fallback.)
template<typename StringType, typename T> struct is_writer_string_map : std::false_type {};
template<typename StringType, typename V, typename C, typename A>
struct is_writer_string_map<StringType, std::map<StringType, V, C, A>> : std::true_type {};
template<typename StringType, typename V, typename H, typename E, typename A>
struct is_writer_string_map<StringType, std::unordered_map<StringType, V, H, E, A>> : std::true_type {};

/// a NUL-terminated string, which to_json() makes a string_t of: const char*,
/// char* and char arrays (the writer is only used if string_t is std::string)
template<typename T> struct is_writer_c_string : std::false_type {};
template<> struct is_writer_c_string<const char*> : std::true_type {};
template<> struct is_writer_c_string<char*> : std::true_type {};
template<std::size_t N> struct is_writer_c_string<char[N]> : std::true_type {}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)

/// an array of known size of anything but char (which is a string, see above)
template<typename T>
using is_writer_c_array = std::integral_constant < bool, std::is_array<T>::value && (std::extent<T>::value > 0) >;

/// std::pair and std::tuple, which to_json() makes an array of, unless every
/// element is a [string, value] array, which makes an object: written
/// directly only if an element is a number, string, boolean or null, which
/// rules that out (see write_kind_compute)
template<typename T> struct is_writer_tuple : std::false_type {};
template<typename T1, typename T2> struct is_writer_tuple<std::pair<T1, T2>> : std::true_type {};
template<typename... Ts> struct is_writer_tuple<std::tuple<Ts...>> : std::true_type {};

template<typename T> struct is_writer_optional : std::false_type {};
#ifdef JSON_HAS_CPP_17
template<typename T> struct is_writer_optional<std::optional<T>> : std::true_type {};
#endif

/// integer types the writer converts as to_json() does (the character types
/// are left to to_json())
template<typename T>
using is_writer_integer = std::integral_constant < bool, std::is_integral<T>::value
                          && !std::is_same<T, bool>::value
                          && !std::is_same<T, char>::value
                          && !std::is_same<T, wchar_t>::value
                          && !std::is_same<T, char16_t>::value
                          && !std::is_same<T, char32_t>::value
#ifdef JSON_HAS_CPP_20
    && !std::is_same<T, char8_t>::value
#endif
                          >;

/// what the writer does with a value of some type
enum class write_kind : std::uint8_t
{
    fallback,          ///< build a BasicJsonType, write that (today's path)
    json_value,        ///< a basic_json value
    write_json,        ///< a type with a write_json() function
    null,              ///< std::nullptr_t
    boolean,           ///< bool
    signed_integer,    ///< as number_integer_t
    unsigned_integer,  ///< as number_unsigned_t
    floating,          ///< as number_float_t (a double)
    string,            ///< string_t, std::string_view
    c_string,          ///< const char*, char*, char arrays
    optional,          ///< std::optional
    sequence,          ///< standard containers that make an array (see is_writer_sequence)
    c_array,           ///< arrays of known size (but not of char)
    string_map,        ///< std::map and std::unordered_map with string keys
    tuple              ///< std::pair, std::tuple with a plain element
};

template<typename BasicJsonType, typename T> struct write_kind_of;

/// whether values of a kind are a number, string, boolean or null
constexpr bool write_kind_is_plain(const write_kind k) noexcept
{
    return k >= write_kind::null && k <= write_kind::c_string;
}

/// whether one of the types is written as a number, string, boolean or null
template<typename BasicJsonType, typename... Ts> struct write_has_plain : std::false_type {};
template<typename BasicJsonType, typename T, typename... Ts>
struct write_has_plain<BasicJsonType, T, Ts...>
: std::integral_constant < bool, write_kind_is_plain(write_kind_of<BasicJsonType, uncvref_t<T>>::value) || write_has_plain<BasicJsonType, Ts...>::value > {};

template<typename BasicJsonType, typename T> struct write_tuple_has_plain : std::false_type {};
template<typename BasicJsonType, typename T1, typename T2>
struct write_tuple_has_plain<BasicJsonType, std::pair<T1, T2>> : write_has_plain<BasicJsonType, T1, T2> {};
template<typename BasicJsonType, typename... Ts>
struct write_tuple_has_plain<BasicJsonType, std::tuple<Ts...>> : write_has_plain<BasicJsonType, Ts...> {};

template<typename BasicJsonType, typename T>
struct write_kind_compute
{
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    using number_float_t = typename BasicJsonType::number_float_t;
    using string_t = typename BasicJsonType::string_t;
    using writer = basic_json_writer<BasicJsonType>;

    static constexpr bool primary = is_primary_serializer<typename BasicJsonType::template json_serializer<T, void>>::value;
    static constexpr bool integers_fit = std::is_integral<number_integer_t>::value && sizeof(number_integer_t) <= 8
                                         && std::is_integral<number_unsigned_t>::value && sizeof(number_unsigned_t) <= 8;
    static constexpr bool is_string = std::is_same<T, string_t>::value
#ifdef JSON_HAS_CPP_17
                                      || std::is_same<T, std::string_view>::value
#endif
                                      ;

    // NOLINTBEGIN(readability-avoid-nested-conditional-operator): a constant expression of C++11
    static constexpr write_kind value =
        is_basic_json<T>::value ? write_kind::json_value :
        !primary ? write_kind::fallback :
        write_json_adl::has_write_json<writer, T>::value ? write_kind::write_json :
        std::is_same<T, std::nullptr_t>::value ? write_kind::null :
        std::is_same<T, bool>::value ? write_kind::boolean :
        (is_writer_integer<T>::value && integers_fit) ? (std::is_signed<T>::value ? write_kind::signed_integer : write_kind::unsigned_integer) :
        (std::is_floating_point<T>::value && std::is_same<number_float_t, double>::value) ? write_kind::floating :
        is_string ? write_kind::string :
        is_writer_c_string<T>::value ? write_kind::c_string :
        is_writer_optional<T>::value ? write_kind::optional :
        is_writer_sequence<T>::value ? write_kind::sequence :
        is_writer_c_array<T>::value ? write_kind::c_array :
        is_writer_string_map<string_t, T>::value ? write_kind::string_map :
        (is_writer_tuple<T>::value && write_tuple_has_plain<BasicJsonType, T>::value) ? write_kind::tuple :
        write_kind::fallback;
    // NOLINTEND(readability-avoid-nested-conditional-operator)
};

/// what the writer does with a value of type T (an integral_constant, so that
/// value has a definition in C++11 as well)
template<typename BasicJsonType, typename T>
struct write_kind_of : std::integral_constant<write_kind, write_kind_compute<BasicJsonType, T>::value> {};

template<write_kind K> using write_kind_tag = std::integral_constant<write_kind, K>;

/// the most bytes a value of type T takes if its type bounds them, else 0
/// (integers: a sign and three eight-byte stores; doubles: see write_double_at())
template<typename BasicJsonType, typename T, write_kind K = write_kind_of<BasicJsonType, T>::value>
struct write_bound : std::integral_constant<std::size_t, 0> {};
template<typename BasicJsonType, typename T>
struct write_bound<BasicJsonType, T, write_kind::null> : std::integral_constant<std::size_t, 4> {};
template<typename BasicJsonType, typename T>
struct write_bound<BasicJsonType, T, write_kind::boolean> : std::integral_constant<std::size_t, 5> {};
template<typename BasicJsonType, typename T>
struct write_bound<BasicJsonType, T, write_kind::signed_integer> : std::integral_constant<std::size_t, 25> {};
template<typename BasicJsonType, typename T>
struct write_bound<BasicJsonType, T, write_kind::unsigned_integer> : std::integral_constant<std::size_t, 25> {};
template<typename BasicJsonType, typename T>
struct write_bound<BasicJsonType, T, write_kind::floating> : std::integral_constant<std::size_t, 64> {};
/// a short std::array of bounded elements: "[", each element with its comma, "]"
/// (canada's points: one room check per point instead of one per number)
template<typename BasicJsonType, typename T, std::size_t N>
struct write_bound<BasicJsonType, std::array<T, N>, write_kind::sequence>
: std::integral_constant < std::size_t, (write_bound<BasicJsonType, T>::value == 0 || N > 32) ? 0
  : (N * (write_bound<BasicJsonType, T>::value + 1)) + 2 > {};
#ifdef JSON_HAS_CPP_17
// NOLINTBEGIN(readability-avoid-nested-conditional-operator): a constant expression of C++11
template<typename BasicJsonType, typename T>
struct write_bound<BasicJsonType, std::optional<T>, write_kind::optional>
    : std::integral_constant < std::size_t, write_bound<BasicJsonType, T>::value == 0 ? 0
  : (write_bound<BasicJsonType, T>::value < 4 ? 4 : write_bound<BasicJsonType, T>::value) > {};
// NOLINTEND(readability-avoid-nested-conditional-operator)
#endif

/*!
@brief writes JSON text into a string_t, which it grows as needed

Only the generated write_json() functions and basic_json::write() use it, through
a cursor: every member and element is written with a leading comma, and
object_end() / array_end() turn the first comma into the opening bracket (or
write "{}" / "[]"), so no member asks whether it is the first.
*/
template<typename BasicJsonType>
class basic_json_writer
{
    public:
    using basic_json_type = BasicJsonType;
    using string_t = typename BasicJsonType::string_t;

    class cursor;

    /// writes to @a out from @a start on (its size is used as room, grown as needed)
    basic_json_writer(string_t& out, const std::size_t start)
        : m_out(out)
    {
#if JSON_WRITER_RESIZE_AND_OVERWRITE
        // the whole capacity, as it costs nothing (a string reused for many
        // writes then grows only once)
        if (m_out.size() < m_out.capacity())
        {
            resize_uninitialized(m_out.capacity());
        }
#endif
        if (m_out.size() < start + 256)
        {
            resize_uninitialized(start + 256);
        }
        m_pos = &m_out[0] + start;
    }

    basic_json_writer(const basic_json_writer&) = delete;
    basic_json_writer(basic_json_writer&&) = delete;
    basic_json_writer& operator=(const basic_json_writer&) = delete;
    basic_json_writer& operator=(basic_json_writer&&) = delete;
    ~basic_json_writer() = default;

    /// cut the string at the end of what was written
    void finish()
    {
        m_out.resize(static_cast<std::size_t>(m_pos - m_out.data()));
    }

    /// write @a v
    template<typename T>
    void value(const T& v)
    {
        cursor c(*this);
        c.value(v);
        c.done();
    }

private:
    /// a sequence of sequences, with a cursor of its own (see cursor::sequence())
    template<typename T>
    JSON_HEDLEY_NEVER_INLINE void nested_sequence(const T& v)
    {
        cursor c(*this);
        c.sequence(v, std::false_type());
        c.done();
    }

    /// a basic_json value, with a cursor of its own (out of line, see put_signed_at())
    template<typename J>
    JSON_HEDLEY_NEVER_INLINE void json_value(const J& j)
    {
        cursor c(*this);
        c.json_value(j);
        c.done();
    }

    /// room for @a n bytes at @a p; returns the new position (out of line: only
    /// growing stores and loads)
    JSON_HEDLEY_NEVER_INLINE char* grow(const char* p, const std::size_t n)
    {
        const auto used = static_cast<std::size_t>(p - m_out.data());
        resize_uninitialized((std::max)(m_out.size() * 2, used + n + 256));
        return &m_out[0] + used;
    }

    /// m_out.resize(n), without setting the new bytes where the library can
    /// (they are written before they are read, and the rest is cut off by
    /// finish(); resize() zeroed about twice the output per call)
    void resize_uninitialized(const std::size_t n)
    {
#if JSON_WRITER_RESIZE_AND_OVERWRITE
        m_out.resize_and_overwrite(n, [](char* /*unused*/, const std::size_t k) noexcept
        {
            return k;
        });
#else
        m_out.resize(n);
#endif
    }

    string_t& m_out;
    char* m_pos = nullptr;
};

/// the write position while one type's members are written: a local object,
/// so that the compiler keeps it in registers
template<typename BasicJsonType>
class basic_json_writer<BasicJsonType>::cursor
{
    using writer = basic_json_writer<BasicJsonType>;
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    using number_float_t = typename BasicJsonType::number_float_t;

    template<typename T>
    using kind = write_kind_tag<write_kind_of<BasicJsonType, T>::value>;
    template<typename T>
    using bound = write_bound<BasicJsonType, T>;
    template<typename T>
    using is_bounded = std::integral_constant < bool, bound<T>::value != 0 >;

  public:
    JSON_INTERNAL_SERIALIZER_INLINE explicit cursor(writer& w)
        : m_w(w)
    {
        reload();
    }

    /// hand the position back to the writer (at the end of write_json())
    JSON_INTERNAL_SERIALIZER_INLINE void done() noexcept
    {
        m_w.m_pos = m_pos;
    }

    // ---- containers
    JSON_INTERNAL_SERIALIZER_INLINE std::size_t object_begin() const noexcept
    {
        return static_cast<std::size_t>(m_pos - m_base);
    }
    JSON_INTERNAL_SERIALIZER_INLINE void object_end(const std::size_t o)
    {
        close(o, '{', '}');
    }
    JSON_INTERNAL_SERIALIZER_INLINE std::size_t array_begin() const noexcept
    {
        return static_cast<std::size_t>(m_pos - m_base);
    }
    JSON_INTERNAL_SERIALIZER_INLINE void array_end(const std::size_t o)
    {
        close(o, '[', ']');
    }

    /// a member whose key is an identifier: @a key is ",\"name\":", one literal
    /// that needs no escaping
    template<std::size_t N, typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void member(const char (&key)[N], const T& v) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        member(key, v, is_bounded<T>(), kind<T>());
    }

    /// a member with a key given as (member, "key"): escaped like any string
    template<typename Key, typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void member_named(const Key& key, const T& v)
    {
        write_key(key);
        value(v);
    }

    /*!
    @brief the members of the base class @a b, first, in the object begun at @a o

    The base is written as a value - "{...}", or "{}" - and its closing brace
    dropped, so the members that follow continue its object.
    */
    template<typename Base, typename Derived>
    JSON_INTERNAL_SERIALIZER_INLINE bool base(const std::size_t o, const Base& b, const Derived& t)
    {
        value(b);
        char* const start = m_base + o;
        if (JSON_HEDLEY_UNLIKELY(*start != '{'))
        {
            // a base whose to_json() makes no object (null, a string, ...):
            // the whole value as to_json() makes it, which also throws what
            // to_json() throws; the caller writes no members then
            m_pos = start;
            done();
            m_w.json_value(BasicJsonType(t));
            reload();
            return true;
        }
        JSON_ASSERT(m_pos[-1] == '}');
        --m_pos; // its '}'
        if (m_pos == start + 1)
        {
            m_pos = start; // "{": no members yet
        }
        return false;
    }

    // ---- values
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v)
    {
        value(v, kind<T>(), is_bounded<T>());
    }

  private:
    template<std::size_t N, typename T, write_kind K>
    JSON_INTERNAL_SERIALIZER_INLINE void member(const char (&key)[N], const T& v, std::true_type /*bounded*/, write_kind_tag<K> k) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        // one room check for the key and the value
        reserve(N - 1 + bound<T>::value);
        std::memcpy(m_pos, key, N - 1);
        m_pos += N - 1;
        put(v, k);
        JSON_ASSERT(m_pos <= m_end);
    }

    template<std::size_t N, typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void member(const char (&key)[N], const T& v, std::false_type /*bounded*/, write_kind_tag<write_kind::string> /*unused*/) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        // the key and at most six bytes per byte of the string
        reserve(N - 1 + (6 * v.size()) + 8);
        std::memcpy(m_pos, key, N - 1);
        m_pos += N - 1;
        put_string(v.data(), v.size());
    }

    template<std::size_t N, typename T, write_kind K>
    JSON_INTERNAL_SERIALIZER_INLINE void member(const char (&key)[N], const T& v, std::false_type /*bounded*/, write_kind_tag<K> k) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        reserve(N - 1);
        std::memcpy(m_pos, key, N - 1);
        m_pos += N - 1;
        value(v, k, std::false_type());
    }

    /// ,"key": for a key given by the user (any string)
    template<std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE void write_key(const char (&key)[N]) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        // (for a literal, the compiler computes the length)
        write_key(static_cast<const char*>(key), std::char_traits<char>::length(key));
    }
    template<typename Key>
    JSON_INTERNAL_SERIALIZER_INLINE void write_key(const Key& key)
    {
        const typename BasicJsonType::string_t k(key);
        write_key(k.data(), k.size());
    }
    JSON_INTERNAL_SERIALIZER_INLINE void write_key(const char* s, const std::size_t n)
    {
        reserve(1 + (6 * n) + 8 + 1);
        *m_pos++ = ',';
        put_string(s, n);
        *m_pos++ = ':';
    }

    // ---- values with the room checked by the caller

    JSON_INTERNAL_SERIALIZER_INLINE void put(std::nullptr_t /*unused*/, write_kind_tag<write_kind::null> /*unused*/) noexcept
    {
        std::memcpy(m_pos, "null", 4);
        m_pos += 4;
    }
    JSON_INTERNAL_SERIALIZER_INLINE void put(const bool b, write_kind_tag<write_kind::boolean> /*unused*/) noexcept
    {
        // one store of five bytes (the space after true is overwritten by what follows)
        std::memcpy(m_pos, b ? "true " : "false", 5);
        m_pos += b ? 4 : 5;
    }
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void put(const T x, write_kind_tag<write_kind::signed_integer> /*unused*/) noexcept
    {
        m_pos = put_signed_at(m_pos, static_cast<std::int64_t>(static_cast<number_integer_t>(x)));
    }
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void put(const T x, write_kind_tag<write_kind::unsigned_integer> /*unused*/) noexcept
    {
        m_pos = put_unsigned_at(m_pos, static_cast<std::uint64_t>(static_cast<number_unsigned_t>(x)));
    }
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void put(const T x, write_kind_tag<write_kind::floating> /*unused*/) noexcept
    {
        m_pos = write_double_at(m_pos, static_cast<double>(static_cast<number_float_t>(x)));
    }
    /// a std::array with a bound (see write_bound)
    template<typename T, std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE void put(const std::array<T, N>& a, write_kind_tag<write_kind::sequence> /*unused*/)
    {
        *m_pos++ = '[';
        put_elements(a, std::integral_constant < bool, N == 0 > ());
        *m_pos++ = ']';
    }
    template<typename T, std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE void put_elements(const std::array<T, N>& /*unused*/, std::true_type /*empty*/) noexcept {}
    template<typename T, std::size_t N>
    JSON_INTERNAL_SERIALIZER_INLINE void put_elements(const std::array<T, N>& a, std::false_type /*empty*/)
    {
        auto it = a.begin();
        put(*it, kind<T>());
        for (++it; it != a.end(); ++it)
        {
            *m_pos++ = ',';
            put(*it, kind<T>());
        }
    }
#ifdef JSON_HAS_CPP_17
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void put(const std::optional<T>& v, write_kind_tag<write_kind::optional> /*unused*/)
    {
        if (v)
        {
            put(*v, kind<T>());
        }
        else
        {
            put(nullptr, write_kind_tag<write_kind::null>());
        }
    }
#endif

    // The number writers are left to the compiler to inline: forcing them
    // into every member made the writer take 1.8x (Clang) to 3.2x (GCC) the
    // compile time of dump() for 2 to 8 % of speed (see the RFC). They take
    // and return the position, so that the cursor's address never leaves the
    // generated function: once it does, every byte stored could change m_pos,
    // which then lives in memory instead of a register.
    static char* put_signed_at(char* p, const std::int64_t x) noexcept
    {
        if (x < 0)
        {
            *p = '-';
            return put_unsigned_at(p + 1, std::uint64_t{0} - static_cast<std::uint64_t>(x));
        }
        return put_unsigned_at(p, static_cast<std::uint64_t>(x));
    }
    static char* put_unsigned_at(char* p, const std::uint64_t x) noexcept
    {
        if (x == 0)
        {
            *p = '0';
            return p + 1;
        }
        return p + write_digits_at(p, x);
    }

    /// a string (write_escaped_at() is out of line: inlined at every member, the
    /// string code filled the instruction cache)
    JSON_INTERNAL_SERIALIZER_INLINE void put_string(const char* s, const std::size_t n)
    {
        char* const end = write_escaped_at(m_pos, s, n);
        if (JSON_HEDLEY_UNLIKELY(end == nullptr))
        {
            invalid_utf8(s, n); // throws
            return; // (keeps m_pos for analyzers that do not see the throw)
        }
        m_pos = end;
        JSON_ASSERT(m_pos <= m_end);
    }

    /// let dump() find the ill-formed byte and throw, so that the exception
    /// (type_error.316) and its message are the same
    JSON_HEDLEY_NEVER_INLINE static void invalid_utf8(const char* s, const std::size_t n)
    {
        const BasicJsonType j = typename BasicJsonType::string_t(s, n);
        const auto text = j.dump(); // throws
        static_cast<void>(text);
        JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
    }

    // ---- values that check their room

    template<typename T, write_kind K>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<K> k, std::true_type /*bounded*/)
    {
        reserve(bound<T>::value);
        put(v, k);
        JSON_ASSERT(m_pos <= m_end);
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::string> /*unused*/, std::false_type /*bounded*/)
    {
        reserve((6 * v.size()) + 8);
        put_string(v.data(), v.size());
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::write_json> /*unused*/, std::false_type /*bounded*/)
    {
        // another type's function: the position goes through the writer
        done();
        write_json_adl::call(m_w, v);
        reload();
    }

#ifdef JSON_HAS_CPP_17
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const std::optional<T>& v, write_kind_tag<write_kind::optional> /*unused*/, std::false_type /*bounded*/)
    {
        if (v)
        {
            value(*v);
        }
        else
        {
            reserve(4);
            put(nullptr, write_kind_tag<write_kind::null>());
        }
    }
#endif

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::sequence> /*unused*/, std::false_type /*bounded*/)
    {
        using element = typename T::value_type;
        sequence(v, std::integral_constant < bool, write_kind_of<BasicJsonType, element>::value == write_kind::sequence && !is_bounded<element>::value > ());
    }

    /// a sequence of sequences of unbounded length (a loop in a loop, such as
    /// canada's coordinates): out of line, through the writer. Inlined into the
    /// type that holds it, GCC made the code of that type 15 % slower.
    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void sequence(const T& v, std::true_type /*nested*/)
    {
        done();
        m_w.nested_sequence(v);
        reload();
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void sequence(const T& v, std::false_type /*nested*/)
    {
        using element = typename T::value_type;
        const auto o = array_begin();
        for (const auto& e : v)
        {
            // (the element type is named: std::vector<bool> gives proxies)
            element_value<element>(e, is_bounded<element>());
        }
        array_end(o);
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::c_array> /*unused*/, std::false_type /*bounded*/)
    {
        using element = typename std::remove_extent<T>::type;
        const auto o = array_begin();
        for (const auto& e : v)
        {
            element_value<element>(e, is_bounded<element>());
        }
        array_end(o);
    }

    JSON_INTERNAL_SERIALIZER_INLINE void value(const char* s, write_kind_tag<write_kind::c_string> /*unused*/, std::false_type /*bounded*/)
    {
        if (JSON_HEDLEY_UNLIKELY(s == nullptr))
        {
            // whatever today's path does with it
            value(s, write_kind_tag<write_kind::fallback>(), std::false_type());
            return;
        }
        const std::size_t n = std::char_traits<char>::length(s);
        reserve((6 * n) + 8);
        put_string(s, n);
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::tuple> /*unused*/, std::false_type /*bounded*/)
    {
        const auto o = array_begin();
        tuple_elements(v, make_index_sequence<std::tuple_size<T>::value>());
        array_end(o);
    }

    template<typename T, std::size_t... I>
    JSON_INTERNAL_SERIALIZER_INLINE void tuple_elements(const T& v, index_sequence<I...> /*unused*/)
    {
        using expander = int[]; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        static_cast<void>(expander{0, (element_value<uncvref_t<typename std::tuple_element<I, T>::type>>(std::get<I>(v), is_bounded<uncvref_t<typename std::tuple_element<I, T>::type>>()), 0)...});
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::string_map> /*unused*/, std::false_type /*bounded*/)
    {
        const auto o = object_begin();
        for (const auto& kv : v)
        {
            write_key(kv.first.data(), kv.first.size());
            value(kv.second);
        }
        object_end(o);
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::json_value> /*unused*/, std::false_type /*bounded*/)
    {
        done();
        m_w.json_value(v);
        reload();
    }

    template<typename T>
    JSON_INTERNAL_SERIALIZER_INLINE void value(const T& v, write_kind_tag<write_kind::fallback> /*unused*/, std::false_type /*bounded*/)
    {
        // today's path for this one value
        done();
        m_w.json_value(BasicJsonType(v));
        reload();
    }

    template<typename E>
    JSON_INTERNAL_SERIALIZER_INLINE void element_value(const E& e, std::true_type /*bounded*/)
    {
        reserve(1 + bound<E>::value);
        *m_pos++ = ',';
        put(e, kind<E>());
        JSON_ASSERT(m_pos <= m_end);
    }
    template<typename E>
    JSON_INTERNAL_SERIALIZER_INLINE void element_value(const E& e, std::false_type /*bounded*/)
    {
        reserve(1);
        *m_pos++ = ',';
        value(e);
    }

    /// a basic_json value (of any specialization): null, booleans and strings
    /// directly, everything else through its dump(), which is bounded by
    /// recursion_depth_limit() like every walk
    template<typename J>
    void json_value(const J& j)
    {
        using jstring_t = typename J::string_t;
        switch (j.type())
        {
            case value_t::null:
                reserve(4);
                put(nullptr, write_kind_tag<write_kind::null>());
                return;
            case value_t::boolean:
                reserve(5);
                put(j.template get<bool>(), write_kind_tag<write_kind::boolean>());
                return;
            case value_t::string:
                json_string(*j.template get_ptr<const jstring_t*>(), std::is_same<jstring_t, std::string>());
                return;
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::number_float:
            case value_t::object:
            case value_t::array:
            case value_t::binary:
            case value_t::discarded:
            default:
                break;
        }
        const auto text = j.dump();
        reserve(text.size());
        std::memcpy(m_pos, text.data(), text.size());
        m_pos += text.size();
    }

    template<typename S>
    void json_string(const S& s, std::true_type /*std::string*/)
    {
        reserve((6 * s.size()) + 8);
        put_string(s.data(), s.size());
    }
    template<typename S>
    void json_string(const S& s, std::false_type /*std::string*/)
    {
        const auto text = BasicJsonType(s).dump(); // LCOV_EXCL_LINE
        reserve(text.size()); // LCOV_EXCL_LINE
        std::memcpy(m_pos, text.data(), text.size()); // LCOV_EXCL_LINE
        m_pos += text.size(); // LCOV_EXCL_LINE
    }

    // ---- room

    JSON_INTERNAL_SERIALIZER_INLINE void reserve(const std::size_t n)
    {
        if (JSON_HEDLEY_UNLIKELY(static_cast<std::size_t>(m_end - m_pos) < n))
        {
            m_pos = m_w.grow(m_pos, n);
            m_base = &m_w.m_out[0];
            m_end = m_base + m_w.m_out.size();
        }
    }

    JSON_INTERNAL_SERIALIZER_INLINE void reload()
    {
        m_base = &m_w.m_out[0];
        m_pos = m_w.m_pos;
        m_end = m_base + m_w.m_out.size();
    }

    JSON_INTERNAL_SERIALIZER_INLINE void close(const std::size_t o, const char open, const char close_)
    {
        reserve(2);
        char* const start = m_base + o;
        if (m_pos == start)
        {
            *m_pos++ = open;
        }
        else
        {
            *start = open; // was the first element's comma
        }
        *m_pos++ = close_;
    }

    friend class basic_json_writer<BasicJsonType>;

    writer& m_w;
    char* m_base = nullptr;
    char* m_pos = nullptr;
    char* m_end = nullptr;
};

/// what basic_json::write() writes itself: output into std::string; other
/// string types take today's path
template<typename BasicJsonType>
using writer_supported = std::is_same<typename BasicJsonType::string_t, std::string>;

/// cuts the output back to its length before the call unless the write completed
template<typename StringType>
class write_output_guard
{
  public:
    explicit write_output_guard(StringType& out) noexcept
        : m_out(out), m_size(out.size())
    {}
    write_output_guard(const write_output_guard&) = delete;
    write_output_guard(write_output_guard&&) = delete;
    write_output_guard& operator=(const write_output_guard&) = delete;
    write_output_guard& operator=(write_output_guard&&) = delete;
    ~write_output_guard()
    {
        if (!m_completed)
        {
            m_out.resize(m_size);
        }
    }
    std::size_t size() const noexcept
    {
        return m_size;
    }
    void complete() noexcept
    {
        m_completed = true;
    }

  private:
    StringType& m_out;
    std::size_t m_size;
    bool m_completed = false;
};

template<typename BasicJsonType, typename T>
void write_value(const T& v, typename BasicJsonType::string_t& out, std::true_type /*supported*/)
{
    write_output_guard<typename BasicJsonType::string_t> guard(out);
    basic_json_writer<BasicJsonType> w(out, guard.size());
    w.value(v);
    w.finish();
    guard.complete();
}

template<typename BasicJsonType, typename T>
void write_value(const T& v, typename BasicJsonType::string_t& out, std::false_type /*supported*/)
{
    out += BasicJsonType(v).dump();
}

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
