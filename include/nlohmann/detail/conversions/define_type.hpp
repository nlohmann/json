//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef> // size_t
#include <type_traits> // false_type, integral_constant, is_void, true_type

#include <nlohmann/detail/conversions/from_json.hpp> // from_json_base, from_json_dump
#include <nlohmann/detail/conversions/to_json.hpp> // to_json
#include <nlohmann/detail/exceptions.hpp> // exception_context, exception_prefix, out_of_range, templated_json_throw
#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/string_concat.hpp> // concat

// Helpers of NLOHMANN_JSON_TYPE and NLOHMANN_JSON_ENUM (see macro_scope.hpp). The macros
// only name them, so they must be declared before a macro is used, not before the macros
// are defined; json.hpp includes this header.

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{
// ---- options -------------------------------------------------------------
struct define_type_opt_none {};
struct define_type_opt_defaults {};
struct define_type_opt_only_serialize {};
struct define_type_opt_strict {};
struct define_type_opt_intrusive {};  // read by the preprocessor (friend or inline), no flag
// named by a using-declaration in the non-intrusive forms: fine at namespace scope, an error
// inside a class, so a forgotten options(intrusive) fails at the macro. Without it, an enum
// would silently be written as its underlying integer, and a type would fail only at its
// first conversion.
// The hint is a namespace so that Clang, GCC and MSVC all print it; the struct's name is what
// the using-declaration brings into the user's namespace, so it must not be a common word,
// and differs between the two so that a type and an enum in one namespace don't clash.
namespace NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive
{
struct nlohmann_json_type_scope_check {};
}  // namespace NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive
namespace NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive
{
struct nlohmann_json_enum_scope_check {};
}  // namespace NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive
template<typename Base> struct define_type_opt_base
{
    using type = Base;
};

// the flags are named opt_*, not after the option words: the generated code names them in
// the user's translation unit, where a user macro named defaults, strict or base would
// otherwise break every use of the macros, with or without options
template<typename... Opts> struct define_type_options;
template<> struct define_type_options<>
{
    static constexpr bool opt_defaults = false;
    static constexpr bool opt_only_serialize = false;
    static constexpr bool opt_strict = false;
    using opt_base = void;
};
template<typename Opt, typename... Rest> struct define_type_options<Opt, Rest...> : define_type_options<Rest...> {};
template<typename... Rest> struct define_type_options<define_type_opt_defaults, Rest...> : define_type_options<Rest...>
{
    static constexpr bool opt_defaults = true;
};
template<typename... Rest> struct define_type_options<define_type_opt_only_serialize, Rest...> : define_type_options<Rest...>
{
    static constexpr bool opt_only_serialize = true;
};
template<typename... Rest> struct define_type_options<define_type_opt_strict, Rest...> : define_type_options<Rest...>
{
    static constexpr bool opt_strict = true;
};
template<typename Base, typename... Rest> struct define_type_options<define_type_opt_base<Base>, Rest...> : define_type_options<Rest...>
{
    static_assert(std::is_void<typename define_type_options<Rest...>::opt_base>::value, "base() given twice");
    using opt_base = Base;
};
// the first parameter absorbs the leading comma of the expanded option list
template<typename Ignored, typename... Opts> struct define_type_options_of
{
    using type = define_type_options<Opts...>;
};

// ---- base class ------------------------------------------------------------
// with members: today's derived macros call the base's to_json(), plain ones do nothing
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base(std::true_type /*has base*/, BasicJsonType& j, const T& t)
{
    nlohmann::to_json(j, static_cast<const Base&>(t));
}
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base(std::false_type /*no base*/, BasicJsonType& /*unused*/, const T& /*unused*/) noexcept {}

// without members: plain macros set an empty object
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base_empty(std::true_type /*has base*/, BasicJsonType& j, const T& t)
{
    nlohmann::to_json(j, static_cast<const Base&>(t));
}
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base_empty(std::false_type /*no base*/, BasicJsonType& j, const T& /*unused*/)
{
    j = BasicJsonType::object();
}

template<typename Base, typename BasicJsonType, typename T>
void define_type_from_base(std::true_type /*has base*/, const BasicJsonType& j, T& t)
{
    ::nlohmann::detail::from_json_base(j, static_cast<Base&>(t));
}
template<typename Base, typename BasicJsonType, typename T>
void define_type_from_base(std::false_type /*no base*/, const BasicJsonType& /*unused*/, T& /*unused*/) noexcept {}

// struct writer: begin the object, with the base's members first; true if the
// whole value was written (a base that is not an object, see cursor::base())
template<typename Base, typename Cursor, typename T>
JSON_INTERNAL_SERIALIZER_INLINE bool define_type_write_base(std::true_type /*has base*/, Cursor& c, const T& t)
{
    return c.base(static_cast<const Base&>(t), t);
}
template<typename Base, typename Cursor, typename T>
JSON_INTERNAL_SERIALIZER_INLINE bool define_type_write_base(std::false_type /*no base*/, Cursor& c, const T& /*unused*/)
{
    c.object_begin();
    return false;
}

template<typename Options>
using define_type_has_base = std::integral_constant < bool, !std::is_void<typename Options::opt_base>::value >;

// ---- member names (struct writer) ----------------------------------------------
// json keeps a key once: a member that shadows a base member, or a member listed twice,
// gives one key. The struct writer would write it twice, so write_json() checks at compile
// time that the names of a type and its bases are distinct, and otherwise writes the value
// that to_json() builds. A name the check can't read (a key that is not a string literal)
// and a base without generated names count as matching every name.
template<typename T> struct define_type_tag {};

template<std::size_t N>
constexpr const char* define_type_name(const char (&s)[N]) noexcept // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    return s;
}
template<typename Key>
constexpr const char* define_type_name(const Key& /*unused*/) noexcept
{
    return nullptr;
}

constexpr bool define_type_same_chars(const char* a, const char* b) noexcept
{
    return *a == *b && (*a == '\0' || define_type_same_chars(a + 1, b + 1));
}
/// (null, an unknown key, is only compared here: GCC before 6 cannot compare
/// a pointer into a literal with null in a constant expression)
constexpr bool define_type_same_name(const char* a, const char* b) noexcept
{
    return a == nullptr || b == nullptr || define_type_same_chars(a, b);
}

constexpr bool define_type_name_in(const char* /*unused*/) noexcept
{
    return false;
}
template<typename... Names>
constexpr bool define_type_name_in(const char* s, const char* n, Names... names) noexcept
{
    return define_type_same_name(s, n) || define_type_name_in(s, names...);
}

// ---- plain keys (struct writer) ---------------------------------------------------
// Is a key given as (member, "key") a literal of printable ASCII characters without a quote or a
// backslash? The struct writer then copies it like the name of a member. (Context makes the call
// dependent, see define_type_has_name(); C++11 needs a recursion, which long keys don't start.)
constexpr bool define_type_plain_chars(const char* s, const std::size_t n) noexcept
{
    return n == 0 || (*s >= 0x20 && *s < 0x7F && *s != '"' && *s != '\\' && define_type_plain_chars(s + 1, n - 1));
}
template<typename Context, std::size_t N>
constexpr bool define_type_plain_key(const char (&key)[N]) noexcept // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    return N <= 128 && define_type_plain_chars(key, N - 1);
}
template<typename Context, std::size_t N>
constexpr bool define_type_plain_key(char (& /*unused*/)[N]) noexcept // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    return false; // an array that may change
}
template<typename Context, typename Key>
constexpr bool define_type_plain_key(const Key& /*unused*/) noexcept
{
    return false;
}

// is s one of the names of T or its bases (ADL finds the function the macros generate)
template<typename T, typename = void>
struct define_type_has_names : std::false_type {};
template<typename T>
struct define_type_has_names < T, decltype(static_cast<void>(nlohmann_json_has_name(define_type_tag<T> {}, nullptr))) > :
std::true_type {};

template<typename Base, typename = void>
struct define_type_base_names // a base without generated names: any name may be one of its keys
{
    static constexpr bool has(const char* /*unused*/) noexcept
    {
        return true;
    }
};
template<>
struct define_type_base_names<void, void> // no base
{
    static constexpr bool has(const char* /*unused*/) noexcept
    {
        return false;
    }
};
template<typename Base>
struct define_type_base_names<Base, typename std::enable_if<define_type_has_names<Base>::value>::type>
{
    static constexpr bool has(const char* s) noexcept
    {
        return nlohmann_json_has_name(define_type_tag<Base> {}, s);
    }
};

// (s, 0, names...): is s a name of the type or of its bases (Context only makes the call
// dependent, so that nothing is evaluated for a type whose write_json() is never used)
template<typename Base, typename Context, typename... Names>
constexpr bool define_type_has_name(const char* s, int /*unused*/, Names... names) noexcept
{
    return define_type_name_in(s, names...) || define_type_base_names<Base>::has(s);
}

// do the names repeat, or repeat a name of the bases
template<typename Base>
constexpr bool define_type_repeats() noexcept
{
    return false;
}
template<typename Base, typename... Names>
constexpr bool define_type_repeats(const char* n, Names... names) noexcept
{
    return define_type_name_in(n, names...) || define_type_base_names<Base>::has(n) || define_type_repeats<Base>(names...);
}
template<typename Base, typename Context, typename... Names>
constexpr bool define_type_names_repeat(int /*unused*/, Names... names) noexcept
{
    return define_type_repeats<Base>(names...);
}

// write_json() of a type whose names repeat: the value to_json() builds
template<typename Writer, typename T>
bool define_type_write_whole(std::true_type /*names repeat*/, Writer& w, const T& t)
{
    w.value(typename Writer::basic_json_type(t));
    return true;
}
template<typename Writer, typename T>
JSON_INTERNAL_SERIALIZER_INLINE bool define_type_write_whole(std::false_type /*names repeat*/, Writer& /*unused*/, const T& /*unused*/) noexcept
{
    return false;
}

// ---- enums ----------------------------------------------------------------------
// a value without a mapping: today's NLOHMANN_JSON_SERIALIZE_ENUM takes the first pair,
// NLOHMANN_JSON_SERIALIZE_ENUM_STRICT throws (same exceptions, same messages)
template<typename BasicJsonType>
void define_enum_to_unknown(std::false_type /*strict*/, BasicJsonType& j, const BasicJsonType& first, const char* /*unused*/)
{
    j = first;
}
template<typename BasicJsonType>
void define_enum_to_unknown(std::true_type /*strict*/, BasicJsonType& /*unused*/, const BasicJsonType& /*unused*/, const char* name)
{
    templated_json_throw<out_of_range>(out_of_range::create(exception_id::value_out_of_range, concat("enum value out of range for ", name), nullptr));
}
template<typename BasicJsonType, typename Enum>
void define_enum_from_unknown(std::false_type /*strict*/, const BasicJsonType& /*unused*/, Enum& e, const Enum& first, const char* /*unused*/)
{
    e = first;
}
template<typename BasicJsonType, typename Enum>
void define_enum_from_unknown(std::true_type /*strict*/, const BasicJsonType& j, Enum& /*unused*/, const Enum& /*unused*/, const char* name)
{
    templated_json_throw<out_of_range>(out_of_range::create(exception_id::value_out_of_range, concat(exception_prefix(j), "enum value out of range for ", name, ": ", from_json_dump(j)), exception_context(j)));
}
// struct writer: a mapped value; most are strings, which need no look at the type in the writer
template<typename Writer, typename BasicJsonType>
void define_enum_write_mapped(Writer& w, const BasicJsonType& j)
{
    const auto* const s = j.template get_ptr<const typename BasicJsonType::string_t*>();
    if (JSON_HEDLEY_LIKELY(s != nullptr))
    {
        w.json_string(*s);
        return;
    }
    w.value(j);
}
// struct writer: the mapped value from the table of write_json(), or what to_json() does for a value without one
template<typename Writer, typename Enum, typename Pair, std::size_t N, bool Strict>
void define_enum_write(Writer& w, const Enum& e, const Pair (&m)[N], std::integral_constant<bool, Strict> strict, const char* name) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    for (const auto& ej_pair : m)
    {
        if (ej_pair.first == e)
        {
            define_enum_write_mapped(w, ej_pair.second);
            return;
        }
    }
    typename Writer::basic_json_type j;
    define_enum_to_unknown(strict, j, m[0].second, name);
    w.value(j);
}

template<typename Options>
struct define_enum_check_options
{
    static_assert(!Options::opt_defaults && !Options::opt_only_serialize && std::is_void<typename Options::opt_base>::value,
                  "NLOHMANN_JSON_ENUM takes only the options strict and intrusive");
};
template<typename Options>
struct define_type_check_options
{
    static_assert(!Options::opt_strict, "strict is reserved for types (rejecting unknown keys) and not implemented yet; for now it is an option of NLOHMANN_JSON_ENUM only");
};
}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
