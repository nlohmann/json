//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm> // min
#include <array> // array
#include <cstddef> // size_t
#include <cstring> // memcmp, strcmp, strlen
#include <map> // map
#include <string> // string
#include <type_traits> // false_type, integral_constant, is_void, true_type
#include <utility> // declval, forward

#include <nlohmann/detail/conversions/from_json.hpp> // from_json_base, from_json_dump
#include <nlohmann/detail/conversions/to_json.hpp> // to_json
#include <nlohmann/detail/exceptions.hpp> // exception_context, exception_prefix, out_of_range, templated_json_throw, throw_cannot_use_with
#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/meta/type_traits.hpp> // is_basic_json, is_nlohmann_ordered_map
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

template<typename Options>
using define_type_has_base = negation<std::is_void<typename Options::opt_base>>;

// ---- member names ---------------------------------------------------------------
/// a member name that is a string literal, or null for any other key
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

// ---- reading the members in one pass ---------------------------------------------
// A std::map iterates its keys in the order of their bytes. With the names of a type sorted
// the same way, one walk over both finds all members, instead of one search per member. The
// members are still assigned in the order of the macro, so errors appear in the same order.

/// the name of a member and its position in the macro
struct define_type_key
{
    const char* name;
    std::size_t size;
    std::size_t member;
    bool repeated; ///< the same name as the key before
};

/// sort the @a n names into @a keys, without the null ones (keys that are not literals); returns their number
JSON_HEDLEY_NEVER_INLINE inline std::size_t define_type_sort_keys(const char* const* names, const std::size_t n, define_type_key* keys) noexcept
{
    std::size_t count = 0;
    for (std::size_t i = 0; i < n; ++i)
    {
        if (names[i] == nullptr)
        {
            continue;
        }
        std::size_t k = count++;
        for (; k > 0 && std::strcmp(names[i], keys[k - 1].name) < 0; --k)
        {
            keys[k] = keys[k - 1];
        }
        // flawfinder: ignore (the names are literals of the macros)
        keys[k] = {names[i], std::strlen(names[i]), i, false};
    }
    for (std::size_t k = 1; k < count; ++k)
    {
        keys[k].repeated = std::strcmp(keys[k].name, keys[k - 1].name) == 0;
    }
    return count;
}

/// the sorted names of a type with @a N members
template<std::size_t N>
struct define_type_keys
{
    explicit define_type_keys(const char* const* names) noexcept
        : count(define_type_sort_keys(names, N, keys.data()))
    {}

    std::array<define_type_key, N> keys {{}};
    std::size_t count;
};

/// the order of std::less<std::string>: negative if @a key comes before @a k
inline int define_type_compare_key(const std::string& key, const define_type_key& k) noexcept
{
    // most keys differ in their first character (an empty string has a '\0' there)
    const auto a = static_cast<unsigned char>(*key.data());
    const auto b = static_cast<unsigned char>(*k.name);
    if (a != b)
    {
        return a < b ? -1 : 1;
    }
    const int c = std::memcmp(key.data(), k.name, (std::min)(key.size(), k.size));
    if (c != 0 || key.size() == k.size)
    {
        return c;
    }
    return key.size() < k.size ? -1 : 1;
}

/// set found[i] to the value of member i in the object @a j, and leave it if there is none
template<typename BasicJsonType>
JSON_HEDLEY_NEVER_INLINE void define_type_find_members(const BasicJsonType& j, const define_type_key* k, const std::size_t n, const BasicJsonType** found)
{
    const define_type_key* const end = k + n;
    const auto& object = *j.template get_ptr<const typename BasicJsonType::object_t*>();
    if (object.size() > 2 * n)
    {
        // many keys that are not members: searching for each member is faster
        for (; k != end; ++k)
        {
            const auto it = j.find(k->name);
            if (it != j.end())
            {
                found[k->member] = &*it;
            }
        }
        return;
    }
    for (const auto& element : object)
    {
        int c = 1;
        while (k != end && (c = define_type_compare_key(element.first, *k)) > 0)
        {
            ++k; // no such key
        }
        if (k == end)
        {
            return;
        }
        if (c == 0)
        {
            do
            {
                found[k->member] = &element.second;
                ++k;
            }
            while (k != end && k->repeated);
        }
    }
}

/// throws what at() throws for a value without member @a key
template<typename BasicJsonType>
JSON_HEDLEY_NEVER_INLINE const BasicJsonType& define_type_missing_member(const BasicJsonType& j, const char* key)
{
    return j.at(typename BasicJsonType::object_t::key_type(key));
}

/// whether @a j still holds @a object with @a size members, so that the members found in it can be used: the
/// from_json() of a member may have changed the value that is being read
template<typename BasicJsonType>
JSON_HEDLEY_ALWAYS_INLINE bool define_type_same_object(const BasicJsonType& j, const typename BasicJsonType::object_t* object, const std::size_t size) noexcept
{
    return JSON_HEDLEY_LIKELY(object != nullptr && j.template get_ptr<const typename BasicJsonType::object_t*>() == object && object->size() == size);
}

/// at() for the member that define_type_find_members() found (or null), if @a j still holds @a object
template<typename BasicJsonType>
const BasicJsonType& define_type_found_member(const BasicJsonType& j, const typename BasicJsonType::object_t* object, const std::size_t size, const BasicJsonType* found, const char* key)
{
    return JSON_HEDLEY_LIKELY(found != nullptr && define_type_same_object(j, object, size)) ? *found : define_type_missing_member(j, key);
}

/// value() for the member that define_type_find_members() found (or null), if @a j still holds @a object. A function
/// for each member type, not for each member, to keep the from_json() of large types small
template<typename BasicJsonType, typename T>
JSON_HEDLEY_NEVER_INLINE auto define_type_value(const BasicJsonType& j, const typename BasicJsonType::object_t* object, const std::size_t size, const BasicJsonType* found, const char* name, const char* key, const T& default_value)
-> decltype(j.value(key, default_value))
{
    // changed since the pass (throws unless it is an object), or not a literal after all
    if (JSON_HEDLEY_UNLIKELY(!define_type_same_object(j, object, size) || (found == nullptr && name == nullptr)))
    {
        return j.value(key, default_value);
    }
    return found != nullptr ? found->template get<decltype(j.value(key, default_value))>() : default_value;
}

/// whether objects are a std::map in the order of define_type_compare_key()
template<typename BasicJsonType, typename ObjectType>
struct define_type_is_sorted : std::false_type {};
template<typename BasicJsonType, typename Allocator>
struct define_type_is_sorted<BasicJsonType, std::map<std::string, BasicJsonType, typename BasicJsonType::default_object_comparator_t, Allocator>> : std::true_type {};

/// whether searching the members is worth it
constexpr bool define_type_has_many_members(std::size_t n) noexcept
{
    return n >= 4;
}

/// whether a type with @a N members is read in one pass (views find a member by its length
/// without reading keys, and a few members are found as fast one by one)
template<typename BasicJsonType, std::size_t N, bool = conjunction<is_basic_json<BasicJsonType>, bool_constant<define_type_has_many_members(N)>>::value>
struct define_type_one_pass : std::false_type {};
template<typename BasicJsonType, std::size_t N>
struct define_type_one_pass<BasicJsonType, N, true> : define_type_is_sorted<BasicJsonType, typename BasicJsonType::object_t> {};

/// the members of @a j for the from_json() of @a Type: at() and value() of the value itself
template<typename BasicJsonType, typename Type, std::size_t N, bool = define_type_one_pass<BasicJsonType, N>::value>
class define_type_reader
{
  public:
    define_type_reader(const BasicJsonType& j, const char* const* /*unused*/) noexcept
        : m_j(j)
    {}

    template<typename Key>
    JSON_HEDLEY_ALWAYS_INLINE auto at(Key&& key, const std::size_t /*unused*/) const
    -> decltype(std::declval<const BasicJsonType&>().at(std::forward<Key>(key)))
    {
        return m_j.at(std::forward<Key>(key));
    }

    template<typename Key, typename T>
    JSON_HEDLEY_ALWAYS_INLINE auto value(Key&& key, const T& default_value, const std::size_t /*unused*/) const
    -> decltype(std::declval<const BasicJsonType&>().value(std::forward<Key>(key), default_value))
    {
        return m_j.value(std::forward<Key>(key), default_value);
    }

  private:
    const BasicJsonType& m_j;
};

/// the same with one pass over the object: member i of the macro is found[i], or null if it is missing.
/// The value may be replaced, or get or lose members, while the members of the type are assigned (it may
/// itself be one of them, or their from_json() may change it); then the members after that are searched
/// one by one, as without the pass.
template<typename BasicJsonType, typename Type, std::size_t N>
class define_type_reader<BasicJsonType, Type, N, true>
{
  public:
    define_type_reader(const BasicJsonType& j, const char* const* names)
        : m_j(j)
        , m_names(names)
        , m_object(j.template get_ptr<const typename BasicJsonType::object_t*>())
        , m_size(m_object != nullptr ? m_object->size() : 0)
    {
        static const define_type_keys<N> keys(names);
        if (JSON_HEDLEY_LIKELY(m_object != nullptr))
        {
            define_type_find_members(j, keys.keys.data(), keys.count, m_found.data());
        }
    }

    template<std::size_t K>
    JSON_HEDLEY_ALWAYS_INLINE const BasicJsonType& at(const char (&key)[K], const std::size_t i) const // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        return define_type_found_member(m_j, m_object, m_size, m_found[i], key);
    }
    /// a key that is not a literal
    template<typename Key>
    auto at(Key&& key, const std::size_t /*unused*/) const
    -> decltype(std::declval<const BasicJsonType&>().at(std::forward<Key>(key)))
    {
        return m_j.at(std::forward<Key>(key));
    }

    template<std::size_t K, typename T>
    JSON_HEDLEY_ALWAYS_INLINE auto value(const char (&key)[K], const T& default_value, const std::size_t i) const // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    -> decltype(std::declval<const BasicJsonType&>().value(key, default_value))
    {
        return define_type_value(m_j, m_object, m_size, m_found[i], m_names[i], key, default_value);
    }
    /// a key that is not a literal
    template<typename Key, typename T>
    auto value(Key&& key, const T& default_value, const std::size_t /*unused*/) const
    -> decltype(std::declval<const BasicJsonType&>().value(std::forward<Key>(key), default_value))
    {
        return m_j.value(std::forward<Key>(key), default_value);
    }

  private:
    const BasicJsonType& m_j;
    const char* const* m_names; ///< null for keys that are not literals
    const typename BasicJsonType::object_t* m_object;
    const std::size_t m_size;
    std::array<const BasicJsonType*, N> m_found {{}};
};

// ---- writing the members into a json value --------------------------------------
// ordered_map searches all its keys before it adds one. A type with distinct names that is
// written into an empty value cannot repeat a key, so its members are appended instead.

/// whether no name occurs twice (null, a key that is not a literal, could be any name)
JSON_HEDLEY_NEVER_INLINE inline bool define_type_names_distinct(const char* const* names, const std::size_t n) noexcept
{
    for (std::size_t i = 0; i < n; ++i)
    {
        if (names[i] == nullptr)
        {
            return false;
        }
        for (std::size_t k = 0; k < i; ++k)
        {
            if (std::strcmp(names[i], names[k]) == 0)
            {
                return false;
            }
        }
    }
    return true;
}

/// add @a key to the object @a j (or null), which does not have it; @a n is the number of members to come
template<typename BasicJsonType>
JSON_HEDLEY_NEVER_INLINE BasicJsonType& define_type_append(BasicJsonType& j, const char* key, const std::size_t n)
{
    using object_t = typename BasicJsonType::object_t;
    if (j.is_null())
    {
        j = BasicJsonType::object();
        j.template get_ptr<object_t*>()->reserve(n);
    }
    auto& object = *j.template get_ptr<object_t*>();
    object.emplace_new_key(typename object_t::key_type(key), nullptr);
    return object.back().second;
}

/// operator[] of @a j for the to_json() of a type; w[key] = value has the form of j[key] = value,
/// so a member whose conversion throws leaves the same value behind
template<typename BasicJsonType>
class define_type_appender
{
  public:
    define_type_appender(BasicJsonType& j, const std::size_t n, const bool distinct) noexcept
        : m_j(j), m_count(n), m_append(distinct && j.empty() && (j.is_null() || j.is_object()))
    {}

    template<std::size_t N>
    BasicJsonType& operator[](const char (&key)[N]) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    {
        return m_append ? define_type_append(m_j, key, m_count) : m_j[key];
    }
    /// a key that is not a literal (m_append is false then)
    template<typename Key>
    auto operator[](Key&& key) -> decltype(std::declval<BasicJsonType&>()[std::forward<Key>(key)])
    {
        return m_j[std::forward<Key>(key)];
    }

  private:
    BasicJsonType& m_j;
    std::size_t m_count;
    bool m_append;
};

/// what the to_json() of @a Type assigns its members to: @a j itself, or for ordered_map an appender
/// (not with JSON_DIAGNOSTICS, where operator[] keeps the parent pointers right)
template<typename Type, typename BasicJsonType, std::size_t N>
JSON_HEDLEY_ALWAYS_INLINE BasicJsonType& define_type_target(std::false_type /*append*/, BasicJsonType& j, const char* const (& /*unused*/)[N]) noexcept // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    return j;
}
template<typename Type, typename BasicJsonType, std::size_t N>
define_type_appender<BasicJsonType> define_type_target(std::true_type /*append*/, BasicJsonType& j, const char* const (&names)[N]) noexcept // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    static const bool distinct = define_type_names_distinct(names + 1, N - 1);
    return {j, N - 1, distinct};
}
/// (with one member there is nothing to search; @a n counts the null in front of the names, too)
constexpr bool define_type_can_append(std::size_t n) noexcept
{
    return n > 2 && !JSON_DIAGNOSTICS;
}
template<typename BasicJsonType, std::size_t N>
using define_type_appends = conjunction<is_nlohmann_ordered_map<typename BasicJsonType::object_t>, bool_constant<define_type_can_append(N)>>;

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
