//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm> // min, transform
#include <array> // array
#include <cstddef> // nullptr_t
#include <forward_list> // forward_list
#include <iterator> // inserter, front_inserter, end
#include <map> // map
#include <string> // string
#include <tuple> // tuple, make_tuple
#include <type_traits> // is_arithmetic, is_same, is_enum, underlying_type, is_convertible
#include <unordered_map> // unordered_map
#include <utility> // pair, declval
#include <valarray> // valarray
#include <vector> // vector

#include <nlohmann/detail/exceptions.hpp>
#include <nlohmann/detail/macro_scope.hpp>
#include <nlohmann/detail/meta/cpp_future.hpp>
#include <nlohmann/detail/meta/identity_tag.hpp>
#include <nlohmann/detail/meta/std_fs.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/output/error_handler.hpp>
#include <nlohmann/detail/string_concat.hpp>
#include <nlohmann/detail/value_t.hpp>

// include after macro_scope.hpp
#ifdef JSON_HAS_CPP_17
    #include <optional> // optional
#endif

#if JSON_HAS_FILESYSTEM || JSON_HAS_EXPERIMENTAL_FILESYSTEM
    #include <string_view> // u8string_view
#endif

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

// The from_json() overloads below read basic_json values and the views of
// <nlohmann/json_view.hpp> (BasicJsonType is then a view, and
// json_type_of_t<BasicJsonType> its basic_json type). The helpers below are
// the accesses that differ between the two.

// the enable_if parameter of the overloads that read basic_json values (written
// with negation<> because astyle spaces out a template argument list with '!')
template<typename T>
using enable_if_not_view_t = enable_if_t<negation<is_json_view<T>>::value, int>;

// the boolean of j, a boolean
template<typename BasicJsonType, enable_if_not_view_t<BasicJsonType> = 0>
typename BasicJsonType::boolean_t boolean_value(const BasicJsonType& j)
{
    return *j.template get_ptr<const typename BasicJsonType::boolean_t*>();
}

template<typename View, enable_if_t<is_json_view<View>::value, int> = 0>
bool boolean_value(const View& v)
{
    return v.template get<bool>();
}

// the string of j, a string
template<typename BasicJsonType, enable_if_not_view_t<BasicJsonType> = 0>
const typename BasicJsonType::string_t& string_value(const BasicJsonType& j)
{
    return *j.template get_ptr<const typename BasicJsonType::string_t*>();
}

template<typename View, enable_if_t<is_json_view<View>::value, int> = 0>
typename View::string_t string_value(const View& v)
{
    const auto s = v.get_string();
    return typename View::string_t(s.data(), s.size());
}

// the binary value of j, a binary value (never a view: a view of a JSON text
// holds no binary values)
template<typename BasicJsonType, enable_if_not_view_t<BasicJsonType> = 0>
const typename BasicJsonType::binary_t& binary_value(const BasicJsonType& j)
{
    return *j.template get_ptr<const typename BasicJsonType::binary_t*>();
}

template<typename View, enable_if_t<is_json_view<View>::value, int> = 0>
typename View::basic_json_type::binary_t binary_value(const View& /*unused*/) // LCOV_EXCL_LINE
{
    return {}; // LCOV_EXCL_LINE
}

// the elements of j, an array, for a range-based for loop
template<typename BasicJsonType, enable_if_not_view_t<BasicJsonType> = 0>
const typename BasicJsonType::array_t& array_elements(const BasicJsonType& j)
{
    return *j.template get_ptr<const typename BasicJsonType::array_t*>();
}

template<typename View, enable_if_t<is_json_view<View>::value, int> = 0>
View array_elements(const View& v) noexcept
{
    return v; // (a view is two pointers)
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, typename std::nullptr_t& n)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_null()))
    {
        throw_type_must_be("null", j);
    }
    n = nullptr;
}

#ifdef JSON_HAS_CPP_17
template < typename BasicJsonType, typename T,
           typename std::enable_if < !nlohmann::detail::is_basic_json<T>::value, int >::type = 0 >
void from_json(const BasicJsonType& j, std::optional<T>& opt)
{
    if (j.is_null())
    {
        opt = std::nullopt;
    }
    else
    {
        opt.emplace(j.template get<T>());
    }
}
#endif // JSON_HAS_CPP_17

// read a number value of any of the three number types into val;
// returns false (leaving val untouched) if j is not a number
template<typename BasicJsonType, typename ArithmeticType, enable_if_not_view_t<BasicJsonType> = 0>
bool get_number_value(const BasicJsonType& j, ArithmeticType& val)
{
    switch (static_cast<value_t>(j))
    {
        case value_t::number_unsigned:
        {
            // never null: a basic_json whose number_unsigned_t is number_integer_t
            // stores no number_unsigned values (#2573)
            const auto* ptr = j.template get_ptr<const typename BasicJsonType::number_unsigned_t*>();
            JSON_ASSERT(ptr != nullptr);
            val = static_cast<ArithmeticType>(*ptr);
            return true;
        }
        case value_t::number_integer:
        {
            val = static_cast<ArithmeticType>(*j.template get_ptr<const typename BasicJsonType::number_integer_t*>());
            return true;
        }
        case value_t::number_float:
        {
            val = static_cast<ArithmeticType>(*j.template get_ptr<const typename BasicJsonType::number_float_t*>());
            return true;
        }

        case value_t::null:
        case value_t::object:
        case value_t::array:
        case value_t::string:
        case value_t::boolean:
        case value_t::binary:
        case value_t::discarded:
        default:
            return false;
    }
}

// a view converts numbers itself (as basic_json does)
template<typename View, typename ArithmeticType, enable_if_t<is_json_view<View>::value, int> = 0>
bool get_number_value(const View& v, ArithmeticType& val)
{
    if (!v.is_number())
    {
        return false;
    }
    val = v.template get<ArithmeticType>();
    return true;
}

// overloads for basic_json template parameters
template < typename BasicJsonType, typename ArithmeticType,
           enable_if_t < std::is_arithmetic<ArithmeticType>::value&&
                         !std::is_same<ArithmeticType, typename json_type_of_t<BasicJsonType>::boolean_t>::value,
                         int > = 0 >
void get_arithmetic_value(const BasicJsonType& j, ArithmeticType& val)
{
    if (JSON_HEDLEY_UNLIKELY(!get_number_value(j, val)))
    {
        throw_type_must_be("number", j);
    }
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, typename json_type_of_t<BasicJsonType>::boolean_t& b)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_boolean()))
    {
        throw_type_must_be("boolean", j);
    }
    b = boolean_value(j);
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, typename json_type_of_t<BasicJsonType>::string_t& s)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_string()))
    {
        throw_type_must_be("string", j);
    }
    s = string_value(j);
}

template <
    typename BasicJsonType, typename StringType,
    enable_if_t <
        std::is_assignable<StringType&, const typename json_type_of_t<BasicJsonType>::string_t>::value
        && is_detected_exact<typename json_type_of_t<BasicJsonType>::string_t::value_type, value_type_t, StringType>::value
        && !std::is_same<typename json_type_of_t<BasicJsonType>::string_t, StringType>::value
        && !is_json_ref<StringType>::value, int > = 0 >
inline void from_json(const BasicJsonType& j, StringType& s)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_string()))
    {
        throw_type_must_be("string", j);
    }

    s = string_value(j);
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, typename json_type_of_t<BasicJsonType>::number_float_t& val)
{
    get_arithmetic_value(j, val);
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, number_unsigned_overload_t<json_type_of_t<BasicJsonType>>& val)
{
    get_arithmetic_value(j, val);
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, typename json_type_of_t<BasicJsonType>::number_integer_t& val)
{
    get_arithmetic_value(j, val);
}

#if !JSON_DISABLE_ENUM_SERIALIZATION
template<typename BasicJsonType, typename EnumType,
         enable_if_t<std::is_enum<EnumType>::value, int> = 0>
inline void from_json(const BasicJsonType& j, EnumType& e)
{
    using underlying_type = typename std::underlying_type<EnumType>::type;
    // get_arithmetic_value() does not accept boolean_t; read the number that to_json() wrote instead
    using value_type = typename std::conditional<std::is_same<underlying_type, typename json_type_of_t<BasicJsonType>::boolean_t>::value,
          typename json_type_of_t<BasicJsonType>::number_unsigned_t, underlying_type>::type;
    value_type val;
    get_arithmetic_value(j, val);
    e = static_cast<EnumType>(bool_aware_static_cast<underlying_type>(val));
}
#endif  // JSON_DISABLE_ENUM_SERIALIZATION

// forward_list doesn't have an insert method
template<typename BasicJsonType, typename T, typename Allocator,
         enable_if_t<is_getable<json_type_of_t<BasicJsonType>, T>::value, int> = 0>
inline void from_json(const BasicJsonType& j, std::forward_list<T, Allocator>& l)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        throw_type_must_be("array", j);
    }
    l.clear();
    auto pos = l.before_begin();
    for (const auto& elem : array_elements(j))
    {
        pos = l.insert_after(pos, elem.template get<T>());
    }
}

// valarray doesn't have an insert method
template<typename BasicJsonType, typename T,
         enable_if_t<is_getable<json_type_of_t<BasicJsonType>, T>::value, int> = 0>
inline void from_json(const BasicJsonType& j, std::valarray<T>& l)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        throw_type_must_be("array", j);
    }
    l.resize(j.size());
    std::size_t i = 0;
    for (const auto& elem : array_elements(j))
    {
        l[i++] = elem.template get<T>();
    }
}

// element is not itself a C array: read it directly
template<typename BasicJsonType, typename T>
auto from_json_c_array_element(const BasicJsonType& j, T& e)
-> decltype(e = j.template get<T>(), void())
{
    e = j.template get<T>();
}

// element is itself a C array: recurse one dimension at a time, so any rank is supported
template<typename BasicJsonType, typename T, std::size_t N>
void from_json_c_array_element(const BasicJsonType& j, T (&arr)[N])  // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        // Preserve at()'s type_error.304 and diagnostic context for non-arrays.
        static_cast<void>(j.at(std::size_t{0}));
    }
    // Traverse in order: indexing a view repeatedly would rescan its subtrees.
    const auto& elements = array_elements(j);
    std::size_t i = 0;
    for (auto it = elements.begin(); i < N && it != elements.end(); ++it)
    {
        from_json_c_array_element(*it, arr[i++]);
    }
    if (JSON_HEDLEY_UNLIKELY(i < N))
    {
        // Report the first missing element with at()'s out_of_range.401,
        // after converting the available elements as the indexed loop did.
        static_cast<void>(j.at(i));
    }
}

template<typename BasicJsonType, typename T, std::size_t N>
auto from_json(const BasicJsonType& j, T (&arr)[N])  // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
-> decltype(j.template get<typename std::remove_all_extents<T>::type>(), void())
{
    from_json_c_array_element(j, arr);
}

// (for a view, array_t is read element by element below)
template<typename BasicJsonType, enable_if_not_view_t<BasicJsonType> = 0>
inline void from_json_array_impl(const BasicJsonType& j, typename BasicJsonType::array_t& arr, priority_tag<3> /*unused*/)
{
    arr = *j.template get_ptr<const typename BasicJsonType::array_t*>();
}

// fill a std::array from the JSON array j: the size is checked once and the
// elements are read in order, so a short array converts the elements it has and
// then throws the out_of_range error at() would throw for the first missing one
template<typename BasicJsonType, typename T, std::size_t N, enable_if_not_view_t<BasicJsonType> = 0>
void from_json_std_array(const BasicJsonType& j, std::array<T, N>& arr)
{
    const auto& inner_array = *j.template get_ptr<const typename BasicJsonType::array_t*>();
    const std::size_t size = (std::min)(N, inner_array.size());
    for (std::size_t i = 0; i < size; ++i)
    {
        arr[i] = inner_array[i].template get<T>();
    }
    if (JSON_HEDLEY_UNLIKELY(size < N))
    {
        static_cast<void>(j.at(size));
    }
}

// (a view has no random access to the elements: they are read in order)
template<typename View, typename T, std::size_t N, enable_if_t<is_json_view<View>::value, int> = 0>
void from_json_std_array(const View& v, std::array<T, N>& arr)
{
    std::size_t size = 0;
    for (auto it = v.begin(); size < N && it != v.end(); ++it)
    {
        arr[size++] = (*it).template get<T>();
    }
    if (JSON_HEDLEY_UNLIKELY(size < N))
    {
        static_cast<void>(v.at(size));
    }
}

template<typename BasicJsonType, typename T, std::size_t N>
auto from_json_array_impl(const BasicJsonType& j, std::array<T, N>& arr,
                          priority_tag<2> /*unused*/)
-> decltype(j.template get<T>(), void())
{
    from_json_std_array(j, arr);
}

// reserve() is called through this pair (used for arrays and objects alike)
// so from_json_array_impl and the object from_json have a single body for both
// containers that support reserve() and those that don't.
template<typename ConstructibleContainerType>
auto reserve_if_possible(ConstructibleContainerType& c, typename ConstructibleContainerType::size_type size, priority_tag<1> /*unused*/)
-> decltype(c.reserve(size), void())
{
    c.reserve(size);
}

template<typename ConstructibleContainerType>
void reserve_if_possible(ConstructibleContainerType& /*c*/, std::size_t /*size*/, priority_tag<0> /*unused*/)
{}

// append through push_back() where available; containers without it (such as
// std::set) fall back to insert(end(), ...), which is what std::inserter did
template<typename ConstructibleArrayType, typename ValueType>
auto from_json_array_append(ConstructibleArrayType& arr, ValueType&& value, priority_tag<1> /*unused*/)
-> decltype(arr.push_back(std::forward<ValueType>(value)), void())
{
    arr.push_back(std::forward<ValueType>(value));
}

template<typename ConstructibleArrayType, typename ValueType>
void from_json_array_append(ConstructibleArrayType& arr, ValueType&& value, priority_tag<0> /*unused*/)
{
    using std::end;
    arr.insert(end(arr), std::forward<ValueType>(value));
}

template<typename BasicJsonType, typename ConstructibleArrayType,
         enable_if_t<
             std::is_assignable<ConstructibleArrayType&, ConstructibleArrayType>::value,
             int> = 0>
auto from_json_array_impl(const BasicJsonType& j, ConstructibleArrayType& arr, priority_tag<1> /*unused*/)
-> decltype(
    j.template get<typename ConstructibleArrayType::value_type>(),
    void())
{
    ConstructibleArrayType ret;
    reserve_if_possible(ret, j.size(), priority_tag<1> {});
    for (const auto& elem : array_elements(j))
    {
        // get<BasicJsonType>() returns *this, this won't call a from_json
        // method when value_type is BasicJsonType
        from_json_array_append(ret, elem.template get<typename ConstructibleArrayType::value_type>(), priority_tag<1> {});
    }
    arr = std::move(ret);
}

template < typename BasicJsonType, typename ConstructibleArrayType,
           enable_if_t <
               is_constructible_array_type<json_type_of_t<BasicJsonType>, ConstructibleArrayType>::value&&
               !is_constructible_object_type<json_type_of_t<BasicJsonType>, ConstructibleArrayType>::value&&
               !is_constructible_string_type<json_type_of_t<BasicJsonType>, ConstructibleArrayType>::value&&
               !std::is_same<ConstructibleArrayType, typename json_type_of_t<BasicJsonType>::binary_t>::value&&
               !is_compatible_binary_type<json_type_of_t<BasicJsonType>, ConstructibleArrayType>::value&&
               !is_basic_json<ConstructibleArrayType>::value,
               int > = 0 >
auto from_json(const BasicJsonType& j, ConstructibleArrayType& arr)
-> decltype(from_json_array_impl(j, arr, priority_tag<3> {}),
j.template get<typename ConstructibleArrayType::value_type>(),
void())
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        throw_type_must_be("array", j);
    }

    from_json_array_impl(j, arr, priority_tag<3> {});
}

template < typename BasicJsonType, typename T, std::size_t... Idx >
std::array<T, sizeof...(Idx)> from_json_inplace_array_impl(const BasicJsonType& j,
                     identity_tag<std::array<T, sizeof...(Idx)>> /*unused*/, index_sequence<Idx...> /*unused*/)
{
    return { { j.at(Idx).template get<T>()... } };
}

// std::is_trivial is deprecated in C++26 (see binary_writer::to_char_type);
// a struct rather than an alias, as astyle indents an #ifdef block of aliases
// the loop below default-constructs and move-assigns the elements; a trivial type
// may still have either operation deleted, so make sure that both are available
template<typename T>
struct is_trivial_element
#ifdef JSON_HAS_CPP_26
    : conjunction<std::is_trivially_copyable<T>, std::is_trivially_default_constructible<T>, std::is_move_assignable<T>>
#else
    : conjunction<std::is_trivial<T>, std::is_default_constructible<T>, std::is_move_assignable<T>>
#endif
{};

// the element type may not be default constructible: construct every element
// in place (a pack expansion that is unrolled N times)
template<typename BasicJsonType, typename T, std::size_t N>
std::array<T, N> from_json_make_array(const BasicJsonType& j, identity_tag<std::array<T, N>> tag,
                                      std::false_type /*is_trivial_element*/)
{
    return from_json_inplace_array_impl(j, tag, make_index_sequence<N> {});
}

// a trivial element type cannot tell default construction plus assignment from
// construction in place, so use a loop instead of unrolling N conversions
template<typename BasicJsonType, typename T, std::size_t N>
std::array<T, N> from_json_make_array(const BasicJsonType& j, identity_tag<std::array<T, N>> /*unused*/,
                                      std::true_type /*is_trivial_element*/)
{
    std::array<T, N> arr; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): every element is assigned or an exception is thrown
    from_json_std_array(j, arr);
    return arr;
}

template < typename BasicJsonType, typename T, std::size_t N >
auto from_json(const BasicJsonType& j, identity_tag<std::array<T, N>> tag)
-> decltype(from_json_inplace_array_impl(j, tag, make_index_sequence<N> {}))
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        throw_type_must_be("array", j);
    }

    return from_json_make_array(j, tag, is_trivial_element<T> {});
}

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, typename json_type_of_t<BasicJsonType>::binary_t& bin)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_binary()))
    {
        throw_type_must_be("binary", j);
    }

    bin = binary_value(j);
}

template < typename BasicJsonType, typename CompatibleArrayType,
           enable_if_t < is_compatible_binary_type<json_type_of_t<BasicJsonType>, CompatibleArrayType>::value,
                         int > = 0 >
inline void from_json(const BasicJsonType& j, CompatibleArrayType& bin)
{
    if (j.is_binary())
    {
        bin = static_cast<CompatibleArrayType>(binary_value(j));
    }
    else if (j.is_array())
    {
        from_json_array_impl(j, bin, priority_tag<3> {});
    }
    else
    {
        throw_type_must_be("binary or array", j);
    }
}

// the keys of the source are sorted for the usual object types, so hinting the
// end makes every insertion constant-time (for containers that order their keys
// the same way); containers without emplace_hint() (such as ordered_map) fall
// back to emplace()
template<typename ConstructibleObjectType, typename Key, typename Value>
auto from_json_object_emplace(ConstructibleObjectType& obj, Key&& key, Value&& value, priority_tag<1> /*unused*/)
-> decltype(obj.emplace_hint(obj.end(), std::forward<Key>(key), std::forward<Value>(value)), void())
{
    obj.emplace_hint(obj.end(), std::forward<Key>(key), std::forward<Value>(value));
}

template<typename ConstructibleObjectType, typename Key, typename Value>
void from_json_object_emplace(ConstructibleObjectType& obj, Key&& key, Value&& value, priority_tag<0> /*unused*/)
{
    obj.emplace(std::forward<Key>(key), std::forward<Value>(value));
}

// a member of a view's object: a later member with the same key replaces an
// earlier one, as parse() keeps the last value of a repeated key (containers
// without operator[] or with non-assignable mapped types keep the first)
template<typename ConstructibleObjectType, typename Key, typename Value,
         enable_if_t<std::is_default_constructible<typename ConstructibleObjectType::mapped_type>::value, int> = 0>
auto from_json_object_assign(ConstructibleObjectType& obj, Key && key, Value && value, priority_tag<2> /*unused*/)
-> decltype(obj[std::forward<Key>(key)] = std::forward<Value>(value), void())
{
    obj[std::forward<Key>(key)] = std::forward<Value>(value);
}

// operator[] requires a default-constructible mapped type even when the
// assignment expression is well-formed. Look up the key before emplacing so
// a failed insertion cannot consume a move-only value needed for replacement.
// The decltype is unevaluated: operator[] only detects a unique-key map; its
// default-construction requirement is not instantiated here.
template<typename ConstructibleObjectType, typename Key, typename Value>
auto from_json_object_assign(ConstructibleObjectType& obj, Key&& key, Value&& value, priority_tag<1> /*unused*/)
-> decltype(obj[std::forward<Key>(key)] = std::forward<Value>(value),
            obj.find(key)->second = std::forward<Value>(value), void())
{
    const auto it = obj.find(key);
    if (it == obj.end())
    {
        obj.emplace(std::forward<Key>(key), std::forward<Value>(value));
    }
    else
    {
        it->second = std::forward<Value>(value);
    }
}

template<typename ConstructibleObjectType, typename Key, typename Value>
void from_json_object_assign(ConstructibleObjectType& obj, Key&& key, Value&& value, priority_tag<0> /*unused*/)
{
    obj.emplace(std::forward<Key>(key), std::forward<Value>(value));
}

// whether a JSON type's own object type can be copied as a whole: the member by
// member copy below neither takes over the state of a comparator nor, for types
// that are not known, anything else the object may hold
template<typename ObjectType>
struct is_copied_as_a_whole : is_nlohmann_ordered_map<ObjectType> {};

template<typename Key, typename T, typename Compare, typename Allocator>
struct is_copied_as_a_whole<std::map<Key, T, Compare, Allocator>> : std::is_empty<Compare> {};

// (only for object_t itself: a type derived from it is filled member by member)
template < typename BasicJsonType, typename ConstructibleObjectType, enable_if_t < !is_json_view<BasicJsonType>::value
           && std::is_same<ConstructibleObjectType, typename BasicJsonType::object_t>::value
           && is_copied_as_a_whole<ConstructibleObjectType>::value, int > = 0 >
void from_json_object_impl(const BasicJsonType& j, ConstructibleObjectType& ret, priority_tag<1> /*unused*/)
{
    ret = *j.template get_ptr<const typename BasicJsonType::object_t*>();
}

template<typename BasicJsonType, typename ConstructibleObjectType, enable_if_not_view_t<BasicJsonType> = 0>
void from_json_object_impl(const BasicJsonType& j, ConstructibleObjectType& ret, priority_tag<0> /*unused*/)
{
    const auto* inner_object = j.template get_ptr<const typename BasicJsonType::object_t*>();
    reserve_if_possible(ret, inner_object->size(), priority_tag<1> {});
    for (const auto& p : *inner_object)
    {
        from_json_object_emplace(ret, p.first, p.second.template get<typename ConstructibleObjectType::mapped_type>(), priority_tag<1> {});
    }
}

template<typename View, typename ConstructibleObjectType, enable_if_t<is_json_view<View>::value, int> = 0>
void from_json_object_impl(const View& v, ConstructibleObjectType& ret, priority_tag<0> /*unused*/)
{
    using string_t = typename View::basic_json_type::object_t::key_type;
    reserve_if_possible(ret, v.size(), priority_tag<1> {});
    for (const auto item : v.items())
    {
        const auto key = item.key();
        from_json_object_assign(ret, string_t(key.data(), key.size()), item.value().template get<typename ConstructibleObjectType::mapped_type>(), priority_tag<2> {});
    }
}

template<typename BasicJsonType, typename ConstructibleObjectType,
         enable_if_t<is_constructible_object_type<json_type_of_t<BasicJsonType>, ConstructibleObjectType>::value, int> = 0>
inline void from_json(const BasicJsonType& j, ConstructibleObjectType& obj)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_object()))
    {
        throw_type_must_be("object", j);
    }

    ConstructibleObjectType ret;
    from_json_object_impl(j, ret, priority_tag<1> {});
    obj = std::move(ret);
}

// overload for arithmetic types, not chosen for basic_json template arguments
// (BooleanType, etc.)
template < typename BasicJsonType, typename ArithmeticType,
           enable_if_t <
               std::is_arithmetic<ArithmeticType>::value&&
               !std::is_same<ArithmeticType, typename json_type_of_t<BasicJsonType>::number_unsigned_t>::value&&
               !std::is_same<ArithmeticType, typename json_type_of_t<BasicJsonType>::number_integer_t>::value&&
               !std::is_same<ArithmeticType, typename json_type_of_t<BasicJsonType>::number_float_t>::value&&
               !std::is_same<ArithmeticType, typename json_type_of_t<BasicJsonType>::boolean_t>::value,
               int > = 0 >
inline void from_json(const BasicJsonType& j, ArithmeticType& val)
{
    if (get_number_value(j, val))
    {
        return;
    }

    // unlike get_arithmetic_value(), a boolean is accepted here
    if (JSON_HEDLEY_UNLIKELY(!j.is_boolean()))
    {
        throw_type_must_be("number", j);
    }
    val = static_cast<ArithmeticType>(boolean_value(j));
}

template<typename BasicJsonType, typename Type>
detail::uncvref_t<Type> from_json_tuple_get_impl(BasicJsonType&& j, detail::identity_tag<Type> /*unused*/, detail::priority_tag<0> /*unused*/)
{
    return std::forward<BasicJsonType>(j).template get<detail::uncvref_t<Type>>();
}

template<typename BasicJsonType, typename Type,
         detail::enable_if_t<conjunction<is_basic_json<uncvref_t<BasicJsonType>>, is_compatible_reference_type<BasicJsonType, Type>>::value, int> = 0>
Type from_json_tuple_get_impl(BasicJsonType && j, detail::identity_tag<Type> /*unused*/, detail::priority_tag<1> /*unused*/)
{
    return std::forward<BasicJsonType>(j).template get_ref<Type>();
}

template<typename BasicJsonType, typename Type,
         detail::enable_if_t<std::is_arithmetic<uncvref_t<Type>>::value, int> = 0>
detail::uncvref_t<Type> from_json_tuple_get_impl(BasicJsonType && j, detail::identity_tag<Type> /*unused*/, detail::priority_tag<2> /*unused*/)
{
    return std::forward<BasicJsonType>(j).template get<detail::uncvref_t<Type>>();
}

template<std::size_t PTagValue, typename BasicJsonType, typename... Types>
using tuple_type = std::tuple < decltype(from_json_tuple_get_impl(std::declval<BasicJsonType>(), detail::identity_tag<Types> {}, detail::priority_tag<PTagValue> {}))... >;

// element idx of j, which the caller has found to be an array: only the bounds
// are left to check, and at() reports a missing element as before
template<typename BasicJsonType, enable_if_not_view_t<BasicJsonType> = 0>
const BasicJsonType & array_element(const BasicJsonType& j, const std::size_t idx)
{
    const auto& arr = array_elements(j);
    if (JSON_HEDLEY_LIKELY(idx < arr.size()))
    {
        return arr[static_cast<typename BasicJsonType::size_type>(idx)];
    }
    return j.at(static_cast<typename BasicJsonType::size_type>(idx));
}

// (a view has no random access to the elements)
template<typename View, enable_if_t<is_json_view<View>::value, int> = 0>
auto array_element(const View& v, const std::size_t idx) -> decltype(v.at(idx))
{
    return v.at(idx);
}

template<std::size_t PTagValue, typename... Args, typename BasicJsonType, std::size_t... Idx>
tuple_type<PTagValue, const BasicJsonType&, Args...> from_json_tuple_impl_base(const BasicJsonType& j, index_sequence<Idx...> /*unused*/)
{
    return tuple_type<PTagValue, const BasicJsonType&, Args...> {from_json_tuple_get_impl(j.at(Idx), detail::identity_tag<Args> {}, detail::priority_tag<PTagValue> {})...};
}

template<std::size_t PTagValue, typename BasicJsonType>
std::tuple<> from_json_tuple_impl_base(const BasicJsonType& /*unused*/, index_sequence<> /*unused*/)
{
    return {};
}

template < typename BasicJsonType, class A1, class A2 >
std::pair<A1, A2> from_json_tuple_impl(const BasicJsonType& j, identity_tag<std::pair<A1, A2>> /*unused*/, priority_tag<0> /*unused*/)
{
    return {array_element(j, 0).template get<A1>(),
            array_element(j, 1).template get<A2>()};
}

template<typename BasicJsonType, typename A1, typename A2>
inline void from_json_tuple_impl(const BasicJsonType& j, std::pair<A1, A2>& p, priority_tag<1> /*unused*/)
{
    p = from_json_tuple_impl(j, identity_tag<std::pair<A1, A2>> {}, priority_tag<0> {});
}

template<typename BasicJsonType, typename... Args>
std::tuple<Args...> from_json_tuple_impl(const BasicJsonType& j, identity_tag<std::tuple<Args...>> /*unused*/, priority_tag<2> /*unused*/)
{
    static_assert(conjunction<disjunction<negation<std::is_reference<Args>>, conjunction<is_basic_json<BasicJsonType>, is_compatible_reference_type<const BasicJsonType&, Args>>>...>::value,
                  "Can not return a tuple containing references to types not contained in a Json, try Json::get_to()");
    return from_json_tuple_impl_base<1, Args...>(j, index_sequence_for<Args...> {});
}

template<typename BasicJsonType, typename... Args>
inline void from_json_tuple_impl(const BasicJsonType& j, std::tuple<Args...>& t, priority_tag<3> /*unused*/)
{
    t = from_json_tuple_impl_base<2, Args...>(j, index_sequence_for<Args...> {});
}

template<typename BasicJsonType, typename TupleRelated>
auto from_json(const BasicJsonType& j, TupleRelated&& t)
-> decltype(from_json_tuple_impl(j, std::forward<TupleRelated>(t), priority_tag<3> {}))
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        throw_type_must_be("array", j);
    }

    return from_json_tuple_impl(j, std::forward<TupleRelated>(t), priority_tag<3> {});
}

// shared body for std::map/std::unordered_map with a non-string Key: both
// containers are read from an array of [key, value] pairs the same way
template<typename BasicJsonType, typename MapType>
void from_json_pair_array_to_map(const BasicJsonType& j, MapType& m)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
    {
        throw_type_must_be("array", j);
    }
    m.clear();
    for (const auto& p : array_elements(j))
    {
        if (JSON_HEDLEY_UNLIKELY(!p.is_array()))
        {
            throw_type_must_be("array", p);
        }
        // the keys are sorted if a std::map wrote them: hint the end
        from_json_object_emplace(m, array_element(p, 0).template get<typename MapType::key_type>(), array_element(p, 1).template get<typename MapType::mapped_type>(), priority_tag<1> {});
    }
}

// an enum-keyed map is read from an object or an array of [key, value] pairs;
// return true if j is an object, false if an array (read by caller), throw otherwise
template<typename JsonType>
inline bool check_enum_keyed_object_or_array(const JsonType& j)
{
    if (j.is_array())
    {
        return false;
    }
    if (JSON_HEDLEY_UNLIKELY(!j.is_object()))
    {
        throw_type_must_be("array or object", j);
    }
    return true;
}

// read a map with enum keys from an object, using the enum's own from_json for
// the keys (e.g., from NLOHMANN_JSON_SERIALIZE_ENUM); this is the form written
// with JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS
template<typename BasicJsonType, typename Map, enable_if_not_view_t<BasicJsonType> = 0>
inline bool from_json_enum_keyed_object(const BasicJsonType& j, Map& m, std::true_type /*key is enum*/)
{
    if (!check_enum_keyed_object_or_array(j))
    {
        return false;
    }
    m.clear();
    for (const auto& p : *j.template get_ptr<const typename BasicJsonType::object_t*>())
    {
        m.emplace(BasicJsonType(p.first).template get<typename Map::key_type>(), p.second.template get<typename Map::mapped_type>());
    }
    return true;
}

template<typename View, typename Map, enable_if_t<is_json_view<View>::value, int> = 0>
inline bool from_json_enum_keyed_object(const View& v, Map& m, std::true_type /*key is enum*/)
{
    using json_t = typename View::basic_json_type;
    if (!check_enum_keyed_object_or_array(v))
    {
        return false;
    }
    m.clear();
    for (const auto item : v.items())
    {
        const auto key = item.key();
        from_json_object_assign(m, json_t(typename json_t::string_t(key.data(), key.size())).template get<typename Map::key_type>(),
                                item.value().template get<typename Map::mapped_type>(), priority_tag<2> {});
    }
    return true;
}

template<typename BasicJsonType, typename Map>
inline bool from_json_enum_keyed_object(const BasicJsonType& /*j*/, Map& /*m*/, std::false_type /*key is enum*/)
{
    return false;
}

template < typename BasicJsonType, typename Key, typename Value, typename Compare, typename Allocator,
           typename = enable_if_t < !std::is_constructible <
                                        typename json_type_of_t<BasicJsonType>::string_t, Key >::value >>
void from_json(const BasicJsonType& j, std::map<Key, Value, Compare, Allocator>& m)
{
    // NOLINTNEXTLINE(modernize-type-traits) we use C++11
    if (from_json_enum_keyed_object(j, m, std::is_enum<Key> {}))
    {
        return;
    }
    from_json_pair_array_to_map(j, m);
}

template < typename BasicJsonType, typename Key, typename Value, typename Hash, typename KeyEqual, typename Allocator,
           typename = enable_if_t < !std::is_constructible <
                                        typename json_type_of_t<BasicJsonType>::string_t, Key >::value >>
void from_json(const BasicJsonType& j, std::unordered_map<Key, Value, Hash, KeyEqual, Allocator>& m)
{
    // NOLINTNEXTLINE(modernize-type-traits) we use C++11
    if (from_json_enum_keyed_object(j, m, std::is_enum<Key> {}))
    {
        return;
    }
    from_json_pair_array_to_map(j, m);
}

#if defined(__cpp_lib_char8_t)
// a std::u8string is read from a JSON string; the array of code units written by
// versions before 3.13.0 is still accepted
template<typename BasicJsonType, typename Tr, typename Allocator,
         enable_if_t<std::is_same<typename json_type_of_t<BasicJsonType>::string_t::value_type, char>::value, int> = 0>
inline void from_json(const BasicJsonType& j, std::basic_string<char8_t, Tr, Allocator>& s)
{
    if (j.is_string())
    {
        const auto& str = string_value(j);
        const char* const data = str.data();
        const std::size_t size = str.size();
        std::basic_string<char8_t, Tr, Allocator> ret(s.get_allocator());
        ret.resize(size);
        for (std::size_t i = 0; i < size; ++i)
        {
            ret[i] = static_cast<char8_t>(static_cast<unsigned char>(data[i]));
        }
        s = std::move(ret);
    }
    else if (j.is_array())
    {
        from_json_array_impl(j, s, priority_tag<3> {});
    }
    else
    {
        throw_type_must_be("string or array", j);
    }
}
#endif

#if JSON_HAS_FILESYSTEM || JSON_HAS_EXPERIMENTAL_FILESYSTEM

// Workaround for MSVC 19.51 (and possibly later): in large cpp files, the compiler may fail to resolve with generic has_from_json (issue #4996)
template<typename BasicJsonType>
struct has_from_json<BasicJsonType, std_fs::path, void> : std::true_type {};

template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, std_fs::path& p)
{
    if (JSON_HEDLEY_UNLIKELY(!j.is_string()))
    {
        throw_type_must_be("string", j);
    }
    const auto& s = string_value(j);
    // Checking for C++20 standard or later can be insufficient in case the
    // library support for char8_t is either incomplete or was disabled
    // altogether. Use the __cpp_lib_char8_t feature test instead.
#if defined(__cpp_lib_char8_t) && (__cpp_lib_char8_t >= 201907L)
    p = std_fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(s.data()), s.size()));
#else
    p = std_fs::u8path(s); // accepts UTF-8 encoded std::string in C++17, deprecated in C++20
#endif
}
#endif

namespace from_json_adl
{
// hides the library's from_json() overloads above (and the from_json object):
// a call from this namespace finds only the from_json() functions of the
// arguments' own namespaces and classes (ADL); the declaration is never viable
// and never defined (not "= delete", which GCC before 6 reports as a use)
struct hidden;
void from_json(const hidden&);

// a type no from_json() written for JSON values accepts: a from_json() that
// accepts it is not constrained to them (see has_view_from_json; it lives
// here, so that ADL finds no other from_json() for it)
struct probe
{};

struct fn
{
    template<typename SourceType, typename T>
    auto operator()(const SourceType& j, T&& val) const
    noexcept(noexcept(from_json(j, std::forward<T>(val))))
    -> decltype(from_json(j, std::forward<T>(val)))
    {
        return from_json(j, std::forward<T>(val));
    }
};
}  // namespace from_json_adl

// the sources whose from_json() is only looked up by ADL: the probe
template<typename T>
struct is_adl_only_from_json_source : std::is_same<T, from_json_adl::probe> {};

struct from_json_fn
{
    template<typename BasicJsonType, typename T,
             enable_if_t<negation<is_adl_only_from_json_source<BasicJsonType>>::value, int> = 0>
    auto operator()(const BasicJsonType& j, T && val) const
    noexcept(noexcept(from_json(j, std::forward<T>(val))))
    -> decltype(from_json(j, std::forward<T>(val)))
    {
        return from_json(j, std::forward<T>(val));
    }

    template<typename SourceType, typename T,
             enable_if_t<is_adl_only_from_json_source<SourceType>::value, int> = 0>
    auto operator()(const SourceType& j, T && val) const
    noexcept(noexcept(from_json_adl::fn {}(j, std::forward<T>(val))))
    -> decltype(from_json_adl::fn {}(j, std::forward<T>(val)))
    {
        return from_json_adl::fn {}(j, std::forward<T>(val));
    }
};

// Whether JSONSerializer::from_json(view, T&) reads T from a view (of
// <nlohmann/json_view.hpp>) directly: it must accept the view but not the
// probe. An unconstrained from_json() template (written for basic_json, but
// accepting anything) is thus not called with a view, nor are the library's
// own conversions; the view converts such types through materialize().
template<typename Serializer, typename SourceType, typename T>
using serializer_from_json_t = decltype(Serializer::from_json(std::declval<const SourceType&>(), std::declval<T&>()));

template<typename Serializer, typename View, typename T>
struct has_view_from_json
    : conjunction < is_detected<serializer_from_json_t, Serializer, View, T>,
      negation<is_detected<serializer_from_json_t, Serializer, from_json_adl::probe, T>>> {};

// the base part of a type of the NLOHMANN_DEFINE_DERIVED_TYPE_* macros: from a
// view through its get_to(), which reads the base from the view where the
// base's from_json() accepts views, and from materialize() otherwise
template<typename BasicJsonType, typename T, enable_if_t<is_basic_json<BasicJsonType>::value, int> = 0>
void from_json_base(const BasicJsonType& j, T& base)
{
    from_json_fn {}(j, base);
}

template<typename View, typename T, enable_if_t<is_json_view<View>::value, int> = 0>
void from_json_base(const View& v, T& base)
{
    v.get_to(base);
}

// a value as an exception message shows it (invalid UTF-8 replaced; the
// strings of a view are always valid UTF-8)
template<typename BasicJsonType, enable_if_t<is_basic_json<BasicJsonType>::value, int> = 0>
typename BasicJsonType::string_t from_json_dump(const BasicJsonType& j)
{
    return j.dump(-1, ' ', false, error_handler_t::replace);
}

template<typename View, enable_if_t<is_json_view<View>::value, int> = 0>
typename View::string_t from_json_dump(const View& v)
{
    return v.dump();
}

}  // namespace detail

#ifndef JSON_HAS_CPP_17
/// namespace to hold default `from_json` function
/// to see why this is required:
/// http://www.open-std.org/jtc1/sc22/wg21/docs/papers/2015/n4381.html
namespace // NOLINT(cert-dcl59-cpp,fuchsia-header-anon-namespaces,google-build-namespaces,misc-anonymous-namespace-in-header)
{
#endif
JSON_INLINE_VARIABLE constexpr const auto& from_json = // NOLINT(misc-definitions-in-headers)
    detail::static_const<detail::from_json_fn>::value;
#ifndef JSON_HAS_CPP_17
}  // namespace
#endif

NLOHMANN_JSON_NAMESPACE_END
