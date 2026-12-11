//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <nlohmann/detail/macro_scope.hpp> // JSON_HAS_CPP_17
#ifdef JSON_HAS_CPP_17
    #include <optional> // optional
#endif

#include <cstddef> // ptrdiff_t
#include <functional> // hash
#include <iterator> // begin, end, distance, make_move_iterator, move_iterator
#include <memory> // allocator_traits
#include <string> //  basic_string, char_traits
#include <tuple> // tuple, get
#include <type_traits> // false_type, is_same, is_constructible, is_floating_point, is_enum, underlying_type
#include <unordered_set> // unordered_set
#include <utility> // move, forward, declval, pair
#include <valarray> // valarray
#include <vector> // vector

#include <nlohmann/detail/exceptions.hpp>
#include <nlohmann/detail/iterators/iteration_proxy.hpp>
#include <nlohmann/detail/meta/cpp_future.hpp>
#include <nlohmann/detail/meta/std_fs.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/value_t.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

//////////////////
// constructors //
//////////////////

/*
 * Note all external_constructor<>::construct functions need to store the new
 * value with j.replace_value(), which destroys the old one to avoid a memory
 * leak in case j contains an allocated value (e.g., a string). See bug issue
 * https://github.com/nlohmann/json/issues/2865 for more information.
 *
 * A value that has to be allocated is created before the old one is destroyed:
 * were it the other way around, an exception while creating the new value would
 * leave j with the type of the new value, but the pointer to the destroyed old one.
 */

// reference type of the elements of a const T
template<typename T>
using const_range_reference_t = decltype(*std::declval<iterator_t<const T>&>());

// a container that owns its elements propagates constness to them (deep
// constness): the elements of a const std::vector<std::string> are const. A
// non-owning range (a span, an iterator range) has shallow constness: a const
// span still gives mutable access to the elements it refers to. Moving from an
// rvalue of such a range would empty the storage it refers to, so the elements
// of an rvalue range are only moved if it has deep constness.
template<typename T>
using owns_its_elements = std::is_const<typename std::remove_reference<detected_t<const_range_reference_t, T>>::type>;

template<typename Iterator>
using is_mutable_iterator = std::integral_constant < bool,
      !std::is_const<typename std::remove_reference<decltype(*std::declval<Iterator&>())>::type>::value >;

// a move iterator over the elements of an rvalue container that owns them,
// unless they are const (e.g., std::set): libstdc++ before GCC 5 defines the
// reference of a std::move_iterator as value_type&&, which cannot bind to a
// const element
template<typename Iterator>
std::move_iterator<Iterator> make_move_iterator_if_impl(const Iterator& it, std::true_type /*move*/)
{
    return std::make_move_iterator(it);
}

template<typename Iterator>
Iterator make_move_iterator_if_impl(const Iterator& it, std::false_type /*move*/)
{
    return it;
}

template<typename Container, typename Iterator>
using moves_elements = conjunction<owns_its_elements<Container>, is_mutable_iterator<Iterator>>;

template<typename Container, typename Iterator>
auto make_move_iterator_if_owned(const Iterator& it)
-> decltype(make_move_iterator_if_impl(it, moves_elements<Container, Iterator> {}))
{
    return make_move_iterator_if_impl(it, moves_elements<Container, Iterator> {});
}

template<value_t> struct external_constructor;

template<>
struct external_constructor<value_t::boolean>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::boolean_t b) noexcept
    {
        j.replace_value(value_t::boolean, b);
    }
};

template<>
struct external_constructor<value_t::string>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, const typename BasicJsonType::string_t& s)
    {
        const typename BasicJsonType::json_value value(s);
        j.replace_value(value_t::string, value);
    }

    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::string_t&& s)
    {
        const typename BasicJsonType::json_value value(std::move(s));
        j.replace_value(value_t::string, value);
    }

    template < typename BasicJsonType, typename CompatibleStringType,
               enable_if_t < !std::is_same<CompatibleStringType, typename BasicJsonType::string_t>::value,
                             int > = 0 >
    static void construct(BasicJsonType& j, const CompatibleStringType& str)
    {
        const typename BasicJsonType::json_value value(j.template create<typename BasicJsonType::string_t>(str));
        j.replace_value(value_t::string, value);
    }
};

template<>
struct external_constructor<value_t::binary>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, const typename BasicJsonType::binary_t& b)
    {
        const typename BasicJsonType::json_value value(b);
        j.replace_value(value_t::binary, value);
    }

    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::binary_t&& b)
    {
        const typename BasicJsonType::json_value value(std::move(b));
        j.replace_value(value_t::binary, value);
    }
};

template<>
struct external_constructor<value_t::number_float>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::number_float_t val) noexcept
    {
        j.replace_value(value_t::number_float, val);
    }
};

template<>
struct external_constructor<value_t::number_unsigned>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::number_unsigned_t val) noexcept
    {
        j.replace_value(value_t::number_unsigned, val);
    }
};

template<>
struct external_constructor<value_t::number_integer>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::number_integer_t val) noexcept
    {
        j.replace_value(value_t::number_integer, val);
    }
};

template<>
struct external_constructor<value_t::array>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, const typename BasicJsonType::array_t& arr)
    {
        const typename BasicJsonType::json_value value(arr);
        j.replace_value(value_t::array, value);
    }

    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::array_t&& arr)
    {
        const typename BasicJsonType::json_value value(std::move(arr));
        j.replace_value(value_t::array, value);
    }

    template < typename BasicJsonType, typename CompatibleArrayType,
               enable_if_t < !std::is_same<CompatibleArrayType, typename BasicJsonType::array_t>::value
#if JSON_HAS_RANGE_VIEW_CONVERSION
                             && !is_compatible_range_view<CompatibleArrayType>::value
#endif
                             , int > = 0 >
    static void construct(BasicJsonType& j, const CompatibleArrayType& arr)
    {
        using std::begin;
        using std::end;

        const typename BasicJsonType::json_value value(j.template create<typename BasicJsonType::array_t>(begin(arr), end(arr)));
        j.replace_value(value_t::array, value);
    }

    /// an rvalue container: move its elements if it owns them
    template<typename BasicJsonType, typename CompatibleArrayType>
    static void construct_moving(BasicJsonType& j, CompatibleArrayType& arr)
    {
        using std::begin;
        using std::end;

        const typename BasicJsonType::json_value value(j.template create<typename BasicJsonType::array_t>(make_move_iterator_if_owned<CompatibleArrayType>(begin(arr)), make_move_iterator_if_owned<CompatibleArrayType>(end(arr))));
        j.replace_value(value_t::array, value);
    }

    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, const std::vector<bool>& arr)
    {
        const typename BasicJsonType::json_value value(j.template create<typename BasicJsonType::array_t>(arr.begin(), arr.end()));
        j.replace_value(value_t::array, value);
    }

    template<typename BasicJsonType, typename T,
             enable_if_t<std::is_convertible<T, BasicJsonType>::value, int> = 0>
    static void construct(BasicJsonType& j, const std::valarray<T>& arr)
    {
        const typename BasicJsonType::json_value value(j.template create<typename BasicJsonType::array_t>(std::begin(arr), std::end(arr)));
        j.replace_value(value_t::array, value);
    }

#if JSON_HAS_RANGE_VIEW_CONVERSION
    template<typename BasicJsonType, typename CompatibleArrayType,
             enable_if_t<is_compatible_range_view<std::remove_cvref_t<CompatibleArrayType>>::value, int> = 0>
    static void construct(BasicJsonType& j, CompatibleArrayType && arr)
    {
        // no range constructor: a view's begin() and end() may have different
        // types, and the view may only be iterable once
        typename BasicJsonType::array_t elements;
        for (auto&& x : std::forward<CompatibleArrayType>(arr))
        {
            elements.push_back(x);
        }
        const typename BasicJsonType::json_value value(std::move(elements));
        j.replace_value(value_t::array, value);
    }
#endif
};

/// an object type that appends members without checking whether the key is
/// new (e.g., ordered_map::emplace_new_key)
template<typename ObjectType>
using detect_emplace_new_key_t = decltype(std::declval<ObjectType&>().emplace_new_key(
                                     std::declval<const typename ObjectType::key_type&>(),
                                     std::declval<typename ObjectType::mapped_type>()));

/// whether std::hash can hash a key
template<typename Key>
using detect_std_hash_t = decltype(std::hash<Key>()(std::declval<const Key&>()));

// std::hash is only named once the object type appends by key: VS 2015
// static-asserts on std::hash of a type without one instead of reporting a
// substitution failure, so it cannot be named even in a detection idiom and
// the primary template alone reports not hashable on that compiler
template<typename ObjectType, bool = is_detected<detect_emplace_new_key_t, ObjectType>::value>
struct detect_hashable_object_key : std::false_type {};

#if !defined(_MSC_VER) || _MSC_VER != 1900
template<typename ObjectType>
struct detect_hashable_object_key<ObjectType, true>
    : is_detected<detect_std_hash_t, typename ObjectType::key_type> {};
#endif

/// how to build an object from an element range:
/// 0: the range constructor is enough: the object type drops repeated keys
///    itself (std::map), or the source cannot hold any (insert() reports
///    whether it inserted, as for std::map and std::unordered_map)
/// 1: the object type appends without a key check (ordered_map) and the
///    source can hold repeated keys (std::multimap, std::unordered_multimap):
///    append, and drop a repeated key found with a hash table
/// 2: like 1, but the key type has no std::hash: emplace one by one, so that
///    the object type's own (linear) key check drops repeated keys
template < typename ObjectType, typename Source,
           bool = is_detected<detect_emplace_new_key_t, ObjectType>::value &&
           !is_detected<insert_result_second_t, Source>::value >
struct object_range_kind : std::integral_constant < int, 0> {};
template<typename ObjectType, typename Source>
struct object_range_kind<ObjectType, Source, true>
    : std::integral_constant < int, detect_hashable_object_key<ObjectType>::value ? 1 : 2 > {};

template<>
struct external_constructor<value_t::object>
{
    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, const typename BasicJsonType::object_t& obj)
    {
        const typename BasicJsonType::json_value value(obj);
        j.replace_value(value_t::object, value);
    }

    template<typename BasicJsonType>
    static void construct(BasicJsonType& j, typename BasicJsonType::object_t&& obj)
    {
        const typename BasicJsonType::json_value value(std::move(obj));
        j.replace_value(value_t::object, value);
    }

    /// an rvalue container: move its values if it owns them
    template<typename BasicJsonType, typename CompatibleObjectType>
    static void construct_moving(BasicJsonType& j, CompatibleObjectType& obj)
    {
        using std::begin;
        using std::end;

        construct_range(j, make_move_iterator_if_owned<CompatibleObjectType>(begin(obj)), make_move_iterator_if_owned<CompatibleObjectType>(end(obj)),
                        object_range_kind<typename BasicJsonType::object_t, CompatibleObjectType> {});
    }

    template < typename BasicJsonType, typename CompatibleObjectType,
               enable_if_t < !std::is_same<CompatibleObjectType, typename BasicJsonType::object_t>::value, int > = 0 >
    static void construct(BasicJsonType& j, const CompatibleObjectType& obj)
    {
        using std::begin;
        using std::end;

        construct_range(j, begin(obj), end(obj),
                        object_range_kind<typename BasicJsonType::object_t, CompatibleObjectType> {});
    }

  private:
    /// hash of a member's position in an ordered object type's members
    template<typename ObjectType>
    struct member_position_hash
    {
        const ObjectType* container;
        std::size_t operator()(const std::size_t position) const noexcept
        {
            return std::hash<typename ObjectType::key_type> {}((container->begin() + static_cast<std::ptrdiff_t>(position))->first);
        }
    };

    /// equality of two member positions in an ordered object type's members
    template<typename ObjectType>
    struct member_position_equal
    {
        const ObjectType* container;
        bool operator()(const std::size_t a, const std::size_t b) const noexcept
        {
            return typename ObjectType::key_compare {}((container->begin() + static_cast<std::ptrdiff_t>(a))->first, (container->begin() + static_cast<std::ptrdiff_t>(b))->first);
        }
    };

    /// a member key that is already of the object type's key type passes
    /// through unchanged; any other key type is converted explicitly, so that
    /// keys that only convert explicitly to key_type still work (as they did
    /// with the object type's range constructor)
    ///
    /// the pass-through overload is only selected when the source key type is
    /// the object type's key type, so the returned reference is the caller's
    /// own key and never a temporary
    template<typename KeyType>
    static const KeyType& object_key(const KeyType& key)
    {
        return key; // NOLINT(bugprone-return-const-ref-from-parameter)
    }

    template < typename KeyType, typename SourceKey, enable_if_t < !std::is_same<KeyType, SourceKey>::value, int > = 0 >
    static KeyType object_key(const SourceKey& key)
    {
        return KeyType(key);
    }

    /// the object type's range constructor drops repeated keys, or the source
    /// cannot hold any
    template<typename BasicJsonType, typename Iterator>
    static void construct_range(BasicJsonType& j, Iterator first, Iterator last, std::integral_constant<int, 0> /*kind*/)
    {
        const typename BasicJsonType::json_value value(j.template create<typename BasicJsonType::object_t>(first, last));
        j.replace_value(value_t::object, value);
    }

    /// the source can hold repeated keys and the object type appends them all:
    /// append, and drop a repeated key to keep the first (as std::map does).
    /// Repeated keys are found with a hash table over the element positions in
    /// members, so that the keys are neither copied nor moved into it
    template<typename BasicJsonType, typename Iterator>
    static void construct_range(BasicJsonType& j, Iterator first, Iterator last, std::integral_constant<int, 1> /*kind*/)
    {
        using object_t = typename BasicJsonType::object_t;

        object_t members;
        const auto size = static_cast<std::size_t>(std::distance(first, last));
        std::unordered_set<std::size_t, member_position_hash<object_t>, member_position_equal<object_t>>
        positions(0, member_position_hash<object_t> {&members}, member_position_equal<object_t> {&members});
        positions.reserve(size);
        members.reserve(size);
        // a named reference type keeps astyle from spacing the cast's angle brackets
        using member_ref = decltype(*first) &&;
        for (; first != last; ++first)
        {
            auto&& member = *first;
            members.emplace_new_key(object_key<typename object_t::key_type>(member.first), static_cast<member_ref>(member).second);
            if (!positions.insert(members.size() - 1).second)
            {
                members.pop_back(); // a repeated key: keep the first
            }
        }
        const typename BasicJsonType::json_value value(std::move(members));
        j.replace_value(value_t::object, value);
    }

    /// like kind 1, but the key type has no std::hash: emplace one by one, so
    /// that the object type's own (linear) key check drops repeated keys
    template<typename BasicJsonType, typename Iterator>
    static void construct_range(BasicJsonType& j, Iterator first, Iterator last, std::integral_constant<int, 2> /*kind*/)
    {
        typename BasicJsonType::object_t members;
        members.reserve(static_cast<std::size_t>(std::distance(first, last)));
        // a named reference type keeps astyle from spacing the cast's angle brackets
        using member_ref = decltype(*first) &&;
        for (; first != last; ++first)
        {
            auto&& member = *first;
            members.emplace(object_key<typename BasicJsonType::object_t::key_type>(member.first), static_cast<member_ref>(member).second);
        }
        const typename BasicJsonType::json_value value(std::move(members));
        j.replace_value(value_t::object, value);
    }
};

/////////////
// to_json //
/////////////

#ifdef JSON_HAS_CPP_17
// whether storing the value of a std::optional<T> cannot throw; MSVC 2017
// evaluates std::is_nothrow_assignable as true even if T's to_json throws, so
// the exception would call std::terminate (#5642)
#if defined(_MSC_VER) && !defined(__clang__) && _MSC_VER < 1920
    template<typename BasicJsonType, typename T>
    using is_nothrow_optional_to_json = std::false_type;
#else
    template<typename BasicJsonType, typename T>
    using is_nothrow_optional_to_json = std::is_nothrow_assignable<BasicJsonType&, const T&>;
#endif

template<typename BasicJsonType, typename T,
         enable_if_t<std::is_constructible<BasicJsonType, T>::value, int> = 0>
void to_json(BasicJsonType& j, const std::optional<T>& opt) noexcept(is_nothrow_optional_to_json<BasicJsonType, T>::value)
{
    if (opt.has_value())
    {
        // explicit construction, as the conversion from a basic_json with a different
        // string type is explicit if JSON_USE_IMPLICIT_CONVERSIONS is 0 (#2649)
        j = BasicJsonType(*opt);
    }
    else
    {
        j = nullptr;
    }
}
#endif

template<typename BasicJsonType, typename T,
         enable_if_t<std::is_same<T, typename BasicJsonType::boolean_t>::value, int> = 0>
inline void to_json(BasicJsonType& j, T b) noexcept
{
    external_constructor<value_t::boolean>::construct(j, b);
}

template < typename BasicJsonType, typename BoolRef,
           enable_if_t <
               ((std::is_same<std::vector<bool>::reference, BoolRef>::value
                 && !std::is_same <std::vector<bool>::reference, typename BasicJsonType::boolean_t&>::value)
                || (std::is_same<std::vector<bool>::const_reference, BoolRef>::value
                    && !std::is_same <detail::uncvref_t<std::vector<bool>::const_reference>,
                                      typename BasicJsonType::boolean_t >::value))
               && std::is_convertible<const BoolRef&, typename BasicJsonType::boolean_t>::value, int > = 0 >
inline void to_json(BasicJsonType& j, const BoolRef& b) noexcept
{
    external_constructor<value_t::boolean>::construct(j, static_cast<typename BasicJsonType::boolean_t>(b));
}

template<typename BasicJsonType, typename CompatibleString,
         enable_if_t<std::is_constructible<typename BasicJsonType::string_t, CompatibleString>::value, int> = 0>
inline void to_json(BasicJsonType& j, const CompatibleString& s)
{
    external_constructor<value_t::string>::construct(j, s);
}

template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, typename BasicJsonType::string_t&& s)
{
    external_constructor<value_t::string>::construct(j, std::move(s));
}

template<typename BasicJsonType, typename FloatType,
         enable_if_t<std::is_floating_point<FloatType>::value, int> = 0>
inline void to_json(BasicJsonType& j, FloatType val) noexcept
{
    external_constructor<value_t::number_float>::construct(j, static_cast<typename BasicJsonType::number_float_t>(val));
}

template<typename BasicJsonType, typename CompatibleNumberUnsignedType,
         enable_if_t<is_compatible_integer_type<number_unsigned_overload_t<BasicJsonType>, CompatibleNumberUnsignedType>::value, int> = 0>
inline void to_json(BasicJsonType& j, CompatibleNumberUnsignedType val) noexcept
{
    external_constructor<value_t::number_unsigned>::construct(j, static_cast<typename BasicJsonType::number_unsigned_t>(val));
}

template<typename BasicJsonType, typename CompatibleNumberIntegerType,
         enable_if_t<is_compatible_number_integer_type<BasicJsonType, CompatibleNumberIntegerType>::value, int> = 0>
inline void to_json(BasicJsonType& j, CompatibleNumberIntegerType val) noexcept
{
    external_constructor<value_t::number_integer>::construct(j, static_cast<typename BasicJsonType::number_integer_t>(val));
}

#if !JSON_DISABLE_ENUM_SERIALIZATION
template<typename BasicJsonType, typename EnumType,
         enable_if_t<std::is_enum<EnumType>::value, int> = 0>
inline void to_json(BasicJsonType& j, EnumType e) noexcept
{
    using underlying_type = typename std::underlying_type<EnumType>::type;
    static constexpr value_t integral_value_t = std::is_unsigned<underlying_type>::value ? value_t::number_unsigned : value_t::number_integer;
    external_constructor<integral_value_t>::construct(j, bool_aware_static_cast<underlying_type>(e));
}
#endif  // JSON_DISABLE_ENUM_SERIALIZATION

template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, const std::vector<bool>& e)
{
    external_constructor<value_t::array>::construct(j, e);
}

template < typename BasicJsonType, typename CompatibleArrayType,
           enable_if_t < is_compatible_array_type<BasicJsonType,
                         CompatibleArrayType>::value&&
                         !is_compatible_object_type<BasicJsonType, CompatibleArrayType>::value&&
                         !is_compatible_string_type<BasicJsonType, CompatibleArrayType>::value&&
                         !std::is_same<typename BasicJsonType::binary_t, CompatibleArrayType>::value&&
                         !is_compatible_binary_type<BasicJsonType, CompatibleArrayType>::value&&
                         !is_basic_json<CompatibleArrayType>::value
#if JSON_HAS_RANGE_VIEW_CONVERSION
    && !is_compatible_range_view<CompatibleArrayType>::value
#endif
#if JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS
    && !is_enum_keyed_map<CompatibleArrayType>::value
#endif
                         ,
                         int > = 0 >
inline void to_json(BasicJsonType& j, const CompatibleArrayType& arr)
{
    external_constructor<value_t::array>::construct(j, arr);
}

// types that have a dedicated to_json overload and must not be treated as generic containers
template<typename T>
struct has_dedicated_to_json : std::false_type {};

#if JSON_HAS_FILESYSTEM || JSON_HAS_EXPERIMENTAL_FILESYSTEM
template<>
struct has_dedicated_to_json<std_fs::path> : std::true_type {};
#endif

#if defined(__cpp_lib_char8_t)
template<typename Tr, typename Allocator>
struct has_dedicated_to_json<std::basic_string<char8_t, Tr, Allocator>> : std::true_type {};
#endif

#if JSON_HAS_RANGE_VIEW_CONVERSION
template<typename T>
struct is_range_view_type : is_compatible_range_view<T> {};
#else
template<typename T>
struct is_range_view_type : std::false_type {};
#endif

#if JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS
template<typename T>
struct is_enum_keyed_map_type : is_enum_keyed_map<T> {};
#else
template<typename T>
struct is_enum_keyed_map_type : std::false_type {};
#endif

// rvalue (non-const) container: the generic to_json takes its elements by move
template<typename T>
using is_movable_container_rvalue = negation<disjunction<
                                    std::is_lvalue_reference<T>,
                                    std::is_const<T>,
                                    has_dedicated_to_json<T>,
                                    is_basic_json<T>,
                                    is_enum_keyed_map_type<T>,
                                    std::is_same<T, std::vector<bool>>>>;

// rvalue array-like containers; object types are ruled out before views are
// checked, as std::ranges::view<T> for the object_t of an ordered_json would
// need that ordered_json to be complete (GCC 11, see #3312)
template<typename BasicJsonType, typename T>
using is_rvalue_array_to_json = conjunction<is_movable_container_rvalue<T>,
      negation<is_compatible_object_type<BasicJsonType, T>>,
      negation<is_range_view_type<T>>,
      is_compatible_array_type<BasicJsonType, T>,
      negation<disjunction<
      std::is_same<T, typename BasicJsonType::array_t>,
      std::is_same<T, typename BasicJsonType::binary_t>,
      is_compatible_string_type<BasicJsonType, T>,
      is_compatible_binary_type<BasicJsonType, T>>>>;

// rvalue containers: their elements are moved instead of copied if the
// container owns them (see owns_its_elements)
template<typename BasicJsonType, typename CompatibleArrayType,
         enable_if_t<is_rvalue_array_to_json<BasicJsonType, CompatibleArrayType>::value, int> = 0>
inline void to_json(BasicJsonType& j, CompatibleArrayType && arr) // NOLINT(cppcoreguidelines-missing-std-forward)
{
    external_constructor<value_t::array>::construct_moving(j, arr);
}

#if JSON_HAS_RANGE_VIEW_CONVERSION
template < typename BasicJsonType, typename T,
           enable_if_t < is_compatible_range_view<std::remove_cvref_t<T>>::value
                         && !is_compatible_string_type<BasicJsonType, std::remove_cvref_t<T>>::value
                         && !is_compatible_object_type<BasicJsonType, std::remove_cvref_t<T>>::value
                         && !is_basic_json<std::remove_cvref_t<T>>::value, int > = 0 >
inline void to_json(BasicJsonType& j, T && arr)
{
    external_constructor<value_t::array>::construct(j, std::forward<T>(arr));
}
#endif

template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, const typename BasicJsonType::binary_t& bin)
{
    external_constructor<value_t::binary>::construct(j, bin);
}

template < typename BasicJsonType, typename CompatibleArrayType,
           enable_if_t < is_compatible_binary_type<BasicJsonType, CompatibleArrayType>::value,
                         int > = 0 >
inline void to_json(BasicJsonType& j, const CompatibleArrayType& bin)
{
    external_constructor<value_t::binary>::construct(j, typename BasicJsonType::binary_t(bin));
}

template<typename BasicJsonType, typename T,
         enable_if_t<std::is_convertible<T, BasicJsonType>::value, int> = 0>
inline void to_json(BasicJsonType& j, const std::valarray<T>& arr)
{
    external_constructor<value_t::array>::construct(j, std::move(arr));
}

template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, typename BasicJsonType::array_t&& arr)
{
    external_constructor<value_t::array>::construct(j, std::move(arr));
}

template < typename BasicJsonType, typename CompatibleObjectType,
           enable_if_t < is_compatible_object_type<BasicJsonType, CompatibleObjectType>::value&& !is_basic_json<CompatibleObjectType>::value, int > = 0 >
inline void to_json(BasicJsonType& j, const CompatibleObjectType& obj)
{
    external_constructor<value_t::object>::construct(j, obj);
}

#if JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS
// store a map with enum keys as an object, using the enum's own to_json for the
// keys (e.g., from NLOHMANN_JSON_SERIALIZE_ENUM); without the macro, such maps
// are stored as arrays of [key, value] pairs
template < typename BasicJsonType, typename EnumKeyedMap,
           enable_if_t < is_enum_keyed_map<EnumKeyedMap>::value&& !is_basic_json<EnumKeyedMap>::value, int > = 0 >
inline void to_json(BasicJsonType& j, const EnumKeyedMap& map)
{
    typename BasicJsonType::object_t obj;
    for (const auto& p : map)
    {
        BasicJsonType key = p.first;
        if (JSON_HEDLEY_UNLIKELY(!key.is_string()))
        {
            throw_type_must_be("string", key);
        }

        auto& key_string = *key.template get_ptr<typename BasicJsonType::string_t*>();
        if (JSON_HEDLEY_UNLIKELY(!obj.emplace(key_string, BasicJsonType(p.second)).second))
        {
            JSON_THROW(type_error::create(exception_id::enum_key_duplicate, concat("duplicate object key '", key_string, "'"), &key));
        }
    }
    external_constructor<value_t::object>::construct(j, std::move(obj));
}
#endif

// rvalue object-like containers (views have no key_type and mapped_type, so
// they are no compatible object type)
template<typename BasicJsonType, typename T>
using is_rvalue_object_to_json = conjunction<is_movable_container_rvalue<T>,
      negation<std::is_same<T, typename BasicJsonType::object_t>>,
      is_compatible_object_type<BasicJsonType, T>>;

template<typename BasicJsonType, typename CompatibleObjectType,
         enable_if_t<is_rvalue_object_to_json<BasicJsonType, CompatibleObjectType>::value, int> = 0>
inline void to_json(BasicJsonType& j, CompatibleObjectType && obj) // NOLINT(cppcoreguidelines-missing-std-forward)
{
    external_constructor<value_t::object>::construct_moving(j, obj);
}

template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, typename BasicJsonType::object_t&& obj)
{
    external_constructor<value_t::object>::construct(j, std::move(obj));
}

template <
    typename BasicJsonType, typename T, std::size_t N,
    enable_if_t < !std::is_constructible<typename BasicJsonType::string_t,
                  const T(&)[N]>::value, // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
                  int > = 0 >
inline void to_json(BasicJsonType& j, const T(&arr)[N]) // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
{
    external_constructor<value_t::array>::construct(j, arr);
}

template < typename BasicJsonType, typename T1, typename T2, enable_if_t < std::is_constructible<BasicJsonType, T1>::value&& std::is_constructible<BasicJsonType, T2>::value, int > = 0 >
inline void to_json(BasicJsonType& j, const std::pair<T1, T2>& p)
{
    j = { p.first, p.second };
}

// for https://github.com/nlohmann/json/pull/1134
template<typename BasicJsonType, typename T,
         enable_if_t<std::is_same<T, iteration_proxy_value<typename BasicJsonType::iterator>>::value, int> = 0>
inline void to_json(BasicJsonType& j, const T& b)
{
    j = { {b.key(), b.value()} };
}

template<typename BasicJsonType, typename Tuple, std::size_t... Idx>
inline void to_json_tuple_impl(BasicJsonType& j, const Tuple& t, index_sequence<Idx...> /*unused*/)
{
    j = { std::get<Idx>(t)... };
}

// A one-element braced list does not reliably wrap its element: with
// JSON_BRACE_INIT_COPY_SEMANTICS it copies it, which would serialize
// std::tuple<int>{5} as 5 rather than [5], and some compilers (e.g., Apple clang
// 15 and 16) copy an element that is itself a basic_json even without it, so
// std::tuple<json>{true} became true rather than [true]. Build what the default
// deduction builds instead: an object if the element is a [string, value] pair,
// a one-element array otherwise.
template<typename BasicJsonType, typename Tuple>
inline void to_json_tuple_impl(BasicJsonType& j, const Tuple& t, index_sequence<0> /*unused*/)
{
    BasicJsonType element(std::get<0>(t));
    // same test as the initializer-list constructor, including the cast that
    // keeps a string type constructible from 0 from selecting operator[](key)
    const bool is_member = element.is_array() && element.size() == 2
                           && element[static_cast<typename BasicJsonType::size_type>(0)].is_string();
    if (is_member)
    {
        j = BasicJsonType::object({std::move(element)});
    }
    else
    {
        j = BasicJsonType::array({std::move(element)});
    }
}

template<typename BasicJsonType, typename Tuple>
inline void to_json_tuple_impl(BasicJsonType& j, const Tuple& /*unused*/, index_sequence<> /*unused*/)
{
    using array_t = typename BasicJsonType::array_t;
    j = array_t();
}

template<typename BasicJsonType, typename T, enable_if_t<is_constructible_tuple<BasicJsonType, T>::value, int > = 0>
inline void to_json(BasicJsonType& j, const T& t)
{
    to_json_tuple_impl(j, t, make_index_sequence<std::tuple_size<T>::value> {});
}

// a std::u8string is a JSON string (it was an array of code units before 3.13.0);
// defined outside the std::filesystem guard so that the result does not depend
// on whether std::filesystem::path is supported
#if defined(__cpp_lib_char8_t)
template<typename BasicJsonType, typename Tr, typename Allocator>
inline void to_json(BasicJsonType& j, const std::basic_string<char8_t, Tr, Allocator>& s)
{
    using string_t = typename BasicJsonType::string_t;
    // char may alias any object; the code units are copied unchanged
    j = string_t(reinterpret_cast<const char*>(s.data()), s.size());
}
#endif

#if JSON_HAS_FILESYSTEM || JSON_HAS_EXPERIMENTAL_FILESYSTEM
// Workaround for MSVC 19.51 (and possibly later): in large cpp files, the compiler may fail to resolve with generic has_to_json (issue #4996)
template<typename BasicJsonType>
struct has_to_json<BasicJsonType, std_fs::path, void> : std::true_type {};

template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, const std_fs::path& p)
{
    // Returns either a std::string or a std::u8string depending whether library
    // support for char8_t is enabled.
    j = p.u8string();
}
#endif

struct to_json_fn
{
    template<typename BasicJsonType, typename T>
    auto operator()(BasicJsonType& j, T&& val) const noexcept(noexcept(to_json(j, std::forward<T>(val))))
    -> decltype(to_json(j, std::forward<T>(val)), void())
    {
        return to_json(j, std::forward<T>(val));
    }
};
}  // namespace detail

#ifndef JSON_HAS_CPP_17
/// namespace to hold default `to_json` function
/// to see why this is required:
/// http://www.open-std.org/jtc1/sc22/wg21/docs/papers/2015/n4381.html
namespace // NOLINT(cert-dcl59-cpp,fuchsia-header-anon-namespaces,google-build-namespaces,misc-anonymous-namespace-in-header)
{
#endif
JSON_INLINE_VARIABLE constexpr const auto& to_json = // NOLINT(misc-definitions-in-headers)
    detail::static_const<detail::to_json_fn>::value;
#ifndef JSON_HAS_CPP_17
}  // namespace
#endif

NLOHMANN_JSON_NAMESPACE_END
