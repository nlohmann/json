//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <map>
#include <memory>
#include <string>
#include <utility>

namespace
{
// An object type without capacity(), so the ignore-order lookup uses find().
// Its comparator can reverse the enumeration order of two equal objects.
template<class Key>
class reverse_key_less
{
  public:
    explicit reverse_key_less(const bool reverse = false) noexcept
        : m_reverse(reverse)
    {}

    bool operator()(const Key& lhs, const Key& rhs) const
    {
        return m_reverse ? rhs < lhs : lhs < rhs;
    }

  private:
    bool m_reverse = false;
};

template<class Key, class Value, class Compare, class Allocator>
class unordered_object_type : public std::map<Key, Value, reverse_key_less<Key>, Allocator>
{
  public:
    using base_type = std::map<Key, Value, reverse_key_less<Key>, Allocator>;
    using base_type::base_type;

    friend bool operator==(const unordered_object_type& lhs, const unordered_object_type& rhs)
    {
        if (lhs.size() != rhs.size())
        {
            return false;
        }
        return std::all_of(lhs.begin(), lhs.end(),
                           [&rhs](const typename base_type::value_type & entry)
        {
            const auto it = rhs.find(entry.first);
            return it != rhs.end() && it->second == entry.second;
        });
    }
};

using unordered_test_json = nlohmann::json::with_object_t<unordered_object_type>;

// key type whose < is case-insensitive but whose == is case-sensitive, so
// several keys can fall in one equivalence class of <
class case_key
{
  public:
    // not defaulted: Clang 3.4 and 3.5 reject that together with a default member initializer
    case_key() noexcept
        : m_value() // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    {}
    case_key(const char* value)
        : m_value(value)
    {}
    case_key(std::string value) noexcept
        : m_value(std::move(value))
    {}

    operator std::string() const
    {
        return m_value;
    }

#if JSON_DIAGNOSTICS
    const char* data() const noexcept
    {
        return m_value.data();
    }
#endif

    friend bool operator==(const case_key& lhs, const case_key& rhs) noexcept
    {
        return lhs.m_value == rhs.m_value;
    }

    friend bool operator<(const case_key& lhs, const case_key& rhs) noexcept
    {
        return std::lexicographical_compare(lhs.m_value.begin(), lhs.m_value.end(),
                                            rhs.m_value.begin(), rhs.m_value.end(),
                                            [](const unsigned char a, const unsigned char b)
        {
            return std::tolower(a) < std::tolower(b);
        });
    }

  private:
    std::string m_value;
};

// key type without operator<, so an ordered_map with this key uses find()
class no_less_key
{
  public:
    // not defaulted: Clang 3.4 and 3.5 reject that together with a default member initializer
    no_less_key() noexcept
        : m_value() // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    {}
    no_less_key(const char* value)
        : m_value(value)
    {}
    no_less_key(std::string value) noexcept
        : m_value(std::move(value))
    {}

    operator std::string() const
    {
        return m_value;
    }

#if JSON_DIAGNOSTICS
    const char* data() const noexcept
    {
        return m_value.data();
    }
#endif

    friend bool operator==(const no_less_key& lhs, const no_less_key& rhs) noexcept
    {
        return lhs.m_value == rhs.m_value;
    }

  private:
    std::string m_value;
};

// the allocators ordered_map uses for its entries, spelled once so astyle does
// not trip over a trailing '>>>'
template<class Value, class Allocator>
using case_alloc = typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const case_key, Value>>;

template<class Value, class Allocator>
using no_less_alloc = typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const no_less_key, Value>>;

template<class Key, class Value, class Compare, class Allocator>
using case_ordered_map = nlohmann::ordered_map<case_key, Value, Compare, case_alloc<Value, Allocator>>;
using case_test_json = nlohmann::json::with_object_t<case_ordered_map>;

template<class Key, class Value, class Compare, class Allocator>
using no_less_ordered_map = nlohmann::ordered_map<no_less_key, Value, Compare, no_less_alloc<Value, Allocator>>;
using no_less_test_json = nlohmann::json::with_object_t<no_less_ordered_map>;

template<class Json>
Json make_order_test_patch(Json value)
{
    using key_type = typename Json::object_t::key_type;
    Json operation = Json::object();
    operation[key_type("op")] = "test";
    operation[key_type("path")] = "";
    operation[key_type("value")] = std::move(value);
    Json patch = Json::array();
    patch.push_back(std::move(operation));
    return patch;
}

template<class Json>
Json wrap_in_arrays(Json value, const std::size_t depth)
{
    for (std::size_t i = 0; i < depth; ++i)
    {
        Json array = Json::array();
        array.push_back(std::move(value));
        value = std::move(array);
    }
    return value;
}
} // namespace

TEST_CASE("issue #6237 - JSON Patch test on an object type that uses find()")
{
    using key_type = unordered_test_json::object_t::key_type;
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const auto make_document = [](const bool reverse)
    {
        unordered_test_json doc = unordered_test_json::object_t(reverse_key_less<key_type>(reverse));
        doc[key_type("a")] = 1;
        doc[key_type("b")] = 2;
        return doc;
    };

    SECTION("below the recursion depth limit")
    {
        const auto doc = make_document(true);
        const auto value = make_document(false);
        const auto patch = make_order_test_patch(value);
        CHECK_NOTHROW(doc.patch(patch));

        unordered_test_json missing = unordered_test_json::object_t(reverse_key_less<key_type>(false));
        missing[key_type("a")] = 1;
        const auto failing_patch = make_order_test_patch(missing);
        CHECK_THROWS_AS(doc.patch(failing_patch), unordered_test_json::other_error);
    }

    SECTION("beyond the recursion depth limit")
    {
        const auto doc = wrap_in_arrays(make_document(true), beyond);
        const auto value = wrap_in_arrays(make_document(false), beyond);
        const auto patch = make_order_test_patch(value);
        CHECK_NOTHROW(doc.patch(patch));

        unordered_test_json missing = unordered_test_json::object_t(reverse_key_less<key_type>(false));
        missing[key_type("a")] = 1;
        const auto failing_patch = make_order_test_patch(wrap_in_arrays(missing, beyond));
        CHECK_THROWS_AS(doc.patch(failing_patch), unordered_test_json::other_error);
    }
}

TEST_CASE("issue #6237 - JSON Patch test on an ordered_map with a key type without operator<")
{
    using key_type = no_less_test_json::object_t::key_type;
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const auto make_document = [](const bool reverse)
    {
        no_less_test_json doc = no_less_test_json::object();
        if (reverse)
        {
            doc[key_type("b")] = 2;
            doc[key_type("a")] = 1;
        }
        else
        {
            doc[key_type("a")] = 1;
            doc[key_type("b")] = 2;
        }
        return doc;
    };

    SECTION("below the recursion depth limit")
    {
        const auto doc = make_document(true);
        const auto value = make_document(false);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(value)));
    }

    SECTION("beyond the recursion depth limit")
    {
        const auto doc = wrap_in_arrays(make_document(true), beyond);
        const auto value = wrap_in_arrays(make_document(false), beyond);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(value)));
    }
}

TEST_CASE("issue #6237 - JSON Patch test scans equivalent keys in an ordered_map")
{
    using key_type = case_test_json::object_t::key_type;
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const auto make_document = [](const bool reverse, const int second)
    {
        case_test_json doc = case_test_json::object();
        if (reverse)
        {
            doc[key_type("a")] = second;
            doc[key_type("A")] = 1;
        }
        else
        {
            doc[key_type("A")] = 1;
            doc[key_type("a")] = second;
        }
        return doc;
    };

    SECTION("below the recursion depth limit")
    {
        const auto doc = make_document(false, 2);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(make_document(true, 2))));
        CHECK_THROWS_AS(doc.patch(make_order_test_patch(make_document(true, 3))), case_test_json::other_error);
    }

    SECTION("beyond the recursion depth limit")
    {
        const auto doc = wrap_in_arrays(make_document(false, 2), beyond);
        const auto value = wrap_in_arrays(make_document(true, 2), beyond);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(value)));

        const auto failing = wrap_in_arrays(make_document(true, 3), beyond);
        CHECK_THROWS_AS(doc.patch(make_order_test_patch(failing)), case_test_json::other_error);
    }
}
