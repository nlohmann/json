//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
#include <nlohmann/json_view.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>

// The object types below are sorted by key, but are not the std::map that
// nlohmann::json uses: the JSON Patch "test" operation, equality beyond the
// recursion depth limit, diff() and json_view comparisons must tell them apart
// from object types that keep insertion order (ordered_json) or have no order.

namespace
{
// a stateless comparator, so every object orders its members the same way;
// it orders in reverse and ignores case, so equivalent keys need not be equal
struct reverse_case_less
{
    bool operator()(const std::string& lhs, const std::string& rhs) const
    {
        return std::lexicographical_compare(rhs.begin(), rhs.end(), lhs.begin(), lhs.end(),
                                            [](const unsigned char a, const unsigned char b)
        {
            return std::tolower(a) < std::tolower(b);
        });
    }
};

template<class Value, class Allocator>
using sorted_alloc = typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const std::string, Value>>;

// a std::map with its own comparator
template<class Key, class Value, class Compare, class Allocator>
class sorted_object_type : public std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>
{
  public:
    using base_type = std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>;
    using base_type::base_type;
};

// stands in for a vector-backed map sorted by key, such as
// boost::container::flat_map: it has key_comp() as well as capacity(), which
// is all the library looks at to classify it
template<class Key, class Value, class Compare, class Allocator>
class flat_sorted_object_type : public std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>
{
  public:
    using base_type = std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>;
    using base_type::base_type;

    typename base_type::size_type capacity() const noexcept
    {
        return this->size();
    }
};

using sorted_json = nlohmann::json::with_object_t<sorted_object_type>;
using flat_json = nlohmann::json::with_object_t<flat_sorted_object_type>;

// orders keys ascending or descending, as chosen when a map is created
class directed_less
{
  public:
    directed_less() = default;

    explicit directed_less(const bool descending) noexcept
        : m_descending(descending)
    {}

    bool operator()(const std::string& lhs, const std::string& rhs) const
    {
        return m_descending ? rhs < lhs : lhs < rhs;
    }

  private:
    bool m_descending = false;
};

// stands in for a hash map with capacity(), such as absl::flat_hash_map: two
// equal objects may enumerate their members in different orders (here
// ascending or descending, as chosen when the map is created), and operator==
// does not depend on that order
template<class Key, class Value, class Compare, class Allocator>
class hash_like_object_type : public std::map<std::string, Value, directed_less, sorted_alloc<Value, Allocator>>
{
  public:
    using base_type = std::map<std::string, Value, directed_less, sorted_alloc<Value, Allocator>>;
    using base_type::base_type;

    typename base_type::size_type capacity() const noexcept
    {
        return this->size();
    }

    friend bool operator==(const hash_like_object_type& lhs, const hash_like_object_type& rhs)
    {
        return lhs.size() == rhs.size() && std::all_of(lhs.begin(), lhs.end(), [&rhs](const typename base_type::value_type & entry)
        {
            const auto it = rhs.find(entry.first);
            return it != rhs.end() && it->second == entry.second;
        });
    }

    friend bool operator!=(const hash_like_object_type& lhs, const hash_like_object_type& rhs)
    {
        return !(lhs == rhs);
    }
};

using hash_like_json = nlohmann::json::with_object_t<hash_like_object_type>;

// the members "a" to "e", enumerated in ascending or descending order
hash_like_json make_hash_like_object(const bool descending)
{
    hash_like_json j = hash_like_json::object_t(directed_less(descending));
    for (const char* key :
            {"a", "b", "c", "d", "e"
            })
    {
        j[key] = key;
    }
    return j;
}

template<class Json>
Json make_test_patch(Json value)
{
    Json operation = Json::object();
    operation["op"] = "test";
    operation["path"] = "";
    operation["value"] = std::move(value);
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

TEST_CASE("object member order traits")
{
    using nlohmann::detail::is_key_sorted_map;
    using nlohmann::detail::is_ordered_map;

    using sorted = sorted_json::object_t;
    using flat = flat_json::object_t;

    // the object types the library ships keep their classification
    static_assert(is_key_sorted_map<nlohmann::json::object_t>::value, "json is sorted by key");
    static_assert(!is_ordered_map<nlohmann::json::object_t>::value, "json is not insertion-ordered");
    static_assert(!is_key_sorted_map<nlohmann::ordered_json::object_t>::value, "ordered_json is not sorted by key");
    static_assert(is_ordered_map<nlohmann::ordered_json::object_t>::value, "ordered_json is insertion-ordered");

    CHECK(is_key_sorted_map<sorted>::value);
    CHECK_FALSE(is_ordered_map<sorted>::value);

    // capacity() alone does not make a map insertion-ordered
    CHECK(is_key_sorted_map<flat>::value);
    CHECK_FALSE(is_ordered_map<flat>::value);

    // capacity() without random-access iterators: a hash map, not insertion-ordered
    CHECK_FALSE(is_key_sorted_map<hash_like_json::object_t>::value);
    CHECK_FALSE(is_ordered_map<hash_like_json::object_t>::value);

    // no key_comp(): neither sorted nor insertion-ordered
    CHECK_FALSE(is_key_sorted_map<std::unordered_map<std::string, int>>::value);
    CHECK_FALSE(is_ordered_map<std::unordered_map<std::string, int>>::value);

    // equivalent keys keep insertion order
    CHECK_FALSE(is_key_sorted_map<std::multimap<std::string, int>>::value);

    // two objects may be ordered differently
    CHECK_FALSE(is_key_sorted_map<std::map<std::string, int, std::function<bool(const std::string&, const std::string&)>>>::value);
    CHECK_FALSE(is_key_sorted_map<std::map<std::string, int, bool(*)(const std::string&, const std::string&)>>::value);
}

TEST_CASE_TEMPLATE("object types sorted by key", Json, sorted_json, flat_json)
{
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    Json doc = Json::object();
    doc["a"] = 1;
    doc["b"] = 2;
    doc["c"] = {{"x", 1}, {"y", 2}};

    Json same = Json::object();
    same["c"] = {{"y", 2}, {"x", 1}};
    same["b"] = 2;
    same["a"] = 1;

    // the same keys up to case: equivalent to the comparator, but not equal
    Json other_case = Json::object();
    other_case["A"] = 1;
    other_case["b"] = 2;
    other_case["c"] = {{"x", 1}, {"y", 2}};

    Json other_key = Json::object();
    other_key["a"] = 1;
    other_key["b"] = 2;
    other_key["d"] = {{"x", 1}, {"y", 2}};

    SECTION("JSON Patch test below the recursion depth limit")
    {
        CHECK_NOTHROW(doc.patch(make_test_patch(same)));
        CHECK_THROWS_AS(doc.patch(make_test_patch(other_case)), typename Json::other_error);
        CHECK_THROWS_AS(doc.patch(make_test_patch(other_key)), typename Json::other_error);
    }

    SECTION("JSON Patch test beyond the recursion depth limit")
    {
        const Json deep = wrap_in_arrays(doc, beyond);
        CHECK_NOTHROW(deep.patch(make_test_patch(wrap_in_arrays(same, beyond))));
        CHECK_THROWS_AS(deep.patch(make_test_patch(wrap_in_arrays(other_case, beyond))), typename Json::other_error);
        CHECK_THROWS_AS(deep.patch(make_test_patch(wrap_in_arrays(other_key, beyond))), typename Json::other_error);
    }

    SECTION("equality below and beyond the recursion depth limit")
    {
        CHECK(doc == same);
        CHECK_FALSE(doc == other_case);
        CHECK_FALSE(doc == other_key);
        CHECK(wrap_in_arrays(doc, beyond) == wrap_in_arrays(same, beyond));
        CHECK_FALSE(wrap_in_arrays(doc, beyond) == wrap_in_arrays(other_case, beyond));
        CHECK_FALSE(wrap_in_arrays(doc, beyond) == wrap_in_arrays(other_key, beyond));
    }

    SECTION("diff adds a key between existing ones")
    {
        Json source = Json::object();
        source["a"] = 1;
        source["c"] = 3;
        Json target = source;
        target["b"] = 2;

        const Json patch = Json::diff(source, target);
        CHECK(source.patch(patch) == target);
        REQUIRE(patch.size() == 1);
        CHECK(patch[0]["op"] == "add");
        CHECK(patch[0]["path"] == "/b");
    }

    SECTION("json_view compares members regardless of document order")
    {
        using document = nlohmann::basic_json_document<Json>;
        const document forward = document::parse(R"({"a": 1, "b": {"x": 1, "y": 2}})");
        const document backward = document::parse(R"({"b": {"y": 2, "x": 1}, "a": 1})");
        const Json value = Json::parse(R"({"b": {"y": 2, "x": 1}, "a": 1})");
        CHECK(forward.root() == backward.root());
        CHECK(forward.root() == value);
        CHECK(value == forward.root());
    }
}

TEST_CASE("object types with capacity() and no fixed member order")
{
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const hash_like_json ascending = make_hash_like_object(false);
    const hash_like_json descending = make_hash_like_object(true);
    REQUIRE(ascending.begin().key() == "a");
    REQUIRE(descending.begin().key() == "e");

    hash_like_json other_value = make_hash_like_object(true);
    other_value["c"] = 42;

    SECTION("equality below and beyond the recursion depth limit")
    {
        CHECK(descending == ascending);
        CHECK(wrap_in_arrays(descending, beyond) == wrap_in_arrays(ascending, beyond));
        CHECK(wrap_in_arrays(ascending, beyond) == wrap_in_arrays(descending, beyond));
        CHECK_FALSE(wrap_in_arrays(other_value, beyond) == wrap_in_arrays(ascending, beyond));
    }

    SECTION("JSON Patch test beyond the recursion depth limit")
    {
        const hash_like_json deep = wrap_in_arrays(descending, beyond);
        CHECK_NOTHROW(deep.patch(make_test_patch(wrap_in_arrays(ascending, beyond))));
        CHECK_THROWS_AS(deep.patch(make_test_patch(wrap_in_arrays(other_value, beyond))), hash_like_json::other_error);
    }

    SECTION("diff of equal objects is empty")
    {
        CHECK(hash_like_json::diff(descending, ascending).empty());
        CHECK(hash_like_json::diff(ascending, descending).empty());
    }

    SECTION("json_view compares members regardless of document order")
    {
        using document = nlohmann::basic_json_document<hash_like_json>;
        const document forward = document::parse(R"({"a": "a", "b": "b", "c": "c", "d": "d", "e": "e"})");
        CHECK(forward.root() == descending);
        CHECK(descending == forward.root());
        CHECK_FALSE(forward.root() == other_value);
    }
}
