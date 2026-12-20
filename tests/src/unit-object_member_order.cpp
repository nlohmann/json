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
