//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#include "object_member_order_types.hpp"

#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <unordered_map>

using object_member_order_test::flat_json;
using object_member_order_test::hash_like_json;
using object_member_order_test::make_hash_like_object;
using object_member_order_test::make_test_patch;
using object_member_order_test::sorted_json;
using object_member_order_test::wrap_in_arrays;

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
}

TEST_CASE_TEMPLATE("equivalent keys that are not equal", Json, sorted_json, flat_json)
{
    // the comparator ignores case, equality does not
    Json lower = Json::object();
    lower["key"] = 1;
    lower["b"] = 2;
    Json upper = Json::object();
    upper["KEY"] = 1;
    upper["b"] = 2;

    Json operation = Json::object();
    operation["op"] = "test";
    operation["path"] = "";
    operation["value"] = upper;
    CHECK_THROWS_AS(lower.patch(Json::array({operation})), typename Json::other_error&);
    operation["value"] = lower;
    CHECK(lower.patch(Json::array({operation})) == lower);

    // unflatten finds the members with the same comparator
    Json flat = Json::object();
    flat["/a/x"] = 1;
    flat["/a/y"] = 2;
    flat["/b/x"] = 3;
    const Json nested = flat.unflatten();
    CHECK(nested.size() == 2);
    CHECK(nested["a"]["y"] == 2);
    CHECK(nested.flatten() == flat);

    // add a member before, between, and after the others, and replace one
    Json object = Json::object();
    object["d"] = 1;
    object["f"] = 2;
    for (const char* path :
            {"/a", "/e", "/z", "/d"
            })
    {
        operation = Json::object();
        operation["op"] = "add";
        operation["path"] = path;
        operation["value"] = path;
        object.patch_inplace(Json::array({operation}));
        CHECK(object.at(path + 1) == path);
    }
    CHECK(object.size() == 5);

    // the same with operator[] for JSON pointers
    for (const char* path :
            {"/c", "/zz", "/c/b", "/c/a", "/c/b"
            })
    {
        const typename Json::json_pointer pointer(path);
        object[pointer] = nullptr;
        CHECK(object.at(pointer) == nullptr);
    }
    CHECK(object.size() == 7);
    CHECK(object["c"].size() == 2);
}
