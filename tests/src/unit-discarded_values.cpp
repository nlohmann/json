//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// parse() returns a discarded value if exceptions are switched off or if a
// callback rejects the top-level value. Check what its member functions do.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;

#include <cstddef>
#include <tuple>
#include <utility>
#include <vector>

TEST_CASE("discarded values")
{
    const json discarded = json::parse("[", nullptr, false);
    REQUIRE(discarded.is_discarded());

    SECTION("capacity")
    {
        CHECK_FALSE(discarded.empty());
        CHECK(discarded.size() == 1);
        CHECK(discarded.max_size() == 1);
    }

    SECTION("modifiers")
    {
        json j = discarded;
        CHECK(j.is_discarded());

        j.clear();
        CHECK(j.is_discarded());

        CHECK_THROWS_WITH_AS(j.erase(j.begin()), "[json.exception.type_error.307] cannot use erase() with discarded", json::type_error&);
        CHECK_THROWS_WITH_AS(j.erase(j.begin(), j.end()), "[json.exception.type_error.307] cannot use erase() with discarded", json::type_error&);
    }

    SECTION("iterators")
    {
        const auto it = discarded.begin();
        CHECK(it != discarded.end());
        CHECK(&it[0] == &discarded);
        CHECK_THROWS_WITH_AS(it[1], "[json.exception.invalid_iterator.214] cannot get value", json::invalid_iterator&);
        CHECK_THROWS_WITH_AS(json(discarded.begin(), discarded.end()), "[json.exception.invalid_iterator.206] cannot construct with iterators from discarded", json::invalid_iterator&);
    }

    SECTION("conversion")
    {
        CHECK_THROWS_WITH_AS(discarded.get<int>(), "[json.exception.type_error.302] type must be number, but is discarded", json::type_error&);
        CHECK(discarded.dump() == "<discarded>");
    }

    SECTION("copies in containers")
    {
        const json array = json::array({1, discarded});
        const json copy = array; // NOLINT(performance-unnecessary-copy-initialization)
        CHECK(copy[1].is_discarded());

        const json object = {{"a", discarded}};
        const json object_copy = object; // NOLINT(performance-unnecessary-copy-initialization)
        CHECK(object_copy["a"].is_discarded());
    }

    SECTION("JSON Patch")
    {
        json j = {{"a", discarded}};
        CHECK_THROWS_AS(j.patch_inplace(json::parse(R"([{"op": "add", "path": "/a/b", "value": 1}])")), json::out_of_range&);
    }
}

TEST_CASE("subscript operator of iterators to primitive values")
{
    const std::vector<json> values = {"s", true, -1, 1u, 1.5, json::binary({1, 2})};
    for (const auto& value : values)
    {
        CAPTURE(value)
        const auto it = value.begin();
        CHECK(&it[0] == &value);
        CHECK_THROWS_WITH_AS(it[1], "[json.exception.invalid_iterator.214] cannot get value", json::invalid_iterator&);
    }
}

TEST_CASE("copy of an array with a discarded value")
{
    // containers below the recursion limit are copied in a different way
    for (const std::size_t depth :
            {
                static_cast<std::size_t>(1), nlohmann::detail::recursion_depth_limit() + 10
            })
    {
        CAPTURE(depth)
        json array = json::array({"string", json(json::value_t::discarded)});
        for (std::size_t i = 0; i < depth; ++i)
        {
            json outer = json::array();
            outer.push_back(std::move(array));
            array = std::move(outer);
        }

        const json copy = array;
        const json* innermost = &copy;
        for (std::size_t i = 0; i < depth; ++i)
        {
            innermost = &innermost->front();
        }
        REQUIRE(innermost->size() == 2);
        CHECK((*innermost)[0] == "string");
        CHECK((*innermost)[1].is_discarded());
    }
}

TEST_CASE("size of a binary value")
{
    // a binary value is a primitive value
    CHECK(json::binary({1, 2, 3}).size() == 1);
    CHECK_FALSE(json::binary({}).empty());
}

TEST_CASE("conversion of a tuple with one element")
{
    // only an array of a string and a value becomes an object
    CHECK(json(std::make_tuple(json({1}))) == json::array({json::array({1})}));
    CHECK(json(std::make_tuple(json({1, 2}))) == json::array({json::array({1, 2})}));
    CHECK(json(std::make_tuple(json({1, 2, 3}))) == json::array({json::array({1, 2, 3})}));
    CHECK(json(std::make_tuple(json(1))) == json::array({1}));
}

TEST_CASE("conversion of a binary value to a number")
{
    CHECK_THROWS_WITH_AS(json::binary({1}).get<int>(), "[json.exception.type_error.302] type must be number, but is binary", json::type_error&);
    CHECK_THROWS_WITH_AS(json::binary({1}).get<double>(), "[json.exception.type_error.302] type must be number, but is binary", json::type_error&);
}
