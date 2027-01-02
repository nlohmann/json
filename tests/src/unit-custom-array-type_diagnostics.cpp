//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#ifdef JSON_DIAGNOSTICS
    #undef JSON_DIAGNOSTICS
#endif

#define JSON_DIAGNOSTICS 1

#include <nlohmann/json.hpp>

#include <deque>

// std::deque has no capacity() member function, so the parents of all elements
// must be updated whenever the array grows
using deque_json = nlohmann::json::with_array_t<std::deque>;

TEST_CASE("array type without capacity() and JSON_DIAGNOSTICS")
{
    deque_json j;
    j["a"] = {1, {{"b", "text"}}};
    j["a"][5] = "filled";
    j["a"].push_back({{"b", 2}});
    REQUIRE(j["a"].size() == 7);

    CHECK_THROWS_WITH_AS(j["a"][1]["b"].get<int>(), "[json.exception.type_error.302] (/a/1/b) type must be number, but is string", deque_json::type_error);
    CHECK_THROWS_WITH_AS(j["a"][4].get<int>(), "[json.exception.type_error.302] (/a/4) type must be number, but is null", deque_json::type_error);
    CHECK_THROWS_WITH_AS(j["a"][6]["b"].at(0), "[json.exception.type_error.304] (/a/6/b) cannot use at() with number", deque_json::type_error);
}
