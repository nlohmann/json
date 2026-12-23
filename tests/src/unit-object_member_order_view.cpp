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

#include "object_member_order_types.hpp"

using object_member_order_test::flat_json;
using object_member_order_test::sorted_json;

// json_view compares members regardless of document order, also with the object
// types of unit-object_member_order.cpp

TEST_CASE_TEMPLATE("json_view with object types sorted by key", Json, sorted_json, flat_json)
{
    using document = nlohmann::basic_json_document<Json>;
    const document forward = document::parse(R"({"a": 1, "b": {"x": 1, "y": 2}})");
    const document backward = document::parse(R"({"b": {"y": 2, "x": 1}, "a": 1})");
    const Json value = Json::parse(R"({"b": {"y": 2, "x": 1}, "a": 1})");
    CHECK(forward.root() == backward.root());
    CHECK(forward.root() == value);
    CHECK(value == forward.root());
}
