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

using object_member_order_test::hash_like_json;
using object_member_order_test::make_hash_like_object;

// see unit-object_member_order_view.cpp

TEST_CASE("json_view with object types with capacity() and no fixed member order")
{
    const hash_like_json descending = make_hash_like_object(true);
    hash_like_json other_value = make_hash_like_object(true);
    other_value["c"] = 42;

    using document = nlohmann::basic_json_document<hash_like_json>;
    const document forward = document::parse(R"({"a": "a", "b": "b", "c": "c", "d": "d", "e": "e"})");
    CHECK(forward.root() == descending);
    CHECK(descending == forward.root());
    CHECK_FALSE(forward.root() == other_value);
}
