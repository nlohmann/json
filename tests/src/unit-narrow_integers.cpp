//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;

#include <cstdint>
#include <list>
#include <string>

namespace
{
using small_json = json::with_integers_t<std::int32_t, std::uint32_t>;
} // namespace

TEST_CASE("integers that do not fit the number types")
{
    // the value is stored as floating-point number instead
    for (const char* token :
            {"0", "-1", "2147483647", "-2147483648", "-2147483649", "4294967295", "4294967296", "-123456789012", "123456789012345678", "123456789012345678901"
            })
    {
        CAPTURE(token)
        const std::string s = token;
        const std::list<char> list(s.begin(), s.end());
        const small_json from_memory = small_json::parse(s);
        const small_json from_list = small_json::parse(list.begin(), list.end());
        const small_json with_callback = small_json::parse(s, [](int /*depth*/, small_json::parse_event_t /*event*/, small_json& /*parsed*/) noexcept
        {
            return true;
        });
        CHECK(from_memory.type() == from_list.type());
        CHECK(from_memory.type() == with_callback.type());
        CHECK(from_memory == with_callback);
        CHECK(from_memory == from_list);
        CHECK(from_memory.get<double>() == json::parse(s).get<double>());
    }
}
