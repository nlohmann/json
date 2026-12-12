//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json_view.hpp>
#include "json_view_test_helpers.hpp"

#include <cstdint>
#include <limits>
#include <string>
#include <type_traits>

using nlohmann::json;
using nlohmann::json_editable_document;

#if !defined(JSON_NOEXCEPTION)
namespace issue_6214
{
template<typename Document, typename Index>
static void check_index(Index index)
{
    const char* const text = R"({"array":[10,20]})";
    auto document = Document::parse(text);
    const auto array = document.root()["array"];
    const auto message = json_view_test::message("out_of_range.401", "/array", 9, 16,
                         "array index " + std::to_string(+index) + " is out of range");
    CHECK_THROWS_WITH_AS(document.set(array, index, 99), message.c_str(), json::out_of_range&);
    CHECK(document.root().dump() == text);
    CHECK_THROWS_WITH_AS(document.insert(array, index, 99), message.c_str(), json::out_of_range&);
    CHECK(document.root().dump() == text);
    CHECK_THROWS_WITH_AS(document.erase(array, index), message.c_str(), json::out_of_range&);
    CHECK(document.root().dump() == text);
}
} // namespace issue_6214

TEST_CASE_TEMPLATE("issue #6214 - editing indices must not narrow to size_t", Document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    for (const std::uint64_t index :
            {
                UINT64_C(4294967296), UINT64_C(4294967297), UINT64_C(9223372036854775807)
            })
    {
        issue_6214::check_index<Document>(index);
        issue_6214::check_index<Document>(static_cast<std::int64_t>(index));
    }
    issue_6214::check_index<Document>((std::numeric_limits<std::uint64_t>::max)());
    issue_6214::check_index<Document>(std::int64_t{-1});
    issue_6214::check_index<Document>(char16_t{3});
    issue_6214::check_index<Document>(char32_t{3});

    auto document = Document::parse("[10,20]");
    document.set(document.root(), std::uint64_t{1}, 30);
    document.insert(document.root(), std::int64_t{2}, 40);
    document.erase(document.root(), std::uint64_t{0});
    CHECK(document.root().dump() == "[30,40]");

    document.set(document.root(), char16_t{0}, 50);
    document.insert(document.root(), char32_t{2}, 60);
    document.erase(document.root(), wchar_t{1});
    CHECK(document.root().dump() == "[50,60]");
}
#endif

#if defined(__SIZEOF_INT128__) && !defined(__STRICT_ANSI__) && !defined(JSON_NOEXCEPTION)
namespace issue_6214
{
template<typename unsigned_index, typename signed_index>
struct extended_indices
{
    static void check(std::true_type /*unused*/)
    {
        auto document = json_editable_document::parse("[10,20]");
        const auto array = document.root();
        const unsigned_index too_wide = static_cast<unsigned_index>(1) << 64;
        const auto message = json_view_test::message("out_of_range.401", "", 0, 7,
                             "array index 18446744073709551616 is out of range");
        CHECK_THROWS_WITH_AS(document.set(array, too_wide, 99), message.c_str(), json::out_of_range&);
        CHECK_THROWS_WITH_AS(document.insert(array, too_wide, 99), message.c_str(), json::out_of_range&);
        CHECK_THROWS_WITH_AS(document.erase(array, too_wide), message.c_str(), json::out_of_range&);
        CHECK(array.dump() == "[10,20]");
        const signed_index lowest = -(static_cast<signed_index>(1) << 126) * 2;
        const auto negative = json_view_test::message("out_of_range.401", "", 0, 7,
                              "array index -170141183460469231731687303715884105728 is out of range");
        CHECK_THROWS_WITH_AS(document.erase(array, lowest), negative.c_str(), json::out_of_range&);
        document.set(array, static_cast<unsigned_index>(0), 30);
        document.insert(array, static_cast<unsigned_index>(2), 40);
        document.erase(array, static_cast<unsigned_index>(1));
        CHECK(array.dump() == "[30,40]");
    }

    static void check(std::false_type /*unused*/)
    {}
};
} // namespace issue_6214

TEST_CASE("issue #6214 - extended integer edit indices remain supported in GNU mode")
{
    __extension__ typedef unsigned __int128 unsigned_index; // NOLINT(modernize-use-using)
    __extension__ typedef __int128 signed_index; // NOLINT(modernize-use-using)
    using supported = std::integral_constant < bool, std::is_integral<unsigned_index>::value
                      && std::is_integral<signed_index>::value >;
    issue_6214::extended_indices<unsigned_index, signed_index>::check(supported{});
}
#endif
