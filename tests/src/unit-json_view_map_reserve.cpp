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

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>

using nlohmann::json;
using nlohmann::json_document;
using nlohmann::json_view;

#if !defined(JSON_NOEXCEPTION)
namespace
{
std::size_t view_map_allocation_calls = 0;

template<typename T>
struct view_map_counting_allocator : std::allocator<T>
{
    using value_type = T;
    view_map_counting_allocator() = default;
    template<typename U>
    explicit view_map_counting_allocator(const view_map_counting_allocator<U>& /*other*/) noexcept {}

    T* allocate(std::size_t n) // NOLINT(readability-convert-member-functions-to-static)
    {
        ++view_map_allocation_calls;
        return std::allocator<T> {}.allocate(n);
    }

    template<typename U>
    struct rebind
    {
        using other = view_map_counting_allocator<U>;
    };
};

} // namespace
#endif

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("issue #6215 - unordered maps of views reserve their buckets once")
{
    // Count all allocator rebinds, including buckets. Subtract the empty
    // conversion's overhead: MSVC allocates bookkeeping nodes even when
    // empty, whereas libstdc++ does not. Filling needs N nodes and at most
    // one additional bucket allocation, with no intermediate rehashes.
    using counted_map = std::unordered_map<std::string, json_view, std::hash<std::string>,
          std::equal_to<std::string>, view_map_counting_allocator<std::pair<const std::string, json_view>>>; // NOLINT(modernize-use-transparent-functors)
    const json_document empty_object = json_document::parse("{}");
    view_map_allocation_calls = 0;
    const auto empty_map = empty_object.root().get<counted_map>();
    const std::size_t empty_allocations = view_map_allocation_calls;
    CHECK(empty_map.bucket_count() == counted_map{}.bucket_count());
    for (const std::size_t size :
            {
                16u, 256u
            })
    {
        json object = json::object();
        for (std::size_t i = 0; i < size; ++i)
        {
            object["key" + std::to_string(i)] = i;
        }
        const json_document many = json_document::parse(object.dump());
        view_map_allocation_calls = 0;
        const auto converted = many.root().get<counted_map>();
        const std::size_t allocations = view_map_allocation_calls;
        REQUIRE(converted.size() == size);
        CHECK(allocations <= empty_allocations + size + 1);
    }
}
#endif

namespace issue_6215
{
template<typename View>
static void check_members(const View& view, int expected_a, const char* expected_b)
{
    using map = std::unordered_map<std::string, View>;
    const auto result = view.template get<map>();
    REQUIRE(result.size() == 2);
    CHECK(result.at("a").template get<int>() == expected_a);
    CHECK(result.at("b").get_string() == expected_b);
    CHECK(result.at("b").get_string().data() == view["b"].get_string().data());

    map target;
    target.emplace("old", view);
    CHECK(&view.get_to(target) == &target);
    CHECK(target.size() == 2);
    CHECK(target.count("old") == 0);
    CHECK(target.at("a").template get<int>() == expected_a);

    const auto ordered = view.template get<std::map<std::string, View>>();
    CHECK(ordered.size() == 2);
    CHECK(ordered.at("a").template get<int>() == expected_a);
}
} // namespace issue_6215

TEST_CASE_TEMPLATE("issue #6215 - unordered maps of views preserve object members", Document,
                   nlohmann::json_document, nlohmann::ordered_json_document)
{
    const auto document = Document::parse(R"({"a":1,"b":"text","\u0061":2})");
    issue_6215::check_members(document.root(), 2, "text");
    using map = std::unordered_map<std::string, typename Document::view_type>;
    const auto empty = Document::parse("{}");
    CHECK(empty.root().template get<map>().empty());
    map target;
    target.emplace("old", document.root());
    empty.root().get_to(target);
    CHECK(target.empty());
#if !defined(JSON_NOEXCEPTION)
    target.emplace("old", document.root());
    const auto invalid = Document::parse(R"({"input":[]})");
    CHECK_THROWS_WITH_AS(invalid.root()["input"].get_to(target),
                         json_view_test::message("type_error.302", "/input", 9, 11, "type must be object, but is array").c_str(),
                         json::type_error&);
    REQUIRE(target.size() == 1);
    CHECK(target.at("old") == document.root());
#endif
}

TEST_CASE_TEMPLATE("issue #6215 - unordered maps retain views of edited members", Document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    auto document = Document::parse(R"({"a":1,"b":"text","a":2})");
    document.set(document.root(), "a", 3);
    document.set(document.root()["b"], "edited");
    issue_6215::check_members(document.root(), 3, "edited");
}
