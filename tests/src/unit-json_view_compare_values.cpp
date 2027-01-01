//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json_view.hpp>
using nlohmann::json;
using nlohmann::json_document;

#include <functional>
#include <map>
#include <string>
#include <vector>

// These tests were split off unit-json_view_compare.cpp, whose object file got
// too large for the MinGW assembler ("file too big").

namespace
{
// an object type that does not enumerate its members in ascending order of keys
template<typename Key, typename Value, typename /*Compare*/, typename Allocator>
using descending_object = std::map<Key, Value, std::greater<Key>, Allocator>;
} // namespace

TEST_CASE("json_view comparison of differing values")
{
    SECTION("values that differ in their first bytes, or are written differently")
    {
        const auto same = [](const char* x, const char* y)
        {
            const json_document dx = json_document::parse(x);
            const json_document dy = json_document::parse(y);
            const bool equal = dx.root() == dy.root();
            CHECK(equal == (json::parse(x) == json::parse(y)));
            CHECK(equal == (dx.root() == json::parse(y)));
            const nlohmann::json_editable_document ex = nlohmann::json_editable_document::parse(x);
            CHECK(equal == (ex.root() == dy.root()));
            return equal;
        };
        // booleans
        CHECK(!same("true", "false"));
        CHECK(!same("[true]", "[false]"));
        CHECK(!same(R"({"a":false,"b":[1]})", R"({"a":true,"b":[1]})"));
        CHECK(same(R"({"a":true,"b":[1]})", R"({"a":true,"b":[1]})"));
        // strings and keys of equal length that differ in the first eight bytes (they are compared in 8-byte chunks)
        CHECK(!same(R"("abcdefghijklmnopqrstuvwxyz")", R"("Xbcdefghijklmnopqrstuvwxyz")"));
        CHECK(!same(R"(["abcdefghijklmnopq",1])", R"(["abcdefghXjklmnopq",1])"));
        CHECK(!same(R"({"abcdefghijklmnopq":1})", R"({"Xbcdefghijklmnopq":1})"));
        CHECK(!same(R"({"abcdefghijklmnopq":[1]})", R"({"abcdefghijklmnopX":[1]})"));
        // strings and keys of more than 32 bytes
        CHECK(same(R"(["abcdefghijklmnopqrstuvwxyz0123456789ABCD",1])", R"(["abcdefghijklmnopqrstuvwxyz0123456789ABCD",1])"));
        CHECK(!same(R"(["abcdefghijklmnopqrstuvwxyz0123456789ABCD",1])", R"(["abcdefghijklmnopqrstuvwxyz0123456789ABCX",1])"));
        CHECK(same(R"({"abcdefghijklmnopqrstuvwxyz0123456789ABCD":1})", R"({"abcdefghijklmnopqrstuvwxyz0123456789ABCD":1})"));
        CHECK(!same(R"({"abcdefghijklmnopqrstuvwxyz0123456789ABCD":1})", R"({"abcdefghijklmnopqrstuvwxyz0123456789ABCX":1})"));
        // floats of one layout and different tokens are the same value
        CHECK(same("[1.5e0, 2]", "[1.5E0, 2]"));
        CHECK(same("[1.5e0, 2]", "[1.5e+0, 2]"));
        CHECK(same("[1.50, 2]", "[1.5, 2]"));
        CHECK(!same("[1.5e0, 2]", "[1.6e0, 2]"));
        CHECK(!same("[1.5e0, 2]", "[1.5E1, 2]"));
        CHECK(same(R"({"a":1.25e0,"b":[3]})", R"({"a":1.25E0,"b":[3]})"));
    }

    SECTION("a basic_json whose members are not sorted")
    {
        // (an object type that is not an ordered map, and does not keep its members sorted either)
        using descending_json = nlohmann::basic_json<descending_object>;
        using descending_document = nlohmann::basic_json_document<descending_json>;
        std::string text = "{";
        for (char key = 'a'; key <= 'p'; ++key)
        {
            text += (key != 'a' ? ",\"" : "\"") + std::string(1, key) + "\":[" + std::to_string(key) + "]";
        }
        text += "}";
        const descending_json j = descending_json::parse(text);
        const descending_document d = descending_document::parse(text);
        CHECK(d.root() == j);
        CHECK(j == d.root());
        descending_json other = j;
        other["k"] = 0;
        CHECK(d.root() != other);
        CHECK(other != d.root());
    }
}

TEST_CASE("json_view comparison: the order of the members of a std::map")
{
    // the members of a json are in the order the comparison needs already, but
    // only with the comparators of strings; the keys here are ordered in
    // another way if characters are signed, or if the length counts first
    using descending_json = nlohmann::basic_json<descending_object>;
    using descending_document = nlohmann::basic_json_document<descending_json>;

    const std::vector<std::string> keys =
    {
        "", "a", "aa", "ab", "b", "B", "~", "\x7F", "\xC3\xA9", "\xF0\x9F\x98\x80", std::string("a\0", 2), std::string("a\0b", 3),
        "abcdefgh", "abcdefgh\xC3\xA9", "abcdefghi", "0", "10", "9"
    };
    std::string mismatches;
    for (std::size_t skipped = 0; skipped <= keys.size(); ++skipped)
    {
        json j = json::object();
        descending_json descending = descending_json::object();
        std::string text = "{";
        for (std::size_t i = 0; i < keys.size(); ++i)
        {
            // (in the document in the order of the list)
            if (i != skipped)
            {
                text += (text.size() > 1 ? "," : "") + json(keys[i]).dump() + ":[" + std::to_string(i) + "]";
                j[keys[i]] = {i};
                descending[keys[i]] = {i};
            }
        }
        text += "}";
        const json_document d = json_document::parse(text);
        const descending_document e = descending_document::parse(text);
        if (d.root() != j || j != d.root() || e.root() != descending || descending != e.root())
        {
            mismatches += std::to_string(skipped) + " ";
        }
        // one value differs
        for (std::size_t i = 0; i < keys.size(); ++i)
        {
            if (i != skipped)
            {
                j[keys[i]] = 0;
                descending[keys[i]] = 0;
                if (d.root() == j || e.root() == descending)
                {
                    mismatches += std::to_string(skipped) + "/" + std::to_string(i) + " ";
                }
                j[keys[i]] = {i};
                descending[keys[i]] = {i};
            }
        }
    }
    CHECK(mismatches.empty());
}
