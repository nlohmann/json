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
using nlohmann::json_editable_document;
using nlohmann::json_editable_view;

#include "json_view_test_helpers.hpp"
#if !defined(JSON_NOEXCEPTION)
    using json_view_test::exception_of_call;
#endif

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

// These tests were split off unit-json_view_edit.cpp, whose object file got too
// large for the MinGW linker (see json_view_test_helpers.hpp).

namespace
{
// the three ways a function can accept views: editable ones, read-only ones, or both
template<typename BasicJsonType>
int accepts_editable(nlohmann::basic_json_view<BasicJsonType, nlohmann::view_mode::editable> /*unused*/)
{
    return 1;
}

template<typename BasicJsonType>
int accepts_read_only(nlohmann::basic_json_view<BasicJsonType, nlohmann::view_mode::read_only> /*unused*/)
{
    return 2;
}

template<typename BasicJsonType, nlohmann::view_mode Mode>
int accepts_any(nlohmann::basic_json_view<BasicJsonType, Mode> /*unused*/)
{
    return Mode == nlohmann::view_mode::editable ? 3 : 4;
}

// overloads that differ only in the mode; deduction ignores the conversion from
// read-only to editable views, so each view picks the overload of its own mode
// (two templates that differ only in a decltype return type are a redefinition
// for MSVC 2015)
template<typename BasicJsonType>
int overload(nlohmann::basic_json_view<BasicJsonType, nlohmann::view_mode::editable> v)
{
    return accepts_editable(v);
}

template<typename BasicJsonType>
int overload(nlohmann::basic_json_view<BasicJsonType, nlohmann::view_mode::read_only> v)
{
    return accepts_read_only(v);
}

// a function (no template) that takes an editable view also accepts a read-only one
std::size_t sum_of(json_editable_view v)
{
    std::size_t sum = 0;
    for (const json_editable_view x : v.at("values"))
    {
        sum += x.get<std::size_t>();
    }
    return sum;
}
} // namespace

TEST_CASE("json_view modes")
{
    using nlohmann::basic_json_document;
    using nlohmann::basic_json_view;
    using nlohmann::ordered_json;
    using nlohmann::view_mode;

    SECTION("read-only is the default, and the shortcuts name the modes")
    {
        static_assert(std::is_same<basic_json_view<json>, basic_json_view<json, view_mode::read_only>>::value, "default mode");
        static_assert(std::is_same<basic_json_document<json>, basic_json_document<json, view_mode::read_only>>::value, "default mode");
        static_assert(std::is_same<nlohmann::json_view, basic_json_view<json, view_mode::read_only>>::value, "json_view");
        static_assert(std::is_same<json_editable_view, basic_json_view<json, view_mode::editable>>::value, "json_editable_view");
        static_assert(std::is_same<json_editable_document, basic_json_document<json, view_mode::editable>>::value, "json_editable_document");
        static_assert(std::is_same<nlohmann::ordered_json_editable_view, basic_json_view<ordered_json, view_mode::editable>>::value, "ordered_json_editable_view");
        static_assert(std::is_same<json_editable_document::view_type, json_editable_view>::value, "view_type");
        static_assert(std::is_same<json_document::view_type, nlohmann::json_view>::value, "view_type");
    }

    SECTION("a function template selects views by their mode")
    {
        const json_document d = json_document::parse("[1]");
        const json_editable_document e = json_editable_document::parse("[1]");
        const nlohmann::ordered_json_editable_document o = nlohmann::ordered_json_editable_document::parse("[1]");
        CHECK(overload(e.root()) == 1);
        CHECK(overload(o.root()) == 1);
        CHECK(overload(d.root()) == 2);
        CHECK(accepts_any(e.root()) == 3);
        CHECK(accepts_any(d.root()) == 4);
    }

    SECTION("a view of a read-only document converts to an editable view, not the other way")
    {
        static_assert(std::is_convertible<nlohmann::json_view, json_editable_view>::value, "read-only to editable");
        static_assert(!std::is_convertible<json_editable_view, nlohmann::json_view>::value, "not editable to read-only");
        static_assert(!std::is_convertible<nlohmann::json_view, nlohmann::ordered_json_editable_view>::value, "same BasicJsonType only");

        const json_document d = json_document::parse(R"({"values": [1, 2, 3], "name": "a"})");
        json_editable_document e = json_editable_document::parse(R"({"values": [1, 2, 3], "name": "a"})");
        CHECK(sum_of(d.root()) == 6);
        CHECK(sum_of(e.root()) == 6);

        const json_editable_view v = d.root();
        CHECK(v.size() == 2);
        CHECK(v.at("name").get<std::string>() == "a");
        CHECK(v.source_offset() == d.root().source_offset());
        CHECK((v == e.root()));
        CHECK((v == d.root()));

        e.push_back(e.root().at("values"), 4);
        CHECK(sum_of(e.root()) == 10);
        CHECK((v != e.root()));

#if !defined(JSON_NOEXCEPTION)
        // the converted view still belongs to the read-only document
        CHECK_THROWS_WITH_AS(e.push_back(v.at("values"), 5), "[json.exception.invalid_iterator.202] view does not belong to this document", json::invalid_iterator&);
#endif
        CHECK(sum_of(d.root()) == 6);
    }
}

TEST_CASE("json_view edits: views and values")
{
    SECTION("a value that is no longer part of the document")
    {
        json_editable_document d = json_editable_document::parse("[[[1,2]]]");
        const json_editable_view inner = d.root()[0][0];
        d.set(d.root()[0], json::array({7}));
        d.set(inner, 5);
        CHECK(d.root().dump() == "[[7]]");
        CHECK(inner.get<int>() == 5);
    }

    SECTION("views keep referring to their value")
    {
        json_editable_document d = json_editable_document::parse(R"({"a": [10, 20, 30], "b": {"c": "text"}})");
        const json_editable_view a = d.root()["a"];
        const json_editable_view twenty = a[1];
        const json_editable_view c = d.root()["b"]["c"];
        d.insert(a, 0, 5);
        d.push_back(a, 40);
        CHECK(twenty.get<int>() == 20);
        CHECK(a[2].get<int>() == 20);
        d.erase(a, 2);
        CHECK(twenty.get<int>() == 20); // an erased value keeps its last value
        d.set(c, 7);
        CHECK(c.get<int>() == 7); // a held view sees an assignment
        d.set(d.root()["b"], json::array({1, 2}));
        CHECK(d.root()["b"].dump() == "[1,2]");
        CHECK(d.root().dump() == R"({"a":[5,10,30,40],"b":[1,2]})");
        CHECK(d.root()["a"][0].source_offset() == static_cast<std::size_t>(-1)); // a new value
        CHECK(d.root()["a"][1].source_offset() != static_cast<std::size_t>(-1));
    }

    SECTION("strings stay valid while more edits come")
    {
        json_editable_document d = json_editable_document::parse("[]");
        const auto first = d.push_back(d.root(), std::string(100, 'x')).get_string();
        for (int i = 0; i < 1000; ++i)
        {
            d.push_back(d.root(), std::string(static_cast<std::size_t>(i % 50), 'y'));
        }
        CHECK(std::string(first.data(), first.size()) == std::string(100, 'x'));
        CHECK(d.root().size() == 1001);
    }

    SECTION("numbers")
    {
        json_editable_document d = json_editable_document::parse(R"([1.50, 1E2, 3])");
        d.set(d.root(), 2, 0.1);
        d.push_back(d.root(), std::numeric_limits<double>::quiet_NaN());
        d.push_back(d.root(), -std::numeric_limits<double>::infinity());
        d.push_back(d.root(), (std::numeric_limits<std::uint64_t>::max)());
        d.push_back(d.root(), (std::numeric_limits<std::int64_t>::min)());
        CHECK(d.root().dump() == "[1.5,100.0,0.1,null,null,18446744073709551615,-9223372036854775808]");
        CHECK(d.root().dump(-1, ' ', false, json_editable_view::number_format::source) == "[1.50,1E2,0.1,null,null,18446744073709551615,-9223372036854775808]");
        CHECK(std::isnan(d.root()[3].get<double>()));
        CHECK(std::isinf(d.root()[4].get<double>()));
        CHECK(d.root()[2].number_token() == "0.1");
        CHECK(d.root()[5].get<std::uint64_t>() == 18446744073709551615u);
        CHECK(d.root()[6].number_token() == "-9223372036854775808");
        CHECK(d.root().materialize().dump() == json::parse(R"([1.5, 100.0, 0.1, null, null, 18446744073709551615, -9223372036854775808])").dump());
    }

    SECTION("a NaN written by an edit is not equal to itself")
    {
        // as for basic_json: NaN != NaN, so a view of it, of the array that holds it, and the same view twice agree
        json_editable_document d = json_editable_document::parse("[0, 0, 1.5]");
        d.set(d.root(), 0, std::numeric_limits<double>::quiet_NaN());
        d.set(d.root(), 1, std::numeric_limits<double>::quiet_NaN());
        json_editable_document other = json_editable_document::parse("[0, 0, 1.5]");
        other.set(other.root(), 0, std::numeric_limits<double>::quiet_NaN());
        other.set(other.root(), 1, std::numeric_limits<double>::quiet_NaN());
        const json value = d.root().materialize();

        CHECK_FALSE(value == value);
        CHECK_FALSE(d.root()[0] == d.root()[0]);
        CHECK_FALSE(d.root()[0] == d.root()[1]);
        CHECK_FALSE(d.root() == d.root());
        CHECK_FALSE(d.root() == other.root());
        CHECK_FALSE(d.root()[0] == other.root()[0]);
        CHECK(d.root() != d.root());
        CHECK(d.root()[0] != d.root()[0]);
        CHECK_FALSE(d.root() == value);
        CHECK_FALSE(d.root()[0] == value[0]);
        // the other elements are equal as before
        CHECK(d.root()[2] == d.root()[2]);
        CHECK(d.root()[2] == other.root()[2]);
        // finite and infinite floats written by an edit stay equal to themselves
        d.set(d.root(), 0, 0.1);
        d.set(d.root(), 1, std::numeric_limits<double>::infinity());
        other.set(other.root(), 0, 0.1);
        other.set(other.root(), 1, std::numeric_limits<double>::infinity());
        CHECK(d.root() == d.root());
        CHECK(d.root() == other.root());
        CHECK(d.root()[1] == other.root()[1]);
        // a document that was never edited
        const json_editable_document untouched = json_editable_document::parse("[0.5, [1, 2]]");
        CHECK(untouched.root() == untouched.root());
        CHECK(untouched.root()[1] == untouched.root()[1]);
    }

    SECTION("numbers of other float types")
    {
        // doubles have their own path to the output; other float types are
        // written as basic_json writes them, non-finite values as null
        using json_float = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int64_t, std::uint64_t, float>;
        using document_float = nlohmann::basic_json_document<json_float, nlohmann::view_mode::editable>;
        document_float d = document_float::parse("[1.5]");
        d.push_back(d.root(), std::numeric_limits<float>::quiet_NaN());
        d.push_back(d.root(), -std::numeric_limits<float>::infinity());
        CHECK(d.root().dump() == "[1.5,null,null]");
        CHECK(d.root().dump(2) == json_float::parse("[1.5, null, null]").dump(2));
    }

    SECTION("nulls become containers, and the root can be replaced")
    {
        json_editable_document d = json_editable_document::parse("[null, null]");
        d.set(d.root()[0], "k", 1);
        d.push_back(d.root()[1], true);
        CHECK(d.root().dump() == R"([{"k":1},[true]])");
        d.set(d.root(), "scalar");
        CHECK(d.root().dump() == R"("scalar")");
        d.set(d.root(), json{{"x", {1, 2}}});
        d.set(json::json_pointer("/x/-"), 3);
        d.set(json::json_pointer("/x/3"), 4); // the size of the array appends too
        d.set(json::json_pointer("/y"), false);
        CHECK(d.root().dump() == R"({"x":[1,2,3,4],"y":false})");
        CHECK(d.erase(json::json_pointer("/x/0")) == 1);
        CHECK(d.erase(json::json_pointer("/y")) == 1);
        CHECK(d.erase(json::json_pointer("/nothing")) == 0);
        CHECK(d.root().dump() == R"({"x":[2,3,4]})");
    }

    SECTION("duplicate keys")
    {
        json_editable_document d = json_editable_document::parse(R"({"a": 1, "b": 2, "a": 3})");
        d.set(d.root(), "a", 4); // the first member is assigned, the others dropped
        CHECK(d.root().dump() == R"({"a":4,"b":2})");
        d = json_editable_document::parse(R"({"a": 1, "b": 2, "a": 3})");
        CHECK(d.erase(d.root(), "a") == 2);
        CHECK(d.root().dump() == R"({"b":2})");
    }

    SECTION("values from other documents")
    {
        const json_document source = json_document::parse(R"({"list": [1, "two", {"three": 3.5}], "text": "a\nb"})");
        json_editable_document edited = json_editable_document::parse("[0]");
        edited.set(edited.root(), 0, json{{"inner", {1, 2}}});
        json_editable_document d = json_editable_document::parse("{}");
        d.set(d.root(), "copy", source.root()["list"]);
        d.set(d.root(), "text", source.root()["text"]);
        d.set(d.root(), "edited", edited.root()[0]);
        d.set(d.root(), "self", d.root()["copy"]);
        // (a raw string with a backslash must not be a macro argument: MSVC C2017)
        const std::string expected = R"({"copy":[1,"two",{"three":3.5}],"text":"a\nb","edited":{"inner":[1,2]},"self":[1,"two",{"three":3.5}]})";
        CHECK(d.root().dump() == expected);
        CHECK(d.root()["copy"] == source.root()["list"]);
        CHECK(source.root()["list"] == d.root()["self"]);
        CHECK(d.root() != source.root());
    }

    SECTION("large objects")
    {
        std::string text = "{";
        for (int i = 0; i < 200; ++i)
        {
            text += (i != 0 ? ",\"k" : "\"k") + std::to_string(i) + "\":" + std::to_string(i);
        }
        text += '}';
        json_editable_document d = json_editable_document::parse(text);
        d.set(d.root(), "k7", "seven"); // assigned in place: the index stays in use
        CHECK(d.root()["k7"].get_string() == "seven");
        d.set(d.root(), "new", 1); // appended: the members move, the lookup is linear
        CHECK(d.root()["new"].get<int>() == 1);
        CHECK(d.root()["k199"].get<int>() == 199);
        d.erase(d.root(), "k0");
        CHECK(!d.root().contains("k0"));
        CHECK(d.root().size() == 200);
    }

    SECTION("reuse and memory")
    {
        json_editable_document d = json_editable_document::parse("[1, 2, 3]");
        const std::size_t before = d.memory_usage();
        for (int i = 0; i < 100; ++i)
        {
            d.push_back(d.root(), "some text");
        }
        CHECK(d.memory_usage() > before);
        const json_editable_view first = d.root()[0];
        d.shrink_to_fit(); // (with edits, the index stays in place)
        CHECK(first.get<int>() == 1);
        d.read(std::string("[true]"));
        CHECK(d.root().dump() == "[true]");
        d.push_back(d.root(), false);
        CHECK(d.root().dump() == "[true,false]");
    }
}

TEST_CASE("json_view edits: each value of another document is copied")
{
    // a value of a document without edits is copied as one block of nodes; the
    // copy must be complete and must not refer to the other document
    std::string text = R"({"empty":[],"none":{},"esc\n":["a\tb",{"k\u0001":"\u00e9"}],"num":[-0.0,1.50e+3,1E400000,18446744073709551615,-7,null,true],"deep":[[[{"x":[[],{}]}]],1],"many":{)";
    text.erase(text.find("1E400000,"), 9);
    for (int i = 0; i < 300; ++i)
    {
        text += (i != 0 ? ",\"k" : "\"k") + std::to_string(i) + "\":[" + std::to_string(i) + R"(,"v\n"])";
    }
    text += R"(},"last":[1,"two"]})";
    const json value = json::parse(text);

    std::vector<json::json_pointer> paths = {json::json_pointer()};
    const json flat = value.flatten();
    for (const auto& item : flat.items())
    {
        // the value and all arrays and objects that hold it
        for (json::json_pointer p(item.key());; p = p.parent_pointer())
        {
            if (std::find(paths.begin(), paths.end(), p) == paths.end())
            {
                paths.push_back(p);
            }
            if (p.empty())
            {
                break;
            }
        }
    }

    std::string mismatches;
    json_editable_document copies = json_editable_document::parse("[]");
    json expected = json::array();
    {
        // (these are gone when the copies are read)
        const json_document read_only = json_document::parse(text);
        const json_editable_document editable = json_editable_document::parse(text);
        for (const auto& p : paths)
        {
            copies.push_back(copies.root(), read_only.root().at(p));
            copies.push_back(copies.root(), editable.root().at(p));
            expected.push_back(value.at(p));
            expected.push_back(value.at(p));

            // a value of the same document, as its first edit
            if (paths.size() < 40 || p.to_string().size() < 7)
            {
                json_editable_document self = json_editable_document::parse(text);
                self.set(self.root(), "self", self.root().at(p));
                json j = value;
                j["self"] = value.at(p);
                if (self.root().materialize() != j)
                {
                    mismatches += "self" + p.to_string() + " ";
                }
            }
        }
    }
    for (std::size_t i = 0; i < expected.size(); ++i)
    {
        if (copies.root()[i].materialize() != expected[i] || copies.root()[i] != expected[i])
        {
            mismatches += std::to_string(i) + " ";
        }
        if (expected[i].is_object() && expected[i].contains("k299"))
        {
            CHECK(copies.root()[i]["k299"][0].get<int>() == 299);
            CHECK(!copies.root()[i].contains("k300"));
        }
    }
    CHECK(mismatches.empty());

    // the copies can be edited
    copies.set(copies.root()[0], "new", 1);
    expected[0]["new"] = 1;
    CHECK((copies.root().materialize() == expected));
}

TEST_CASE("json_view edits: deeply nested values")
{
    // copying a value into a document must not recurse per nesting level
    const std::size_t depth = 100000;
    const std::string brackets = std::string(depth, '[') + std::string(depth, ']');
    std::string braces;
    for (std::size_t i = 0; i < depth; ++i)
    {
        braces += "{\"a\":";
    }
    braces += '1';
    braces += std::string(depth, '}');

    SECTION("a view of a read-only document")
    {
        const json_document source = json_document::parse(brackets);
        json_editable_document d = json_editable_document::parse("[]");
        d.push_back(d.root(), source.root());
        CHECK(d.root().dump() == "[" + brackets + "]");
    }

    SECTION("a view of an editable document")
    {
        const json_editable_document source = json_editable_document::parse(braces);
        json_editable_document d = json_editable_document::parse("{}");
        d.set(d.root(), "deep", source.root());
        CHECK(d.root().dump() == "{\"deep\":" + braces + "}");
    }

    SECTION("a view of an edited document (values behind links)")
    {
        const json_document source = json_document::parse(brackets);
        json_editable_document edited = json_editable_document::parse("[[]]");
        edited.push_back(edited.root()[0], source.root());
        edited.push_back(edited.root(), source.root());
        json_editable_document d = json_editable_document::parse("null");
        d.set(d.root(), edited.root());
        CHECK(d.root().dump() == "[[" + brackets + "]," + brackets + "]");
    }

    SECTION("a basic_json value")
    {
        json deep = json::array();
        json* inner = &deep;
        for (std::size_t i = 1; i < depth; ++i)
        {
            inner->push_back(json::array());
            inner = &inner->back();
        }
        json_editable_document d = json_editable_document::parse("[]");
        d.push_back(d.root(), deep);
        CHECK(d.root().dump() == "[" + brackets + "]");
    }

    SECTION("a basic_json value with objects")
    {
        json deep = 1;
        for (std::size_t i = 0; i < depth; ++i)
        {
            json outer = json::object();
            outer["a"] = std::move(deep);
            deep = std::move(outer);
        }
        json_editable_document d = json_editable_document::parse("{}");
        d.set(d.root(), "deep", deep);
        CHECK(d.root().dump() == "{\"deep\":" + braces + "}");
    }
}

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("json_view edits: floats are written as basic_json writes them")
{
    using json_float = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int64_t, std::uint64_t, float>;
    using document_float = nlohmann::basic_json_document<json_float, nlohmann::view_mode::editable>;

    json values = {0.0, -0.0, 1.0, -1.0, 100.0, 1e15, 1e16, 1e17, 123456789012345680.0, 0.001, 0.0001, 0.00001, 1.7976931348623157e308, -1.7976931348623157e308,
                   2.2250738585072014e-308, 5e-324, -1.2345678901234567e-300, 0.1, 1.0 / 3.0
                  };
    // numbers of all exponents
    std::uint64_t bits = 0x0123456789ABCDEFu;
    for (int i = 0; i < 2000; ++i)
    {
        bits = (bits * 6364136223846793005u) + 1442695040888963407u;
        double x = 0;
        std::memcpy(&x, &bits, sizeof(x));
        if (std::isfinite(x))
        {
            values.push_back(x);
        }
    }

    json_editable_document d = json_editable_document::parse("[]");
    document_float f = document_float::parse("[]");
    json_float float_values = json_float::array();
    for (const auto& value : values)
    {
        const auto x = value.get<double>();
        d.push_back(d.root(), x);
        if (std::fabs(x) < 3e38)
        {
            float_values.push_back(static_cast<float>(x));
            f.push_back(f.root(), static_cast<float>(x));
        }
    }
    CHECK((d.root().dump() == values.dump()));
    CHECK((d.root().dump(-1, ' ', false, json_editable_view::number_format::source) == values.dump()));
    CHECK((f.root().dump() == float_values.dump()));
    CHECK((d.root().materialize() == values));
    CHECK((f.root().materialize() == float_values));
}

TEST_CASE("json_view edits: pointers below a null value")
{
    // a null value on the way becomes what basic_json makes of it: an array
    // for "-" and for digits, an object otherwise
    struct test_case
    {
        const char* document;
        const char* pointer;
    };
    const std::array<test_case, 16> cases =
    {
        {
            {R"({"a":null})", "/a/0"},
            {R"({"a":null})", "/a/-"},
            {R"({"a":null})", "/a/3"},
            {R"({"a":null})", "/a/x"},
            {R"({"a":null})", "/a/+1"},
            {R"({"a":null})", "/a/01"},
            {R"({"a":null})", "/a/"},
            {R"({"a":{"b":null}})", "/a/b/1"},
            {R"({"a":{"b":null}})", "/a/b/-"},
            {R"({"a":[null]})", "/a/0/0"},
            {R"({"a":[null,null]})", "/a/1/k"},
            {R"([null])", "/0"},
            {"null", "/0"},
            {"null", "/-"},
            {"null", "/k"},
            {"null", ""},
        }
    };
    for (const test_case& c : cases)
    {
        CAPTURE(c.document)
        CAPTURE(c.pointer)
        json expected = json::parse(c.document);
        const std::string error = exception_of_call([&]
        {
            expected[json::json_pointer(c.pointer)] = 1;
        });
        json_editable_document d = json_editable_document::parse(c.document);
        if (error.empty())
        {
            d.set(json::json_pointer(c.pointer), 1);
            CHECK(d.root().dump() == expected.dump());
            CHECK(d.root().materialize() == expected);
        }
        else
        {
            // the same error, and the document is not changed
            CHECK(exception_of_call([&] { d.set(json::json_pointer(c.pointer), 1); }) == error);
            CHECK(d.root().dump() == json::parse(c.document).dump());
        }
    }
}

TEST_CASE("json_view edits: strings of other documents are checked")
{
    // A document borrows the text it was parsed from, and sees later changes
    // of the text: a way to get ill-formed UTF-8 into a view. Copying it into
    // an editable document is an error, as for any other string.
    std::string text = R"({"key":"abc","list":["abc"]})";
    const json_document source = json_document::parse(text);
    const auto message_of = [](const std::string & bad)
    {
        return exception_of_call([&]
        {
            const std::string dumped = json(bad).dump();
            static_cast<void>(dumped);
        });
    };
    json_editable_document d = json_editable_document::parse("[1]");
    d.push_back(d.root(), source.root());
    CHECK(d.root().dump() == R"([1,{"key":"abc","list":["abc"]}])");

    text[text.find("abc") + 1] = '\xC3'; // "a\xC3c"
    text[text.rfind("abc") + 1] = '\xC3';
    const std::string bad_value = message_of(std::string("a\xC3" "c"));
    CHECK(!bad_value.empty());
    CHECK(exception_of_call([&] { d.push_back(d.root(), source.root()["key"]); }) == bad_value);
    CHECK(exception_of_call([&] { d.set(d.root()[0], source.root()["list"][0]); }) == bad_value);
    CHECK(exception_of_call([&] { d.set(d.root(), 0, source.root()["list"]); }) == bad_value);
    CHECK(exception_of_call([&] { d.set(d.root(), 0, source.root()); }) == bad_value);

    text[text.find("key") + 1] = '\xC3'; // a key is checked as well
    const std::string bad_key = message_of(std::string("k\xC3" "y"));
    CHECK(exception_of_call([&] { d.set(d.root(), 0, source.root()); }) == bad_key);
    CHECK(exception_of_call([&] { d.push_back(d.root(), source.root()); }) == bad_key);

    // nothing of the failed edits is visible
    CHECK(d.root().dump() == R"([1,{"key":"abc","list":["abc"]}])");
}
#endif
