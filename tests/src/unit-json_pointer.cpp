//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#define JSON_TESTS_PRIVATE
// capture whether JSON_DELETE_DEPRECATED_FUNCTIONS was enabled on the command
// line *before* including json.hpp, since the library #undefs it once the header
// has been fully processed (see include/nlohmann/detail/macro_unscope.hpp); the
// tests of deprecated functions are skipped if these functions are deleted
#if defined(JSON_DELETE_DEPRECATED_FUNCTIONS) && (JSON_DELETE_DEPRECATED_FUNCTIONS == 1)
    #define JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
#endif

#include <nlohmann/json.hpp>
using nlohmann::json;
#ifdef JSON_TEST_NO_GLOBAL_UDLS
    using namespace nlohmann::literals; // NOLINT(google-build-using-namespace)
#endif

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <limits>
#include <map>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace
{
// the non-const operator[] must throw for pointer and leave the value parsed
// from init unchanged (strong exception safety)
template<typename Json>
void check_strong_guarantee(const char* init, const std::string& pointer, const char* message)
{
    CAPTURE(init)
    CAPTURE(pointer)
    Json j = Json::parse(init);
    const Json before = Json::parse(init);
    const typename Json::json_pointer ptr(pointer);
    CHECK_THROWS_WITH_AS(j[ptr], message, typename Json::exception&);
    CHECK(j == before);
}

// as above, for an index that fits into size_type, but not into an array
template<typename Json>
void check_strong_guarantee_length_error(const char* init, const std::string& pointer)
{
    CAPTURE(init)
    CAPTURE(pointer)
    Json j = Json::parse(init);
    const Json before = Json::parse(init);
    const typename Json::json_pointer ptr(pointer);
    CHECK_THROWS_AS(j[ptr], std::length_error&);
    CHECK(j == before);
}

template<typename Json>
void check_strong_guarantee_cases()
{
    const char* const unresolved = "[json.exception.out_of_range.404] unresolved reference token '99999999999999999999999'";

    // the first change converts a null value
    check_strong_guarantee<Json>("null", "/99999999999999999999999", unresolved);
    check_strong_guarantee<Json>("null", "/a/99999999999999999999999", unresolved);
    check_strong_guarantee<Json>(R"({"a":null})", "/a/b/-/99999999999999999999999", unresolved);
    // the first change inserts a key into an object
    check_strong_guarantee<Json>("{}", "/a/99999999999999999999999", unresolved);
    check_strong_guarantee<Json>(R"({"a":{"b":1}})", "/a/c/d/99999999999999999999999", unresolved);
    // the first change pads or appends to an array
    check_strong_guarantee<Json>(R"({"a":[1]})", "/a/5/99999999999999999999999", unresolved);
    check_strong_guarantee<Json>(R"({"a":[1]})", "/a/-/x/1/99999999999999999999999", unresolved);
    // an index that does not fit into size_type
    check_strong_guarantee<Json>("null", "/x/18446744073709551615",
                                 "[json.exception.out_of_range.410] array index 18446744073709551615 exceeds size_type");
    // an index that fits into size_type, but not into an array
    const auto too_large = std::to_string((std::numeric_limits<typename Json::size_type>::max)() - 1);
    check_strong_guarantee_length_error<Json>("null", "/" + too_large);
    check_strong_guarantee_length_error<Json>(R"({"a":[[1]]})", "/a/0/3/" + too_large);
}
} // namespace

TEST_CASE("JSON pointers")
{
    SECTION("errors")
    {
        CHECK_THROWS_WITH_AS(json::json_pointer("foo"),
                             "[json.exception.parse_error.107] parse error at byte 1: JSON pointer must be empty or begin with '/' - was: 'foo'", json::parse_error&);

        CHECK_THROWS_WITH_AS(json::json_pointer("/~~"),
                             "[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'", json::parse_error&);

        CHECK_THROWS_WITH_AS(json::json_pointer("/~"),
                             "[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'", json::parse_error&);

        json::json_pointer p;
        CHECK_THROWS_WITH_AS(p.top(),
                             "[json.exception.out_of_range.405] JSON pointer has no parent", json::out_of_range&);
        CHECK_THROWS_WITH_AS(p.pop_back(),
                             "[json.exception.out_of_range.405] JSON pointer has no parent", json::out_of_range&);

        // the top of a pointer is its first reference token
        const json::json_pointer nonempty("/foo/bar/0");
        CHECK(nonempty.top() == json::json_pointer("/foo"));
        CHECK(nonempty.top().to_string() == "/foo");
        CHECK(json::json_pointer("/a~1b").top() == json::json_pointer("/a~1b"));

        SECTION("array index error")
        {
            json v = {1, 2, 3, 4};
            json::json_pointer const ptr("/10e");
            CHECK_THROWS_WITH_AS(v[ptr],
                                 "[json.exception.out_of_range.404] unresolved reference token '10e'", json::out_of_range&);
        }
    }

    SECTION("examples from RFC 6901")
    {
        SECTION("nonconst access")
        {
            json j = R"(
            {
                "foo": ["bar", "baz"],
                "": 0,
                "a/b": 1,
                "c%d": 2,
                "e^f": 3,
                "g|h": 4,
                "i\\j": 5,
                "k\"l": 6,
                " ": 7,
                "m~n": 8
            }
            )"_json;

            // the whole document
            CHECK(j[json::json_pointer()] == j);
            CHECK(j[json::json_pointer("")] == j);
            CHECK(j.contains(json::json_pointer()));
            CHECK(j.contains(json::json_pointer("")));

            // array access
            CHECK(j[json::json_pointer("/foo")] == j["foo"]);
            CHECK(j.contains(json::json_pointer("/foo")));
            CHECK(j[json::json_pointer("/foo/0")] == j["foo"][0]);
            CHECK(j[json::json_pointer("/foo/1")] == j["foo"][1]);
            CHECK(j["/foo/1"_json_pointer] == j["foo"][1]);
            CHECK(j.contains(json::json_pointer("/foo/0")));
            CHECK(j.contains(json::json_pointer("/foo/1")));
            CHECK(!j.contains(json::json_pointer("/foo/3")));
            CHECK(!j.contains(json::json_pointer("/foo/+")));
            CHECK(!j.contains(json::json_pointer("/foo/1+2")));
            CHECK(!j.contains(json::json_pointer("/foo/-")));

            // checked array access
            CHECK(j.at(json::json_pointer("/foo/0")) == j["foo"][0]);
            CHECK(j.at(json::json_pointer("/foo/1")) == j["foo"][1]);

            // empty string access
            CHECK(j[json::json_pointer("/")] == j[""]);
            CHECK(j.contains(json::json_pointer("")));
            CHECK(j.contains(json::json_pointer("/")));

            // other cases
            CHECK(j[json::json_pointer("/ ")] == j[" "]);
            CHECK(j[json::json_pointer("/c%d")] == j["c%d"]);
            CHECK(j[json::json_pointer("/e^f")] == j["e^f"]);
            CHECK(j[json::json_pointer("/g|h")] == j["g|h"]);
            CHECK(j[json::json_pointer("/i\\j")] == j["i\\j"]);
            CHECK(j[json::json_pointer("/k\"l")] == j["k\"l"]);

            // contains
            CHECK(j.contains(json::json_pointer("/ ")));
            CHECK(j.contains(json::json_pointer("/c%d")));
            CHECK(j.contains(json::json_pointer("/e^f")));
            CHECK(j.contains(json::json_pointer("/g|h")));
            CHECK(j.contains(json::json_pointer("/i\\j")));
            CHECK(j.contains(json::json_pointer("/k\"l")));

            // checked access
            CHECK(j.at(json::json_pointer("/ ")) == j[" "]);
            CHECK(j.at(json::json_pointer("/c%d")) == j["c%d"]);
            CHECK(j.at(json::json_pointer("/e^f")) == j["e^f"]);
            CHECK(j.at(json::json_pointer("/g|h")) == j["g|h"]);
            CHECK(j.at(json::json_pointer("/i\\j")) == j["i\\j"]);
            CHECK(j.at(json::json_pointer("/k\"l")) == j["k\"l"]);

            // escaped access
            CHECK(j[json::json_pointer("/a~1b")] == j["a/b"]);
            CHECK(j[json::json_pointer("/m~0n")] == j["m~n"]);
            CHECK(j.contains(json::json_pointer("/a~1b")));
            CHECK(j.contains(json::json_pointer("/m~0n")));

            // unescaped access to nonexisting values yield object creation
            CHECK(!j.contains(json::json_pointer("/a/b")));
            CHECK_NOTHROW(j[json::json_pointer("/a/b")] = 42);
            CHECK(j.contains(json::json_pointer("/a/b")));
            CHECK(j["a"]["b"] == json(42));

            CHECK(!j.contains(json::json_pointer("/a/c/1")));
            CHECK_NOTHROW(j[json::json_pointer("/a/c/1")] = 42);
            CHECK(j["a"]["c"] == json({nullptr, 42}));
            CHECK(j.contains(json::json_pointer("/a/c/1")));

            CHECK(!j.contains(json::json_pointer("/a/d/-")));
            CHECK_NOTHROW(j[json::json_pointer("/a/d/-")] = 42);
            CHECK(!j.contains(json::json_pointer("/a/d/-")));
            CHECK(j["a"]["d"] == json::array({42}));
            // "/a/b" works for JSON {"a": {"b": 42}}
            CHECK(json({{"a", {{"b", 42}}}})[json::json_pointer("/a/b")] == json(42));

            // unresolved access
            json j_primitive = 1;
            CHECK_THROWS_WITH_AS(j_primitive["/foo"_json_pointer],
                                 "[json.exception.out_of_range.404] unresolved reference token 'foo'", json::out_of_range&);
            CHECK_THROWS_WITH_AS(j_primitive.at("/foo"_json_pointer),
                                 "[json.exception.out_of_range.404] unresolved reference token 'foo'", json::out_of_range&);
            CHECK(!j_primitive.contains(json::json_pointer("/foo")));
        }

        SECTION("const access")
        {
            const json j = R"(
            {
                "foo": ["bar", "baz"],
                "": 0,
                "a/b": 1,
                "c%d": 2,
                "e^f": 3,
                "g|h": 4,
                "i\\j": 5,
                "k\"l": 6,
                " ": 7,
                "m~n": 8
            }
            )"_json;

            // the whole document
            CHECK(j[json::json_pointer()] == j);
            CHECK(j[json::json_pointer("")] == j);

            // array access
            CHECK(j[json::json_pointer("/foo")] == j["foo"]);
            CHECK(j[json::json_pointer("/foo/0")] == j["foo"][0]);
            CHECK(j[json::json_pointer("/foo/1")] == j["foo"][1]);
            CHECK(j["/foo/1"_json_pointer] == j["foo"][1]);

            // checked array access
            CHECK(j.at(json::json_pointer("/foo/0")) == j["foo"][0]);
            CHECK(j.at(json::json_pointer("/foo/1")) == j["foo"][1]);

            // empty string access
            CHECK(j[json::json_pointer("/")] == j[""]);

            // other cases
            CHECK(j[json::json_pointer("/ ")] == j[" "]);
            CHECK(j[json::json_pointer("/c%d")] == j["c%d"]);
            CHECK(j[json::json_pointer("/e^f")] == j["e^f"]);
            CHECK(j[json::json_pointer("/g|h")] == j["g|h"]);
            CHECK(j[json::json_pointer("/i\\j")] == j["i\\j"]);
            CHECK(j[json::json_pointer("/k\"l")] == j["k\"l"]);

            // checked access
            CHECK(j.at(json::json_pointer("/ ")) == j[" "]);
            CHECK(j.at(json::json_pointer("/c%d")) == j["c%d"]);
            CHECK(j.at(json::json_pointer("/e^f")) == j["e^f"]);
            CHECK(j.at(json::json_pointer("/g|h")) == j["g|h"]);
            CHECK(j.at(json::json_pointer("/i\\j")) == j["i\\j"]);
            CHECK(j.at(json::json_pointer("/k\"l")) == j["k\"l"]);

            // escaped access
            CHECK(j[json::json_pointer("/a~1b")] == j["a/b"]);
            CHECK(j[json::json_pointer("/m~0n")] == j["m~n"]);
#if JSON_DIAGNOSTIC_POSITIONS
            // unescaped access
            CHECK_THROWS_WITH_AS(j.at(json::json_pointer("/a/b")),
                                 "[json.exception.out_of_range.403] (bytes 13-297) key 'a' not found", json::out_of_range&);
#else
            // unescaped access
            CHECK_THROWS_WITH_AS(j.at(json::json_pointer("/a/b")),
                                 "[json.exception.out_of_range.403] key 'a' not found", json::out_of_range&);
#endif
            // unresolved access
            const json j_primitive = 1;
            CHECK_THROWS_WITH_AS(j_primitive["/foo"_json_pointer],
                                 "[json.exception.out_of_range.404] unresolved reference token 'foo'", json::out_of_range&);
            CHECK_THROWS_WITH_AS(j_primitive.at("/foo"_json_pointer),
                                 "[json.exception.out_of_range.404] unresolved reference token 'foo'", json::out_of_range&);
        }

        SECTION("user-defined string literal")
        {
            json j = R"(
            {
                "foo": ["bar", "baz"],
                "": 0,
                "a/b": 1,
                "c%d": 2,
                "e^f": 3,
                "g|h": 4,
                "i\\j": 5,
                "k\"l": 6,
                " ": 7,
                "m~n": 8
            }
            )"_json;

            // the whole document
            CHECK(j[""_json_pointer] == j);
            CHECK(j.contains(""_json_pointer));

            // array access
            CHECK(j["/foo"_json_pointer] == j["foo"]);
            CHECK(j["/foo/0"_json_pointer] == j["foo"][0]);
            CHECK(j["/foo/1"_json_pointer] == j["foo"][1]);
            CHECK(j.contains("/foo"_json_pointer));
            CHECK(j.contains("/foo/0"_json_pointer));
            CHECK(j.contains("/foo/1"_json_pointer));
            CHECK(!j.contains("/foo/-"_json_pointer));
        }
    }

    SECTION("an element behind the end of an array that receives members")
    {
        // the index is the size of the array, or larger
        json j = {1};
        j["/1/a"_json_pointer] = 2;
        CHECK(j == json({1, {{"a", 2}}}));
        j["/3/b"_json_pointer] = 3;
        CHECK(j == json({1, {{"a", 2}}, nullptr, {{"b", 3}}}));
    }

    SECTION("array access")
    {
        SECTION("nonconst access")
        {
            json j = {1, 2, 3};
            const json j_const = j;

            // check reading access
            CHECK(j["/0"_json_pointer] == j[0]);
            CHECK(j["/1"_json_pointer] == j[1]);
            CHECK(j["/2"_json_pointer] == j[2]);

            // assign to existing index
            j["/1"_json_pointer] = 13;
            CHECK(j[1] == json(13));

            // assign to nonexisting index
            j["/3"_json_pointer] = 33;
            CHECK(j[3] == json(33));

            // assign to nonexisting index (with gap)
            j["/5"_json_pointer] = 55;
            CHECK(j == json({1, 13, 3, 33, nullptr, 55}));

            // error with leading 0
            CHECK_THROWS_WITH_AS(j["/01"_json_pointer],
                                 "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const["/01"_json_pointer],
                                 "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", json::parse_error&);
            CHECK_THROWS_WITH_AS(j.at("/01"_json_pointer),
                                 "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const.at("/01"_json_pointer),
                                 "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", json::parse_error&);

            CHECK(!j.contains("/01"_json_pointer));
            CHECK(!j.contains("/01"_json_pointer));
            CHECK(!j_const.contains("/01"_json_pointer));
            CHECK(!j_const.contains("/01"_json_pointer));

            // error with incorrect numbers
            CHECK_THROWS_WITH_AS(j["/one"_json_pointer] = 1,
                                 "[json.exception.parse_error.109] parse error: array index 'one' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const["/one"_json_pointer] == 1,
                                 "[json.exception.parse_error.109] parse error: array index 'one' is not a number", json::parse_error&);

            CHECK_THROWS_WITH_AS(j.at("/one"_json_pointer) = 1,
                                 "[json.exception.parse_error.109] parse error: array index 'one' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const.at("/one"_json_pointer) == 1,
                                 "[json.exception.parse_error.109] parse error: array index 'one' is not a number", json::parse_error&);

            CHECK_THROWS_WITH_AS(j["/+1"_json_pointer] = 1,
                                 "[json.exception.parse_error.109] parse error: array index '+1' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const["/+1"_json_pointer] == 1,
                                 "[json.exception.parse_error.109] parse error: array index '+1' is not a number", json::parse_error&);

            CHECK_THROWS_WITH_AS(j["/1+1"_json_pointer] = 1,
                                 "[json.exception.out_of_range.404] unresolved reference token '1+1'", json::out_of_range&);
            CHECK_THROWS_WITH_AS(j_const["/1+1"_json_pointer] == 1,
                                 "[json.exception.out_of_range.404] unresolved reference token '1+1'", json::out_of_range&);

            {
                auto too_large_index = std::to_string((std::numeric_limits<unsigned long long>::max)()) + "1";
                json::json_pointer const jp(std::string("/") + too_large_index);
                std::string const throw_msg = std::string("[json.exception.out_of_range.404] unresolved reference token '") + too_large_index + "'";

                CHECK_THROWS_WITH_AS(j[jp] = 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_const[jp] == 1, throw_msg.c_str(), json::out_of_range&);

                // #5395: contains() must not throw for a reference token that is a
                // syntactically valid array index but numerically exceeds ULLONG_MAX
                // (causing strtoull() to set errno to ERANGE) -- it should just report
                // that the pointer does not resolve to an element
                CHECK(!j.contains(jp));
                CHECK(!j_const.contains(jp));
            }

            {
                // #5395: same as above, but using the exact reproduction from the issue
                json::json_pointer const jp("/99999999999999999999");
                std::string const throw_msg = "[json.exception.out_of_range.404] unresolved reference token '99999999999999999999'";

                CHECK_THROWS_WITH_AS(j[jp] = 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_const[jp] == 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j.at(jp) = 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_const.at(jp) == 1, throw_msg.c_str(), json::out_of_range&);

                CHECK(!j.contains(jp));
                CHECK(!j_const.contains(jp));
            }

            {
                // #5395: a reference token that is numerically representable in
                // unsigned long long but exceeds size_type's max (e.g. ULLONG_MAX
                // itself on typical 64-bit platforms, where size_type's max equals
                // ULLONG_MAX) must not make contains() throw either
                json::json_pointer const jp("/18446744073709551615");
                std::string const throw_msg = "[json.exception.out_of_range.410] array index 18446744073709551615 exceeds size_type";

                CHECK_THROWS_WITH_AS(j[jp] = 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_const[jp] == 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j.at(jp) = 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_const.at(jp) == 1, throw_msg.c_str(), json::out_of_range&);

                CHECK(!j.contains(jp));
                CHECK(!j_const.contains(jp));
            }

            // on some machines, the check below is not constant
            DOCTEST_MSVC_SUPPRESS_WARNING_PUSH
            DOCTEST_MSVC_SUPPRESS_WARNING(4127)

            if (sizeof(typename json::size_type) < sizeof(unsigned long long))
            {
                auto size_type_max_uul = static_cast<unsigned long long>((std::numeric_limits<json::size_type>::max)());
                auto too_large_index = std::to_string(size_type_max_uul);
                json::json_pointer const jp(std::string("/") + too_large_index);
                std::string const throw_msg = std::string("[json.exception.out_of_range.410] array index ") + too_large_index + " exceeds size_type";

                CHECK_THROWS_WITH_AS(j[jp] = 1, throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_const[jp] == 1, throw_msg.c_str(), json::out_of_range&);

                // #5395: contains() must not throw for a reference token exceeding size_type's max
                CHECK(!j.contains(jp));
                CHECK(!j_const.contains(jp));
            }

            DOCTEST_MSVC_SUPPRESS_WARNING_POP

            {
                // contains() must not throw for an empty reference token if the current
                // value is an array (cf. #5395) -- at() still reports out_of_range.404
                json j_nested = {{"a", {1, 2}}};
                const json& j_nested_const = j_nested;
                json::json_pointer const jp("/a/");
                std::string const throw_msg = "[json.exception.out_of_range.404] unresolved reference token ''";

                CHECK_THROWS_WITH_AS(j_nested.at(jp), throw_msg.c_str(), json::out_of_range&);
                CHECK_THROWS_WITH_AS(j_nested_const.at(jp), throw_msg.c_str(), json::out_of_range&);

                CHECK(j_nested.contains(json::json_pointer("/a/1")));
                CHECK(!j_nested.contains(jp));
                CHECK(!j_nested_const.contains(jp));

                // same for an empty reference token on a top-level array
                CHECK(!j.contains(json::json_pointer("/")));
                CHECK(!j_const.contains(json::json_pointer("/")));
            }

            CHECK_THROWS_WITH_AS(j.at("/one"_json_pointer) = 1,
                                 "[json.exception.parse_error.109] parse error: array index 'one' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const.at("/one"_json_pointer) == 1,
                                 "[json.exception.parse_error.109] parse error: array index 'one' is not a number", json::parse_error&);

            CHECK(!j.contains("/one"_json_pointer));
            CHECK(!j.contains("/one"_json_pointer));
            CHECK(!j_const.contains("/one"_json_pointer));
            CHECK(!j_const.contains("/one"_json_pointer));

            CHECK_THROWS_WITH_AS(json({{"/list/0", 1}, {"/list/1", 2}, {"/list/three", 3}}).unflatten(),
            "[json.exception.parse_error.109] parse error: array index 'three' is not a number", json::parse_error&);

            // a single-character token that is not a digit is reported like a
            // longer one (parse_error.109), not as unresolved (out_of_range.404)
            CHECK_THROWS_WITH_AS(j["/x"_json_pointer] = 1,
                                 "[json.exception.parse_error.109] parse error: array index 'x' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const["/x"_json_pointer] == 1,
                                 "[json.exception.parse_error.109] parse error: array index 'x' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j.at("/x"_json_pointer) = 1,
                                 "[json.exception.parse_error.109] parse error: array index 'x' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j_const.at("/x"_json_pointer) == 1,
                                 "[json.exception.parse_error.109] parse error: array index 'x' is not a number", json::parse_error&);
            CHECK_THROWS_WITH_AS(j.at("/+"_json_pointer),
                                 "[json.exception.parse_error.109] parse error: array index '+' is not a number", json::parse_error&);
            CHECK(!j.contains("/x"_json_pointer));
            CHECK(!j_const.contains("/x"_json_pointer));
            CHECK_THROWS_WITH_AS(json({{"/list/0", 1}, {"/list/x", 2}}).unflatten(),
            "[json.exception.parse_error.109] parse error: array index 'x' is not a number", json::parse_error&);

            // an index that would wrap to 1 in 64 bits
            CHECK_THROWS_AS(json({{"/list/0", 1}, {"/list/18446744073709551617", 2}}).unflatten(), json::out_of_range&);

            // "-" is a valid reference token, so it is still reported as unresolved
            CHECK_THROWS_WITH_AS(json({{"/list/0", 1}, {"/list/-", 2}}).unflatten(),
            "[json.exception.out_of_range.404] unresolved reference token '-'", json::out_of_range&);

            // assign to "-"
            j["/-"_json_pointer] = 99;
            CHECK(j == json({1, 13, 3, 33, nullptr, 55, 99}));

            // error when using "-" in const object
            CHECK_THROWS_WITH_AS(j_const["/-"_json_pointer],
                                 "[json.exception.out_of_range.402] array index '-' (3) is out of range", json::out_of_range&);
            CHECK(!j_const.contains("/-"_json_pointer));

            // error when using "-" with at
            CHECK_THROWS_WITH_AS(j.at("/-"_json_pointer),
                                 "[json.exception.out_of_range.402] array index '-' (7) is out of range", json::out_of_range&);
            CHECK_THROWS_WITH_AS(j_const.at("/-"_json_pointer),
                                 "[json.exception.out_of_range.402] array index '-' (3) is out of range", json::out_of_range&);
            CHECK(!j_const.contains("/-"_json_pointer));
        }

        SECTION("const access")
        {
            const json j = {1, 2, 3};

            // check reading access
            CHECK(j["/0"_json_pointer] == j[0]);
            CHECK(j["/1"_json_pointer] == j[1]);
            CHECK(j["/2"_json_pointer] == j[2]);

            // assign to nonexisting index
            CHECK_THROWS_WITH_AS(j.at("/3"_json_pointer),
                                 "[json.exception.out_of_range.401] array index 3 is out of range", json::out_of_range&);
            CHECK(!j.contains("/3"_json_pointer));

            // assign to nonexisting index (with gap)
            CHECK_THROWS_WITH_AS(j.at("/5"_json_pointer),
                                 "[json.exception.out_of_range.401] array index 5 is out of range", json::out_of_range&);
            CHECK(!j.contains("/5"_json_pointer));

            // assign to "-"
            CHECK_THROWS_WITH_AS(j["/-"_json_pointer],
                                 "[json.exception.out_of_range.402] array index '-' (3) is out of range", json::out_of_range&);
            CHECK_THROWS_WITH_AS(j.at("/-"_json_pointer),
                                 "[json.exception.out_of_range.402] array index '-' (3) is out of range", json::out_of_range&);
            CHECK(!j.contains("/-"_json_pointer));
        }
    }

    SECTION("creating intermediate levels")
    {
        SECTION("tokens that are valid array indices create arrays")
        {
            json j;
            j["/0"_json_pointer] = 1;
            CHECK(j == json({1}));

            json j2;
            j2["/2"_json_pointer] = 1;
            CHECK(j2 == json({nullptr, nullptr, 1}));

            json j3;
            j3["/-"_json_pointer] = 1;
            CHECK(j3 == json({1}));

            json j4;
            j4["/foo/0/0"_json_pointer] = 1;
            CHECK(j4 == json({{"foo", {{1}}}}));
        }

        SECTION("tokens that are no valid array indices create objects")
        {
            json j;
            j["/one"_json_pointer] = 1;
            CHECK(j == json({{"one", 1}}));

            // leading '0' can never be a valid array index (RFC 6901, Sect. 4)
            json j2;
            j2["/01"_json_pointer] = 1;
            CHECK(j2 == json({{"01", 1}}));

            // the empty token is a valid object key, but no valid array index
            json j3;
            j3["/"_json_pointer] = 1;
            CHECK(j3 == json({{"", 1}}));
        }

        SECTION("creating a level yields the same result as reusing it (#5357)")
        {
            json j;
            j["/a/b/01/d"_json_pointer] = "value";

            json j_init = json::object();
            j_init["/a/b"_json_pointer] = json::object();
            j_init["/a/b/01/d"_json_pointer] = "value";

            const json expected = json::parse(R"({"a":{"b":{"01":{"d":"value"}}}})");
            CHECK(j == expected);
            CHECK(j_init == expected);

            // unflatten uses the same key
            const json flat = {{"/a/b/01/d", "value"}};
            CHECK(flat.unflatten() == expected);
        }

        SECTION("existing arrays still reject invalid indices")
        {
            json j = {1, 2, 3};
            CHECK_THROWS_WITH_AS(j["/01"_json_pointer],
                                 "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", json::parse_error&);
            CHECK_THROWS_WITH_AS(j.at("/01"_json_pointer),
                                 "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", json::parse_error&);
        }

        SECTION("a failing operator[] leaves the value unchanged")
        {
            check_strong_guarantee_cases<json>();
            check_strong_guarantee_cases<nlohmann::ordered_json>();
        }

        SECTION("a successful operator[] still creates the same values")
        {
            json j = {{"a", {1}}};
            j["/a/3/x/-/y"_json_pointer] = 1;
            CHECK(j == json::parse(R"({"a":[1,null,null,{"x":[{"y":1}]}]})"));
            j["/a/-"_json_pointer] = 2;
            j["/a/0"_json_pointer] = 3;
            j["/b"_json_pointer] = 4;
            CHECK(j == json::parse(R"({"a":[3,null,null,{"x":[{"y":1}]},2],"b":4})"));
        }
    }

    SECTION("flatten")
    {
        json j =
        {
            {"pi", 3.141},
            {"happy", true},
            {"name", "Niels"},
            {"nothing", nullptr},
            {
                "answer", {
                    {"everything", 42}
                }
            },
            {"list", {1, 0, 2}},
            {
                "object", {
                    {"currency", "USD"},
                    {"value", 42.99},
                    {"", "empty string"},
                    {"/", "slash"},
                    {"~", "tilde"},
                    {"~1", "tilde1"}
                }
            }
        };

        json j_flatten =
        {
            {"/pi", 3.141},
            {"/happy", true},
            {"/name", "Niels"},
            {"/nothing", nullptr},
            {"/answer/everything", 42},
            {"/list/0", 1},
            {"/list/1", 0},
            {"/list/2", 2},
            {"/object/currency", "USD"},
            {"/object/value", 42.99},
            {"/object/", "empty string"},
            {"/object/~1", "slash"},
            {"/object/~0", "tilde"},
            {"/object/~01", "tilde1"}
        };

        // check if flattened result is as expected
        CHECK(j.flatten() == j_flatten);

        // check if unflattened result is as expected
        CHECK(j_flatten.unflatten() == j);

        // error for nonobjects
        CHECK_THROWS_WITH_AS(json(1).unflatten(),
                             "[json.exception.type_error.314] only objects can be unflattened", json::type_error&);

        // error for nonprimitve values
#if JSON_DIAGNOSTICS
        CHECK_THROWS_WITH_AS(json({{"/1", {1, 2, 3}}}).unflatten(), "[json.exception.type_error.315] (/~11) values in object must be primitive", json::type_error&);
#else
        CHECK_THROWS_WITH_AS(json({{"/1", {1, 2, 3}}}).unflatten(), "[json.exception.type_error.315] values in object must be primitive", json::type_error&);
#endif

        // error for conflicting values
        json const j_error = {{"", 42}, {"/foo", 17}};
        CHECK_THROWS_WITH_AS(j_error.unflatten(),
                             "[json.exception.type_error.313] invalid value to unflatten", json::type_error&);

        // error for an invalid escape sequence in a key
        CHECK_THROWS_WITH_AS(json({{"/a~2", 1}}).unflatten(),
        "[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'", json::parse_error&);
        CHECK_THROWS_WITH_AS(json({{"/a/b", 1}, {"/c~", 1}}).unflatten(),
        "[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'", json::parse_error&);

        // error for an element of an array that is also a container
        CHECK_THROWS_WITH_AS(json({{"/a/0", 1}, {"/a/0/x", 2}}).unflatten(),
        "[json.exception.type_error.313] invalid value to unflatten", json::type_error&);

        // explicit roundtrip check
        CHECK(j.flatten().unflatten() == j);

        // an object is only unflattened to an array if one of its keys is the
        // reference token 0; this must not depend on which key is seen first
        CHECK(json({{"/2", "x"}}).unflatten() == json({{"2", "x"}}));
        CHECK(json({{"/10", "y"}, {"/2", "z"}}).unflatten() == json({{"10", "y"}, {"2", "z"}}));
        CHECK(json({{"/0", 1}, {"/1", 2}}).unflatten() == json({1, 2}));
        CHECK(json({{"/1", 2}, {"/0", 1}}).unflatten() == json({1, 2}));
        CHECK(json({{"/0", 1}, {"/2", 3}}).unflatten() == json({1, nullptr, 3}));
        CHECK(json({{"/a/1", 2}, {"/a/0", 1}}).unflatten() == json({{"a", {1, 2}}}));
        CHECK(json({{"/a/1", 2}, {"/a/x", 1}}).unflatten() == json({{"a", {{"1", 2}, {"x", 1}}}}));

        // roundtrip for primitive values
        json j_null;
        CHECK(j_null.flatten().unflatten() == j_null);
        json j_number = 42;
        CHECK(j_number.flatten().unflatten() == j_number);
        json j_boolean = false;
        CHECK(j_boolean.flatten().unflatten() == j_boolean);
        json j_string = "foo";
        CHECK(j_string.flatten().unflatten() == j_string);

        // roundtrip for empty structured values (will be unflattened to null)
        json const j_array(json::value_t::array);
        CHECK(j_array.flatten().unflatten() == json());
        json const j_object(json::value_t::object);
        CHECK(j_object.flatten().unflatten() == json());
    }

    SECTION("string representation")
    {
        for (const auto* ptr_str :
                {"", "/foo", "/foo/0", "/", "/a~1b", "/c%d", "/e^f", "/g|h", "/i\\j", "/k\"l", "/ ", "/m~0n"
                })
        {
            json::json_pointer const ptr(ptr_str);
            std::stringstream ss;
            ss << ptr;
            CHECK(ptr.to_string() == ptr_str);
#ifndef JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
            CHECK(std::string(ptr) == ptr_str);
#endif
            CHECK(ss.str() == ptr_str);
        }
    }

    SECTION("conversion")
    {
        SECTION("array")
        {
            json j;
            // all numbers -> array
            j["/12"_json_pointer] = 0;
            CHECK(j.is_array());
        }

        SECTION("object")
        {
            json j;
            // contains a number, but is not a number -> object
            j["/a12"_json_pointer] = 0;
            CHECK(j.is_object());
        }
    }

    SECTION("empty, push, pop and parent")
    {
        const json j =
        {
            {"", "Hello"},
            {"pi", 3.141},
            {"happy", true},
            {"name", "Niels"},
            {"nothing", nullptr},
            {
                "answer", {
                    {"everything", 42}
                }
            },
            {"list", {1, 0, 2}},
            {
                "object", {
                    {"currency", "USD"},
                    {"value", 42.99},
                    {"", "empty string"},
                    {"/", "slash"},
                    {"~", "tilde"},
                    {"~1", "tilde1"}
                }
            }
        };

        // empty json_pointer returns the root JSON-object
        auto ptr = ""_json_pointer;
        CHECK(ptr.empty());
        CHECK(j[ptr] == j);

        // simple field access
        ptr.push_back("pi");
        CHECK(!ptr.empty());
        CHECK(j[ptr] == j["pi"]);

        ptr.pop_back();
        CHECK(ptr.empty());
        CHECK(j[ptr] == j);

        // object and children access
        const std::string answer("answer");
        ptr.push_back(answer);
        ptr.push_back("everything");
        CHECK(!ptr.empty());
        CHECK(j[ptr] == j["answer"]["everything"]);

        ptr.pop_front();
        CHECK(ptr.front() == "everything");
        ptr.pop_front();
        CHECK(ptr.empty());
        ptr.push_front("everything");
        ptr.push_front(answer);
        CHECK(j[ptr] == j["answer"]["everything"]);

        // check access via const pointer
        const auto cptr = ptr;
        CHECK(cptr.back() == "everything");

        ptr.pop_back();
        ptr.pop_back();
        CHECK(ptr.empty());
        CHECK(j[ptr] == j);

        // push key which has to be encoded
        ptr.push_back("object");
        ptr.push_back("/");
        CHECK(j[ptr] == j["object"]["/"]);
        CHECK(ptr.to_string() == "/object/~1");

        CHECK(j[ptr.parent_pointer()] == j["object"]);
        ptr = ptr.parent_pointer().parent_pointer();
        CHECK(ptr.empty());
        CHECK(j[ptr] == j);
        // parent-pointer of the empty json_pointer is empty
        ptr = ptr.parent_pointer();
        CHECK(ptr.empty());
        CHECK(j[ptr] == j);

        CHECK_THROWS_WITH_AS(ptr.pop_back(),
                             "[json.exception.out_of_range.405] JSON pointer has no parent", json::out_of_range&);

        CHECK_THROWS_WITH_AS(ptr.back(),
                             "[json.exception.out_of_range.405] JSON pointer has no parent", json::out_of_range&);

        CHECK_THROWS_WITH_AS(ptr.pop_front(),
                             "[json.exception.out_of_range.405] JSON pointer has no parent", json::out_of_range&);

        CHECK_THROWS_WITH_AS(ptr.front(),
                             "[json.exception.out_of_range.405] JSON pointer has no parent", json::out_of_range&);
    }

    SECTION("operators")
    {
        const json j =
        {
            {"", "Hello"},
            {"pi", 3.141},
            {"happy", true},
            {"name", "Niels"},
            {"nothing", nullptr},
            {
                "answer", {
                    {"everything", 42}
                }
            },
            {"list", {1, 0, 2}},
            {
                "object", {
                    {"currency", "USD"},
                    {"value", 42.99},
                    {"", "empty string"},
                    {"/", "slash"},
                    {"~", "tilde"},
                    {"~1", "tilde1"}
                }
            }
        };

        // empty json_pointer returns the root JSON-object
        auto ptr = ""_json_pointer;
        CHECK(j[ptr] == j);

        // simple field access
        ptr = ptr / "pi";
        CHECK(j[ptr] == j["pi"]);

        ptr.pop_back();
        CHECK(j[ptr] == j);

        // object and children access
        const std::string answer("answer");
        ptr /= answer;
        ptr = ptr / "everything";
        CHECK(j[ptr] == j["answer"]["everything"]);

        ptr.pop_back();
        ptr.pop_back();
        CHECK(j[ptr] == j);

        CHECK(ptr / ""_json_pointer == ptr);
        CHECK(j["/answer"_json_pointer / "/everything"_json_pointer] == j["answer"]["everything"]);

        // list children access
        CHECK(j["/list"_json_pointer / 1] == j["list"][1]);

        // push key which has to be encoded
        ptr /= "object";
        ptr = ptr / "/";
        CHECK(j[ptr] == j["object"]["/"]);
        CHECK(ptr.to_string() == "/object/~1");
    }

    SECTION("appending a pointer to itself")
    {
        // operator/= must not pass iterators into its own token vector to
        // insert(); each pointer is appended to itself and must yield the
        // pointer whose string representation is the original one twice
        const std::vector<std::string> pointers =
        {
            "",
            "/",
            "/a",
            "/a/b",
            "/foo/0/-",
            "/a~1b/~0c/~01",
            "/1/2/3/4/5/6/7/8/9/10/11/12/13/14/15/16/17"
        };

        for (const auto& s : pointers)
        {
            CAPTURE(s)
            json::json_pointer ptr(s);
            const json::json_pointer expected(s + s);

            const json::json_pointer& ret = (ptr /= ptr);
            CHECK(&ret == &ptr);
            CHECK(ptr == expected);
            CHECK(ptr.to_string() == s + s);

            // appending to itself again doubles the pointer once more
            ptr /= ptr;
            std::string quadruple = s + s;
            quadruple += quadruple;
            CHECK(ptr.to_string() == quadruple);

            // operator/ appends to a copy and leaves the operand unchanged
            const json::json_pointer original(s);
            CHECK((original / original) == expected);
            CHECK(original.to_string() == s);
        }
    }

    SECTION("equality comparison")
    {
        std::string ptr_string{"/foo/bar"};
        auto ptr1 = json::json_pointer(ptr_string);
        auto ptr2 = json::json_pointer(ptr_string);

        // build with C++20 to test rewritten candidates
        // JSON_HAS_CPP_20

        CHECK(ptr1 == ptr2);

        CHECK_FALSE(ptr1 != ptr2);

#ifndef JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
        const char* ptr_cpstring = "/foo/bar";
        const char ptr_castring[] = "/foo/bar"; // NOLINT(misc-const-correctness,hicpp-avoid-c-arrays,modernize-avoid-c-arrays,cppcoreguidelines-avoid-c-arrays)

        CHECK(ptr1 == "/foo/bar");
        CHECK(ptr1 == ptr_cpstring);
        CHECK(ptr1 == ptr_castring);
        CHECK(ptr1 == ptr_string);

        CHECK("/foo/bar" == ptr1);
        CHECK(ptr_cpstring == ptr1);
        CHECK(ptr_castring == ptr1);
        CHECK(ptr_string == ptr1);

        CHECK_FALSE(ptr1 != "/foo/bar");
        CHECK_FALSE(ptr1 != ptr_cpstring);
        CHECK_FALSE(ptr1 != ptr_castring);
        CHECK_FALSE(ptr1 != ptr_string);

        CHECK_FALSE("/foo/bar" != ptr1);
        CHECK_FALSE(ptr_cpstring != ptr1);
        CHECK_FALSE(ptr_castring != ptr1);
        CHECK_FALSE(ptr_string != ptr1);

        SECTION("exceptions")
        {
            CHECK_THROWS_WITH_AS(ptr1 == "foo",
                                 "[json.exception.parse_error.107] parse error at byte 1: JSON pointer must be empty or begin with '/' - was: 'foo'", json::parse_error&);
            CHECK_THROWS_WITH_AS("foo" == ptr1,
                                 "[json.exception.parse_error.107] parse error at byte 1: JSON pointer must be empty or begin with '/' - was: 'foo'", json::parse_error&);
            CHECK_THROWS_WITH_AS(ptr1 == "/~~",
                                 "[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'", json::parse_error&);
            CHECK_THROWS_WITH_AS("/~~" == ptr1,
                                 "[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'", json::parse_error&);
        }
#endif
    }

    SECTION("less-than comparison")
    {
        auto ptr1 = json::json_pointer("/foo/a");
        auto ptr2 = json::json_pointer("/foo/b");

        CHECK(ptr1 < ptr2);
        CHECK_FALSE(ptr2 < ptr1);

        // build with C++20
        // JSON_HAS_CPP_20
#if JSON_HAS_THREE_WAY_COMPARISON
        CHECK((ptr1 <=> ptr2) == std::strong_ordering::less); // *NOPAD*
        CHECK(ptr2 > ptr1);
#endif
    }

    SECTION("usable as map key")
    {
        auto ptr = json::json_pointer("/foo");
        std::map<json::json_pointer, int> m;

        m[ptr] = 42;

        CHECK(m.find(ptr) != m.end());
    }

    SECTION("backwards compatibility and mixing")
    {
        json j = R"(
        {
            "foo": ["bar", "baz"]
        }
        )"_json;

        using nlohmann::ordered_json;
        using json_ptr_str = nlohmann::json_pointer<std::string>;
        using json_ptr_j = nlohmann::json_pointer<json>;
        using json_ptr_oj = nlohmann::json_pointer<ordered_json>;

        CHECK(std::is_same<json_ptr_str::string_t, json::json_pointer::string_t>::value);
        CHECK(std::is_same<json_ptr_str::string_t, ordered_json::json_pointer::string_t>::value);
        CHECK(std::is_same<json_ptr_str::string_t, json_ptr_j::string_t>::value);
        CHECK(std::is_same<json_ptr_str::string_t, json_ptr_oj::string_t>::value);

        std::string const ptr_string{"/foo/0"};
        json_ptr_str ptr{ptr_string};
        json_ptr_j ptr_j{ptr_string};
        json_ptr_oj ptr_oj{ptr_string};

#ifndef JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
        CHECK(j.contains(ptr));
        CHECK(j.contains(ptr_j));
        CHECK(j.contains(ptr_oj));

        CHECK(j.at(ptr) == j.at(ptr_j));
        CHECK(j.at(ptr) == j.at(ptr_oj));

        CHECK(j[ptr] == j[ptr_j]);
        CHECK(j[ptr] == j[ptr_oj]);

        CHECK(j.value(ptr, "x") == j.value(ptr_j, "x"));
        CHECK(j.value(ptr, "x") == j.value(ptr_oj, "x"));
#endif

        CHECK(ptr == ptr_j);
        CHECK(ptr == ptr_oj);
        CHECK_FALSE(ptr != ptr_j);
        CHECK_FALSE(ptr != ptr_oj);

        SECTION("equality comparison")
        {
            // build with C++20 to test rewritten candidates
            // JSON_HAS_CPP_20

            CHECK(ptr == ptr_j);
            CHECK(ptr == ptr_oj);
            CHECK(ptr_j == ptr);
            CHECK(ptr_j == ptr_oj);
            CHECK(ptr_oj == ptr_j);
            CHECK(ptr_oj == ptr);

            CHECK_FALSE(ptr != ptr_j);
            CHECK_FALSE(ptr != ptr_oj);
            CHECK_FALSE(ptr_j != ptr);
            CHECK_FALSE(ptr_j != ptr_oj);
            CHECK_FALSE(ptr_oj != ptr_j);
            CHECK_FALSE(ptr_oj != ptr);
        }
    }

    SECTION("value(json_pointer, default) with ordered_json #5664")
    {
        // ordered_json's transparent object comparator made value()'s
        // is_comparable_with_object_key check (which passes the pointer as
        // a reference) instantiate the deprecated json_pointer/string
        // comparison; this must compile without relying on it. The
        // deprecation warning itself is not observable here, since the
        // unit test build disables -Wdeprecated-declarations (see
        // cmake/clang_flags.cmake); it was checked manually instead.
        const nlohmann::ordered_json j = {{"n", 1}, {"s", "text"}};
        const nlohmann::ordered_json::json_pointer ptr_n("/n");
        const nlohmann::ordered_json::json_pointer ptr_s("/s");
        const nlohmann::ordered_json::json_pointer ptr_missing("/missing");

        CHECK(j.value(ptr_n, 0) == 1);
        CHECK(j.value(ptr_s, std::string("x")) == "text");
        CHECK(j.value(ptr_missing, 42) == 42);
    }

    // build with C++20
    // JSON_HAS_CPP_20
#if defined(__cpp_char8_t)
    SECTION("Using _json_pointer with char8_t literals #4945")
    {
        const json j = R"({"a": {"b": {"c": 123}}})"_json;
        const auto p1 = "/a/b/c"_json_pointer;
        CHECK(j[p1] == 123);

        const auto p2 = u8"/a/b/c"_json_pointer;
        CHECK(j[p2] == 123);
    }
#endif
}

TEST_CASE("unescaping keeps a '~' that does not start an escape sequence")
{
    // the parser of a JSON pointer rejects such reference tokens before it
    // unescapes them, so this is only reachable by calling unescape directly
    std::string s = "a~2b~";
    nlohmann::detail::unescape(s);
    CHECK(s == "a~2b~");

    s = "~0~1~";
    nlohmann::detail::unescape(s);
    CHECK(s == "~/~");
}

TEST_CASE("unescaping compacts overlapping runs")
{
    const std::vector<std::pair<std::string, std::string>> cases =
    {
        {"", ""},
        {"plain", "plain"},
        {"~01~10~00", "~1/0~0"},
        {"~1abcdefgh~0ijklmnop~1", "/abcdefgh~ijklmnop/"},
        {"~2~1~", "~2/~"},
        {"a~2b", "a~2b"},
        {std::string("~0a\0b~1c", 8), std::string("~a\0b/c", 6)},
        {"~1" + std::string(256, 'x') + "~0", "/" + std::string(256, 'x') + "~"}
    };
    for (const auto& item : cases)
    {
        CAPTURE(item.first)
        auto value = item.first;
        nlohmann::detail::unescape(value);
        CHECK(value == item.second);
    }

    std::wstring wide = L"~1abcdef~0ghijkl";
    nlohmann::detail::unescape(wide);
    CHECK(wide == L"/abcdef~ghijkl");
}

TEST_CASE("escaping reference tokens of every length")
{
    // the characters to escape are searched 8 at a time: each one at each
    // position, together with characters whose bits are close to them
    const auto reference_escape = [](const std::string & s)
    {
        std::string result;
        for (const char c : s)
        {
            if (c == '~')
            {
                result += "~0";
            }
            else if (c == '/')
            {
                result += "~1";
            }
            else
            {
                result += c;
            }
        }
        return result;
    };

    std::size_t wrong = 0;
    const auto check = [&](const std::string & token)
    {
        const std::string expected = reference_escape(token);
        wrong += static_cast<std::size_t>(nlohmann::detail::escape(token) != expected);
        std::string path = "/";
        nlohmann::detail::escape_into(path, token);
        wrong += static_cast<std::size_t>(path != "/" + expected);

        const json j = {{token, 1}};
        wrong += static_cast<std::size_t>(j.flatten() != json({{"/" + expected, 1}}));
        const json::json_pointer ptr = json::json_pointer() / token;
        wrong += static_cast<std::size_t>(ptr.to_string() != "/" + expected);
        wrong += static_cast<std::size_t>(json::json_pointer("/" + expected).back() != token);
    };

    const std::string others = ".0}\x7F\x01\xAF\xFE";
    for (std::size_t length = 0; length <= 26; ++length)
    {
        for (std::size_t i = 0; i < others.size(); ++i) // NOLINT(modernize-loop-convert)
        {
            std::string token(length, others[i]);
            token += std::string(1, '\0');
            check(token.substr(0, length));
            check(token);
            for (std::size_t position = 0; position < length; ++position)
            {
                token = std::string(length, others[i]);
                token[position] = '/';
                check(token);
                token[position] = '~';
                check(token);
                // a second one behind it
                token[length - 1] = '/';
                check(token);
            }
        }
    }
    CHECK(wrong == 0);

    // the path of an error and of a difference
    CHECK(json::diff(json({{"0123456/", 1}}), json({{"0123456/", 2}})).dump() == R"([{"op":"replace","path":"/0123456~1","value":2}])");
}

TEST_CASE("flatten of structured values")
{
    SECTION("values nested too deeply for the call stack (#5393)")
    {
        // flatten() used to recurse once per nesting level
        const std::size_t depth = 100000;
        for (const bool objects :
                {
                    false, true
                })
        {
            CAPTURE(objects)
            std::string text;
            std::string path;
            for (std::size_t i = 0; i < depth; ++i)
            {
                text += objects ? "{\"a\":" : "[";
                path += objects ? "/a" : "/0";
            }
            text += "0";
            text += std::string(depth, objects ? '}' : ']');
            const auto value = json::parse(text);

            const auto flat = value.flatten();
            REQUIRE(flat.size() == 1);
            REQUIRE(flat.begin().key().size() == path.size());
            CHECK(flat.begin().key() == path);
            CHECK(flat.begin().value() == 0);

            // unflatten() is linear in the depth, so the value roundtrips
            CHECK(flat.unflatten() == value);
        }
    }

    SECTION("unflatten of a deeply nested pointer")
    {
        const std::size_t depth = 100000;
        for (const bool objects :
                {
                    false, true
                })
        {
            CAPTURE(objects)
            std::string path;
            for (std::size_t i = 0; i < depth; ++i)
            {
                path += objects ? "/a" : "/0";
            }

            json flat = json::object();
            flat[path] = 1;
            const json value = flat.unflatten();

            // walk down iteratively
            std::size_t levels = 0;
            const json* current = &value;
            while (objects ? current->is_object() : current->is_array())
            {
                REQUIRE(current->size() == 1);
                current = objects ? &current->at("a") : &current->at(0);
                ++levels;
            }
            CHECK(levels == depth);
            CHECK(*current == 1);
        }
    }

    SECTION("unflatten does not depend on the iteration order")
    {
        // the "0" key comes after its sibling in iteration order
        const nlohmann::ordered_json flat_array = nlohmann::ordered_json::parse(R"({"/a/1": 2, "/a/0": 1})");
        CHECK(flat_array.unflatten() == nlohmann::ordered_json::parse(R"({"a": [1, 2]})"));

        const nlohmann::ordered_json flat_object = nlohmann::ordered_json::parse(R"({"/b/1": 2})");
        CHECK(flat_object.unflatten() == nlohmann::ordered_json::parse(R"({"b": {"1": 2}})"));
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("unflatten with a key that is a prefix of an earlier key")
    {
        // json visits the shorter key first; ordered_json may see it last
        CHECK_THROWS_WITH_AS(nlohmann::ordered_json::parse(R"({"/a/b":2,"/a":1})").unflatten(),
                             "[json.exception.type_error.313] invalid value to unflatten", nlohmann::ordered_json::type_error&);
        CHECK_THROWS_WITH_AS(nlohmann::ordered_json::parse(R"({"/a/0/b":1,"/a/0":2})").unflatten(),
                             "[json.exception.type_error.313] invalid value to unflatten", nlohmann::ordered_json::type_error&);
        CHECK_THROWS_WITH_AS(nlohmann::ordered_json::parse(R"({"/x":1,"":2})").unflatten(),
                             "[json.exception.type_error.313] invalid value to unflatten", nlohmann::ordered_json::type_error&);

        // the same members in the other order
        CHECK_THROWS_WITH_AS(nlohmann::ordered_json::parse(R"({"/a":1,"/a/b":2})").unflatten(),
                             "[json.exception.type_error.313] invalid value to unflatten", nlohmann::ordered_json::type_error&);
        CHECK_THROWS_WITH_AS(json::parse(R"({"/a/b":2,"/a":1})").unflatten(),
                             "[json.exception.type_error.313] invalid value to unflatten", json::type_error&);
    }
#endif

    SECTION("unflatten with a null at a key that is a prefix of another key")
    {
        // the null keeps the container, whichever key comes first
        CHECK(nlohmann::ordered_json::parse(R"({"/a/b":2,"/a":null})").unflatten() == nlohmann::ordered_json::parse(R"({"a":{"b":2}})"));
        CHECK(nlohmann::ordered_json::parse(R"({"/a":null,"/a/b":2})").unflatten() == nlohmann::ordered_json::parse(R"({"a":{"b":2}})"));
        CHECK(nlohmann::ordered_json::parse(R"({"/a/0":1,"/a":null})").unflatten() == nlohmann::ordered_json::parse(R"({"a":[1]})"));
        CHECK(json::parse(R"({"/a/b":2,"/a":null})").unflatten() == json::parse(R"({"a":{"b":2}})"));
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("an object with the key \"0\" next to a non-index key does not round-trip")
    {
        // the third documented case in which j != j.flatten().unflatten()
        const json value = {{"a", {{"0", 1}, {"b", 2}}}};
        const json flat = value.flatten();
        CHECK(flat == json({{"/a/0", 1}, {"/a/b", 2}}));
        CHECK_THROWS_WITH_AS(flat.unflatten(),
                             "[json.exception.parse_error.109] parse error: array index 'b' is not a number", json::parse_error&);

        // the same for other keys that are not valid array indices
        CHECK_THROWS_WITH_AS(json({{"/a/0", 1}, {"/a/1a", 2}}).unflatten(),
        "[json.exception.out_of_range.404] unresolved reference token '1a'", json::out_of_range&);
        CHECK_THROWS_WITH_AS(json({{"/a/0", 1}, {"/a/-", 2}}).unflatten(),
        "[json.exception.out_of_range.404] unresolved reference token '-'", json::out_of_range&);
    }

    SECTION("unflatten with the empty token among array indices")
    {
        CHECK_THROWS_WITH_AS(json({{"/a/0", 1}, {"/a/", 2}}).unflatten(),
        "[json.exception.out_of_range.404] unresolved reference token ''", json::out_of_range&);
        CHECK_THROWS_WITH_AS(json({{"/a/0", 1}, {"/a/1", 2}, {"/a/", 3}}).unflatten(),
        "[json.exception.out_of_range.404] unresolved reference token ''", json::out_of_range&);

        // without an index "0", the empty token is an ordinary object key
        CHECK(json({{"/a/", 2}}).unflatten() == json({{"a", {{"", 2}}}}));
    }

    SECTION("value() with the empty pointer on a primitive root")
    {
        // unlike at(), value() rejects primitive values before it looks at the pointer
        const json number = 1;
        CHECK(number.at(""_json_pointer) == 1);
        CHECK_THROWS_WITH_AS(number.value(""_json_pointer, 7),
                             "[json.exception.type_error.306] cannot use value() with number", json::type_error&);

        const json string = "s";
        CHECK_THROWS_WITH_AS(string.value(""_json_pointer, 7),
                             "[json.exception.type_error.306] cannot use value() with string", json::type_error&);

        // contains() accepts the empty pointer on every value
        CHECK(number.contains(""_json_pointer));
        CHECK_FALSE(number.contains("/a"_json_pointer));

        // arrays and objects return the default for a missing location
        CHECK(json::array().value(""_json_pointer, json(7)) == json::array());
        CHECK(json::array().value("/0"_json_pointer, 7) == 7);
    }
#endif

    SECTION("objects and arrays interleaved")
    {
        const json value =
        {
            {"a", {1, {{"b", json::array()}, {"c", json::object()}}, json::array({{{"x~/", {true, nullptr}}}})}},
            {"a/b", {{"~", 1}}},
            {"z", "s"}
        };

        const json expected =
        {
            {"/a/0", 1},
            {"/a/1/b", nullptr},
            {"/a/1/c", nullptr},
            {"/a/2/0/x~0~1/0", true},
            {"/a/2/0/x~0~1/1", nullptr},
            {"/a~1b/~0", 1},
            {"/z", "s"}
        };

        CHECK(value.flatten() == expected);
    }

    SECTION("order of the entries of an ordered_json")
    {
        const auto value = nlohmann::ordered_json::parse(
                               R"({"z":"s","a/b":{"~":1,"k":[]},"a":[1,{"c":{},"b":[]},[{"x~/":[true,null],"w":2}]]})");

        const auto flat = value.flatten();
        CHECK(flat.dump() ==
              R"({"/z":"s","/a~1b/~0":1,"/a~1b/k":null,"/a/0":1,"/a/1/c":null,"/a/1/b":null,"/a/2/0/x~0~1/0":true,"/a/2/0/x~0~1/1":null,"/a/2/0/w":2})");
    }
}

TEST_CASE("flatten of ordered_json")
{
    using nlohmann::ordered_json;

    SECTION("keeps the document order of the leaves")
    {
        const ordered_json j = ordered_json::parse(R"({
            "z": 1, "a": {"y": [true, null, {}], "b": "x", "": []},
            "m~n": 2.5, "o/p": {"k": {}}, "0": [[1], [2, 3]]
        })");

        const ordered_json flat = j.flatten();
        std::vector<std::string> keys;
        for (const auto& el : flat.items())
        {
            keys.push_back(el.key());
        }
        const std::vector<std::string> expected =
        {
            "/z", "/a/y/0", "/a/y/1", "/a/y/2", "/a/b", "/a/", "/m~0n", "/o~1p/k", "/0/0/0", "/0/1/0", "/0/1/1"
        };
        CHECK(keys == expected);
        CHECK(flat.size() == expected.size());
        CHECK(flat["/m~0n"] == 2.5);
        CHECK(flat["/a/y/2"].is_null());
    }

    SECTION("round-trips and agrees with json")
    {
        ordered_json j;
        for (int i = 0; i < 200; ++i)
        {
            j["k" + std::to_string(i)] = {{"v", i}, {"l", {i, i + 1, "s"}}};
        }
        const ordered_json flat = j.flatten();
        CHECK(flat.size() == 800);
        CHECK(flat.unflatten() == j);

        // same entries as for a sorted object
        const nlohmann::json plain = nlohmann::json::parse(j.dump());
        CHECK(nlohmann::json::parse(flat.dump()) == plain.flatten());
    }

    SECTION("primitive and empty root")
    {
        CHECK(ordered_json(1).flatten() == ordered_json({{"", 1}}));
        CHECK(ordered_json::array().flatten() == ordered_json({{"", nullptr}}));
    }
}
namespace
{
// reference implementation of the array index rules (RFC 6901, Sect. 4) based on strtoull
enum class index_class
{
    ok,
    leading_zero,
    not_a_number,
    unresolved,
    exceeds_size_type
};

index_class classify_index(const std::string& s, std::size_t& idx)
{
    if (s.size() > 1 && s[0] == '0')
    {
        return index_class::leading_zero;
    }
    if (!s.empty() && s != "-" && !(s[0] >= '0' && s[0] <= '9'))
    {
        return index_class::not_a_number;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long long res = std::strtoull(s.c_str(), &end, 10); // NOLINT(runtime/int)
    if (end == s.c_str() || errno == ERANGE || static_cast<std::size_t>(end - s.c_str()) != s.size())
    {
        return index_class::unresolved;
    }
    if (res >= static_cast<unsigned long long>((std::numeric_limits<std::size_t>::max)())) // NOLINT(runtime/int)
    {
        return index_class::exceeds_size_type;
    }
    idx = static_cast<std::size_t>(res);
    return index_class::ok;
}

// the observable behavior of json_pointer::at() and contains() for an array index token
void check_index_token(const std::string& token)
{
    const json array = {10, 20, 30};
    const json::json_pointer ptr("/" + token);

    std::size_t idx = 0;
    const auto cls = classify_index(token, idx);
    const bool exists = cls == index_class::ok && idx < array.size();

    CAPTURE(token)
    CHECK(array.contains(ptr) == (exists && token != "-"));

    if (token == "-")
    {
        CHECK_THROWS_AS(array.at(ptr), json::out_of_range&);
        return;
    }

    switch (cls)
    {
        case index_class::leading_zero:
            CHECK_THROWS_AS(array.at(ptr), json::parse_error&);
            break;
        case index_class::not_a_number:
            CHECK_THROWS_AS(array.at(ptr), json::parse_error&);
            break;
        case index_class::unresolved:
        case index_class::exceeds_size_type:
            CHECK_THROWS_AS(array.at(ptr), json::out_of_range&);
            break;
        case index_class::ok:
        default:
            if (exists)
            {
                CHECK(array.at(ptr) == array[idx]);
            }
            else
            {
                CHECK_THROWS_AS(array.at(ptr), json::out_of_range&);
            }
            break;
    }
}
} // namespace

TEST_CASE("JSON pointer array index tokens match strtoull semantics")
{
    SECTION("boundary values")
    {
        const std::string max_digits = std::to_string((std::numeric_limits<std::size_t>::max)());
        const std::vector<std::string> tokens =
        {
            "", "-", "0", "1", "2", "3", "00", "01", "007", "+1", "-1", " 1", "1 ", "1a", "a1", "0x1", "1e1", "1.0",
            "999999999", "1000000000", "99999999999999999", "999999999999999999", "1000000000000000000",
            "9999999999999999999", "18446744073709551614", max_digits, "18446744073709551616",
            "99999999999999999999999", "000000000000000000000"
        };
        for (const auto& token : tokens)
        {
            check_index_token(token);
        }
    }

    SECTION("random tokens")
    {
        std::mt19937 gen(42); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
        const std::string alphabet = "0123456789012345678901234567890123456789-+ ex";
        for (int i = 0; i < 5000; ++i)
        {
            std::string token(gen() % 23, '0');
            for (auto& c : token)
            {
                c = alphabet[gen() % alphabet.size()];
            }
            check_index_token(token);
        }
    }
}

TEST_CASE("JSON pointer operations on pointers with escaped tokens")
{
    const std::vector<std::string> strings =
    {
        "", "/", "//", "/a", "/a/b", "/a~1b", "/~0", "/~01", "/~10", "/a~0~1/b/", "/0/1/2", "/ ", "/a/", "/~1/~0"
    };

    for (const auto& str : strings)
    {
        CAPTURE(str)
        const json::json_pointer ptr(str);
        CHECK(ptr.to_string() == str);
        CHECK(ptr / "x" / "y" / std::size_t{3} == json::json_pointer(str + "/x/y/3"));
        CHECK(ptr.parent_pointer() == (str.empty() ? ptr : json::json_pointer(str.substr(0, str.rfind('/')))));

        // comparison with a string, in place, and with every other pointer
#if !defined(JSON_TEST_DEPRECATED_FUNCTIONS_DELETED)
        for (const auto& other : strings)
        {
            CAPTURE(other)
            CHECK((ptr == other) == (str == other));
            CHECK((other == ptr) == (str == other));
            CHECK((ptr != other) == (str != other));
        }
        CHECK_THROWS_AS(ptr == "x", json::parse_error&);
        CHECK_THROWS_AS(ptr == "/~", json::parse_error&);
        CHECK_THROWS_AS(ptr == "/b/~2", json::parse_error&);
#endif
    }
}

TEST_CASE("JSON pointer lookups")
{
    json j = {{"a", {{"b", {1, 2, 3}}}}, {"", 7}, {"~/", {{"x", nullptr}}}};
    const json& cj = j;

    CHECK(cj[json::json_pointer("/a/b/2")] == 3);
    CHECK(cj.at(json::json_pointer("/a/b/1")) == 2);
    CHECK(cj.at(json::json_pointer("/")) == 7);
    CHECK(cj.contains(json::json_pointer("/~0~1/x")));
    CHECK(!cj.contains(json::json_pointer("/a/c")));
    CHECK(cj.value(json::json_pointer("/a/b/0"), 5) == 1);
    CHECK(cj.value(json::json_pointer("/a/b/3"), 5) == 5);
    CHECK(cj.value(json::json_pointer("/a/zz"), 5) == 5);

    CHECK_THROWS_AS(cj.at(json::json_pointer("/a/c")), json::out_of_range&);
    CHECK_THROWS_AS(cj.at(json::json_pointer("/a/b/3")), json::out_of_range&);

    // non-const access reuses existing entries and creates missing ones
    j[json::json_pointer("/a/b/1")] = 20;
    j[json::json_pointer("/n/m")] = 1;
    CHECK(j["a"]["b"] == json({1, 20, 3}));
    CHECK(j["n"]["m"] == 1);
}

TEST_CASE("JSON patch with moves and copies")
{
    json doc = {{"a", {{"b", {1, 2, 3}}}}, {"c", {{"d", "x"}}}};

    CHECK(doc.patch(json::parse(R"([{"op":"move","from":"/a/b","path":"/c/e"}])")) ==
          json::parse(R"({"a":{},"c":{"d":"x","e":[1,2,3]}})"));
    CHECK(doc.patch(json::parse(R"([{"op":"copy","from":"/a/b","path":"/c/e"}])")) ==
          json::parse(R"({"a":{"b":[1,2,3]},"c":{"d":"x","e":[1,2,3]}})"));
    CHECK(doc.patch(json::parse(R"([{"op":"move","from":"/a/b/0","path":"/a/b/2"}])")) ==
          json::parse(R"({"a":{"b":[2,3,1]},"c":{"d":"x"}})"));

    // a failing move leaves a copy-patched document untouched
    CHECK_THROWS_AS(doc.patch(json::parse(R"([{"op":"move","from":"","path":""}])")), json::out_of_range&);
    json inplace = doc;
    CHECK_THROWS_AS(inplace.patch_inplace(json::parse(R"([{"op":"move","from":"","path":""}])")), json::out_of_range&);
    CHECK(inplace == doc);
}

namespace
{
// the keys of a shape of flattened objects with long keys; `zero` is the
// token that is repeated `m` times
// 0: one key, 1: one `zero` followed by tokens 1, 2: the token 1 followed by
// tokens `zero`, 3 and 4: two keys with a long prefix, apart from other keys,
// 5: the same for two long branches, 6: more of the keys of 3
std::vector<std::string> shape_keys(const int shape, const std::size_t m, const std::string& zero)
{
    std::string repeated;
    for (std::size_t i = 0; i < m; ++i)
    {
        repeated += "/" + zero;
    }
    std::vector<std::string> keys;
    switch (shape)
    {
        case 0:
            keys.push_back(repeated);
            break;
        case 1:
        {
            std::string key = "/" + zero;
            for (std::size_t i = 1; i < m; ++i)
            {
                key += "/1";
            }
            keys.push_back(key);
            break;
        }
        case 2:
        {
            std::string key = "/1";
            for (std::size_t i = 1; i < m; ++i)
            {
                key += "/" + zero;
            }
            keys.push_back(key);
            break;
        }
        case 3:
        case 4:
            keys = {repeated + "/a0", "/10", repeated + "/a1", "/11"};
            break;
        case 5:
            keys = {"/x" + repeated + "/a0", "/y" + repeated + "/a0", "/x" + repeated + "/a1", "/y" + repeated + "/a1"};
            break;
        case 6:
            for (int j = 0; j < 4; ++j)
            {
                keys.push_back(repeated + "/a" + std::to_string(j));
                keys.push_back("/1" + std::to_string(j));
            }
            break;
        default:
            break;
    }
    return keys;
}

// the best of `runs` times in seconds that std::clock() measures to unflatten the keys,
// which an ordered_json holds in the order they are given (shape 4 uses a
// json, which sorts them)
double unflatten_cpu_time(const int shape, const std::size_t m, const int runs, const std::string& zero)
{
    const std::vector<std::string> keys = shape_keys(shape, m, zero);
    nlohmann::ordered_json ordered = nlohmann::ordered_json::object();
    json sorted = json::object();
    for (const auto& key : keys)
    {
        ordered[key] = 1;
        sorted[key] = 1;
    }

    double best = 1e30;
    for (int i = 0; i < runs; ++i)
    {
        const std::clock_t start = std::clock();
        if (shape == 4)
        {
            const json nested = sorted.unflatten();
        }
        else
        {
            const nlohmann::ordered_json nested = ordered.unflatten();
        }
        best = (std::min)(best, static_cast<double>(std::clock() - start) / static_cast<double>(CLOCKS_PER_SEC));
    }
    return best;
}
} // namespace

TEST_CASE("unflatten of keys with many reference tokens")
{
    using nlohmann::ordered_json;

    SECTION("which prefixes become arrays")
    {
        // sorted keys that share a long beginning
        CHECK(json({{"/x/y/q/1", 5}, {"/x/y/w/0", 4}, {"/x/y/w/1", 3}, {"/x/y/z/0", 1}, {"/x/y/z/1", 2}}).unflatten() ==
        json::parse(R"({"x":{"y":{"q":{"1":5},"w":[4,3],"z":[1,2]}}})"));

        // prefixes that differ in the position of a slash only
        CHECK(json({{"/a/0/x", 1}, {"/a/1/y", 3}, {"/ab/1", 2}}).unflatten() ==
        json::parse(R"({"a":[{"x":1},{"y":3}],"ab":{"1":2}})"));
        CHECK(json({{"/a/b/1", 1}, {"/ab/0", 2}}).unflatten() ==
        json::parse(R"({"a":{"b":{"1":1}},"ab":[2]})"));

        // tokens longer than one word, escapes, and a token 0 below a token 1
        const std::string t = "token_with_more_than_eight_bytes";
        CHECK(json({{"/" + t + "/1/b/0", 1}, {"/" + t + "/0", 2}, {"/" + t + "/2/a~1b", 3}}).unflatten() ==
        json::parse(R"({"token_with_more_than_eight_bytes":[2,{"b":[1]},{"a/b":3}]})"));

        // prefixes of more than 64 bytes, that share a long beginning
        std::string deep;
        json expected = {{"a", {1, 2}}, {"b", {{"1", 3}}}, {"c", {{"1", {{"x", {4}}}}}}};
        for (int i = 0; i < 30; ++i)
        {
            deep += "/seg";
            expected = {{"seg", expected}};
        }
        CHECK(json({{deep + "/c/1/x/0", 4}, {deep + "/a/1", 2}, {deep + "/b/1", 3}, {deep + "/a/0", 1}}).unflatten() == expected);
        CHECK(json(ordered_json({{deep + "/c/1/x/0", 4}, {deep + "/a/1", 2}, {deep + "/b/1", 3}, {deep + "/a/0", 1}}).unflatten()) == expected);
        CHECK(json(ordered_json({{deep + "/a/1", 2}, {deep + "/a/0", 1}, {deep + "/b/1", 3}, {deep + "/c/1/x/0", 4}}).unflatten()) == expected);

        // prefixes of every length around the limit up to which they are hashed directly
        for (std::size_t length = 40; length < 90; ++length)
        {
            const std::string name(length, 'x');
            const json flat = {{"/" + name + "/a/0", 1}, {"/" + name + "/a/1", 2}, {"/" + name + "/b/1", 3}, {"/" + name + "/c/1/0", 4}};
            CHECK(flat.unflatten() == json({{name, {{"a", {1, 2}}, {"b", {{"1", 3}}}, {"c", {{"1", {4}}}}}}}));
        }

        // only the parent of a token 0 is an array, however deep the key is
        CHECK(json({{"/0/1/1/1", 1}}).unflatten() == json::parse(R"([{"1":{"1":{"1":1}}}])"));
        CHECK(json({{"/1/1/1/0", 1}}).unflatten() == json::parse(R"({"1":{"1":{"1":[1]}}})"));
        CHECK(json({{"/1/0/1/0", 1}}).unflatten() == json::parse(R"({"1":[{"1":[1]}]})"));
    }

    SECTION("the result does not depend on the order of the keys")
    {
        // random documents without empty containers and without the key "0" in
        // an object: flatten() and unflatten() are inverse to each other
        std::mt19937 gen(20261110); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
        const std::vector<std::string> names = {"a", "b", "ab", "1", "2", "10", "a/b", "a~b", "token_with_more_than_eight_bytes", "x"};

        struct builder
        {
            std::mt19937& gen;
            const std::vector<std::string>& names;

            json operator()(int depth) const
            {
                const int kind = std::uniform_int_distribution<int>(0, 9)(gen);
                if (depth == 0 || kind < 3)
                {
                    return kind;
                }
                json result = kind < 6 ? json::array() : json::object();
                const int size = std::uniform_int_distribution<int>(1, 4)(gen);
                for (int i = 0; i < size; ++i)
                {
                    if (kind < 6)
                    {
                        result.push_back((*this)(depth - 1));
                    }
                    else
                    {
                        result[names[std::uniform_int_distribution<std::size_t>(0, names.size() - 1)(gen)]] = (*this)(depth - 1);
                    }
                }
                return result;
            }
        };
        const builder build{gen, names};

        for (int round = 0; round < 200; ++round)
        {
            const json doc = build(6);
            const json flat = doc.flatten();
            CHECK(flat.unflatten() == doc);

            // the same entries in shuffled order, in an object that keeps it
            std::vector<std::pair<std::string, json>> entries;
            for (const auto& el : flat.items())
            {
                entries.emplace_back(el.key(), el.value());
            }
            std::shuffle(entries.begin(), entries.end(), gen);
            ordered_json shuffled = ordered_json::object();
            for (const auto& e : entries)
            {
                shuffled[e.first] = e.second;
            }
            CHECK(json(shuffled.unflatten()) == doc);
        }
    }

    SECTION("keys with long prefixes, in every order")
    {
        // prefixes of more than 64 bytes that share a long beginning, and
        // continue with tokens that start the same way
        std::string deep;
        for (int i = 0; i < 30; ++i)
        {
            deep += "/seg";
        }
        const std::string other = deep.substr(0, 70) + "/x" + deep.substr(70);
        std::vector<std::string> keys = {deep + "/a/0", deep + "/ab/1", deep + "/ab/x", deep + "/abc/0/y/0", other + "/b/1/0", deep + "/abc/1"};
        std::sort(keys.begin(), keys.end());

        // the result for the keys in sorted order, which json iterates in
        json sorted = json::object();
        for (const auto& key : keys)
        {
            sorted[key] = 1;
        }
        const json expected = sorted.unflatten();
        CHECK(expected.is_object());

        // ordered_json iterates in the order the keys were added
        std::vector<std::size_t> order(keys.size());
        for (std::size_t i = 0; i < order.size(); ++i)
        {
            order[i] = i;
        }
        std::size_t permutations = 0;
        bool all_equal = true;
        do
        {
            nlohmann::ordered_json flat = nlohmann::ordered_json::object();
            for (const auto i : order)
            {
                flat[keys[i]] = 1;
            }
            all_equal = all_equal && json(flat.unflatten()) == expected;
            ++permutations;
        }
        while (std::next_permutation(order.begin(), order.end()));
        CHECK(permutations == 720);
        CHECK(all_equal);
    }

    SECTION("time is linear in the number of tokens")
    {
        // A bound in seconds would depend on the machine. Instead, the time is
        // compared with the time for the same keys with the token 0 replaced by
        // a token that is not a number: there is no array, so no prefix is
        // looked up. The ratio is 1 to 3 for a linear algorithm, and between
        // 12 and 100 when looking up a prefix takes time proportional to its
        // length. The time that std::clock() measures is mostly the time of the
        // processor, which a busy machine does not inflate (on MSVC, it is the
        // time that has passed), and the best of two or three runs counts.
        for (int shape = 0; shape < 7; ++shape)
        {
            // the shapes with several keys, in an order that does not sort them,
            // need more tokens to be slow enough to tell
            const bool many = shape == 3 || shape == 5 || shape == 6;
            const std::size_t m = many ? 40000 : 10000;
            const int runs = many ? 2 : 3;

            // a busy machine may spoil one comparison, hardly two
            bool linear = false;
            double t_array = 0;
            double t_object = 0;
            for (int attempt = 0; attempt < 2 && !linear; ++attempt)
            {
                t_array = unflatten_cpu_time(shape, m, runs, "0");
                t_object = (std::max)(unflatten_cpu_time(shape, m, runs, "a"), 1e-3);
                linear = t_array < 6 * t_object;
            }
            CAPTURE(shape)
            CAPTURE(t_array)
            CAPTURE(t_object)
            CHECK(linear);
        }

        // the nesting is as expected: an array exactly below each token 0
        const json nested_deep = json::object({{shape_keys(0, 1000, "0")[0], 1}}).unflatten();
        std::size_t depth = 0;
        for (const json* p = &nested_deep; p->is_array(); p = &p->back())
        {
            ++depth;
        }
        CHECK(depth == 1000);
        const json nested_ones = json::object({{shape_keys(1, 1000, "0")[0], 1}}).unflatten();
        CHECK(nested_ones.is_array());
        CHECK(nested_ones.back().is_object());
    }
}

TEST_CASE("flatten and unflatten arrays with more than ten elements")
{
    json array = json::array();
    for (int i = 0; i < 101; ++i)
    {
        array.push_back({i});
    }
    const json flat = array.flatten();
    CHECK(flat.size() == 101);
    CHECK(flat["/100/0"] == 100);
    CHECK(flat.unflatten() == array);
}

TEST_CASE("unflatten with invalid array indices")
{
    // ordered_json keeps the order, so that the value at "/0" makes the root an array
    using nlohmann::ordered_json;
    const auto unflatten = [](const char* key)
    {
        ordered_json flat = ordered_json::object();
        flat["/0"] = 1;
        flat[key] = 2;
        return flat.unflatten();
    };

    CHECK(unflatten("/1") == ordered_json({1, 2}));
    CHECK_THROWS_WITH_AS(unflatten("/"), "[json.exception.out_of_range.404] unresolved reference token ''", ordered_json::out_of_range&);
    CHECK_THROWS_WITH_AS(unflatten("/+1"), "[json.exception.parse_error.109] parse error: array index '+1' is not a number", ordered_json::parse_error&);
    CHECK_THROWS_WITH_AS(unflatten("/1a"), "[json.exception.out_of_range.404] unresolved reference token '1a'", ordered_json::out_of_range&);
    CHECK_THROWS_WITH_AS(unflatten("/abcdefghij"), "[json.exception.parse_error.109] parse error: array index 'abcdefghij' is not a number", ordered_json::parse_error&);
    CHECK_THROWS_WITH_AS(unflatten("/01"), "[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'", ordered_json::parse_error&);
}

TEST_CASE("unflatten below a primitive value")
{
    const std::vector<json> values = {"s", true, -1, 1u, 1.5, json::binary({1, 2}), json::parse("[", nullptr, false)};
    for (const auto& value : values)
    {
        CAPTURE(value)
        const json flat = {{"/a", value}, {"/a/b", 1}};
        CHECK_THROWS_AS(flat.unflatten(), json::type_error&);
    }
}

TEST_CASE("unflatten with a value at the beginning of a longer key")
{
    // ordered_json keeps the order, so that the shorter key comes second
    using nlohmann::ordered_json;
    for (const std::size_t length :
            {
                1u, 100u
            })
    {
        CAPTURE(length)
        const std::string key = "/" + std::string(length, 'k') + "/0";
        ordered_json flat = ordered_json::object();
        flat[key + "/0/0"] = 1;
        flat[key] = 2;
        flat[key + "/0/1"] = 3;
        CHECK_THROWS_WITH_AS(flat.unflatten(), "[json.exception.type_error.313] invalid value to unflatten", ordered_json::type_error&);
    }
}

TEST_CASE("unflatten does not depend on the order of the keys")
{
    // the tokens are prefixes of each other
    using nlohmann::ordered_json;
    const json small = json::parse(R"({"a": {"a": [[1, 2], {"0a": 3, "ab": [4]}], "aa": [5, [6, [7]]]}, "ab": [[[8]], 9], "a0": {"0": 10}, "aba": 11})");
    // long prefixes are handled differently from short ones
    const std::string long_key(100, 'k');
    const json document = {{"a", small}, {long_key, {{"a", small}, {long_key, {small, small}}, {long_key + "a", {1, small}}}}};
    const json flat = document.flatten();
    std::vector<std::string> keys;
    for (const auto& element : flat.items())
    {
        keys.push_back(element.key());
    }

    std::mt19937 gen(42); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
    for (int i = 0; i < 100; ++i)
    {
        std::shuffle(keys.begin(), keys.end(), gen);
        ordered_json shuffled = ordered_json::object();
        for (const auto& key : keys)
        {
            shuffled[key] = flat.at(key).get<int>();
        }
        CAPTURE(shuffled)
        CHECK(json::parse(shuffled.unflatten().dump()) == json::parse(flat.unflatten().dump()));
    }
}
