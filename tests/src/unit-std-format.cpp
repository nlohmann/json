//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// cmake/test.cmake selects the C++ standard versions with which to build a
// unit test based on the presence of JSON_HAS_CPP_<VERSION> macros.
// When using macros that are only defined for particular versions of the standard
// (e.g., JSON_HAS_FILESYSTEM for C++17 and up), please mention the corresponding
// version macro in a comment close by, like this:
// JSON_HAS_CPP_<VERSION> (do not remove; see note at top of file)

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;
using nlohmann::ordered_json;

// JSON_HAS_CPP_20 (do not remove; see note at top of file)
#if JSON_HAS_STD_FORMAT

#include <iterator>
#include <list>
#include <string>

TEST_CASE("std::formatter<nlohmann::json>")
{
    SECTION("compact formatting matches dump()")
    {
        CHECK(std::format("{}", json(nullptr)) == json(nullptr).dump());
        CHECK(std::format("{}", json(true)) == json(true).dump());
        CHECK(std::format("{}", json(42)) == json(42).dump());
        CHECK(std::format("{}", json(42.23)) == json(42.23).dump());
        CHECK(std::format("{}", json("foo")) == json("foo").dump());
        CHECK(std::format("{}", json::array({1, 2, 3})) == json::array({1, 2, 3}).dump());

        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        CHECK(std::format("{}", j) == j.dump());
    }

    SECTION("'#' triggers pretty-printing with an indent of 4, like dump(4)")
    {
        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        CHECK(std::format("{:#}", j) == j.dump(4));
        CHECK(std::format("{:#}", json::array()) == json::array().dump(4));
    }

    SECTION("a width sets the indent, like dump(width), with or without '#'")
    {
        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        CHECK(std::format("{:2}", j) == j.dump(2));
        CHECK(std::format("{:#2}", j) == j.dump(2));
        CHECK(std::format("{:8}", j) == j.dump(8));
        // multi-digit widths must accumulate every digit, not just the first
        CHECK(std::format("{:12}", j) == j.dump(12));
        CHECK(std::format("{:#12}", j) == j.dump(12));
        CHECK(std::format("{:10}", j) == j.dump(10));
    }

    SECTION("bare alignment with no fill character defaults to a space indent character")
    {
        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        // without a preceding fill character, the alignment character itself must not
        // be mistaken for the indent character -- the default space is kept
        CHECK(std::format("{:<}", j) == j.dump());
        CHECK(std::format("{:>}", j) == j.dump());
        CHECK(std::format("{:^}", j) == j.dump());
        CHECK(std::format("{:<3}", j) == j.dump(3, ' '));
        CHECK(std::format("{:>3}", j) == j.dump(3, ' '));
        CHECK(std::format("{:^3}", j) == j.dump(3, ' '));
    }

    SECTION("fill-and-align sets the indent character, like dump(indent, indent_char)")
    {
        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        CHECK(std::format("{:.>#}", j) == j.dump(4, '.'));
        CHECK(std::format("{:.>#3}", j) == j.dump(3, '.'));
        CHECK(std::format("{:.>3}", j) == j.dump(3, '.'));
        // the alignment direction itself ('<', '>', '^') has no separate meaning for
        // JSON values -- only the fill character before it is used as the indent character
        CHECK(std::format("{:.<3}", j) == j.dump(3, '.'));
        CHECK(std::format("{:.^3}", j) == j.dump(3, '.'));
    }

    SECTION("an alignment character behind the replacement field is literal text")
    {
        // with an empty spec, parse() starts at the '}' that ends the replacement
        // field; a '<', '>', or '^' behind it belongs to the format string and must
        // not turn that '}' into a fill character
        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        CHECK(std::format("<{}>", j) == "<" + j.dump() + ">");
        CHECK(std::format("{}>", j) == j.dump() + ">");
        CHECK(std::format("{}<", j) == j.dump() + "<");
        CHECK(std::format("{}^2", j) == j.dump() + "^2");
        CHECK(std::format("{:}>", j) == j.dump() + ">");
        CHECK(std::format("{:#}>", j) == j.dump(4) + ">");
        CHECK(std::format("{}>{}", j, j) == j.dump() + ">" + j.dump());

        // an opening brace is not a fill character either
        CHECK_THROWS_AS(std::vformat("{:{>3}", std::make_format_args(j)), std::format_error);
    }

    SECTION("format args with no meaning for JSON values are rejected")
    {
        // std::vformat parses the format string at runtime (unlike std::format, whose
        // format_string type is checked at compile time), so it lets us verify that an
        // invalid spec throws std::format_error without needing a compile-time-illegal
        // format string.
        const json j = 42;
        CHECK_THROWS_AS(std::vformat("{:x}", std::make_format_args(j)), std::format_error);
        CHECK_THROWS_AS(std::vformat("{:+}", std::make_format_args(j)), std::format_error);   // sign
        CHECK_THROWS_AS(std::vformat("{:-}", std::make_format_args(j)), std::format_error);   // sign
        CHECK_THROWS_AS(std::vformat("{: }", std::make_format_args(j)), std::format_error);   // sign
        CHECK_THROWS_AS(std::vformat("{:04}", std::make_format_args(j)), std::format_error);  // '0' flag
        CHECK_THROWS_AS(std::vformat("{:.2}", std::make_format_args(j)), std::format_error);  // precision
        CHECK_THROWS_AS(std::vformat("{:4.2}", std::make_format_args(j)), std::format_error); // precision after a width
        CHECK_THROWS_AS(std::vformat("{:L}", std::make_format_args(j)), std::format_error);   // locale
        const int dynamic_width = 4;
        CHECK_THROWS_AS(std::vformat("{:{}}", std::make_format_args(j, dynamic_width)), std::format_error); // dynamic width
    }

    SECTION("a width that does not fit in int is rejected (#6265)")
    {
        // a scalar emits no indentation, so these checks never allocate a huge
        // indent string, even if a width were accepted
        const json j = 1;

        // INT_MAX itself is still accepted, both at compile time and at runtime
        CHECK(std::format("{:2147483647}", j) == "1");
        CHECK(std::vformat("{:2147483647}", std::make_format_args(j)) == "1");
        CHECK(std::format("{:2147483647}", json::array()) == "[]");

        // widths just past INT_MAX: the last digit too large, and a prefix already too large
        CHECK_THROWS_WITH_AS(std::vformat("{:2147483648}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);
        CHECK_THROWS_WITH_AS(std::vformat("{:2147483649}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);
        CHECK_THROWS_WITH_AS(std::vformat("{:2147483650}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);
        CHECK_THROWS_WITH_AS(std::vformat("{:21474836470}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);

        // widths that used to wrap around silently
        CHECK_THROWS_WITH_AS(std::vformat("{:4294967298}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);
        CHECK_THROWS_WITH_AS(std::vformat("{:99999999999}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);

        // combined with '#' and fill-and-align
        CHECK_THROWS_WITH_AS(std::vformat("{:#2147483648}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);
        CHECK_THROWS_WITH_AS(std::vformat("{:.>2147483648}", std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);

        // a very long width
        const std::string long_width = "{:" + std::string(400, '9') + "}";
        CHECK_THROWS_WITH_AS(std::vformat(long_width, std::make_format_args(j)), "invalid format args for nlohmann::json", std::format_error);
    }

    SECTION("a format spec may run to the end of the parse context")
    {
        // std::format always hands parse() a range that still holds the closing
        // '}', but a parse context may also end right after the spec
        const auto parse = [](const char* spec)
        {
            std::format_parse_context ctx(spec);
            std::formatter<json> f;
            CHECK(f.parse(ctx) == ctx.end());
            return f;
        };

        CHECK(parse("").indent == -1);
        CHECK(parse(">").indent == -1);
        CHECK(parse("#").indent == 4);
        CHECK(parse("3").indent == 3);
        CHECK(parse("#12").indent == 12);

        const auto f = parse(".>");
        CHECK(f.indent == -1);
        CHECK(f.indent_char == '.');
    }

    SECTION("std::format_to writes through an arbitrary output iterator")
    {
        const json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
        std::string out;
        std::format_to(std::back_inserter(out), "{}", j);
        CHECK(out == j.dump());
    }
}

TEST_CASE("std::formatter<nlohmann::json> passes the text on completely")
{
    // the text is written as one string; it can be longer than the buffer of
    // the output, contain characters that mean something in a format string,
    // and be cut off
    for (const std::size_t length :
            {
                std::size_t{0}, std::size_t{1}, std::size_t{255}, std::size_t{256}, std::size_t{257}, std::size_t{100000}
            })
    {
        CAPTURE(length)
        const json j = {{"{}", std::string(length, '{')}, {"}", std::string("\0\xC3\xA9", 3)}, {"n", {1, 2.5, nullptr}}};
        const std::string text = j.dump();
        CHECK((std::format("{}", j) == text));
        CHECK((std::format("<{:#}|{}>", j, 1) == "<" + j.dump(4) + "|1>"));
        CHECK(std::formatted_size("{}", j) == text.size());

        std::list<char> characters;
        std::format_to(std::back_inserter(characters), "{}{}", j, j);
        CHECK((std::string(characters.begin(), characters.end()) == text + text));

        for (const std::size_t n :
                {
                    std::size_t{0}, std::size_t{1}, text.size() - 1, text.size(), text.size() + 1
                })
        {
            CAPTURE(n)
            std::string cut(n, '#');
            const auto result = std::format_to_n(cut.begin(), static_cast<std::ptrdiff_t>(n), "{}", j);
            CHECK(static_cast<std::size_t>(result.size) == text.size());
            CHECK((cut.substr(0, text.size()) == text.substr(0, n)));
        }
    }
}

TEST_CASE("std::formatter<nlohmann::ordered_json>")
{
    // spot-check a non-default basic_json instantiation, since the formatter
    // is written against the generic NLOHMANN_BASIC_JSON_TPL_DECLARATION
    // template and must actually instantiate (and behave correctly) for
    // template arguments other than nlohmann::json
    const ordered_json j = {{"foo", 1}, {"bar", {1, 2, 3}}};
    CHECK(std::format("{}", j) == j.dump());
    CHECK(std::format("{:#}", j) == j.dump(4));
    CHECK(std::format("{:2}", j) == j.dump(2));
}

#endif
