//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// NLOHMANN_JSON_TYPE and NLOHMANN_JSON_ENUM next to user macros named like their option
// words: the forms without options must keep working, and the nlohmann_json_ spellings of
// the options must work where the short ones are taken. Kept in a file of its own, since
// the user macros would break any other code that uses these words.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#include <string>

// NLOHMANN_JSON_ENUM uses a static std::pair array; the user macros exist to be in the way, not to be used
DOCTEST_CLANG_SUPPRESS_WARNING_PUSH
DOCTEST_CLANG_SUPPRESS_WARNING("-Wexit-time-destructors")
DOCTEST_CLANG_SUPPRESS_WARNING("-Wunused-macros")
DOCTEST_GCC_SUPPRESS_WARNING_PUSH
DOCTEST_GCC_SUPPRESS_WARNING("-Wunused-macros")

using nlohmann::json;

namespace json_type_macro_user_macros
{
// the generated functions and the test helpers have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
// user macros with common names must not break the forms without options: the macros' own
// internal tokens carry the library prefix
#define none 0
#define base 0
#define defaults 0
struct NoOpts
{
    int a = 1;
};
NLOHMANN_JSON_TYPE(NoOpts, a)
struct NoMembers {};
NLOHMANN_JSON_TYPE(NoMembers)
enum class Plain { x, y };
NLOHMANN_JSON_ENUM(Plain, (Plain::x, "x"), (Plain::y, "y"))
#undef none
#undef base
#undef defaults

// user macros named like every option word, object-like and function-like: the nlohmann_json_
// spellings of the options still work
#define defaults 0
#define only_serialize 0
#define strict 0
#define intrusive 0
#define base(...) 0
struct PBase
{
    int pb = 1;
};
NLOHMANN_JSON_TYPE(PBase, nlohmann_json_options(nlohmann_json_defaults), pb)
struct PDerived : PBase
{
    int pd = 2;
};
NLOHMANN_JSON_TYPE(PDerived, nlohmann_json_options(nlohmann_json_base(PBase), nlohmann_json_defaults), pd)
struct POnly
{
    int po = 3;
};
NLOHMANN_JSON_TYPE(POnly, options(nlohmann_json_only_serialize), po)
struct PIntr
{
    int pi = 4;
    NLOHMANN_JSON_TYPE(PIntr, nlohmann_json_options(nlohmann_json_intrusive, nlohmann_json_defaults), pi)
};
enum class PColor { red, green };
NLOHMANN_JSON_ENUM(PColor, nlohmann_json_options(nlohmann_json_strict), (PColor::red, "red"), (PColor::green, "green"))
struct PLamp
{
    enum class Mode { off, on };
    NLOHMANN_JSON_ENUM(Mode, nlohmann_json_options(nlohmann_json_intrusive), (Mode::off, "off"), (Mode::on, "on"))
};
#undef defaults
#undef only_serialize
#undef strict
#undef intrusive
#undef base

// short and long spellings mixed
struct PMixed : PBase
{
    int pm = 5;
    NLOHMANN_JSON_TYPE(PMixed, options(nlohmann_json_base(PBase), defaults, nlohmann_json_intrusive), pm)
};

struct Base
{
    int base_val = 5;
};
NLOHMANN_JSON_TYPE(Base, base_val)

// the short spelling, before the user macro named options exists
struct ShortA
{
    int a = 1;
    int b = 2;
};
NLOHMANN_JSON_TYPE(ShortA, options(defaults), a, (b, "B"))

// a user macro named options: from here on, options(...) is the user's, and
// nlohmann_json_options(...) takes its place
#define options(...) user_options(__VA_ARGS__)
int user_options(int x);
int user_options(int x)
{
    return x + 1;
}

struct LongA
{
    int a = 1;
    int b = 2;
};
NLOHMANN_JSON_TYPE(LongA, nlohmann_json_options(defaults), a, (b, "B"))
struct LongDerived : Base
{
    int d = 3;
};
NLOHMANN_JSON_TYPE(LongDerived, nlohmann_json_options(base(Base)), d)
struct LongOnly
{
    int o = 7;
};
NLOHMANN_JSON_TYPE(LongOnly, nlohmann_json_options(only_serialize), o)
struct LongIntrusive
{
    int i = 4;
    NLOHMANN_JSON_TYPE(LongIntrusive, nlohmann_json_options(defaults, intrusive), i)
};
// a member named options, not followed by "(", so the user macro is not expanded
struct OptionsMember
{
    int options = 6;
};
NLOHMANN_JSON_TYPE(OptionsMember, options)
enum class Color { red, green };
NLOHMANN_JSON_ENUM(Color, nlohmann_json_options(strict), (Color::red, "red"), (Color::green, "green"))
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_type_macro_user_macros

using namespace json_type_macro_user_macros; // NOLINT(google-build-using-namespace)

TEST_CASE("NLOHMANN_JSON_TYPE and NLOHMANN_JSON_ENUM next to user macros")
{
    SECTION("user macros named none, base and defaults, no options")
    {
        CHECK(json(NoOpts{}).dump() == R"({"a":1})");
        CHECK(json::parse(R"({"a":3})").get<NoOpts>().a == 3);
        CHECK(json(NoMembers{}).dump() == "{}");
        CHECK(json(Plain::y).dump() == R"("y")");
        CHECK((json::parse(R"("y")").get<Plain>() == Plain::y));
    }

    SECTION("user macros named like every option, nlohmann_json_ spellings")
    {
        CHECK(json(PDerived{}).dump() == R"({"pb":1,"pd":2})");
        CHECK(json::parse(R"({"pd":7})").get<PDerived>().pd == 7);
        CHECK(json::parse("{}").get<PBase>().pb == 1);
        CHECK(json(POnly{}).dump() == R"({"po":3})");
        static_assert(!nlohmann::detail::has_from_json<json, POnly>::value, "only_serialize: no from_json");
        CHECK(json::parse("{}").get<PIntr>().pi == 4);
        CHECK(json(PLamp::Mode::on).dump() == R"("on")");
        CHECK((json::parse(R"("off")").get<PLamp::Mode>() == PLamp::Mode::off));
#if !defined(JSON_NOEXCEPTION)
        CHECK_THROWS_AS(json::parse(R"("blue")").get<PColor>(), json::out_of_range&);
#endif
    }

    SECTION("short and long spellings mixed")
    {
        CHECK(json::parse(R"({"pb":9})").get<PMixed>().pb == 9);
        CHECK(json::parse("{}").get<PMixed>().pm == 5);
    }

    SECTION("a user macro named options")
    {
        const json in = json::parse(R"({"a":5})");
        const auto s = in.get<ShortA>();
        const auto l = in.get<LongA>();
        CHECK(s.a == 5);
        CHECK(s.b == 2);
        CHECK(l.a == 5);
        CHECK(l.b == 2);
        CHECK(json(ShortA{}).dump() == json(LongA{}).dump());
        CHECK(json(LongDerived{}).dump() == R"({"base_val":5,"d":3})");
        CHECK(json::parse(R"({"base_val":8,"d":9})").get<LongDerived>().base_val == 8);
        CHECK(json(LongOnly{}).dump() == R"({"o":7})");
        static_assert(!nlohmann::detail::has_from_json<json, LongOnly>::value, "only_serialize: no from_json");
        CHECK(json::parse("{}").get<LongIntrusive>().i == 4);
        CHECK(json(OptionsMember{}).dump() == R"({"options":6})");
        CHECK((json::parse(R"("green")").get<Color>() == Color::green));
#if !defined(JSON_NOEXCEPTION)
        CHECK_THROWS_AS(json::parse(R"("blue")").get<Color>(), json::out_of_range&);
#endif
        CHECK(options(1) == 2); // the user's macro still works
    }
}

DOCTEST_GCC_SUPPRESS_WARNING_POP
DOCTEST_CLANG_SUPPRESS_WARNING_POP
