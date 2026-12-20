// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// nlohmann_json_options(...) is the same as options(...) and still works when the user
// defines a function-like macro named options, which breaks the short spelling
#include "define_type.hpp"
#include <string>

// user macros with common names must not break the forms without options: the
// macros' own internal tokens carry the library prefix
#define none 0
#define base 0
#define defaults 0
struct NoOpts { int a = 1; };
NLOHMANN_JSON_TYPE(NoOpts, a)
struct NoMembers {};
NLOHMANN_JSON_TYPE(NoMembers)
enum class Plain { x, y };
NLOHMANN_JSON_ENUM(Plain, (Plain::x, "x"), (Plain::y, "y"))
#undef none
#undef base
#undef defaults

// user macros named like every option word, object-like and function-like: the
// nlohmann_json_ spellings of the options still work
#define defaults 0
#define only_serialize 0
#define strict 0
#define intrusive 0
#define base(...) 0
struct PBase { int pb = 1; };
NLOHMANN_JSON_TYPE(PBase, nlohmann_json_options(nlohmann_json_defaults), pb)
struct PDerived : PBase { int pd = 2; };
NLOHMANN_JSON_TYPE(PDerived, nlohmann_json_options(nlohmann_json_base(PBase), nlohmann_json_defaults), pd)
struct POnly { int po = 3; };
NLOHMANN_JSON_TYPE(POnly, options(nlohmann_json_only_serialize), po)
struct PIntr { int pi = 4; NLOHMANN_JSON_TYPE(PIntr, nlohmann_json_options(nlohmann_json_intrusive, nlohmann_json_defaults), pi) };
enum class PColor { red, green };
NLOHMANN_JSON_ENUM(PColor, nlohmann_json_options(nlohmann_json_strict), (PColor::red, "red"), (PColor::green, "green"))
struct PLamp
{
    enum class Mode { off, on };
    NLOHMANN_JSON_ENUM(Mode, nlohmann_json_options(nlohmann_json_intrusive), (Mode::off, "off"), (Mode::on, "on"))
};
// short and long spellings mixed, here without the user macros
#undef defaults
#undef only_serialize
#undef strict
#undef intrusive
#undef base
struct PMixed : PBase { int pm = 5; NLOHMANN_JSON_TYPE(PMixed, options(nlohmann_json_base(PBase), defaults, nlohmann_json_intrusive), pm) };

struct Base { int base_val = 5; };
NLOHMANN_JSON_TYPE(Base, base_val)

// short spelling, before the user macro exists
struct ShortA { int a = 1; int b = 2; };
NLOHMANN_JSON_TYPE(ShortA, options(defaults), a, (b, "B"))

// a user macro named options: from here on, options(...) is the user's
#define options(...) user_options(__VA_ARGS__)
static int user_options(int x) { return x + 1; }

struct LongA { int a = 1; int b = 2; };
NLOHMANN_JSON_TYPE(LongA, nlohmann_json_options(defaults), a, (b, "B"))
struct LongDerived : Base { int d = 3; };
NLOHMANN_JSON_TYPE(LongDerived, nlohmann_json_options(base(Base)), d)
struct LongOnly { int o = 7; };
NLOHMANN_JSON_TYPE(LongOnly, nlohmann_json_options(only_serialize), o)
struct LongIntrusive { int i = 4; NLOHMANN_JSON_TYPE(LongIntrusive, nlohmann_json_options(defaults, intrusive), i) };
struct OptionsMember { int options = 6; };  // not followed by "(", so the user macro is not expanded
NLOHMANN_JSON_TYPE(OptionsMember, options)
enum class Color { red, green };
NLOHMANN_JSON_ENUM(Color, nlohmann_json_options(strict), (Color::red, "red"), (Color::green, "green"))

#undef NDEBUG
#include <cassert>
int main()
{
    using nlohmann::json;
    const json in = json::parse(R"({"a":5})");
    const auto s = in.get<ShortA>();
    const auto l = in.get<LongA>();
    assert(s.a == 5 && s.b == 2 && l.a == 5 && l.b == 2);
    assert(json(ShortA{}).dump() == json(LongA{}).dump());
    assert(json(LongDerived{}).dump() == R"({"base_val":5,"d":3})");
    assert(json::parse(R"({"base_val":8,"d":9})").get<LongDerived>().base_val == 8);
    assert(json(LongOnly{}).dump() == R"({"o":7})");
    assert((!nlohmann::detail::has_from_json<json, LongOnly>::value));
    assert(json::parse("{}").get<LongIntrusive>().i == 4);
    assert(json(OptionsMember{}).dump() == R"({"options":6})");
    assert(json::parse(R"("green")").get<Color>() == Color::green);
    bool threw = false;
    try
    {
        static_cast<void>(json::parse(R"("blue")").get<Color>());
    }
    catch (const json::exception&)
    {
        threw = true;
    }
    assert(threw);
    assert(json(NoOpts{}).dump() == R"({"a":1})" && json::parse(R"({"a":3})").get<NoOpts>().a == 3);
    assert(json(NoMembers{}).dump() == "{}");
    assert(json(Plain::y).dump() == R"("y")" && json::parse(R"("y")").get<Plain>() == Plain::y);
    assert(json(PDerived{}).dump() == R"({"pb":1,"pd":2})");
    assert(json::parse(R"({"pd":7})").get<PDerived>().pd == 7 && json::parse("{}").get<PBase>().pb == 1);
    assert(json(POnly{}).dump() == R"({"po":3})" && (!nlohmann::detail::has_from_json<json, POnly>::value));
    assert(json::parse("{}").get<PIntr>().pi == 4);
    assert(json(PLamp::Mode::on).dump() == R"("on")" && json::parse(R"("off")").get<PLamp::Mode>() == PLamp::Mode::off);
    assert(json::parse(R"({"pb":9})").get<PMixed>().pb == 9 && json::parse("{}").get<PMixed>().pm == 5);
    bool pthrew = false;
    try
    {
        static_cast<void>(json::parse(R"("blue")").get<PColor>());
    }
    catch (const json::exception&)
    {
        pthrew = true;
    }
    assert(pthrew);
    assert(options(1) == 2);  // the user's macro still works
    return 0;
}
