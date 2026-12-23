//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// NLOHMANN_JSON_TYPE and NLOHMANN_JSON_ENUM: what the old macros cannot express, and
// NLOHMANN_JSON_ENUM against NLOHMANN_JSON_SERIALIZE_ENUM(_STRICT). The equivalence of
// NLOHMANN_JSON_TYPE with the 24 NLOHMANN_DEFINE_*TYPE* macros is in
// unit-json_type_macro_equiv.cpp, user macros named like the options are in
// unit-json_type_macro_user_macros.cpp.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
#include <nlohmann/json_view.hpp>

#include <cstdint>
#include <map>
#include <string>
#include <vector>

// NLOHMANN_JSON_ENUM and NLOHMANN_JSON_SERIALIZE_ENUM use a static std::pair array
DOCTEST_CLANG_SUPPRESS_WARNING_PUSH
DOCTEST_CLANG_SUPPRESS_WARNING("-Wexit-time-destructors")

using nlohmann::json;
using nlohmann::ordered_json;

namespace json_type_macro
{
// the generated functions and the test helpers have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
// ---- types -----------------------------------------------------------------

struct Base
{
    int base_val = 5;
};
NLOHMANN_JSON_TYPE(Base, base_val)

// plain and renamed members mixed, with defaults
struct Mixed
{
    int a = 1;
    std::string b = "x";
    NLOHMANN_JSON_TYPE(Mixed, options(defaults, intrusive), a, (b, "Bee"))
};

// a renamed member first
struct NamedFirst
{
    int a = 1;
    int b = 2;
};
NLOHMANN_JSON_TYPE(NamedFirst, (a, "A"), b)

// members whose names start with "options" are members, not options
struct OptionsNamed
{
    int options = 1;
    int options_count = 2;
    int m_options = 3;
};
NLOHMANN_JSON_TYPE(OptionsNamed, options, options_count, m_options)
struct OptionsNamedFirst
{
    int options_count = 2;
    int options = 1;
};
NLOHMANN_JSON_TYPE(OptionsNamedFirst, options_count, options)

// options without members: the base alone
struct OptsOnly : Base {};
NLOHMANN_JSON_TYPE(OptsOnly, options(base(Base)))

// a base whose name contains a comma
template<typename A, typename B> struct Pair
{
    A first{};
    B second{};
};
using IntPair = Pair<int, int>;  // the type itself cannot contain a comma, as with the old macros
NLOHMANN_JSON_TYPE(IntPair, first, second)
struct FromTemplateBase : Pair<int, int>
{
    int extra = 0;
};
NLOHMANN_JSON_TYPE(FromTemplateBase, options(base(Pair<int, int>)), extra)

// private members
class Private
{
    int secret = 3;
  public:
    int get() const
    {
        return secret;
    }
    NLOHMANN_JSON_TYPE(Private, options(intrusive), secret)
};

// a class template
template<typename T> struct Wrapper
{
    T value{};
    std::vector<T> more{};
    NLOHMANN_JSON_TYPE(Wrapper, options(intrusive, defaults), value, (more, "More"))
};

// options in any order, long and short spellings mixed
struct AllOptions : Base
{
    int a = 1;
    NLOHMANN_JSON_TYPE(AllOptions, nlohmann_json_options(defaults, nlohmann_json_intrusive, base(Base)), a)
};
struct OnlyWrite : Base
{
    int w = 4;
};
NLOHMANN_JSON_TYPE(OnlyWrite, options(only_serialize, nlohmann_json_base(Base)), w)

// bit-fields work with defaults; GCC's -Wconversion warns on the assignment to the bit-field,
// as it does for the old *_WITH_DEFAULT macros
#if defined(__GNUC__) && !defined(__clang__)
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Wconversion"
#endif
struct BitField
{
    unsigned a : 3;
    int b = 2;
    BitField() : a(1) {}
};
NLOHMANN_JSON_TYPE(BitField, options(defaults), a, (b, "B"))
struct BitFieldIntrusive
{
    unsigned a : 3;
    BitFieldIntrusive() : a(1) {}
    NLOHMANN_JSON_TYPE(BitFieldIntrusive, options(intrusive, defaults), a)
};
#if defined(__GNUC__) && !defined(__clang__)
    #pragma GCC diagnostic pop
#endif

// ---- enums -----------------------------------------------------------------

// each enum twice: the old macro in namespace old_enums, the new one in namespace new_enums,
// so that the names in the exception messages match
namespace old_enums
{
enum Color { red, green, blue }; // NOLINT(cppcoreguidelines-use-enum-class) unscoped on purpose
NLOHMANN_JSON_SERIALIZE_ENUM(Color, { {red, "red"}, {green, "green"}, {blue, "blue"} })
enum class Mixed { unknown, one, nothing, flag, list };
NLOHMANN_JSON_SERIALIZE_ENUM(Mixed, { {Mixed::unknown, "?"}, {Mixed::one, 1}, {Mixed::nothing, nullptr}, {Mixed::flag, true}, {Mixed::list, json::array({1, 2})} })
enum class SColor { red, green, blue };
NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(SColor, { {SColor::red, "red"}, {SColor::green, "green"} })
enum class SMixed { one, nothing };
NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(SMixed, { {SMixed::one, 1}, {SMixed::nothing, nullptr} })
}  // namespace old_enums
namespace new_enums
{
enum Color { red, green, blue }; // NOLINT(cppcoreguidelines-use-enum-class) unscoped on purpose
NLOHMANN_JSON_ENUM(Color, (red, "red"), (green, "green"), (blue, "blue"))
enum class Mixed { unknown, one, nothing, flag, list };
NLOHMANN_JSON_ENUM(Mixed, (Mixed::unknown, "?"), (Mixed::one, 1), (Mixed::nothing, nullptr), (Mixed::flag, true), (Mixed::list, json::array({1, 2})))
enum class SColor { red, green, blue };
NLOHMANN_JSON_ENUM(SColor, options(strict), (SColor::red, "red"), (SColor::green, "green"))
enum class SMixed { one, nothing };
NLOHMANN_JSON_ENUM(SMixed, options(strict), (SMixed::one, 1), (SMixed::nothing, nullptr))
}  // namespace new_enums

// member enums: the new macro inside the class, the old one at namespace scope
struct NewOuter
{
    enum class Color { red, green, blue, unmapped };
    NLOHMANN_JSON_ENUM(Color, options(intrusive), (Color::red, "red"), (Color::green, "green"), (Color::blue, nullptr))
    enum class Strict { a, b, unmapped };
    NLOHMANN_JSON_ENUM(Strict, options(strict, intrusive), (Strict::a, "a"), (Strict::b, 2))
    enum Plain { p_x, p_y, p_unmapped }; // NOLINT(cppcoreguidelines-use-enum-class) unscoped on purpose
    NLOHMANN_JSON_ENUM(Plain, nlohmann_json_options(intrusive), (p_x, "x"), (p_y, true))
};
struct OldOuter
{
    enum class Color { red, green, blue, unmapped };
    enum class Strict { a, b, unmapped };
    enum Plain { p_x, p_y, p_unmapped }; // NOLINT(cppcoreguidelines-use-enum-class) unscoped on purpose
};
NLOHMANN_JSON_SERIALIZE_ENUM(OldOuter::Color, {{OldOuter::Color::red, "red"}, {OldOuter::Color::green, "green"}, {OldOuter::Color::blue, nullptr}})
NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(OldOuter::Strict, {{OldOuter::Strict::a, "a"}, {OldOuter::Strict::b, 2}})
NLOHMANN_JSON_SERIALIZE_ENUM(OldOuter::Plain, {{OldOuter::p_x, "x"}, {OldOuter::p_y, true}})

// a private member enum, serialized as part of its class
class Holder
{
    enum class Mode { off, on };
    NLOHMANN_JSON_ENUM(Mode, options(intrusive), (Mode::off, "off"), (Mode::on, "on"))
    Mode mode = Mode::on;
    NLOHMANN_JSON_TYPE(Holder, options(intrusive), mode)
  public:
    bool on() const
    {
        return mode == Mode::on;
    }
};

// a member enum of a class template
template<typename T> struct Box
{
    enum class Kind { small, large };
    NLOHMANN_JSON_ENUM(Kind, options(intrusive), (Kind::small, "small"), (Kind::large, "large"))
    Kind kind = Kind::large;
    T value{};
    NLOHMANN_JSON_TYPE(Box, options(intrusive), kind, value)
};

// ---- helpers ---------------------------------------------------------------

// a dump with sorted keys
std::string sorted(const std::string& s);
std::string sorted(const std::string& s)
{
    return json::parse(s).dump();
}

#if !defined(JSON_NOEXCEPTION)
// "EXC " and the message of the exception, or the result of the conversion
template<typename J, typename E> std::string to(int v)
{
    try
    {
        const J j = static_cast<E>(v);
        return j.dump();
    }
    catch (const std::exception& e)
    {
        return std::string("EXC ") + e.what();
    }
}
// mode 0: json, 1: ordered_json, 2: json_view
template<typename E> std::string from(const std::string& in, int mode)
{
    try
    {
        E e{};
        if (mode == 0)
        {
            json::parse(in).get_to(e);
        }
        else if (mode == 1)
        {
            ordered_json::parse(in).get_to(e);
        }
        else
        {
            const nlohmann::json_document d = nlohmann::json_document::parse(in);
            d.root().get_to(e);
        }
        return std::to_string(static_cast<int>(e));
    }
    catch (const std::exception& ex)
    {
        return std::string("EXC ") + ex.what();
    }
}
// the strict messages name the enum as written: Strict inside the class, OldOuter::Strict outside
std::string strip_outer(std::string s);
std::string strip_outer(std::string s)
{
    for (const std::string t :
            {"NewOuter::", "OldOuter::"
            })
    {
        for (auto p = s.find(t); p != std::string::npos; p = s.find(t))
        {
            s.erase(p, t.size());
        }
    }
    return s;
}
template<typename Old, typename New> void compare_enums(int values, const std::vector<std::string>& inputs)
{
    for (int v = 0; v < values; ++v)
    {
        CAPTURE(v)
        CHECK(strip_outer(to<json, Old>(v)) == strip_outer(to<json, New>(v)));
        CHECK(strip_outer(to<ordered_json, Old>(v)) == strip_outer(to<ordered_json, New>(v)));
    }
    for (const auto& in : inputs)
    {
        for (int mode :
                {
                    0, 1, 2
                })
        {
            CAPTURE(in)
            CAPTURE(mode)
            CHECK(strip_outer(from<Old>(in, mode)) == strip_outer(from<New>(in, mode)));
        }
    }
}
#endif
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_type_macro

using namespace json_type_macro; // NOLINT(google-build-using-namespace)

TEST_CASE("NLOHMANN_JSON_TYPE")
{
    SECTION("plain and renamed members mixed, with defaults")
    {
        CHECK(sorted(json(Mixed{}).dump()) == R"({"Bee":"x","a":1})");
        const auto m = json::parse(R"({"a":7})").get<Mixed>();
        CHECK(m.a == 7);
        CHECK(m.b == "x");
        CHECK(json(NamedFirst{}).dump() == R"({"A":1,"b":2})");
        const auto n = json::parse(R"({"A":3,"b":4})").get<NamedFirst>();
        CHECK(n.a == 3);
        CHECK(n.b == 4);
    }

    SECTION("members called options")
    {
        CHECK(json(OptionsNamed{}).dump() == R"({"m_options":3,"options":1,"options_count":2})");
        CHECK(json(OptionsNamedFirst{}).dump() == R"({"options":1,"options_count":2})");
        CHECK(json::parse(R"({"options":7,"options_count":8,"m_options":9})").get<OptionsNamed>().options == 7);
    }

    SECTION("options without members")
    {
        CHECK(json(OptsOnly{}).dump() == R"({"base_val":5})");
        CHECK(json::parse(R"({"base_val":8})").get<OptsOnly>().base_val == 8);
    }

    SECTION("a base whose name contains a comma")
    {
        CHECK(json(FromTemplateBase{}).dump() == R"({"extra":0,"first":0,"second":0})");
        const auto f = json::parse(R"({"extra":1,"first":2,"second":3})").get<FromTemplateBase>();
        CHECK(f.extra == 1);
        CHECK(f.first == 2);
        CHECK(f.second == 3);
    }

    SECTION("private members")
    {
        CHECK(json(Private{}).dump() == R"({"secret":3})");
        CHECK(json::parse(R"({"secret":9})").get<Private>().get() == 9);
    }

    SECTION("class template")
    {
        Wrapper<int> w;
        w.value = 2;
        w.more = {3, 4};
        CHECK(json(w).dump() == R"({"More":[3,4],"value":2})");
        const auto r = json::parse(R"({"value":5})").get<Wrapper<int>>();
        CHECK(r.value == 5);
        CHECK(r.more.empty());
        CHECK(json(Wrapper<std::string> {}).dump() == R"({"More":[],"value":""})");
    }

    SECTION("all options")
    {
        CHECK(json(AllOptions{}).dump() == R"({"a":1,"base_val":5})");
        const auto a = json::parse(R"({"base_val":6})").get<AllOptions>();
        CHECK(a.a == 1);
        CHECK(a.base_val == 6);
        CHECK(json(OnlyWrite{}).dump() == R"({"base_val":5,"w":4})");
        // as with NLOHMANN_DEFINE_DERIVED_TYPE_*_ONLY_SERIALIZE, the base's from_json still accepts it
        static_assert(nlohmann::detail::has_from_json<json, OnlyWrite>::value, "the base's from_json");
    }

    SECTION("bit-fields with defaults")
    {
        const auto d = json::parse("{}").get<BitField>();
        CHECK(d.a == 1);
        CHECK(d.b == 2);
        const auto b = json::parse(R"({"a":5,"B":7})").get<BitField>();
        CHECK(b.a == 5);
        CHECK(b.b == 7);
        CHECK(json(BitField{}).dump() == R"({"B":2,"a":1})");
        CHECK(json::parse(R"({"a":6})").get<BitFieldIntrusive>().a == 6);
    }

    SECTION("ordered_json keeps the member order")
    {
        CHECK(ordered_json(Mixed{}).dump() == R"({"a":1,"Bee":"x"})");
        CHECK(ordered_json(AllOptions{}).dump() == R"({"base_val":5,"a":1})");
    }

    SECTION("a basic_json with other number and string types")
    {
        using custom_json = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int32_t, std::uint32_t, float>;
        CHECK(custom_json(AllOptions{}).dump() == R"({"a":1,"base_val":5})");
        CHECK(custom_json::parse(R"({"a":4,"base_val":6})").get<AllOptions>().a == 4);
    }

    SECTION("reading from json_view")
    {
        const nlohmann::json_document d = nlohmann::json_document::parse(R"({"a":7,"Bee":"y","base_val":8})");
        CHECK(d.root().get<Mixed>().b == "y");
        CHECK(d.root().get<AllOptions>().base_val == 8);
        CHECK(d.root().get<Wrapper<int>>().value == 0);
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("missing keys")
    {
        // in-memory values: with JSON_DIAGNOSTIC_POSITIONS, parsed values add "(bytes a-b)" to the messages
        CHECK_THROWS_WITH_AS(json::object().get<NamedFirst>(), "[json.exception.out_of_range.403] key 'A' not found", json::out_of_range&);
        CHECK_THROWS_WITH_AS(json::object().get<Private>(), "[json.exception.out_of_range.403] key 'secret' not found", json::out_of_range&);
    }
#endif
}

TEST_CASE("NLOHMANN_JSON_ENUM")
{
#if !defined(JSON_NOEXCEPTION)
    SECTION("same results and exception messages as NLOHMANN_JSON_SERIALIZE_ENUM(_STRICT)")
    {
        const std::vector<std::string> inputs = {"\"red\"", "\"green\"", "\"blue\"", "\"?\"", "1", "null", "true", "[1,2]", "\"zz\"", "42", "{}", "false"};
        compare_enums<old_enums::Color, new_enums::Color>(4, inputs); // 3 is unmapped, and in the range of the unscoped enum
        compare_enums<old_enums::Mixed, new_enums::Mixed>(6, inputs);
        compare_enums<old_enums::SColor, new_enums::SColor>(4, inputs);
        compare_enums<old_enums::SMixed, new_enums::SMixed>(3, inputs);
    }

    SECTION("member enums with options(intrusive)")
    {
        const std::vector<std::string> inputs = {R"("red")", R"("green")", "null", R"("a")", "2", R"("x")", "true", R"("purple")", "17", "[1]"};
        compare_enums<OldOuter::Color, NewOuter::Color>(4, inputs);
        compare_enums<OldOuter::Strict, NewOuter::Strict>(3, inputs);
        compare_enums<OldOuter::Plain, NewOuter::Plain>(3, inputs);
    }

    SECTION("strict")
    {
        CHECK_THROWS_WITH_AS(json(static_cast<new_enums::SColor>(2)), "[json.exception.out_of_range.410] enum value out of range for SColor", json::out_of_range&);
        CHECK_THROWS_WITH_AS(json("blue").get<new_enums::SColor>(), "[json.exception.out_of_range.410] enum value out of range for SColor: \"blue\"", json::out_of_range&);
    }
#endif

    SECTION("not strict: an unmapped value takes the first pair")
    {
        CHECK(json(static_cast<new_enums::Color>(3)).dump() == R"("red")"); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange) an unmapped value on purpose
        CHECK(json::parse(R"("purple")").get<new_enums::Color>() == new_enums::red);
    }

    SECTION("a private member enum")
    {
        CHECK(json(Holder{}).dump() == R"({"mode":"on"})");
        CHECK_FALSE(json::parse(R"({"mode":"off"})").get<Holder>().on());
    }

    SECTION("a member enum of a class template")
    {
        CHECK(json(Box<int> {}).dump() == R"({"kind":"large","value":0})");
        const auto b = json::parse(R"({"kind":"small","value":"s"})").get<Box<std::string>>();
        CHECK(json(b).dump() == R"({"kind":"small","value":"s"})");
        CHECK(json(Box<int>::Kind::small).dump() == R"("small")");
        CHECK((json::parse(R"("large")").get<Box<int>::Kind>() == Box<int>::Kind::large));
    }
}

DOCTEST_CLANG_SUPPRESS_WARNING_POP
