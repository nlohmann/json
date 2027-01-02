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
using nlohmann::json_view;
using nlohmann::json_editable_document;
using nlohmann::ordered_json_document;

#include "json_view_test_helpers.hpp"
#if !defined(JSON_NOEXCEPTION)
    using json_view_test::exception_of_call;
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <forward_list>
#include <functional>
#include <list>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <valarray>
#include <vector>

#ifdef JSON_HAS_CPP_17
    #include <optional>
    #include <string_view>
#endif

// NLOHMANN_JSON_SERIALIZE_ENUM uses a static std::pair; same() compares floating-point values on purpose
DOCTEST_CLANG_SUPPRESS_WARNING_PUSH
DOCTEST_CLANG_SUPPRESS_WARNING("-Wexit-time-destructors")
DOCTEST_CLANG_SUPPRESS_WARNING("-Wfloat-equal")
DOCTEST_GCC_SUPPRESS_WARNING_PUSH
DOCTEST_GCC_SUPPRESS_WARNING("-Wfloat-equal")

// The from_json() functions of the NLOHMANN_DEFINE_TYPE_* and
// NLOHMANN_JSON_SERIALIZE_ENUM macros read views directly; other from_json()
// functions get the value of materialize().

namespace view_from_json
{
struct point
{
    int x = 0;
    int y = 0;
    NLOHMANN_DEFINE_TYPE_INTRUSIVE(point, x, y)

    friend bool operator==(const point& a, const point& b)
    {
        return a.x == b.x && a.y == b.y;
    }
};

struct shape
{
    // initialized for GCC -Weffc++
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::string name{};
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::vector<point> points{};
    point center{};
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::map<std::string, point> named{};
    NLOHMANN_DEFINE_TYPE_INTRUSIVE(shape, name, points, center, named)
};

struct with_defaults
{
    int a = 1;
    std::string b = "default";
    std::vector<int> c = {1, 2};
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT(with_defaults, a, b, c)

struct with_names
{
    int value = 0;
    // initialized for GCC -Weffc++
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::string text{};
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_NAMES(with_names, "Value", value, "Text", text)

struct empty
{
    NLOHMANN_DEFINE_TYPE_INTRUSIVE(empty)
};

enum class color
{
    red,
    green,
    blue
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
NLOHMANN_JSON_SERIALIZE_ENUM(color,
{
    {color::red, "red"},
    {color::green, "green"},
    {color::blue, nullptr},
})

enum class strict_color
{
    red,
    green
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(strict_color,
{
    {strict_color::red, "red"},
    {strict_color::green, 1},
})

struct base
{
    int id = 0;
    NLOHMANN_DEFINE_TYPE_INTRUSIVE(base, id)
};

struct derived : base
{
    color c = color::red;
    NLOHMANN_DEFINE_DERIVED_TYPE_INTRUSIVE(derived, base, c)
};

struct derived_with_defaults : base
{
    std::string label = "none";
    NLOHMANN_DEFINE_DERIVED_TYPE_INTRUSIVE_WITH_DEFAULT(derived_with_defaults, base, label)
};

// a base whose from_json() is written for json only: the derived type reads
// its own members from the view and the base part from materialize()
struct legacy_base
{
    int id = 0;
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
inline void from_json(const json& j, legacy_base& b)
{
    b.id = j.at("id").get<int>();
}

struct derived_from_legacy : legacy_base
{
    int extra = 0;
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
NLOHMANN_DEFINE_DERIVED_TYPE_NON_INTRUSIVE(derived_from_legacy, legacy_base, extra)

// from_json() for json only: converted through materialize()
struct legacy
{
    int v = 0;
};
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
inline void from_json(const json& j, legacy& l)
{
    l.v = j.at("v").get<int>();
}

// an unconstrained from_json() template, as in the documentation of
// arbitrary type conversions: converted through materialize()
struct unconstrained
{
    int v = 0;
};
template<typename BasicJsonType>
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
void from_json(const BasicJsonType& j, unconstrained& u)
{
    u.v = j.at("v").template get<int>();
}

// a from_json() constrained by the user to views and json: reads the view
struct constrained
{
    int v = 0;
};
template < typename J, typename std::enable_if < nlohmann::is_json_view<J>::value || std::is_same<J, json>::value, int >::type = 0 >
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL, like the from_json() functions of users
void from_json(const J& j, constrained& c)
{
    c.v = j.at("v").template get<int>();
}
}  // namespace view_from_json

namespace
{
template<typename T, typename View = json_view>
struct reads_view : nlohmann::detail::has_view_from_json<nlohmann::adl_serializer<T, void>, View, T> {};

// whether a member converts to the same T from the view and from the materialized value
template<typename T>
bool same(const json_view& v, const json& j, const char* key)
{
    return v[key].get<T>() == j[key].get<T>();
}
}  // namespace

TEST_CASE("json_view from_json")
{
    using namespace view_from_json; // NOLINT(google-build-using-namespace)

    SECTION("which from_json() functions read views")
    {
        static_assert(reads_view<point>::value, "macro types read views");
        static_assert(reads_view<shape>::value, "macro types read views");
        static_assert(reads_view<with_defaults>::value, "macro types read views");
        static_assert(reads_view<with_names>::value, "macro types read views");
        static_assert(reads_view<empty>::value, "macro types read views");
        static_assert(reads_view<derived>::value, "macro types read views");
        static_assert(reads_view<derived_from_legacy>::value, "macro types read views");
        static_assert(reads_view<color>::value, "enum macro types read views");
        static_assert(reads_view<strict_color>::value, "enum macro types read views");
        static_assert(reads_view<constrained>::value, "constrained from_json() reads views");
        static_assert(reads_view<point, nlohmann::json_editable_view>::value, "editable views as well");
        static_assert(reads_view<point, nlohmann::ordered_json_view>::value, "views of ordered_json as well");
        static_assert(!reads_view<legacy>::value, "from_json() for json");
        static_assert(!reads_view<legacy_base>::value, "from_json() for json");
        static_assert(!reads_view<unconstrained>::value, "unconstrained from_json()");

        static_assert(nlohmann::is_json_view<json_view>::value, "is_json_view");
        static_assert(nlohmann::is_json_view<nlohmann::ordered_json_editable_view>::value, "is_json_view");
        static_assert(!nlohmann::is_json_view<json>::value, "is_json_view");
        static_assert(!nlohmann::is_json_view<json_document>::value, "is_json_view");
        static_assert(!nlohmann::is_json_view<int>::value, "is_json_view");
    }

    SECTION("the library's own conversions read views")
    {
        static_assert(reads_view<std::list<int>>::value, "std types");
        static_assert(reads_view<std::deque<point>>::value, "std types");
        static_assert(reads_view<std::set<std::string>>::value, "std types");
        static_assert(reads_view<std::unordered_set<int>>::value, "std types");
        static_assert(reads_view<std::forward_list<int>>::value, "std types");
        static_assert(reads_view<std::valarray<double>>::value, "std types");
        static_assert(reads_view<std::array<int, 3>>::value, "std types");
        static_assert(reads_view<std::pair<int, std::string>>::value, "std types");
        static_assert(reads_view<std::tuple<int, bool, point>>::value, "std types");
        static_assert(reads_view<std::map<int, int>>::value, "std types");
        static_assert(reads_view<std::unordered_map<int, point>>::value, "std types");
        static_assert(reads_view<std::map<color, int>>::value, "std types");
        static_assert(reads_view<std::map<std::string, int>>::value, "std types");
        static_assert(reads_view<std::vector<point>>::value, "std types");
        static_assert(reads_view<std::vector<bool>>::value, "std types");
        static_assert(reads_view<std::vector<std::uint8_t>>::value, "std types");
        static_assert(reads_view<std::string>::value, "std types");
        static_assert(reads_view<int>::value, "std types");
        static_assert(reads_view<bool>::value, "std types");
        static_assert(reads_view<double>::value, "std types");
        static_assert(reads_view<std::nullptr_t>::value, "std types");
        static_assert(!reads_view<json>::value, "get<BasicJsonType>() is materialize()");
        static_assert(reads_view<json::binary_t>::value, "std types");
#ifdef JSON_HAS_CPP_17
        static_assert(reads_view<std::optional<point>>::value, "std types");
#endif
        CHECK(true);
    }

    SECTION("a map with enum keys from a view that is not an object")
    {
        // an object is read with the keys as the enum's names; an array is
        // read as pairs, like a map of any other key type; any other value throws
        const json_document d = json_document::parse(R"({"pairs": [["red", 1], ["green", 2]], "number": 1})");
        const json j = d.root().materialize();
        const json_view v = d.root();
        CHECK(same<std::map<color, int>>(v, j, "pairs"));
        CHECK((v["pairs"].get<std::map<color, int>>() == std::map<color, int> {{color::red, 1}, {color::green, 2}}));
#if !defined(JSON_NOEXCEPTION)
        CHECK(exception_of_call([&] { static_cast<void>(v["number"].get<std::map<color, int>>()); }) == exception_of_call([&] { static_cast<void>(j["number"].get<std::map<color, int>>()); }));
#endif
    }

    SECTION("std types: the same values as from the materialized value")
    {
        const json_document d = json_document::parse(R"({"ints": [3, 1, 2, 1], "strings": ["b", "a", "b"], "pairs": [[1, "x"], [2, "y"]],
            "points": [{"x": 1, "y": 2}, {"x": 3, "y": 4}], "object": {"b": 1, "a": 2}, "triple": [1, true, {"x": 5, "y": 6}],
            "colors": {"green": 1, "red": 2}, "bytes": [1, 2, 255], "nested": [[1, 2], [3]], "number": 1.5, "flag": true,
            "text": "hello", "nothing": null, "mixed": [1, 2.5, -3, 4], "flags": [true, false, true]})");
        const json j = d.root().materialize();
        const json_view v = d.root();
        CHECK(same<std::list<int>>(v, j, "ints"));
        CHECK(same<std::deque<int>>(v, j, "ints"));
        CHECK(same<std::set<int>>(v, j, "ints"));
        CHECK(same<std::multiset<int>>(v, j, "ints"));
        CHECK(same<std::unordered_set<std::string>>(v, j, "strings"));
        CHECK(same<std::forward_list<int>>(v, j, "ints"));
        CHECK(same<std::array<int, 4>>(v, j, "ints"));
        CHECK(same<std::array<double, 4>>(v, j, "mixed"));
        CHECK((v["pairs"][0].get<std::pair<int, std::string>>() == j["pairs"][0].get<std::pair<int, std::string>>()));
        CHECK(same<std::vector<std::pair<int, std::string>>>(v, j, "pairs"));
        CHECK(same<std::tuple<int, bool, point>>(v, j, "triple"));
        CHECK(same<std::map<int, std::string>>(v, j, "pairs"));
        CHECK(same<std::unordered_map<int, std::string>>(v, j, "pairs"));
        CHECK(same<std::map<std::string, int>>(v, j, "object"));
        CHECK(same<std::unordered_map<std::string, int>>(v, j, "object"));
        CHECK(same<std::map<color, int>>(v, j, "colors"));
        CHECK(same<std::vector<point>>(v, j, "points"));
        CHECK(same<std::vector<int>>(v, j, "ints"));
        CHECK(same<std::vector<bool>>(v, j, "flags"));
        CHECK(same<std::vector<std::uint8_t>>(v, j, "bytes"));
        CHECK(same<std::vector<std::vector<int>>>(v, j, "nested"));
        CHECK(same<std::vector<json>>(v, j, "mixed"));
        CHECK(same<double>(v, j, "number"));
        CHECK(same<bool>(v, j, "flag"));
        CHECK(same<std::string>(v, j, "text"));
        CHECK(same<std::nullptr_t>(v, j, "nothing"));
        CHECK(same<json>(v, j, "object"));
        const auto va = v["ints"].get<std::valarray<int>>();
        CHECK(va.size() == 4);
        CHECK(va[0] == 3);
        int c_array[2][2] = {{0, 0}, {0, 0}}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays): the conversion to C arrays
        v["nested"][0].get_to(c_array[0]);
        CHECK(c_array[0][1] == 2);
#ifdef JSON_HAS_CPP_17
        const auto first = v["points"][0].get<std::optional<point>>();
        CHECK((first.has_value() && first->y == 2));
        CHECK(!v["nothing"].get<std::optional<point>>().has_value());
#endif
        // containers of views keep views of the elements
        const auto views = v["points"].get<std::vector<json_view>>();
        CHECK(views.size() == 2);
        CHECK(views[1]["x"].get<int>() == 3);
        CHECK(v["object"].get<std::map<std::string, json_view>>().at("a").get<int>() == 2);
    }

    SECTION("std types: a map of another basic_json specialization")
    {
        const ordered_json_document o = ordered_json_document::parse(R"({"b": 1, "a": [2, {"d": 3, "c": 4}]})");
        const auto members = o.root().get<std::map<std::string, json>>();
        CHECK(members.size() == 2);
        CHECK(members.at("b") == json(1));
        CHECK(members.at("a").dump() == R"([2,{"c":4,"d":3}])");
    }

    SECTION("std types: duplicate keys keep the last value, as from the materialized value")
    {
        const json_document d = json_document::parse(R"({"a": 1, "b": 2, "a": 3})");
        CHECK((d.root().get<std::map<std::string, int>>() == d.root().materialize().get<std::map<std::string, int>>()));
        CHECK(d.root().get<std::map<std::string, int>>().at("a") == 3);
        CHECK(d.root().get<std::unordered_map<std::string, int>>().at("a") == 3);
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("std types: the same errors as from the materialized value")
    {
        const json_document d = json_document::parse(R"([[1, "x"], {"a": 1}, "text", [1], 5, null])");
        const json j = d.root().materialize();
        for (std::size_t i = 0; i < 6; ++i)
        {
            CAPTURE(i)
            const json_view v = d.root()[i];
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::list<int>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::list<int>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::forward_list<int>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::forward_list<int>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::array<int, 2>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::array<int, 2>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::pair<int, std::string>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::pair<int, std::string>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::map<std::string, int>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::map<std::string, int>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::map<int, int>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::map<int, int>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::vector<std::uint8_t>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::vector<std::uint8_t>>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<json::binary_t>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<json::binary_t>()); }));
            CHECK(exception_of_call([&] { static_cast<void>(v.get<std::valarray<int>>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<std::valarray<int>>()); }));
        }
    }
#endif

    SECTION("macro types")
    {
        const json_document d = json_document::parse(R"({"name": "s", "points": [{"x": 1, "y": 2}, {"x": 3, "y": 4}],
            "center": {"x": 5, "y": 6}, "named": {"a": {"x": 7, "y": 8}}})");
        const auto s = d.root().get<shape>();
        CHECK(s.name == "s");
        CHECK(s.points.size() == 2);
        CHECK(s.points[1].y == 4);
        CHECK(s.center.x == 5);
        CHECK(s.named.at("a").y == 8);

        point p;
        d.root()["center"].get_to(p);
        CHECK(p.x == 5);
        CHECK(p.y == 6);

        static_cast<void>(d.root()["center"].get<empty>());
    }

    SECTION("defaults and names")
    {
        const json_document d = json_document::parse(R"({"a": 5, "Value": 3, "Text": "t"})");
        const auto w = d.root().get<with_defaults>();
        CHECK(w.a == 5);
        CHECK(w.b == "default");
        CHECK(w.c == std::vector<int> {1, 2});
        const json_document null_document = json_document::parse("null");
        CHECK(null_document.root().get<with_defaults>().a == 1);
        const auto n = d.root().get<with_names>();
        CHECK(n.value == 3);
        CHECK(n.text == "t");
    }

    SECTION("enums")
    {
        const json_document d = json_document::parse(R"(["green", null, "purple", 1, "red"])");
        CHECK(d.root()[0].get<color>() == color::green);
        CHECK(d.root()[1].get<color>() == color::blue);
        CHECK(d.root()[2].get<color>() == color::red); // unknown values map to the first entry
        CHECK(d.root()[3].get<strict_color>() == strict_color::green);
        CHECK(d.root()[4].get<strict_color>() == strict_color::red);
#if !defined(JSON_NOEXCEPTION)
        const json j = d.root().materialize();
#if !JSON_DIAGNOSTICS && !JSON_DIAGNOSTIC_POSITIONS
        CHECK(exception_of_call([&] { static_cast<void>(d.root()[2].get<strict_color>()); }) == "[json.exception.out_of_range.410] enum value out of range for strict_color: \"purple\"");
#endif
        CHECK(exception_of_call([&] { static_cast<void>(d.root()[2].get<strict_color>()); }) == exception_of_call([&] { static_cast<void>(j[2].get<strict_color>()); }));
#endif
    }

    SECTION("derived types")
    {
        const json_document d = json_document::parse(R"({"id": 7, "c": "green", "extra": 3})");
        const auto x = d.root().get<derived>();
        CHECK(x.id == 7);
        CHECK(x.c == color::green);
        const auto y = d.root().get<derived_with_defaults>();
        CHECK(y.id == 7);
        CHECK(y.label == "none");
        const auto z = d.root().get<derived_from_legacy>();
        CHECK(z.id == 7);
        CHECK(z.extra == 3);
    }

    SECTION("other from_json() functions get the value of materialize()")
    {
        const json_document d = json_document::parse(R"({"v": 4})");
        CHECK(d.root().get<legacy>().v == 4);
        CHECK(d.root().get<unconstrained>().v == 4);
        CHECK(d.root().get<constrained>().v == 4);
        legacy l;
        d.root().get_to(l);
        CHECK(l.v == 4);
    }

    SECTION("duplicate keys: members are looked up in the view, where the first one wins")
    {
        const json_document d = json_document::parse(R"({"x": 1, "y": 2, "x": 3})");
        CHECK(d.root().get<point>().x == 1);
        // materialize() keeps the last value, like parse()
        CHECK(d.root().materialize().get<point>().x == 3);
    }

    SECTION("escaped keys: members are found by their decoded names")
    {
        // keys are decoded before they are compared, as by parse(); a lookup
        // that compares the raw bytes of the source would miss these members
        const json_document d = json_document::parse(R"([{"\u0078": 1, "y": 2}, {"V\u0061lue": 3, "Te\u0078t": "t"}, {"\u0062": "escaped"}, {"x": 1, "\u0078": 3, "y": 2}])");
        const json j = d.root().materialize();
        CHECK(d.root()[0].get<point>().x == 1);
        CHECK(d.root()[0].get<point>().y == 2);
        CHECK((d.root()[0].get<point>() == j[0].get<point>()));
        CHECK(d.root()[1].get<with_names>().value == 3);
        CHECK(d.root()[1].get<with_names>().text == "t");
        CHECK(d.root()[2].get<with_defaults>().b == "escaped");
        CHECK(d.root()[2].get<with_defaults>().a == 1);
        // a duplicate key written once plain and once escaped: still the first member
        CHECK(d.root()[3].get<point>().x == 1);
        CHECK(j[3].get<point>().x == 3);
#if !defined(JSON_NOEXCEPTION) && !JSON_DIAGNOSTICS && !JSON_DIAGNOSTIC_POSITIONS
        // an escaped backslash is part of the decoded key: "x\\" is not "x"
        const json_document e = json_document::parse(R"({"x\\": 1, "y": 2})");
        CHECK(exception_of_call([&] { static_cast<void>(e.root().get<point>()); }) == exception_of_call([&] { static_cast<void>(e.root().materialize().get<point>()); }));
        CHECK(exception_of_call([&] { static_cast<void>(e.root().get<point>()); }) == "[json.exception.out_of_range.403] key 'x' not found");
#endif
    }

    SECTION("editable documents and ordered_json")
    {
        json_editable_document e = json_editable_document::parse(R"({"x": 1, "y": 2})");
        e.set(e.root(), "x", 10);
        CHECK(e.root().get<point>().x == 10);
        const ordered_json_document o = ordered_json_document::parse(R"({"name": "o", "points": [], "center": {"x": 1, "y": 2}, "named": {}})");
        CHECK(o.root().get<shape>().center.y == 2);
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("errors are those of the same conversion of a json value")
    {
        const json_document d = json_document::parse(R"([{"x": 1}, {"x": "1", "y": 2}, [1, 2], {"id": "7", "c": "red"}])");
        const json j = d.root().materialize();
        for (std::size_t i = 0; i < 3; ++i)
        {
            CAPTURE(i)
            CHECK(exception_of_call([&] { static_cast<void>(d.root()[i].get<point>()); }) == exception_of_call([&] { static_cast<void>(j[i].get<point>()); }));
        }
        CHECK(exception_of_call([&] { static_cast<void>(d.root()[3].get<derived>()); }) == exception_of_call([&] { static_cast<void>(j[3].get<derived>()); }));
    }
#endif
}

#ifdef JSON_HAS_CPP_17
namespace view_from_json
{
// a string_view member is not copied: it points into the source text or, for a
// string with escape sequences, into the buffer of decoded strings of the document
struct named_view
{
    // initialized for GCC -Weffc++
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::string_view name{};
    int n = 0;
    NLOHMANN_DEFINE_TYPE_INTRUSIVE(named_view, name, n)
};
}  // namespace view_from_json

TEST_CASE("json_view from_json: string_view members borrow from the document")
{
    using view_from_json::named_view;

    // whether all of s is inside the bytes of text
    const auto within = [](std::string_view s, std::string_view text)
    {
        const auto first = reinterpret_cast<std::uintptr_t>(text.data());
        const auto begin = reinterpret_cast<std::uintptr_t>(s.data());
        return begin >= first && begin + s.size() <= first + text.size();
    };

    SECTION("a string without escapes points into the source text")
    {
        const std::string text = R"({"name": "hello", "n": 1})";
        const json_document d = json_document::parse(text);
        REQUIRE_FALSE(d.owns_source());
        const auto r = d.root().get<named_view>();
        CHECK(r.name == "hello");
        CHECK(r.n == 1);
        CHECK(within(r.name, text));
        CHECK(within(r.name, d.source()));
    }

    SECTION("a string with escapes points into the document, not into the source text")
    {
        const std::string text = R"({"name": "a\nb", "n": 2})";
        json_document d = json_document::parse(text);
        REQUIRE_FALSE(d.owns_source());
        const auto r = d.root().get<named_view>();
        CHECK(r.name == "a\nb");
        CHECK(r.n == 2);
        CHECK_FALSE(within(r.name, text));
        // valid as long as the document is alive, even if the document is moved
        const json_document moved = std::move(d);
        CHECK(r.name == "a\nb");
        CHECK(moved.root().get<named_view>().name == r.name);
    }

    SECTION("a document that owns its text keeps the members readable while it is alive")
    {
        const json_document d = json_document::parse(std::string(R"({"name": "owned", "n": 3})"));
        REQUIRE(d.owns_source());
        const auto r = d.root().get<named_view>();
        CHECK(r.name == "owned");
        CHECK(within(r.name, d.source()));
    }
}
#endif

namespace issue_6212
{
struct value
{
    value() = delete;
    explicit value(std::string text) : data(std::move(text)) {}
    value(const value&) = delete;
    value& operator=(const value&) = delete;
    value(value&&) = default;
    value& operator=(value&&) = default;
    ~value() = default;

    std::string data;
};

using map = std::map<std::string, value>;
using unordered_map = std::unordered_map<std::string, value>;
using ordered_map = nlohmann::ordered_map<std::string, value>;

enum class key { a, b, old };
// NOLINTNEXTLINE(misc-use-internal-linkage): found by ADL
NLOHMANN_JSON_SERIALIZE_ENUM(key, {{key::a, "a"}, {key::b, "b"}, {key::old, "old"}})
using enum_map = std::map<key, value>;
// std::hash is only required for enums since C++14.
struct enum_hash
{
    std::size_t operator()(key k) const noexcept
    {
        return static_cast<std::size_t>(k);
    }
};
using enum_unordered_map = std::unordered_map<key, value, enum_hash>;

struct nonassignable_value
{
    nonassignable_value() = delete;
    explicit nonassignable_value(std::string text) : data(std::move(text)) {}
    nonassignable_value(const nonassignable_value&) = delete;
    nonassignable_value& operator=(const nonassignable_value&) = delete;
    nonassignable_value(nonassignable_value&&) = default;
    nonassignable_value& operator=(nonassignable_value&&) = delete;
    ~nonassignable_value() = default;

    std::string data;
};
using nonassignable_map = std::map<std::string, nonassignable_value>;
using nonassignable_unordered_map = std::unordered_map<std::string, nonassignable_value>;
} // namespace issue_6212

NLOHMANN_JSON_NAMESPACE_BEGIN
template<>
struct adl_serializer<issue_6212::value>
{
    template<typename JsonType>
    static issue_6212::value from_json(const JsonType& j)
    {
        return issue_6212::value(j.template get<std::string>());
    }
};
template<>
struct adl_serializer<issue_6212::nonassignable_value>
{
    template<typename JsonType>
    static issue_6212::nonassignable_value from_json(const JsonType& j)
    {
        return issue_6212::nonassignable_value(j.template get<std::string>());
    }
};
NLOHMANN_JSON_NAMESPACE_END

namespace
{
template<typename Map, typename View>
void check_non_default_map(const View& view, const char* middle = "middle")
{
    const Map result = view.template get<Map>();
    REQUIRE(result.size() == 2);
    CHECK(result.at("a").data == "last");
    CHECK(result.at("b").data == middle);

    Map destination;
    destination.emplace("old", issue_6212::value("stale"));
    CHECK(&view.get_to(destination) == &destination);
    REQUIRE(destination.size() == 2);
    CHECK(destination.count("old") == 0);
    CHECK(destination.at("a").data == "last");
    CHECK(destination.at("b").data == middle);
}
} // namespace

TEST_CASE_TEMPLATE("issue #6212 - json_view maps with non-default-constructible values", Map,
                   issue_6212::map, issue_6212::unordered_map, issue_6212::ordered_map)
{
    const char* const text = R"({"a":"first","b":"middle","a":"last"})";
    check_non_default_map<Map>(json::parse(text));
    const auto document = nlohmann::json_document::parse(text);
    check_non_default_map<Map>(document.root());
    const auto ordered_document = nlohmann::ordered_json_document::parse(text);
    check_non_default_map<Map>(ordered_document.root());

    auto editable = nlohmann::json_editable_document::parse(text);
    editable.set(editable.root()["b"], "edited");
    check_non_default_map<Map>(editable.root(), "edited");
    auto ordered_editable = nlohmann::ordered_json_editable_document::parse(text);
    ordered_editable.set(ordered_editable.root()["b"], "edited");
    check_non_default_map<Map>(ordered_editable.root(), "edited");

    const auto empty = nlohmann::json_document::parse("{}");
    CHECK(empty.root().template get<Map>().empty());
    Map destination;
    destination.emplace("old", issue_6212::value("stale"));
    empty.root().get_to(destination);
    CHECK(destination.empty());

#if !defined(JSON_NOEXCEPTION)
    destination.emplace("old", issue_6212::value("stale"));
    const auto invalid = nlohmann::json_document::parse(R"({"input":[]})");
    CHECK_THROWS_WITH_AS(invalid.root()["input"].get_to(destination),
                         json_view_test::message("type_error.302", "/input", 9, 11, "type must be object, but is array").c_str(),
                         json::type_error&);
    REQUIRE(destination.size() == 1);
    CHECK(destination.at("old").data == "stale");
#endif
}

TEST_CASE("issue #6212 - json_view multimap conversions retain repeated keys")
{
    const auto document = nlohmann::json_document::parse(R"({"a":"first","a":"last"})");
    const auto ordered = document.root().get<std::multimap<std::string, issue_6212::value>>();
    REQUIRE(ordered.count("a") == 2);
    CHECK(ordered.begin()->second.data == "first");
    CHECK(std::next(ordered.begin())->second.data == "last");
    const auto unordered = document.root().get<std::unordered_multimap<std::string, issue_6212::value>>();
    CHECK(unordered.count("a") == 2);
}

TEST_CASE_TEMPLATE("issue #6212 - enum-keyed maps with non-default-constructible values", Map,
                   issue_6212::enum_map, issue_6212::enum_unordered_map)
{
    const auto document = json_document::parse(R"({"a":"first","b":"middle","a":"last"})");
    const auto result = document.root().template get<Map>();
    REQUIRE(result.size() == 2);
    CHECK(result.at(issue_6212::key::a).data == "last");
    CHECK(result.at(issue_6212::key::b).data == "middle");
    Map target;
    target.emplace(issue_6212::key::old, issue_6212::value("stale"));
    document.root().get_to(target);
    CHECK(target.count(issue_6212::key::old) == 0);
    CHECK(target.at(issue_6212::key::a).data == "last");
}

TEST_CASE_TEMPLATE("issue #6212 - nonassignable values use the documented emplace fallback", Map,
                   issue_6212::nonassignable_map, issue_6212::nonassignable_unordered_map)
{
    const auto document = json_document::parse(R"({"a":"first","a":"last"})");
    const auto result = document.root().template get<Map>();
    REQUIRE(result.size() == 1);
    CHECK(result.at("a").data == "first");
    const auto materialized = document.root().materialize().template get<Map>();
    CHECK(materialized.at("a").data == "last");
}

namespace view_from_json
{
// before C++17, string_view_t has no std::hash
struct string_view_hash
{
    std::size_t operator()(json_view::string_view_t s) const
    {
        return std::hash<std::string>()(std::string(s.data(), s.size()));
    }
};
using string_view_map = std::map<json_view::string_view_t, int>;
using string_view_unordered_map = std::unordered_map<json_view::string_view_t, int, string_view_hash>;

// a function and not a lambda in the test: Clang 3.4 crashes on a lambda in a
// function template
template<typename Map>
static void check_borrowed_keys(const json_document& document, const Map& result)
{
    using string_view_t = json_view::string_view_t;
    const std::string plain = "a key that is longer than the small-string buffer";
    const std::string escaped = "an escaped\nkey that is longer than the small-string buffer";

    REQUIRE(result.size() == 2);
    // the last value of a repeated key is kept
    CHECK(result.at(string_view_t(plain.data(), plain.size())) == 3);
    CHECK(result.at(string_view_t(escaped.data(), escaped.size())) == 2);

    // the keys are those of the document, not copies
    for (const auto& entry : result)
    {
        bool borrowed = false;
        for (const auto item : document.root().items())
        {
            borrowed = borrowed || item.key().data() == entry.first.data();
        }
        CHECK(borrowed);
    }
}
}  // namespace view_from_json

TEST_CASE_TEMPLATE("json_view from_json: string_view_t map keys borrow from the document", Map,
                   view_from_json::string_view_map, view_from_json::string_view_unordered_map)
{
    // the keys are longer than the small-string buffer, so a key made from a
    // temporary string would point to freed memory
    const std::string text = R"({"a key that is longer than the small-string buffer":1,"an escaped\nkey that is longer than the small-string buffer":2,"a key that is longer than the small-string buffer":3})";
    const auto document = json_document::parse(text);

    SECTION("get")
    {
        view_from_json::check_borrowed_keys(document, document.root().template get<Map>());
    }

    SECTION("get_to")
    {
        Map result;
        document.root().get_to(result);
        view_from_json::check_borrowed_keys(document, result);
    }
}

namespace view_from_json
{
struct pointee
{
    int value;
};

// neither default constructible nor readable from a view
class no_default
{
  public:
    explicit no_default(std::string s) : m_text(std::move(s)) {}
    const std::string& text() const
    {
        return m_text;
    }

  private:
    std::string m_text;
};

template<typename View, typename T>
using get_t = decltype(std::declval<const View&>().template get<T>());

template<typename View, typename T>
struct can_get : nlohmann::detail::is_detected<get_t, View, T> {};
}  // namespace view_from_json

NLOHMANN_JSON_NAMESPACE_BEGIN
template<>
struct adl_serializer<view_from_json::no_default>
{
    static view_from_json::no_default from_json(const json& j)
    {
        return view_from_json::no_default(j.get<std::string>());
    }
};

template<>
struct adl_serializer<view_from_json::pointee*>
{
    static void from_json(const json& j, view_from_json::pointee*& p)
    {
        static view_from_json::pointee instance{0};
        instance.value = j.get<int>();
        p = &instance;
    }
};
NLOHMANN_JSON_NAMESPACE_END

TEST_CASE("json_view from_json: no pointers to stored values")
{
    using view_from_json::can_get;

    SECTION("pointers into the materialized value are rejected")
    {
        // MSVC 2015 detects deleted overloads as callable (see unit-json_view.cpp);
        // calling them still fails to compile
#if !(defined(_MSC_VER) && _MSC_VER < 1910)
        static_assert(!can_get<json_view, const json::string_t*>::value, "would dangle");
        static_assert(!can_get<json_view, json::string_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::string_t* const>::value, "would dangle");
        static_assert(!can_get<json_view, const json::object_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::array_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::boolean_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::number_integer_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::number_unsigned_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::number_float_t*>::value, "would dangle");
        static_assert(!can_get<json_view, const json::binary_t*>::value, "would dangle");
        static_assert(!can_get<nlohmann::json_editable_view, const json::string_t*>::value, "editable views as well");
        static_assert(!can_get<nlohmann::ordered_json_view, const nlohmann::ordered_json::object_t*>::value, "views of ordered_json as well");
#endif

        static_assert(can_get<json, const json::string_t*>::value, "a json value can be pointed to");
        static_assert(can_get<json_view, json::string_t>::value, "values are not affected");
        static_assert(can_get<json_view, json_view::string_view_t>::value, "values are not affected");
        static_assert(can_get<json_view, const int>::value, "values are not affected");
    }

    SECTION("a pointer with its own serializer is converted")
    {
        const auto document = json_document::parse("42");
        CHECK(document.root().get<view_from_json::pointee*>()->value == 42);
    }
}

TEST_CASE("json_view from_json: tuples, pairs, and arrays without a default constructor")
{
    using string_view_t = json_view::string_view_t;
    using view_from_json::no_default;

    // longer than the small-string buffer, so a string_view_t into a temporary
    // value would point to freed memory
    const std::string text = R"(["a string that is longer than the small-string buffer","an escaped\nstring that is longer than the small-string buffer"])";
    const auto document = json_document::parse(text);
    const auto root = document.root();

    // a string_view_t points into the document, not into a temporary value
    SECTION("std::tuple")
    {
        const auto result = root.get<std::tuple<string_view_t, no_default>>();
        CHECK(std::get<0>(result).data() == root[0].get_string().data());
        CHECK(std::get<1>(result).text() == root[1].get<std::string>());
    }

    SECTION("std::pair")
    {
        const auto result = root.get<std::pair<no_default, string_view_t>>();
        CHECK(result.first.text() == root[0].get<std::string>());
        CHECK(result.second.data() == root[1].get_string().data());
    }

    SECTION("std::array")
    {
        const auto result = root.get<std::array<no_default, 2>>();
        CHECK(result[0].text() == root[0].get<std::string>());
        CHECK(result[1].text() == root[1].get<std::string>());
    }

    SECTION("nested")
    {
        const std::string nested_text = "[" + text + "," + text + "]";
        const auto nested_document = json_document::parse(nested_text);
        const auto nested = nested_document.root();

        const auto result = nested.get<std::pair<std::pair<string_view_t, no_default>, std::tuple<no_default, string_view_t>>>();
        CHECK(result.first.first.data() == nested[0][0].get_string().data());
        CHECK(std::get<1>(result.second).data() == nested[1][1].get_string().data());

        const auto elements = nested.get<std::vector<std::pair<string_view_t, no_default>>>();
        REQUIRE(elements.size() == 2);
        CHECK(elements[1].first.data() == nested[1][0].get_string().data());
    }

    SECTION("get_to() assigns through references")
    {
        std::string first;
        std::string second;
        auto references = std::tie(first, second);
        root.get_to(references);
        CHECK(first == root[0].get<std::string>());
        CHECK(second == root[1].get<std::string>());
    }

    SECTION("errors")
    {
        using result_type = std::pair<string_view_t, no_default>;
        const auto number = json_document::parse("1");
        const auto too_short = json_document::parse("[\"a\"]");
        CHECK_THROWS_AS(number.root().get<result_type>(), json::type_error&);
        CHECK_THROWS_AS(too_short.root().get<result_type>(), json::out_of_range&);
    }
}

DOCTEST_CLANG_SUPPRESS_WARNING_POP
DOCTEST_GCC_SUPPRESS_WARNING_POP
