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

#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <stdexcept>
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

// the same members read by the old and the new macro. The names are prefixes of each other, empty,
// not ASCII, not in the order of their bytes, and repeated; some members have a type of their own
struct ManyMembers
{
    int m0 = -1;
    int m1 = -2;
    std::string m2 = "default";
    int m3 = -4;
    int m4 = -5;
    int m5 = -6;
    int m6 = -7;

    std::string text() const
    {
        return std::to_string(m0) + "," + std::to_string(m1) + "," + m2 + "," + std::to_string(m3) + "," + std::to_string(m4)
               + "," + std::to_string(m5) + "," + std::to_string(m6);
    }
};
struct OldMany : ManyMembers {};
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_NAMES(OldMany, "b", m0, "", m1, "ab", m2, "\xC3\xA4", m3, "a", m4, "abc", m5, "b", m6)
struct NewMany : ManyMembers {};
NLOHMANN_JSON_TYPE(NewMany, (m0, "b"), (m1, ""), (m2, "ab"), (m3, "\xC3\xA4"), (m4, "a"), (m5, "abc"), (m6, "b"))
struct OldManyDefaults : ManyMembers {};
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT_WITH_NAMES(OldManyDefaults, "b", m0, "", m1, "ab", m2, "\xC3\xA4", m3, "a", m4, "abc", m5, "b", m6)
struct NewManyDefaults : ManyMembers {};
NLOHMANN_JSON_TYPE(NewManyDefaults, options(defaults), (m0, "b"), (m1, ""), (m2, "ab"), (m3, "\xC3\xA4"), (m4, "a"), (m5, "abc"), (m6, "b"))

// keys that are not literals (a pointer and a string) between literals
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11
    constexpr const char* pointer_key = "ab";
#else
    const char* const pointer_key = "ab";
#endif
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11
// this compiler accepts constant keys only
constexpr const char* string_key()
{
    return "a";
}
#else
inline std::string string_key()
{
    return "a";
}
#endif
struct OldKeys : ManyMembers {};
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_NAMES(OldKeys, "b", m0, "", m1, pointer_key, m2, "\xC3\xA4", m3, string_key(), m4, "abc", m5)
struct NewKeys : ManyMembers {};
NLOHMANN_JSON_TYPE(NewKeys, (m0, "b"), (m1, ""), (m2, pointer_key), (m3, "\xC3\xA4"), (m4, string_key()), (m5, "abc"))
struct OldKeysDefaults : ManyMembers {};
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE_WITH_DEFAULT_WITH_NAMES(OldKeysDefaults, "b", m0, "", m1, pointer_key, m2, "\xC3\xA4", m3, string_key(), m4, "abc", m5)
struct NewKeysDefaults : ManyMembers {};
NLOHMANN_JSON_TYPE(NewKeysDefaults, options(defaults), (m0, "b"), (m1, ""), (m2, pointer_key), (m3, "\xC3\xA4"), (m4, string_key()), (m5, "abc"))

// a std::map in the reverse order
template<typename Key, typename Value, typename Compare, typename Allocator>
using reverse_map = std::map<Key, Value, std::greater<Key>, Allocator>;
using reverse_json = nlohmann::basic_json<reverse_map>;

// the members read from j, or the message of the exception
template<typename T, typename Json>
std::string read_many(const Json& j)
{
    T t;
#if !defined(JSON_NOEXCEPTION)
    try
    {
        j.get_to(t);
    }
    catch (const std::exception& e)
    {
        // (with the members that were read before)
        return t.text() + " EXC " + e.what();
    }
#else
    j.get_to(t);
#endif
    return t.text();
}
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_type_macro

using namespace json_type_macro; // NOLINT(google-build-using-namespace)

namespace changing_input
{
// NOLINTBEGIN(misc-use-internal-linkage)
// read in one pass over the object, which these types change on the way
struct WithJson
{
    int a = 0;
    json any{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    int y = 7;
    std::string z = "default";
};
NLOHMANN_JSON_TYPE(WithJson, options(defaults), a, any, y, z)

struct WithJsonStrict
{
    int a = 0;
    json any{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    int y = 7;
    std::string z{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
};
NLOHMANN_JSON_TYPE(WithJsonStrict, a, any, y, z)

static char mutable_key[] = "c"; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays,cppcoreguidelines-avoid-non-const-global-variables)
struct WithMutableKey
{
    int a = 0;
    int b = 0;
    int c = 0;
    int d = 0;
};
NLOHMANN_JSON_TYPE(WithMutableKey, options(defaults), a, b, (c, mutable_key), d)
// NOLINTEND(misc-use-internal-linkage)
} // namespace changing_input

#if !(defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11) // these compilers accept constant keys only
namespace run_time_key
{
// NOLINTBEGIN(misc-use-internal-linkage)
static bool dashes = false; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)
struct User
{
    int a = 0;
    int b = 0;
    int c = 0;
    int user_name = 0;
};
NLOHMANN_JSON_TYPE(User, a, b, c, (user_name, dashes ? "user-name" : "user_name"))
struct UserWithDefaults
{
    int a = 0;
    int b = 0;
    int c = 0;
    int user_name = 0;
};
NLOHMANN_JSON_TYPE(UserWithDefaults, options(defaults), a, b, c, (user_name, dashes ? "user-name" : "user_name"))
// NOLINTEND(misc-use-internal-linkage)
} // namespace run_time_key
#endif

#if !(defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11) // these compilers accept constant keys only
namespace run_time_name
{
// NOLINTBEGIN(misc-use-internal-linkage)
static bool same = false; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)
struct Pair
{
    int a = 1;
    int b = 2;
};
NLOHMANN_JSON_TYPE(Pair, (a, same ? "y" : "x"), (b, "y"))
// NOLINTEND(misc-use-internal-linkage)
} // namespace run_time_name
#endif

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

TEST_CASE_TEMPLATE("NLOHMANN_JSON_TYPE reads many members like the old macros", Json, json, ordered_json, reverse_json)
{
    // the old macros search for each member; the new one walks over the sorted
    // names and the members of the object at once, unless the object has more
    // than twice as many members as the type
    std::size_t checked = 0;
    std::size_t mismatches = 0;
    std::string first_mismatch;
    const auto check = [&](const Json & j)
    {
        ++checked;
        const bool complete = j.is_object() && j.contains("b") && j.contains("") && j.contains("ab") && j.contains("\xC3\xA4") && j.contains("a") && j.contains("abc");
        bool same = true;
#if defined(JSON_NOEXCEPTION)
        if (complete)
#endif
        {
            same = read_many<OldMany>(j) == read_many<NewMany>(j) && read_many<OldKeys>(j) == read_many<NewKeys>(j);
        }
#if defined(JSON_NOEXCEPTION)
        if (j.is_object() || j.is_null())
#endif
        {
            same = same && read_many<OldManyDefaults>(j) == read_many<NewManyDefaults>(j) && read_many<OldKeysDefaults>(j) == read_many<NewKeysDefaults>(j);
        }
        static_cast<void>(complete);
        if (!same && mismatches++ == 0)
        {
            first_mismatch = j.dump(-1, ' ', false, Json::error_handler_t::replace);
        }
    };

    // the names, and keys next to them in the order of the bytes
    const std::vector<std::string> keys =
    {
        "b", "", "ab", "\xC3\xA4", "a", "abc", std::string("a\0", 2), std::string("\0", 1), "aB", "\xC3"
    };
    const auto make = [&keys](const unsigned int subset, const int others) -> Json
    {
        Json j = Json::object();
        for (std::size_t i = 0; i < keys.size(); ++i)
        {
            if ((subset & (1u << i)) != 0)
            {
                if (keys[i] == "ab")
                {
                    j[keys[i]] = "text";
                }
                else
                {
                    j[keys[i]] = i;
                }
            }
        }
        for (int i = 0; i < others; ++i)
        {
            // before, between, and after the names
            j[std::string(1, "!ab~"[i % 4]) + "_" + std::to_string(i)] = "other";
        }
        return j;
    };

    SECTION("every subset of the keys")
    {
        for (unsigned int subset = 0; subset < 1024; ++subset)
        {
            check(make(subset, 0));
        }
        CHECK(checked == 1024);
    }

    SECTION("other keys, around twice as many as names")
    {
        for (int others = 0; others <= 20; ++others)
        {
            for (const unsigned int subset :
                    {
                        0u, 1u, 32u, 62u, 63u, 1023u
                    })
            {
                check(make(subset, others));
            }
        }
        CHECK(checked == 21 * 6);
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("values of the wrong type")
    {
        // the exception is that of the first member in the order of the macro
        for (const int others :
                {
                    0, 20
                })
        {
            for (std::size_t a = 0; a < 6; ++a)
            {
                for (std::size_t b = 0; b < 6; ++b)
                {
                    for (const unsigned int subset :
                            {
                                63u, 63u & ~(1u << ((a + 1) % 6))
                            })
                    {
                        Json j = make(subset, others);
                        j[keys[a]] = Json::array();
                        j[keys[b]] = nullptr;
                        check(j);
                    }
                }
            }
        }
        CHECK(checked == 2 * 36 * 2);
    }

    SECTION("no objects")
    {
        for (const Json& j :
                {
                    Json(nullptr), Json(1), Json("b"), Json(true), Json::array(), Json({1, 2, 3}), Json::binary({1})
                })
        {
            check(j);
        }
        CHECK(checked == 7);
    }
#endif

    CAPTURE(first_mismatch)
    CHECK(mismatches == 0);
}

TEST_CASE("NLOHMANN_JSON_TYPE reads from a value that changes")
{
    using changing_input::WithJson;
    using changing_input::WithJsonStrict;

    SECTION("a member that is the value itself")
    {
        WithJson x;
        x.any = json::parse(R"({"a": 1, "any": {"k": "a string that is too long to be stored in place", "y": 3}, "y": 2, "z": "a string that is too long to be stored in place"})");
        x.any.get_to(x);
        CHECK(x.a == 1);
        CHECK(x.any == json::parse(R"({"k": "a string that is too long to be stored in place", "y": 3})"));
        CHECK(x.y == 3); // read from the new value
        CHECK(x.z == "default");
    }

    SECTION("a member that is not an object afterwards")
    {
        WithJson x;
        x.any = json::parse(R"({"a": 1, "any": null, "y": 2, "z": "s"})");
        x.any.get_to(x);
        CHECK(x.any.is_null());
        CHECK(x.y == 7);
        CHECK(x.z == "default");

#if !defined(JSON_NOEXCEPTION)
        // in-memory values: with JSON_DIAGNOSTIC_POSITIONS, parsed values add "(bytes a-b)" to the messages
        x.any = {{"a", 1}, {"any", json::array({1})}, {"y", 2}, {"z", "s"}};
        CHECK_THROWS_WITH_AS(x.any.get_to(x), "[json.exception.type_error.306] cannot use value() with array", json::type_error&);

        WithJsonStrict s;
        s.any = {{"a", 1}, {"any", {{"y", 5}}}, {"y", 2}, {"z", "s"}};
        CHECK_THROWS_WITH_AS(s.any.get_to(s), "[json.exception.out_of_range.403] key 'z' not found", json::out_of_range&);
        CHECK(s.y == 5);
#endif
    }

    SECTION("a key in an array that changes")
    {
        CHECK(json::parse(R"({"a": 1, "b": 2, "c": 3, "d": 4})").get<changing_input::WithMutableKey>().c == 3);
        changing_input::mutable_key[0] = 'z';
        const auto x = json::parse(R"({"a": 1, "b": 2, "c": 3, "d": 4, "z": 5})").get<changing_input::WithMutableKey>();
        changing_input::mutable_key[0] = 'c';
        CHECK(x.a == 1);
        CHECK(x.b == 2);
        CHECK(x.c == 5);
        CHECK(x.d == 4);
    }
}

#if !(defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11) // these compilers accept constant keys only
namespace json_type_macro_changes
{
// a member whose from_json() changes the value that is being read
struct editor
{
    static json* source;
    static void (*edit)(json&);
};
json* editor::source = nullptr;
void (*editor::edit)(json&) = nullptr;

void from_json(const json& /*unused*/, editor& /*unused*/); // NOLINT(misc-use-internal-linkage)
void to_json(json& j, const editor& /*unused*/); // NOLINT(misc-use-internal-linkage)

void from_json(const json& /*unused*/, editor& /*unused*/)
{
    editor::edit(*editor::source);
}

void to_json(json& j, const editor& /*unused*/)
{
    j = nullptr;
}

struct edited
{
    editor first{};
    int a = -1;
    std::string b = "default";
    int c = -1;
    int d = -1;
};
NLOHMANN_JSON_TYPE(edited, options(defaults), first, a, b, c, d) // NOLINT(misc-use-internal-linkage)
} // namespace json_type_macro_changes

TEST_CASE("NLOHMANN_JSON_TYPE reads from an object that a member changes")
{
    using json_type_macro_changes::edited;
    using json_type_macro_changes::editor;
    json j = {{"first", 0}, {"a", 1}, {"b", "a string that is too long to be stored in place"}, {"c", 3}};
    editor::source = &j;

    SECTION("keys that are read later are erased")
    {
        editor::edit = [](json & value)
        {
            value.erase("b");
            value.erase("c");
        };
        const auto x = j.get<edited>();
        CHECK(x.a == 1);
        CHECK(x.b == "default");
        CHECK(x.c == -1);
        CHECK(x.d == -1);
    }

    SECTION("a key that is read later is added")
    {
        editor::edit = [](json & value)
        {
            value["d"] = 4;
        };
        const auto x = j.get<edited>();
        CHECK(x.a == 1);
        CHECK(x.b == "a string that is too long to be stored in place");
        CHECK(x.c == 3);
        CHECK(x.d == 4);
    }

    editor::source = nullptr;
    editor::edit = nullptr;
}

TEST_CASE("NLOHMANN_JSON_TYPE with a key that is chosen on each call")
{
    const json j = {{"a", 1}, {"b", 2}, {"c", 3}, {"user_name", 10}, {"user-name", 20}};
    for (const bool dashes :
            {
                false, true, false
            })
    {
        CAPTURE(dashes)
        run_time_key::dashes = dashes;
        CHECK(j.get<run_time_key::User>().user_name == (dashes ? 20 : 10));
        CHECK(j.get<run_time_key::UserWithDefaults>().user_name == (dashes ? 20 : 10));
        CHECK(j.get<run_time_key::UserWithDefaults>().c == 3);
    }
}
#endif

namespace json_type_macro
{
// NOLINTBEGIN(misc-use-internal-linkage)
// ---- writing into ordered_json: what the names and the target can be ---------

// the same name twice: the last member wins, at the position of the first
struct TwiceNamed
{
    int a = 1;
    int b = 2;
    int c = 3;
};
NLOHMANN_JSON_TYPE(TwiceNamed, a, b, (c, "a"))

// a name that is not a literal, which is the name of another member
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11
// this compiler accepts constant keys only
constexpr const char* name_at_run_time()
{
    return "a";
}
#else
inline std::string name_at_run_time()
{
    return "a";
}
#endif
struct NamedAtRunTime
{
    int a = 1;
    int b = 2;
    int c = 3;
};
NLOHMANN_JSON_TYPE(NamedAtRunTime, a, (b, name_at_run_time()), c)

// one member, which is not appended
struct OneMember
{
    int a = 1;
};
NLOHMANN_JSON_TYPE(OneMember, a)

// two members, nothing special
struct TwoMembers
{
    int a = 1;
    int b = 2;
};
NLOHMANN_JSON_TYPE(TwoMembers, a, b)

// a base without members, and a member with the name of a member of the base
struct NoMembers {};
NLOHMANN_JSON_TYPE(NoMembers)
struct FromNoMembers : NoMembers
{
    int a = 1;
    int b = 2;
};
NLOHMANN_JSON_TYPE(FromNoMembers, options(base(NoMembers)), a, b)
struct RepeatsBase : Base
{
    int a = 1;
    int derived = 7;
};
NLOHMANN_JSON_TYPE(RepeatsBase, options(base(Base)), a, (derived, "base_val"))

// members that are objects themselves
struct Nested
{
    TwiceNamed first{};
    std::vector<FromNoMembers> second = std::vector<FromNoMembers>(2);
    RepeatsBase third{};
};
NLOHMANN_JSON_TYPE(Nested, first, second, third)

// one of three members cannot be converted
struct MayThrow
{
    int value = 0;
};
template<typename BasicJsonType>
void to_json(BasicJsonType& j, const MayThrow& m)
{
    if (m.value < 0)
    {
        throw std::runtime_error("negative");
    }
    j = m.value;
}
struct ThreeThatMayThrow
{
    MayThrow a{};
    MayThrow b{};
    MayThrow c{};
};
NLOHMANN_JSON_TYPE(ThreeThatMayThrow, options(only_serialize), a, b, c)
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_type_macro

TEST_CASE("NLOHMANN_JSON_TYPE writes into ordered_json")
{
    // the members of a new object are appended; anything else must look for the
    // members that exist already
    SECTION("names")
    {
        CHECK(ordered_json(OneMember()).dump() == R"({"a":1})");
        CHECK(ordered_json(TwiceNamed()).dump() == R"({"a":3,"b":2})");
        CHECK(ordered_json(NamedAtRunTime()).dump() == R"({"a":2,"c":3})");
        CHECK(ordered_json(NoMembers()).dump() == json(NoMembers()).dump());
        CHECK(ordered_json(FromNoMembers()).dump() == R"({"a":1,"b":2})");
        CHECK(ordered_json(RepeatsBase()).dump() == R"({"base_val":7,"a":1})");
        CHECK(ordered_json(Nested()).dump() == R"({"first":{"a":3,"b":2},"second":[{"a":1,"b":2},{"a":1,"b":2}],"third":{"base_val":7,"a":1}})");
    }

    SECTION("the value written to")
    {
        ordered_json j = ordered_json::object();
        to_json(j, TwoMembers());
        CHECK(j.dump() == R"({"a":1,"b":2})");

        // members that exist are replaced, the others stay
        j = ordered_json::parse(R"({"b":"old","z":0})");
        to_json(j, TwoMembers());
        CHECK(j.dump() == R"({"b":2,"z":0,"a":1})");
        to_json(j, TwoMembers());
        CHECK(j.dump() == R"({"b":2,"z":0,"a":1})");

        // a base without members starts with an empty object
        to_json(j, FromNoMembers());
        CHECK(j.dump() == R"({"a":1,"b":2})");

        // members can be added afterwards
        j = TwoMembers();
        j["c"] = 3;
        j["a"] = 4;
        CHECK(j.dump() == R"({"a":4,"b":2,"c":3})");

#if !defined(JSON_NOEXCEPTION)
        j = ordered_json::array();
        CHECK_THROWS_WITH_AS(to_json(j, TwoMembers()), "[json.exception.type_error.305] cannot use operator[] with a string argument with array", ordered_json::type_error&);
        CHECK(j == ordered_json::array());
        j = 1;
        CHECK_THROWS_WITH_AS(to_json(j, TwoMembers()), "[json.exception.type_error.305] cannot use operator[] with a string argument with number", ordered_json::type_error&);
#endif
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("a member whose conversion throws")
    {
        // which members exist then depends on the order in which the compiler
        // evaluates the assignment, but they are the same as for the assignments
        for (int position = 0; position < 3; ++position)
        {
            CAPTURE(position)
            ThreeThatMayThrow t;
            (position == 0 ? t.a : position == 1 ? t.b : t.c).value = -1; // NOLINT(readability-avoid-nested-conditional-operator)

            ordered_json expected;
            const auto assign = [&]()
            {
                expected["a"] = t.a;
                expected["b"] = t.b;
                expected["c"] = t.c;
            };
            CHECK_THROWS_AS(assign(), std::runtime_error&);
            ordered_json j;
            CHECK_THROWS_AS(to_json(j, t), std::runtime_error&);
            CHECK(j.dump() == expected.dump());

            // the value can be used and written again
            to_json(j, ThreeThatMayThrow());
            CHECK(j.dump() == R"({"a":0,"b":0,"c":0})");
        }
    }
#endif
}

#if !(defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 11) // these compilers accept constant keys only
TEST_CASE("NLOHMANN_JSON_TYPE with names that are equal in some calls")
{
    using nlohmann::ordered_json;
    CHECK(ordered_json(run_time_name::Pair{}).dump() == R"({"x":1,"y":2})");
    run_time_name::same = true;
    const ordered_json j = run_time_name::Pair{};
    run_time_name::same = false;
    CHECK(j.size() == 1);
    CHECK(j.dump() == R"({"y":2})");
}
#endif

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
