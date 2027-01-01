//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// basic_json::write(): the struct writer must write what dump() writes for the
// same value - byte for byte with ordered_json, up to the order of keys with
// json - including the exceptions and their messages. (JSON_HAS_CPP_17 adds
// std::optional and std::string_view.)

#include "doctest_compatibility.h"

// with JSON_DisableEnumSerialization=ON, an enum without NLOHMANN_JSON_ENUM cannot be
// written (checked before json.hpp, which undefines the macro)
#if defined(JSON_DISABLE_ENUM_SERIALIZATION) && (JSON_DISABLE_ENUM_SERIALIZATION == 1)
    #define SKIP_TESTS_FOR_ENUM_SERIALIZATION
#endif

#include <nlohmann/json.hpp>

#include "json_write_test_helpers.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <forward_list>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <valarray>
#include <vector>

#ifdef JSON_HAS_CPP_17
    #include <optional>
    #include <string_view>
#endif

// NLOHMANN_JSON_ENUM uses a static std::pair array; the types for repeated names shadow
// members of their bases on purpose
DOCTEST_CLANG_SUPPRESS_WARNING_PUSH
DOCTEST_CLANG_SUPPRESS_WARNING("-Wexit-time-destructors")
DOCTEST_CLANG_SUPPRESS_WARNING("-Wshadow-field")

namespace json_write_test
{
// the generated functions and the test helpers have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
struct NewBase
{
    int base_val = 5;
};
NLOHMANN_JSON_TYPE(NewBase, base_val)

struct EmptyBase {};
NLOHMANN_JSON_TYPE(EmptyBase)

struct OnBase : NewBase
{
    int x = 1;
};
NLOHMANN_JSON_TYPE(OnBase, options(base(NewBase)), x)

struct OnEmptyBase : EmptyBase
{
    int x = 2;
};
NLOHMANN_JSON_TYPE(OnEmptyBase, options(base(EmptyBase)), x)

struct OnlyEmptyBase : EmptyBase {};
NLOHMANN_JSON_TYPE(OnlyEmptyBase, options(base(EmptyBase)))

struct TwoLevels : OnBase
{
    std::string y = "two";
};
NLOHMANN_JSON_TYPE(TwoLevels, options(base(OnBase)), y)

// a base whose to_json() writes null: to_json() of the derived type makes an object of it
struct NullBase {};
template<typename BasicJsonType>
void to_json(BasicJsonType& j, const NullBase& /*unused*/) noexcept
{
    j = nullptr;
}
struct OnNullBase : NullBase
{
    int z = 3;
};
NLOHMANN_JSON_TYPE(OnNullBase, options(base(NullBase)), z)

// a base whose to_json() writes a string: to_json() of a derived type with members throws,
// without members it keeps the string
struct StringBase {};
template<typename BasicJsonType>
void to_json(BasicJsonType& j, const StringBase& /*unused*/)
{
    j = "base";
}
struct OnStringBase : StringBase
{
    int z = 4;
};
NLOHMANN_JSON_TYPE(OnStringBase, options(base(StringBase)), z)
struct OnlyStringBase : StringBase {};
NLOHMANN_JSON_TYPE(OnlyStringBase, options(base(StringBase)))

// repeated names: json keeps the last value of a key, so these types are written as
// to_json() builds them; the others in declaration order (the order shows the path)
struct Shadows : NewBase
{
    int a = 7;
    int base_val = 8;
};
NLOHMANN_JSON_TYPE(Shadows, options(base(NewBase)), a, base_val)

struct ShadowsTwoLevels : OnBase
{
    int b = 9;
    int x = 10;
};
NLOHMANN_JSON_TYPE(ShadowsTwoLevels, options(base(OnBase)), b, x)

struct ListedTwice
{
    int b = 1;
    int a = 2;
};
NLOHMANN_JSON_TYPE(ListedTwice, b, a, (b, "b"))

struct NamedLikeAnother
{
    int b = 1;
    int a = 2;
};
NLOHMANN_JSON_TYPE(NamedLikeAnother, b, (a, "b"))

struct IntrusiveShadows : NewBase
{
    NLOHMANN_JSON_TYPE(IntrusiveShadows, options(intrusive, base(NewBase)), base_val)
  private:
    int base_val = 11;
};

struct DeclarationOrder
{
    int b = 1;
    int a = 2;
};
NLOHMANN_JSON_TYPE(DeclarationOrder, b, (a, "c"))

struct DeclarationOrderOnBase : DeclarationOrder
{
    int z = 3;
};
NLOHMANN_JSON_TYPE(DeclarationOrderOnBase, options(base(DeclarationOrder)), z)

struct DeclarationOrderOnEmptyBase : OnlyEmptyBase
{
    int b = 1;
    int a = 2;
};
NLOHMANN_JSON_TYPE(DeclarationOrderOnEmptyBase, options(base(OnlyEmptyBase)), b, a)

// written through to_json() (the frozen macros generate no write_json())
struct Legacy
{
    int v = 3;
};
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Legacy, v)

// written through the adl_serializer specialization
struct Special
{
    int v = 4;
};

enum class Color
{
    red,
    green
};
NLOHMANN_JSON_ENUM(Color, (Color::red, "red"), (Color::green, "green"))

// an enum with mapped values of all types
enum class Mapped
{
    text,
    escaped,
    number,
    real,
    nothing,
    yes,
    list,
    members,
    unmapped
};
NLOHMANN_JSON_ENUM(Mapped, (Mapped::text, "text"), (Mapped::escaped, "\"\n\xC3\xA9"), (Mapped::number, -1), (Mapped::real, 0.1),
                   (Mapped::nothing, nullptr), (Mapped::yes, true), (Mapped::list, nlohmann::json({1, "two"})),
(Mapped::members, nlohmann::json({{"k", "v"}})))
struct MappedMembers
{
    Mapped a = Mapped::text;
    Mapped b = Mapped::number;
    Mapped c = Mapped::list;
};
NLOHMANN_JSON_TYPE(MappedMembers, a, b, c)

enum Plain // NOLINT(cppcoreguidelines-use-enum-class) unscoped on purpose
{
    p0,
    p1
};

#ifdef SKIP_TESTS_FOR_ENUM_SERIALIZATION
    using PlainMember = int;
#else
    using PlainMember = Plain;
#endif

struct Node
{
    Node() = default;
    Node(int v_, std::vector<Node> kids_) : v(v_), kids(std::move(kids_)) {}
    int v = 0;
    std::vector<Node> kids{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
};
NLOHMANN_JSON_TYPE(Node, v, kids)

class Private
{
  public:
    Private() = default;
    explicit Private(int s) : secret(s) {}

  private:
    int secret = 6;
    NLOHMANN_JSON_TYPE(Private, options(intrusive), (secret, "the \"secret\""))
};

// the members of newer standards (no #if inside the macro's arguments)
struct Extra
{
#ifdef JSON_HAS_CPP_14
    std::map<std::string, int, std::less<>> transparent {{"b", 2}, {"a", 1}};
#endif
#ifdef JSON_HAS_CPP_17
    std::optional<int> oi = 3;
    std::optional<int> oe;
    std::optional<std::string> os = std::string("opt");
    std::optional<Inner> oin = Inner{};
    std::optional<double> od;
    std::string_view sv = "view\"";
#endif
};
#if defined(JSON_HAS_CPP_17)
    NLOHMANN_JSON_TYPE(Extra, transparent, oi, oe, os, oin, od, sv)
#elif defined(JSON_HAS_CPP_14)
    NLOHMANN_JSON_TYPE(Extra, transparent)
#else
    NLOHMANN_JSON_TYPE(Extra)
#endif

struct All // NOLINT(clang-analyzer-optin.performance.Padding) one member of each kind, in a readable order
{
    bool b = true;
    std::nullptr_t n = nullptr;
    std::int8_t i8 = -128;
    std::uint8_t u8 = 255;
    std::int16_t i16 = -32768;
    std::uint16_t u16 = 65535;
    int i = -1;
    unsigned u = 4294967295u;
    long long ll = std::numeric_limits<long long>::min();
    unsigned long long ull = std::numeric_limits<unsigned long long>::max();
    float f = 0.1f;
    double d = -0.0;
    double big = 1e21;
    double tiny = 5e-324;
    double nan = std::numeric_limits<double>::quiet_NaN();
    long double ld = 2.5L;
    char c = 'a';
    const char* cs = "literal";
    std::string s = "h\"i\\\x01\x7f \xc3\xa9 \xf0\x9f\x98\x80";
    std::vector<int> vi{1, 2, 3};
    std::vector<int> empty_v{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    std::vector<bool> vb{true, false};
    std::array<double, 3> ad{{0.5, -1, 1e-7}};
    std::deque<std::string> dq{"a", "b"};
    std::list<Inner> li{Inner{}, Inner{}};
    std::map<std::string, Inner> m{{"k\n", Inner{}}, {"a", Inner{}}};
    std::map<std::string, int> empty_m{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    std::map<int, std::string> mi{{2, "two"}, {1, "one"}};
    std::unordered_map<std::string, int> um{{"only", 1}};
    std::pair<int, std::string> pr{1, "p"};
    std::tuple<int, bool, std::string> tu{2, false, "t"};
    std::vector<std::vector<int>> vv{{1}, {}, {2, 3}};
    Color col = Color::green;
    std::vector<Color> cols{Color::red, Color::green};
    PlainMember pl = p1;
    Legacy leg{};
    Special sp{};
    Node tree{1, {Node{2, {}}, Node{3, {Node{4, {}}}}}};
    TwoLevels two{};
    OnNullBase nb{};
    Private priv{7};
    nlohmann::json j = {{"z", 1}, {"a", {1, 2}}, {"s", "x\ty"}, {"f", 0.25}, {"n", nullptr}, {"t", true}};
    nlohmann::ordered_json oj = {{"z", 1}, {"a", 2}};
    nlohmann::json js = "a string value";
    Extra extra{};
};
NLOHMANN_JSON_TYPE(All, b, n, i8, u8, i16, u16, i, u, ll, ull, f, d, big, tiny, nan, ld, c, cs, (s, "the \"string\""),
                   vi, empty_v, vb, ad, dq, li, m, empty_m, mi, um, pr, tu, vv, col, cols, pl, leg, sp, tree, two, nb, priv,
                   j, oj, js, extra)

// keys that are copied as they are, and keys that must be escaped (one of each kind
// of character), around the length up to which the compiler looks at them
constexpr char key_constant[] = "constant"; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
constexpr const char* key_pointer = "a \"pointer\"";
struct RenamedKeys
{
    int a = 1;
    std::string b = "text \n";
    std::vector<int> c = {1, 2};
    double d = 0.1;
    int e = 2;
    std::string f = std::string(300, '\x01');
    bool g = true;
    int h = 3;
    int i = 4;
    std::string j = "x";
    std::vector<std::string> l = {"y"};
    int m = 6;
    int n = 7;
};
NLOHMANN_JSON_TYPE(RenamedKeys, (a, ""), (b, "plain key"), (c, "~ !#[]/'"), (d, "back\\slash"), (e, "\"quoted\""), (f, "tab\t"),
                   (g, "\xC3\xA9"), (h, "\x7F"), (i, "null\0character"), (j, key_constant), (l, "\x1F"), // NOLINT(bugprone-string-literal-with-embedded-nul)
                   (m, "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"),
                   (n, "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"))
// (keys that are no arrays may repeat a name, so this type is written through to_json())
struct PointerKey
{
    int k = 5;
};
NLOHMANN_JSON_TYPE(PointerKey, (k, key_pointer))
struct OnlyPlainKeys
{
    std::string first = "1";
    int second = 2;
};
NLOHMANN_JSON_TYPE(OnlyPlainKeys, (first, "1st"), (second, "2nd"))
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_write_test

NLOHMANN_JSON_NAMESPACE_BEGIN
template<>
struct adl_serializer<json_write_test::Special>
{
    template<typename BasicJsonType>
    static void to_json(BasicJsonType& j, const json_write_test::Special& s)
    {
        j = "special " + std::to_string(s.v);
    }
};
NLOHMANN_JSON_NAMESPACE_END

namespace
{
template<typename T>
using kind_of = nlohmann::detail::write_kind_of<nlohmann::json, T>;
using nlohmann::detail::write_kind;
}  // namespace

TEST_CASE("the check of repeated names")
{
    using nlohmann::detail::define_type_names_repeat;
    using nlohmann::detail::define_type_name;
    // NOLINTBEGIN(modernize-unary-static-assert) C++11 needs the message
    static_assert(!define_type_names_repeat<void, void>(0), "");
    static_assert(!define_type_names_repeat<void, void>(0, "a", "b", "ab", ""), "");
    static_assert(define_type_names_repeat<void, void>(0, "a", "b", "a"), "");
    static_assert(define_type_names_repeat<void, void>(0, "", "x", ""), "");
    static_assert(!define_type_names_repeat<json_write_test::NewBase, void>(0, "y"), "");
    static_assert(define_type_names_repeat<json_write_test::NewBase, void>(0, "y", "base_val"), "");
    static_assert(!define_type_names_repeat<json_write_test::OnlyEmptyBase, void>(0, "x"), "");
    // a base without generated names may have any key
    static_assert(define_type_names_repeat<json_write_test::NullBase, void>(0, "y"), "");
    // a key that is not a string literal may be any name
    static_assert(!define_type_names_repeat<void, void>(0, define_type_name(0)), "");
    static_assert(define_type_names_repeat<void, void>(0, define_type_name(0), "a"), "");
    // NOLINTEND(modernize-unary-static-assert)
    CHECK(true);
}

TEST_CASE_TEMPLATE("write() writes what dump() writes", Json, nlohmann::json, nlohmann::ordered_json)
{
    using namespace json_write_test; // NOLINT(google-build-using-namespace)

    // All(), not All{}: aggregate initialization with
    // default member initializers crashes GCC 12.2 and is miscompiled by Clang 3.6
    SECTION("every kind of member")
    {
        CHECK(written<Json>(All()) == Json(All()).dump());
    }

    SECTION("bases")
    {
        CHECK(written<Json>(OnBase{}) == Json(OnBase{}).dump());
        CHECK(written<Json>(OnEmptyBase{}) == Json(OnEmptyBase{}).dump());
        CHECK(written<Json>(OnlyEmptyBase{}) == Json(OnlyEmptyBase{}).dump());
        CHECK(written<Json>(TwoLevels{}) == Json(TwoLevels{}).dump());
        CHECK(written<Json>(OnNullBase{}) == Json(OnNullBase{}).dump());
        CHECK(Json::write(OnlyStringBase{}) == Json(OnlyStringBase{}).dump());
        CHECK(Json::write(std::vector<OnlyStringBase>(2)) == R"(["base","base"])");
#if !defined(JSON_NOEXCEPTION)
        CHECK(write_or_exception<Json>(OnStringBase {}) == dump_or_exception<Json>(OnStringBase {}));
        CHECK(write_or_exception<Json>(OnStringBase{}).compare(0, 4, "EXC ") == 0);
#endif
        CHECK(Json::write(EmptyBase {}) == "{}");
        CHECK(Json::write(OnlyEmptyBase{}) == "{}");
    }

    SECTION("repeated names")
    {
        CHECK(written<Json>(Shadows{}) == Json(Shadows{}).dump());
        CHECK(written<Json>(ShadowsTwoLevels{}) == Json(ShadowsTwoLevels{}).dump());
        CHECK(written<Json>(ListedTwice{}) == Json(ListedTwice{}).dump());
        CHECK(written<Json>(NamedLikeAnother{}) == Json(NamedLikeAnother{}).dump());
        CHECK(written<Json>(IntrusiveShadows{}) == Json(IntrusiveShadows{}).dump());
        CHECK(Json::write(Shadows{}).find("\"base_val\":8") != std::string::npos);
        CHECK(Json::write(NamedLikeAnother{}) == R"({"b":2})");
        CHECK(Json::write(std::vector<Shadows>(2)) == Json(std::vector<Shadows>(2)).dump());

        // distinct names take the direct path, in declaration order also with json
        CHECK(Json::write(DeclarationOrder{}) == R"({"b":1,"c":2})");
        CHECK(Json::write(DeclarationOrderOnBase{}) == R"({"b":1,"c":2,"z":3})");
        CHECK(Json::write(DeclarationOrderOnEmptyBase{}) == R"({"b":1,"a":2})");
    }

    SECTION("standard types at the top level")
    {
        CHECK(Json::write(nullptr) == "null");
        CHECK(Json::write(false) == "false");
        CHECK(Json::write(0) == "0");
        CHECK(Json::write(std::vector<int>()) == "[]");
        CHECK(Json::write(std::map<std::string, int>()) == "{}");
        CHECK(Json::write(std::vector<std::vector<bool>> {{true}, {}}) == Json(std::vector<std::vector<bool>> {{true}, {}}).dump());
        CHECK(Json::write(Color::red) == R"("red")");
        CHECK(Json::write(static_cast<Color>(5)) == Json(static_cast<Color>(5)).dump()); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange) an unmapped value on purpose
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("the output is unchanged when writing throws")
    {
        std::string out = "prefix";
        Inner bad;
        bad.s = "ok \xff";
        CHECK_THROWS_WITH_AS(Json::write_to(out, std::vector<Inner> {Inner{}, bad}), "[json.exception.type_error.316] invalid UTF-8 byte at index 3: 0xFF", typename Json::type_error&);
        CHECK(out == "prefix");
    }
#endif

    SECTION("appends, and grows the string")
    {
        std::string out = "x";
        Json::write_to(out, 1);
        CHECK(out == "x1");
        const std::vector<Inner> many(2000);
        out.clear();
        Json::write_to(out, many);
        CHECK(nlohmann::json::parse(out) == nlohmann::json(many));
        CHECK(written<Json>(many) == Json(many).dump());
    }

    SECTION("recursion through generated functions")
    {
        Node deep;
        Node* last = &deep;
        for (int k = 0; k < 100; ++k)
        {
            last->kids.resize(1);
            last = last->kids.data();
            last->v = k;
        }
        CHECK(written<Json>(deep) == Json(deep).dump());
    }
}

TEST_CASE("write() chooses a path for each type")
{
    using namespace json_write_test; // NOLINT(google-build-using-namespace)
    CHECK(kind_of<Inner>::value == write_kind::write_json);
    CHECK(kind_of<Color>::value == write_kind::write_json);
#ifndef SKIP_TESTS_FOR_ENUM_SERIALIZATION
    CHECK(kind_of<Plain>::value == write_kind::fallback);
#endif
    CHECK(kind_of<Legacy>::value == write_kind::fallback);
    CHECK(kind_of<Special>::value == write_kind::fallback); // adl_serializer specialization
    CHECK(kind_of<char>::value == write_kind::fallback);
    CHECK(kind_of<std::vector<bool>>::value == write_kind::sequence);
    CHECK(kind_of<std::set<int>>::value == write_kind::sequence);
    CHECK(kind_of<std::forward_list<int>>::value == write_kind::sequence);
    CHECK(kind_of<std::valarray<double>>::value == write_kind::sequence);
    CHECK(kind_of<int[3]>::value == write_kind::c_array); // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    CHECK(kind_of<char[3]>::value == write_kind::c_string); // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    CHECK(kind_of<const char*>::value == write_kind::c_string);
    CHECK(kind_of<std::unordered_map<std::string, int>>::value == write_kind::string_map);
    CHECK(kind_of<std::map<std::string, int, std::greater<std::string>>>::value == write_kind::string_map); // NOLINT(modernize-use-transparent-functors) C++11
    CHECK(kind_of<std::map<int, int>>::value == write_kind::fallback);
    CHECK(kind_of<std::multimap<std::string, int>>::value == write_kind::fallback);
    CHECK(kind_of<std::pair<int, Inner>>::value == write_kind::tuple);
    CHECK(kind_of<std::tuple<const std::string&, Inner>>::value == write_kind::tuple);
    CHECK(kind_of<std::pair<Inner, Inner>>::value == write_kind::fallback); // (may be an object)
    CHECK(kind_of<std::tuple<>>::value == write_kind::fallback);
    CHECK(kind_of<nlohmann::ordered_json>::value == write_kind::json_value);
    CHECK(kind_of<std::uint8_t>::value == write_kind::unsigned_integer);
    CHECK(kind_of<long double>::value == write_kind::floating);
    CHECK(kind_of<std::list<Inner>>::value == write_kind::sequence);
    CHECK(kind_of<std::map<std::string, Inner>>::value == write_kind::string_map);
#ifdef JSON_HAS_CPP_17
    CHECK(kind_of<std::optional<int>>::value == write_kind::optional);
    CHECK(kind_of<std::string_view>::value == write_kind::string);
#endif
}

TEST_CASE_TEMPLATE("write() with enums that are not mapped to strings", Json, nlohmann::json, nlohmann::ordered_json)
{
    using json_write_test::Mapped;
    using json_write_test::MappedMembers;
    using json_write_test::written;
    const std::vector<Mapped> all =
    {
        Mapped::text, Mapped::escaped, Mapped::number, Mapped::real, Mapped::nothing, Mapped::yes, Mapped::list, Mapped::members, Mapped::unmapped
    };
    CHECK(Json::write(all) == Json(all).dump());
    for (const auto e : all)
    {
        CHECK(Json::write(e) == Json(e).dump());
        MappedMembers members;
        members.a = e;
        CHECK(written<Json>(members) == Json(members).dump());
    }
    CHECK(Json::write(Mapped::number) == "-1");
    CHECK(Json::write(Mapped::list) == R"([1,"two"])");
}

TEST_CASE("write() with other number types writes what dump() writes")
{
    using small_json = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int32_t, std::uint32_t, float>;
    using json_write_test::Inner;
    using json_write_test::OnBase;
    CHECK(nlohmann::detail::write_kind_of<small_json, double>::value == write_kind::fallback);
    const std::vector<std::int64_t> ints{-1, 1LL << 40, -(1LL << 40)};
    CHECK(small_json::write(ints) == small_json(ints).dump());
    CHECK(small_json::parse(small_json::write(Inner{})) == small_json(Inner{}));
    CHECK(nlohmann::json::parse(small_json::write(OnBase{})) == nlohmann::json::parse(small_json(OnBase{}).dump()));
}

TEST_CASE_TEMPLATE("write() with renamed keys", Json, nlohmann::json, nlohmann::ordered_json)
{
    using json_write_test::OnlyPlainKeys;
    using json_write_test::RenamedKeys;
    using json_write_test::written;
    CHECK(written<Json>(RenamedKeys()) == Json(RenamedKeys()).dump());
    CHECK(Json::write(json_write_test::PointerKey()) == Json(json_write_test::PointerKey()).dump());
    CHECK(Json::write(OnlyPlainKeys()) == R"({"1st":"1","2nd":2})");
    // all alignments of the output, which grows on the way
    const std::vector<RenamedKeys> many(50);
    CHECK(written<Json>(many) == Json(many).dump());
    const std::vector<OnlyPlainKeys> many_plain(1000);
    CHECK(written<Json>(many_plain) == Json(many_plain).dump());
}

DOCTEST_CLANG_SUPPRESS_WARNING_POP
