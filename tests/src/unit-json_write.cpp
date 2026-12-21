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

#include <array>
#include <cstdint>
#include <cstring>
#include <deque>
#include <forward_list>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <random>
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
struct Inner
{
    std::string s = "inner";
    double d = 1.5;
};
NLOHMANN_JSON_TYPE(Inner, s, d)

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

// standard types beyond those of All, written directly unless noted
struct MoreStd
{
    std::set<int> st{3, 1, 2};
    std::multiset<std::string> mst{"b", "a\n", "b"};
    std::unordered_set<int> ust{7};
    std::unordered_multiset<int> umst{1, 1};
    std::forward_list<double> fl{1.5, -2, 1e300};
    std::forward_list<int> empty_fl{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    std::valarray<int> va{4, -5};
    std::vector<bool> vb_big = std::vector<bool>(70, true);
    int carr[3] = {1, -2, 3}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    double carr2[2][2] = {{0.5, 1}, {-0.0, 2e-9}}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    std::string sarr[2] = {"x", "y\"z"}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    char name[8] = "na\"me"; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    char* mutable_cs = mutable_text(); // NOLINT(misc-non-private-member-variables-in-classes)
    std::map<std::string, int, std::greater<std::string>> rev{{"a", 1}, {"b", 2}, {"c", 3}}; // NOLINT(modernize-use-transparent-functors) C++11
    std::unordered_map<std::string, std::vector<int>> umv{{"x", {1}}, {"y", {}}, {"z\t", {2, 3}}};
    std::pair<std::string, std::string> pss{"k", "v"};
    std::pair<const char*, Inner> pci{"c", Inner{}};
    std::tuple<int> t1i{5};
    std::tuple<double, std::vector<int>, std::string, bool, std::nullptr_t> t5{0.25, {1, 2}, "s", true, nullptr};
    std::vector<std::tuple<int, std::string>> vt{std::make_tuple(1, "a"), std::make_tuple(2, "b")};
    // to_json() makes objects of these (every element a [string, value] pair): fallback
    std::pair<std::pair<std::string, int>, std::pair<std::string, int>> pp{{"a", 1}, {"b", 2}};
    std::tuple<std::pair<std::string, int>> t1p{std::make_pair(std::string("one"), 1)};
    std::tuple<> t0{};

    static char* mutable_text()
    {
        static char text[] = "mutable"; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        return text;
    }
};
NLOHMANN_JSON_TYPE(MoreStd, st, mst, ust, umst, fl, empty_fl, va, vb_big, carr, carr2, sarr, name, mutable_cs, rev, umv, pss, pci,
                   t1i, t5, vt, pp, t1p, t0)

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
// Json::write(t), with sorted keys for json (whose dump() sorts them)
template<typename Json, typename T>
std::string written(const T& t)
{
    const std::string s = Json::write(t);
    return std::is_same<Json, nlohmann::ordered_json>::value ? s : nlohmann::json::parse(s).dump();
}

#if !defined(JSON_NOEXCEPTION)
template<typename Json, typename T>
std::string write_or_exception(const T& t)
{
    try
    {
        return Json::write(t);
    }
    catch (const std::exception& e)
    {
        return std::string("EXC ") + e.what();
    }
}
template<typename Json, typename T>
std::string dump_or_exception(const T& t)
{
    try
    {
        return Json(t).dump();
    }
    catch (const std::exception& e)
    {
        return std::string("EXC ") + e.what();
    }
}
#endif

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

    // All() and MoreStd(), not All{} and MoreStd{}: aggregate initialization with
    // default member initializers crashes GCC 12.2 and is miscompiled by Clang 3.6
    SECTION("every kind of member")
    {
        CHECK(written<Json>(All()) == Json(All()).dump());
    }

    SECTION("more standard types")
    {
        CHECK(written<Json>(MoreStd()) == Json(MoreStd()).dump());
        CHECK(Json::write(std::set<std::string> {"b", "a"}) == R"(["a","b"])");
        CHECK(Json::write(std::vector<bool>(3, false)) == "[false,false,false]");
        const int c[2] = {7, 8}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        CHECK(Json::write(c) == "[7,8]");
        CHECK(Json::write("lit\n") == Json("lit\n").dump());
        const char* const p = "ptr";
        CHECK(Json::write(p) == R"("ptr")");
        CHECK(Json::write(std::make_pair(1, std::string("x"))) == R"([1,"x"])");
        CHECK(Json::write(std::make_tuple(std::make_pair(std::string("a"), 1))) == Json(std::make_tuple(std::make_pair(std::string("a"), 1))).dump());
        CHECK(Json::write(std::make_tuple(std::make_pair(std::string("a"), 1))) == R"({"a":1})");
        CHECK(Json::write(std::tuple<>()) == Json(std::tuple<>()).dump());
        const std::unordered_map<std::string, int> um{{"one", 1}, {"two", 2}, {"three", 3}};
        CHECK(nlohmann::json::parse(Json::write(um)) == nlohmann::json::parse(Json(um).dump()));
        CHECK(nlohmann::ordered_json::write(um) == nlohmann::ordered_json(um).dump());
#if !defined(JSON_NOEXCEPTION)
        // invalid UTF-8 behind a char pointer: the same exception
        const char* const bad = "a\xff";
        CHECK(write_or_exception<Json>(bad) == dump_or_exception<Json>(bad));
        CHECK(write_or_exception<Json>(std::make_pair(1, bad)) == dump_or_exception<Json>(std::make_pair(1, bad)));
#endif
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

    SECTION("arrays of bounded elements")
    {
        using points = std::vector<std::array<double, 2>>;
        const points ps{{{0.5, -1.25}}, {{1e21, 5e-324}}, {{-0.0, 0.0}}};
        CHECK(Json::write(ps) == Json(ps).dump());
        const std::array<std::array<int, 3>, 2> nested{{{{1, -2, 3}}, {{std::numeric_limits<int>::min(), 0, 7}}}};
        CHECK(Json::write(nested) == Json(nested).dump());
        const std::array<int, 0> none{};
        CHECK(Json::write(none) == "[]");
        CHECK(Json::write(std::vector<std::array<bool, 0>>(2)) == "[[],[]]");
        const std::array<std::string, 2> strings{{"a", "b\n"}};
        CHECK(Json::write(strings) == Json(strings).dump());
        std::vector<std::array<std::uint64_t, 4>> many(3000);
        for (std::size_t i = 0; i < many.size(); ++i)
        {
            many[i] = {{i, std::numeric_limits<std::uint64_t>::max() - i, i * i, 0}};
        }
        CHECK(Json::write(many) == Json(many).dump());
        CHECK(nlohmann::detail::write_bound<Json, std::array<double, 2>>::value == (2 * 65) + 2);
        CHECK(nlohmann::detail::write_bound<Json, std::array<std::string, 2>>::value == 0);
        CHECK(nlohmann::detail::write_bound<Json, std::array<int, 33>>::value == 0);
    }

    SECTION("sequences of sequences")
    {
        // (written by a function of their own, see cursor::sequence())
        const std::vector<std::vector<std::array<double, 2>>> rings{{{{1.5, -2}}, {{0.1, 3e8}}}, {}, {{{-0.0, 1e-7}}}};
        CHECK(Json::write(rings) == Json(rings).dump());
        const std::vector<std::vector<std::vector<int>>> deep{{{1, 2}, {}}, {}, {{3}}};
        CHECK(Json::write(deep) == Json(deep).dump());
        const std::list<std::deque<std::string>> words{{"a", "b\"c"}, {}};
        CHECK(Json::write(words) == Json(words).dump());
        const std::vector<std::vector<std::array<double, 2>>> big(50, std::vector<std::array<double, 2>>(200, std::array<double, 2> {{0.123456789, -987.654321}}));
        std::string out = "x";
        Json::write_to(big, out);
        CHECK(out == "x" + Json(big).dump());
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

    SECTION("integers")
    {
        std::vector<std::int64_t> s{0, -1, 1, std::numeric_limits<std::int64_t>::min(), std::numeric_limits<std::int64_t>::max()};
        std::vector<std::uint64_t> u{std::numeric_limits<std::uint64_t>::max()};
        std::uint64_t p = 1;
        for (int k = 0; k < 20; ++k)
        {
            for (const std::uint64_t q :
                    {
                        p - 1, p, p + 1
                    })
            {
                u.push_back(q);
                s.push_back(static_cast<std::int64_t>(q));
                s.push_back(-static_cast<std::int64_t>(q));
            }
            p *= 10;
        }
        std::mt19937_64 rng(42); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed) reproducible on purpose
        for (int k = 0; k < 2000; ++k)
        {
            const std::uint64_t r = rng() >> (rng() % 64);
            u.push_back(r);
            s.push_back(static_cast<std::int64_t>(r));
        }
        CHECK(Json::write(s) == Json(s).dump());
        CHECK(Json::write(u) == Json(u).dump());
    }

    SECTION("floating-point numbers of any bit pattern")
    {
        std::mt19937_64 rng(7); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed) reproducible on purpose
        std::vector<double> d{0.0, -0.0, 1e21, 5e-324, 0.1, std::numeric_limits<double>::infinity(), -std::numeric_limits<double>::infinity(),
                              std::numeric_limits<double>::max(), std::numeric_limits<double>::lowest(), std::numeric_limits<double>::denorm_min()};
        for (int k = 0; k < 5000; ++k)
        {
            const std::uint64_t bits = rng();
            double x{};
            std::memcpy(&x, &bits, sizeof(x));
            d.push_back(x);
        }
        CHECK(Json::write(d) == Json(d).dump());
        const std::vector<float> f{0.1f, -1.5f, 3e38f, 1e-45f};
        CHECK(Json::write(f) == Json(f).dump());
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("strings, including invalid UTF-8")
    {
        // every byte value at positions around the 8-, 16- and 32-byte boundaries of the copies
        for (std::size_t length = 0; length <= 70; ++length)
        {
            for (std::size_t pos = 0; pos < length; pos += (length > 40 ? 7 : 1))
            {
                for (int b = 0; b < 256; ++b)
                {
                    std::string s(length, 'x');
                    s[pos] = static_cast<char>(b);
                    CAPTURE(length)
                    CAPTURE(pos)
                    CAPTURE(b)
                    CHECK(write_or_exception<Json>(s) == dump_or_exception<Json>(s));
                }
            }
        }
        // random strings over ASCII, characters to escape, lead and continuation bytes
        std::mt19937 rng(1); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed) reproducible on purpose
        const std::array<std::string, 9> pieces{{"a", "\"", "\\", "\n", "\x01", "\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x98\x80", "\x80"}};
        for (int k = 0; k < 3000; ++k)
        {
            std::string s;
            const auto n = rng() % 80;
            for (unsigned i = 0; i < n; ++i)
            {
                s += (rng() % 50 == 0) ? pieces[8] : pieces[rng() % 8];
            }
            CAPTURE(s)
            CHECK(write_or_exception<Json>(s) == dump_or_exception<Json>(s));
            const std::map<std::string, std::string> as_key{{s, s}};
            CHECK(write_or_exception<Json>(as_key) == dump_or_exception<Json>(as_key));
        }
    }

    SECTION("the output is unchanged when writing throws")
    {
        std::string out = "prefix";
        Inner bad;
        bad.s = "ok \xff";
        CHECK_THROWS_WITH_AS(Json::write_to(std::vector<Inner> {Inner{}, bad}, out), "[json.exception.type_error.316] invalid UTF-8 byte at index 3: 0xFF", typename Json::type_error&);
        CHECK(out == "prefix");
    }
#endif

    SECTION("appends, and grows the string")
    {
        std::string out = "x";
        Json::write_to(1, out);
        CHECK(out == "x1");
        const std::vector<Inner> many(2000);
        out.clear();
        Json::write_to(many, out);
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

DOCTEST_CLANG_SUPPRESS_WARNING_POP
