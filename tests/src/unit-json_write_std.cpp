//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// basic_json::write() for the standard types: see unit-json_write.cpp

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#include "json_write_test_helpers.hpp"

#include <array>
#include <cstddef>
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

namespace json_write_test
{
// the generated functions have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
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
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_write_test

TEST_CASE_TEMPLATE("write() writes standard types as dump() does", Json, nlohmann::json, nlohmann::ordered_json)
{
    using namespace json_write_test; // NOLINT(google-build-using-namespace)

    // MoreStd(), not MoreStd{}: see unit-json_write.cpp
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
        Json::write_to(out, big);
        CHECK(out == "x" + Json(big).dump());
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
#endif
}
