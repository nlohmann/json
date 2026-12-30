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
using nlohmann::ordered_json;
using nlohmann::json_document;
using nlohmann::json_view;
using nlohmann::ordered_json_document;
using nlohmann::ordered_json_view;

#include "json_view_test_helpers.hpp"
using json_view_test::generator;
#if !defined(JSON_NOEXCEPTION)
    using json_view_test::exception_of_call;
#endif

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <new>
#include <random>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef JSON_HAS_CPP_17
    #include <string_view>
    #if defined(__has_include)
        #if __has_include(<memory_resource>)
            #include <memory_resource>
        #endif
    #endif
#endif

namespace
{
#if !defined(JSON_NOEXCEPTION)
// an allocator that never has room
template<typename T>
struct failing_allocator
{
    using value_type = T;
    // GCC 4.8's std::map takes these from the allocator instead of from
    // std::allocator_traits
    using pointer = T*;
    using const_pointer = const T*;
    using reference = T&;
    using const_reference = const T&;
    using size_type = std::size_t;
    using difference_type = std::ptrdiff_t;

    template<typename U>
    struct rebind
    {
        using other = failing_allocator<U>;
    };

    failing_allocator() = default;

    template<typename U>
    explicit failing_allocator(const failing_allocator<U>& /*other*/) noexcept {}

    [[noreturn]] T* allocate(std::size_t /*n*/) // NOLINT(readability-convert-member-functions-to-static)
    {
        throw std::bad_alloc();
    }

    void deallocate(T* /*p*/, std::size_t /*n*/) noexcept {} // NOLINT(readability-convert-member-functions-to-static)

    // GCC 4.8's std::map calls these on the allocator directly instead of
    // going through std::allocator_traits
    std::size_t max_size() const noexcept // NOLINT(readability-convert-member-functions-to-static)
    {
        return (std::numeric_limits<std::size_t>::max)() / sizeof(T);
    }

    template<typename U, typename... Args>
    void construct(U* p, Args&& ... args) // NOLINT(readability-convert-member-functions-to-static)
    {
        ::new (static_cast<void*>(p)) U(std::forward<Args>(args)...);
    }

    template<typename U>
    void destroy(U* p) noexcept // NOLINT(readability-convert-member-functions-to-static)
    {
        static_cast<void>(p); // unused for trivially destructible types
        p->~U();
    }

    template<typename U>
    bool operator==(const failing_allocator<U>& /*other*/) const noexcept
    {
        return true;
    }

    template<typename U>
    bool operator!=(const failing_allocator<U>& /*other*/) const noexcept
    {
        return false;
    }
};
#endif

// the bits of a float, to compare values bit for bit
std::uint64_t bits(double x)
{
    std::uint64_t r = 0;
    std::memcpy(&r, &x, sizeof(r));
    return r;
}

std::uint32_t bits(float x)
{
    std::uint32_t r = 0;
    std::memcpy(&r, &x, sizeof(r));
    return r;
}

// compares the conversions of a view with those of ordered_json
void check_values(const ordered_json_view& v, const ordered_json& j, const std::string& text)
{
    CHECK(v.get<ordered_json>() == j);
    switch (j.type())
    {
        case json::value_t::number_integer:
        case json::value_t::number_unsigned:
        case json::value_t::number_float:
        {
            // (converting a float out of range of the target type is undefined)
            if (j.is_number_unsigned())
            {
                CHECK(v.get<std::uint64_t>() == j.get<std::uint64_t>());
            }
            else if (j.is_number_integer())
            {
                CHECK(v.get<std::int64_t>() == j.get<std::int64_t>());
            }
            CHECK(bits(v.get<double>()) == bits(j.get<double>()));
            if (std::abs(j.get<double>()) < 1e9)
            {
                CHECK(v.get<int>() == j.get<int>());
            }
            const auto token = v.number_token();
            CHECK(text.compare(v.source_offset(), token.size(), token.data(), token.size()) == 0);
            break;
        }
        case json::value_t::string:
            CHECK(v.get<std::string>() == j.get<std::string>());
            CHECK(std::string(v.get_string().data(), v.get_string().size()) == j.get<std::string>());
            break;
        case json::value_t::boolean:
            CHECK(v.get<bool>() == j.get<bool>());
            CHECK(v.get<int>() == j.get<int>());
            break;
        case json::value_t::null:
            CHECK(v.get<std::nullptr_t>() == nullptr);
            break;
        case json::value_t::array:
            CHECK(v.get<std::vector<ordered_json>>() == j.get<std::vector<ordered_json>>());
            break;
        case json::value_t::object:
            CHECK((v.get<std::map<std::string, ordered_json>>() == j.get<std::map<std::string, ordered_json>>()));
            break;
        case json::value_t::binary:
        case json::value_t::discarded:
        default:
            break;
    }

#if !defined(JSON_NOEXCEPTION)
    // conversions to the wrong type throw what basic_json throws
    if (!j.is_number())
    {
        CHECK(exception_of_call([&] { static_cast<void>(v.get<int>()); }) == exception_of_call([&] { static_cast<void>(j.get<int>()); }));
    }
    CHECK(exception_of_call([&] { static_cast<void>(v.get<bool>()); }) == exception_of_call([&] { static_cast<void>(j.get<bool>()); }));
    CHECK(exception_of_call([&] { static_cast<void>(v.get<std::string>()); }) == exception_of_call([&] { static_cast<void>(j.get<std::string>()); }));
    CHECK(exception_of_call([&] { static_cast<void>(v.get<std::nullptr_t>()); }) == exception_of_call([&] { static_cast<void>(j.get<std::nullptr_t>()); }));
    if (!j.is_array())
    {
        CHECK(exception_of_call([&] { static_cast<void>(v.get<std::vector<int>>()); }) == exception_of_call([&] { static_cast<void>(j.get<std::vector<int>>()); }));
    }
    if (!j.is_object())
    {
        CHECK(exception_of_call([&] { static_cast<void>(v.get<std::map<std::string, int>>()); }) == exception_of_call([&] { static_cast<void>(j.get<std::map<std::string, int>>()); }));
    }
#endif

    if (v.is_array())
    {
        std::size_t i = 0;
        for (const ordered_json_view e : v)
        {
            check_values(e, j[i++], text);
        }
    }
    else if (v.is_object())
    {
        for (auto it = v.begin(); it != v.end(); ++it)
        {
            const std::string key(it.key().data(), it.key().size());
            if (v.size() == j.size()) // (no duplicate keys)
            {
                check_values(it.value(), j[key], text);
            }
        }
    }
}

struct record
{
    std::string name{}; // NOLINT(readability-redundant-member-init)
    int count = 0;
};

void from_json(const json& j, record& r)
{
    j.at("name").get_to(r.name);
    j.at("count").get_to(r.count);
}

struct defaults
{
    int a = 1;
    int b = 2;
};

// sets only the members the JSON value has
void from_json(const json& j, defaults& d)
{
    if (j.contains("a"))
    {
        j.at("a").get_to(d.a);
    }
    if (j.contains("b"))
    {
        j.at("b").get_to(d.b);
    }
}
} // namespace

TEST_CASE("json_view mutable C-string defaults (#6196)")
{
    char buffer[] = "fallback"; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    // Keep the pointee mutable to exercise the char* default overload.
    char* const fallback = buffer; // NOLINT(misc-const-correctness)
    const auto d = json_document::parse(R"({"x":"value","n":42})");
    const auto v = d.root();
    CHECK(v.value("x", fallback) == "value");
    CHECK(v.value("missing", fallback) == "fallback");
    CHECK(v.value(json::json_pointer("/x"), fallback) == "value");
    CHECK(v.value(json::json_pointer("/missing"), fallback) == "fallback");
    CHECK(v.value("x", buffer) == "value");
    CHECK(v.value("missing", static_cast<const char*>(fallback)) == "fallback");
#if !defined(JSON_NOEXCEPTION)
    CHECK_THROWS_WITH_AS(v.value("n", fallback),
                         json_view_test::message("type_error.302", "/n", 17, 19, "type must be string, but is number").c_str(), json::type_error&);
    CHECK_THROWS_WITH_AS(v.value(json::json_pointer("/n"), fallback),
                         json_view_test::message("type_error.302", "/n", 17, 19, "type must be string, but is number").c_str(), json::type_error&);
#endif
}

TEST_CASE("json_view values")
{
    SECTION("generated documents")
    {
        generator g;
        for (int i = 0; i < 2000; ++i)
        {
            std::string text;
            g.value(text, 0);
            CAPTURE(text)
            const ordered_json_document d = ordered_json_document::parse(text);
            check_values(d.root(), ordered_json::parse(text), text);
        }
    }

    SECTION("floats are converted as parse() converts them")
    {
        std::mt19937_64 rng(5295); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed)
        std::vector<std::string> tokens = {"0.1", "-0.0", "1e308", "1.7976931348623157e308", "2.2250738585072011e-308", "4.9e-324", "5e-324",
                                           "0.1000000000000000055511151231257827021181583404541015625", "123456789012345678901234567890",
                                           "9007199254740993", "1.00000000000000011102230246251565404236316680908203125", "7.2057594037927933e16",
                                           // around the limits of the conversion from the digit layout: 19 and 20
                                           // digits, and those of Clinger's fast path (2^53, 10^22)
                                           "1234567890.123456789", "1234567890.1234567891", "0.0000000000000000001", "123456789012345678.9",
                                           "9007199254740992.0", "9007199254740993.0", "9007199254740994.0", "1.5e22", "1.5e23", "15e-22", "15e-23",
                                           "1e-400", "0.0e0", "-0.0e-5", "12E+3", "12e-0",
                                           // and of float: 2^24 + 1 and 2^24 + 3 (ties), the subnormal and normal limits
                                           "16777217", "16777219", "1.4e-45", "7.006492321624085e-46", "7.006492321624086e-46",
                                           "1.17549435e-38", "0.30000001192092896", "3.4028234e37"
                                          };
        for (int i = 0; i < 20000; ++i)
        {
            const std::uint64_t bits = rng();
            double d = 0;
            std::memcpy(&d, &bits, sizeof(d));
            if (!std::isfinite(d))
            {
                continue;
            }
            std::array<char, 400> buf{};
            switch (i % 5) // NOLINT(hicpp-multiway-paths-covered)
            {
                case 0:
                    static_cast<void>(std::snprintf(buf.data(), buf.size(), "%.17g", d)); // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
                    break;
                case 1:
                    static_cast<void>(std::snprintf(buf.data(), buf.size(), "%.15g", d)); // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
                    break;
                case 2:
                    static_cast<void>(std::snprintf(buf.data(), buf.size(), "%.3e", d)); // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
                    break;
                case 3:
                    static_cast<void>(std::snprintf(buf.data(), buf.size(), "%.25g", d)); // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
                    break;
                default:
                    static_cast<void>(std::snprintf(buf.data(), buf.size(), "%.0f", d)); // NOLINT(cppcoreguidelines-pro-type-vararg,hicpp-vararg)
                    break;
            }
            tokens.emplace_back(buf.data());
        }
        using json_float = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int64_t, std::uint64_t, float>;
        for (const auto& token : tokens)
        {
            CAPTURE(token)
            const std::string text = "[" + token + "]";
            const double b = json::parse(text)[0].get<double>();
            const json_document dd = json_document::parse(text);
            CHECK(bits(dd.root()[0].get<double>()) == bits(b));
            if (std::abs(b) < 1e38)
            {
                const nlohmann::basic_json_document<json_float> df = nlohmann::basic_json_document<json_float>::parse(text);
                CHECK(bits(df.root()[0].get<float>()) == bits(json_float::parse(text)[0].get<float>()));
            }
        }
    }

    SECTION("number tokens")
    {
        const json_document d = json_document::parse(R"([1.50, 1E2, -0, 123456789012345678901234567890, -12, 7, "x"])");
        const json_view v = d.root();
        CHECK(v[0].number_token() == "1.50");
        CHECK(v[1].number_token() == "1E2");
        CHECK(v[2].number_token() == "-0");
        CHECK(v[3].number_token() == "123456789012345678901234567890");
        CHECK(v[4].number_token() == "-12");
        CHECK(v[5].number_token() == "7");
        CHECK_THROWS_WITH_AS(v[6].number_token(), json_view_test::message("type_error.302", "/6", 56, 59, "type must be number, but is string").c_str(), json::type_error&);
        CHECK_THROWS_WITH_AS(v.get_string(), json_view_test::message("type_error.302", "", 0, 60, "type must be string, but is array").c_str(), json::type_error&);
    }

    SECTION("conversions")
    {
        const std::string text = R"({"name": "widget", "count": 3, "tags": ["a", "b\n"], "sizes": {"s": 1, "m": 2}, "pair": [1, "x"]})";
        const json_document d = json_document::parse(text);
        const json_view v = d.root();
        const json j = json::parse(text);

        // user types with from_json, and other types, through basic_json
        const auto r = v.get<record>();
        CHECK(r.name == "widget");
        CHECK(r.count == 3);
        CHECK((v["pair"].get<std::pair<int, std::string>>() == j["pair"].get<std::pair<int, std::string>>()));
        CHECK(v["tags"].get<std::list<std::string>>() == j["tags"].get<std::list<std::string>>());
        CHECK((v["sizes"].get<std::unordered_map<std::string, int>>() == j["sizes"].get<std::unordered_map<std::string, int>>()));
        CHECK(v["tags"].get<std::vector<std::string>>() == std::vector<std::string> {"a", "b\n"});

        // views of the elements
        const auto views = v["tags"].get<std::vector<json_view>>();
        CHECK(views.size() == 2);
        CHECK(views[1].get_string() == "b\n");
        const auto members = v.get<std::map<std::string, json_view>>();
        CHECK(members.at("count").get<int>() == 3);
        CHECK(v.get<json_view>()["name"].get_string() == "widget");

        // strings without a copy point into the source text
        CHECK(v["name"].get_string().data() == text.data() + text.find("widget"));
#ifdef JSON_HAS_CPP_17
        CHECK(v["name"].get<std::string_view>() == "widget");
#endif

        std::string name;
        int count = 0;
        CHECK(&v["name"].get_to(name) == &name);
        v["count"].get_to(count);
        CHECK(name == "widget");
        CHECK(count == 3);

        // other types go to from_json with the existing value, as basic_json::get_to()
        defaults def;
        def.b = 5;
        const json_document partial = json_document::parse(R"({"a":4})");
        partial.root().get_to(def);
        CHECK(def.a == 4);
        CHECK(def.b == 5);

        // a duplicate key: the last value, as parse()
        const json_document dup = json_document::parse(R"({"a":1,"a":2})");
        CHECK((dup.root().get<std::map<std::string, int>>() == std::map<std::string, int> {{"a", 2}}));

        // a map of views from something that is not an object
        using view_map = std::map<std::string, json_view>;
        const json_document not_an_object = json_document::parse("[1,2]");
        CHECK_THROWS_WITH_AS(not_an_object.root().get<view_map>(), json_view_test::message("type_error.302", "", 0, 5, "type must be object, but is array").c_str(), json::type_error&);
#if !defined(JSON_NOEXCEPTION)
        // (and one that cannot allocate its nodes)
        using failing_map = std::map<std::string, json_view, std::less<std::string>, failing_allocator<std::pair<const std::string, json_view>>>; // NOLINT(modernize-use-transparent-functors)
        const json_document one_member = json_document::parse(R"({"a":1})");
        CHECK_THROWS_AS(one_member.root().get<failing_map>(), std::bad_alloc&);
#endif

        const json_view invalid{};
        CHECK_THROWS_WITH_AS(invalid.get<int>(), "[json.exception.type_error.302] type must be number, but is discarded", json::type_error&);
        CHECK(invalid.get<json>().is_discarded());
    }

    SECTION("value")
    {
        const json_document d = json_document::parse(R"({"n": 1, "s": "text", "o": {"x": [10, 20]}})");
        const json_view v = d.root();
        const json j = v.materialize();
        CHECK(v.value("n", 0) == j.value("n", 0));
        CHECK(v.value("missing", 42) == j.value("missing", 42));
        CHECK(v.value("s", "default") == j.value("s", "default"));
        CHECK(v.value("missing", "default") == j.value("missing", "default"));
        CHECK(v.value(std::string("n"), 2.5) == j.value(std::string("n"), 2.5));
        CHECK(v.value(json::json_pointer("/o/x/1"), 0) == j.value(json::json_pointer("/o/x/1"), 0));
        CHECK(v.value(json::json_pointer("/o/x/5"), 0) == j.value(json::json_pointer("/o/x/5"), 0));
        CHECK(v.value(json::json_pointer("/o/y"), "none") == j.value(json::json_pointer("/o/y"), "none"));
        // with a JSON pointer, arrays can be asked as well
        CHECK(v["o"]["x"].value(json::json_pointer("/1"), 0) == j["o"]["x"].value(json::json_pointer("/1"), 0));
        CHECK(v["o"]["x"].value(json::json_pointer("/7"), 3) == j["o"]["x"].value(json::json_pointer("/7"), 3));
#if !defined(JSON_NOEXCEPTION)
        CHECK(exception_of_call([&] { static_cast<void>(v["o"]["x"].value("k", 0)); }) == exception_of_call([&] { static_cast<void>(j["o"]["x"].value("k", 0)); }));
        CHECK(exception_of_call([&] { static_cast<void>(v.value("s", 0)); }) == exception_of_call([&] { static_cast<void>(j.value("s", 0)); }));
        CHECK(exception_of_call([&] { static_cast<void>(v["n"].value("x", 0)); }) == exception_of_call([&] { static_cast<void>(j["n"].value("x", 0)); }));
        CHECK(exception_of_call([&] { static_cast<void>(v["n"].value(json::json_pointer("/x"), 0)); }) == exception_of_call([&] { static_cast<void>(j["n"].value(json::json_pointer("/x"), 0)); }));
        // string defaults: the member is not a string, or the value is neither an object nor an array
        CHECK(exception_of_call([&] { static_cast<void>(v.value("n", "default")); }) == exception_of_call([&] { static_cast<void>(j.value("n", "default")); }));
        CHECK(exception_of_call([&] { static_cast<void>(v["n"].value("x", "default")); }) == exception_of_call([&] { static_cast<void>(j["n"].value("x", "default")); }));
        CHECK(exception_of_call([&] { static_cast<void>(v.value(json::json_pointer("/n"), "default")); }) == exception_of_call([&] { static_cast<void>(j.value(json::json_pointer("/n"), "default")); }));
        CHECK(exception_of_call([&] { static_cast<void>(v["s"].value(json::json_pointer("/x"), "default")); }) == exception_of_call([&] { static_cast<void>(j["s"].value(json::json_pointer("/x"), "default")); }));
#endif
        // (defaults and members longer than the short string optimization)
        CHECK(v.value("s", "a default longer than fifteen characters") == "text");
        CHECK(v.value("missing", "a default longer than fifteen characters") == "a default longer than fifteen characters");
        CHECK(v.value(json::json_pointer("/s"), "a default longer than fifteen characters") == "text");
        CHECK(v.value(json::json_pointer("/zz"), "a default longer than fifteen characters") == "a default longer than fifteen characters");
    }
}

namespace
{
// get<T>() of a boolean: the same value or the same exception in basic_json and in the view (#5988)
template<typename T>
void check_boolean_get_parity()
{
    for (const bool b :
            {
                true, false
            })
    {
        const std::string text = b ? "true" : "false";
        const json j = json::parse(text);
        const json_document d = json_document::parse(text);
        CAPTURE(text)
#if !defined(JSON_NOEXCEPTION)
        T dom_value {};
        T view_value{};
        const std::string dom_error = exception_of_call([&] { dom_value = j.get<T>(); });
        const std::string view_error = exception_of_call([&] { view_value = d.root().template get<T>(); });
        CHECK(dom_error == view_error);
        if (dom_error.empty())
        {
            CHECK(dom_value == view_value);
            CHECK(view_value == static_cast<T>(b));
        }
#else
        // without exceptions, the combinations that throw (number_integer_t, number_unsigned_t, number_float_t)
        // cannot be run: JSON_THROW aborts
        const bool throws = std::is_same<T, json::number_integer_t>::value
                            || std::is_same<T, json::number_unsigned_t>::value
                            || std::is_same<T, json::number_float_t>::value;
        if (!throws)
        {
            CHECK(j.get<T>() == d.root().template get<T>());
        }
#endif
    }
}
} // namespace

TEST_CASE("json_view cv-qualified conversions (#6193)")
{
    const auto number = json_document::parse("42");
    const auto boolean = json_document::parse("true");
    CHECK(boolean.root().get<const bool>());
    CHECK(number.root().get<const int>() == 42);
    CHECK(number.root().get<volatile int>() == 42);
    CHECK(number.root().get<const json_view>().get<int>() == 42);
#if !defined(JSON_NOEXCEPTION)
    const auto number_error = exception_of_call([&] { number.root().get<bool>(); });
    const auto boolean_error = exception_of_call([&] { boolean.root().get<json::number_integer_t>(); });
    CHECK_THROWS_WITH_AS(number.root().get<const bool>(),
                         number_error.c_str(), json::type_error&);
    CHECK_THROWS_WITH_AS(boolean.root().get<const json::number_integer_t>(),
                         boolean_error.c_str(), json::type_error&);
    CHECK_THROWS_WITH_AS(boolean.root().get<const json::number_unsigned_t>(),
                         boolean_error.c_str(), json::type_error&);
    CHECK_THROWS_WITH_AS(boolean.root().get<const json::number_float_t>(),
                         boolean_error.c_str(), json::type_error&);
#endif
    const auto text = json_document::parse("\"a string longer than small string storage\"");
    const auto view = text.root().get<const json_view::string_view_t>();
    CHECK(view.data() == text.root().get_string().data());
    CHECK(view == text.root().get_string());
    CHECK(text.root().get<const std::string>() == std::string(view.data(), view.size()));
}

TEST_CASE("json_view get_to() of a string (#6027)")
{
    std::string target(1024, 'x');
    const std::vector<std::string> values =
    {
        "", "short", std::string(512, 'a'), "line\nwith\t\"escapes\"",
        std::string("embedded\0null", 13), "\xc3\xa9\xf0\x9f\x98\x80",
        std::string(2048, 'b')
    };
    for (const auto& expected : values)
    {
        const auto document = json_document::parse(json(expected).dump());
        CHECK(&document.root().get_to(target) == &target);
        CHECK(target == expected);
    }

#if !defined(JSON_NOEXCEPTION)
    const auto document = json_document::parse(R"({"x":false})");
    target = "unchanged";
    CHECK_THROWS_WITH_AS(document.root()["x"].get_to(target),
                         json_view_test::message("type_error.302", "/x", 5, 10, "type must be string, but is boolean").c_str(), json::type_error&);
    CHECK(target == "unchanged");
#endif

#if defined(__cpp_lib_memory_resource)
    SECTION("polymorphic allocator")
    {
        const std::string expected(512, 'p');
        const auto pmr_document = json_document::parse(json(expected).dump());
        std::pmr::string pmr_target(1024, 'x');
        const auto* storage = pmr_target.data();
        CHECK(&pmr_document.root().get_to(pmr_target) == &pmr_target);
        CHECK(pmr_target == expected.c_str());
        CHECK(pmr_target.data() == storage);
    }
#endif
}

TEST_CASE("json_view get<T>() of a boolean (#5988)")
{
    check_boolean_get_parity<bool>();
    check_boolean_get_parity<char>();
    check_boolean_get_parity<signed char>();
    check_boolean_get_parity<unsigned char>();
    check_boolean_get_parity<short>(); // NOLINT(google-runtime-int)
    check_boolean_get_parity<unsigned short>(); // NOLINT(google-runtime-int)
    check_boolean_get_parity<int>();
    check_boolean_get_parity<unsigned>();
    check_boolean_get_parity<long>(); // NOLINT(google-runtime-int)
    check_boolean_get_parity<unsigned long>(); // NOLINT(google-runtime-int)
    check_boolean_get_parity<long long>(); // NOLINT(google-runtime-int)
    check_boolean_get_parity<unsigned long long>(); // NOLINT(google-runtime-int)
    check_boolean_get_parity<std::int64_t>();
    check_boolean_get_parity<std::uint64_t>();
    check_boolean_get_parity<float>();
    check_boolean_get_parity<double>();
    check_boolean_get_parity<long double>();

#if !defined(JSON_NOEXCEPTION)
    SECTION("the exceptions of the exact number types")
    {
        const json_document d = json_document::parse("true");
        CHECK_THROWS_WITH_AS(d.root().get<json::number_integer_t>(), json_view_test::message("type_error.302", "", 0, 4, "type must be number, but is boolean").c_str(), json::type_error&);
        CHECK_THROWS_WITH_AS(d.root().get<json::number_unsigned_t>(), json_view_test::message("type_error.302", "", 0, 4, "type must be number, but is boolean").c_str(), json::type_error&);
        CHECK_THROWS_WITH_AS(d.root().get<json::number_float_t>(), json_view_test::message("type_error.302", "", 0, 4, "type must be number, but is boolean").c_str(), json::type_error&);
        CHECK(d.root().get<int>() == 1);
        // get_to() and value() go through get<T>()
        json::number_float_t x = 0;
        CHECK_THROWS_AS(d.root().get_to(x), json::type_error&);
        const json_document o = json_document::parse("{\"b\":true}");
        CHECK_THROWS_AS(static_cast<void>(o.root().value("b", 0.0)), json::type_error&);
        CHECK(o.root().value("b", 0) == 1);
    }
#endif
}

TEST_CASE("json_view nested C arrays (#6197)")
{
    const json_document d = json_document::parse("[[[1,2],[3,4]],[[5,6],[7,8]],[[9,10]]]");
    int values[2][2][2] = {}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    d.root().get_to(values);
    int expected = 0;
    for (const auto& plane : values)
    {
        for (const auto& row : plane)
        {
            for (const int value : row)
            {
                CHECK(value == ++expected);
            }
        }
    }

#if !defined(JSON_NOEXCEPTION)
    struct conversion_case
    {
        const char* text;
        const char* path;
        std::size_t start;
        std::size_t end;
        const char* message;
        bool out_of_range;
        std::array<int, 4> expected;
    };
    const std::array<conversion_case, 8> cases =
    {
        {
            {"[]", "", 0, 2, "array index 0 is out of range", true, {{-1, -1, -1, -1}}},
            {"[[1,2]]", "", 0, 7, "array index 1 is out of range", true, {{1, 2, -1, -1}}},
            {"[[1],[2,3]]", "/0", 1, 4, "array index 1 is out of range", true, {{1, -1, -1, -1}}},
            {"[[1,2],[]]", "/1", 7, 9, "array index 0 is out of range", true, {{1, 2, -1, -1}}},
            {"42", "", 0, 2, "cannot use at() with number", false, {{-1, -1, -1, -1}}},
            {"{}", "", 0, 2, "cannot use at() with object", false, {{-1, -1, -1, -1}}},
            {"[1]", "/0", 1, 2, "cannot use at() with number", false, {{-1, -1, -1, -1}}},
            {"[[1,2],false]", "/1", 7, 12, "cannot use at() with boolean", false, {{1, 2, -1, -1}}},
        }
    };
    for (const auto& c : cases)
    {
        CAPTURE(c.text)
        const json j = json::parse(c.text);
        const json_document doc = json_document::parse(c.text);
        int dom[2][2] = {{-1, -1}, {-1, -1}}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        int view[2][2] = {{-1, -1}, {-1, -1}}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        const std::string error = json_view_test::message(c.out_of_range ? "out_of_range.401" : "type_error.304",
                                  c.path, c.start, c.end, c.message);
        if (c.out_of_range)
        {
            CHECK_THROWS_WITH_AS(j.get_to(dom), error.c_str(), json::out_of_range&);
            CHECK_THROWS_WITH_AS(doc.root().get_to(view), error.c_str(), json::out_of_range&);
        }
        else
        {
            CHECK_THROWS_WITH_AS(j.get_to(dom), error.c_str(), json::type_error&);
            CHECK_THROWS_WITH_AS(doc.root().get_to(view), error.c_str(), json::type_error&);
        }
        for (std::size_t row = 0; row < 2; ++row)
        {
            for (std::size_t col = 0; col < 2; ++col)
            {
                CHECK(dom[row][col] == c.expected[(row * 2) + col]);
                CHECK(view[row][col] == c.expected[(row * 2) + col]);
            }
        }
    }
#endif
}
