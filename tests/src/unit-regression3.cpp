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

// for some reason including this after the json header leads to linker errors with VS 2017...
#include <locale>

// skip tests if JSON_DisableEnumSerialization=ON (#4384): std::byte is a
// scoped enum, so get<std::byte>() (needed below to get<std::vector<std::byte>>()
// from a plain JSON array, not just from an already-binary value) relies on
// enum serialization being enabled
// capture whether JSON_DELETE_DEPRECATED_FUNCTIONS was enabled on the command
// line *before* including json.hpp, since the library #undefs it once the header
// has been fully processed (see include/nlohmann/detail/macro_unscope.hpp); the
// tests of deprecated functions are skipped if these functions are deleted
#if defined(JSON_DELETE_DEPRECATED_FUNCTIONS) && (JSON_DELETE_DEPRECATED_FUNCTIONS == 1)
    #define JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
#endif

#if defined(JSON_DISABLE_ENUM_SERIALIZATION) && (JSON_DISABLE_ENUM_SERIALIZATION == 1)
    #define SKIP_TESTS_FOR_ENUM_SERIALIZATION
#endif

#define JSON_TESTS_PRIVATE
#include <nlohmann/json.hpp>
using nlohmann::json;
using nlohmann::ordered_json;
#ifdef JSON_TEST_NO_GLOBAL_UDLS
    using namespace nlohmann::literals; // NOLINT(google-build-using-namespace)
#endif

#include <cctype>
#include <cstdio>
#include <list>
#include <map>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>

#ifdef JSON_HAS_CPP_17
    #include <any>
    #include <string_view>
    #include <variant>
#endif

#ifdef JSON_HAS_CPP_17
    #if __has_include(<optional>)
        #include <optional>
    #elif __has_include(<experimental/optional>)
    #endif
#endif

#ifdef JSON_HAS_CPP_20
    #if __has_include(<span>)
        #include <span>
    #endif
#endif

// the explicit instantiation for #4825 is in unit-explicit_instantiation.cpp

/////////////////////////////////////////////////////////////////////
// for #4440
/////////////////////////////////////////////////////////////////////
#if JSON_HAS_RANGES == 1
    #include <ranges>
#endif

/////////////////////////////////////////////////////////////////////
// for #6234
/////////////////////////////////////////////////////////////////////
// (<intrin.h> of MinGW-w64 before 12 does not compile with Clang 19 and newer)
#if defined(__MINGW32__) && (defined(__x86_64__) || defined(__i386__)) && (!defined(__clang__) || __clang_major__ < 19)
    #include <intrin.h>
#endif

// NLOHMANN_JSON_SERIALIZE_ENUM uses a static std::pair
DOCTEST_CLANG_SUPPRESS_WARNING_PUSH
DOCTEST_CLANG_SUPPRESS_WARNING("-Wexit-time-destructors")
/////////////////////////////////////////////////////////////////////
// for #3077
/////////////////////////////////////////////////////////////////////

class FooAlloc
{};

class Foo
{
  public:
    explicit Foo(const FooAlloc& /* unused */ = FooAlloc()) {}

    bool value = false;
};

class FooBar
{
  public:
    Foo foo{}; // NOLINT(readability-redundant-member-init)
};

inline void from_json(const nlohmann::json& j, FooBar& fb) // NOLINT(misc-use-internal-linkage)
{
    j.at("value").get_to(fb.foo.value);
}

/////////////////////////////////////////////////////////////////////
// for #3171
/////////////////////////////////////////////////////////////////////

struct for_3171_base // NOLINT(cppcoreguidelines-special-member-functions)
{
    for_3171_base(const std::string& /*unused*/ = {}) {}
    virtual ~for_3171_base();

    for_3171_base(const for_3171_base& other) // NOLINT(hicpp-use-equals-default,modernize-use-equals-default)
        : str(other.str)
    {}

    for_3171_base& operator=(const for_3171_base& other)
    {
        if (this != &other)
        {
            str = other.str;
        }
        return *this;
    }

    for_3171_base(for_3171_base&& other) noexcept
        : str(std::move(other.str))
    {}

    for_3171_base& operator=(for_3171_base&& other) noexcept
    {
        if (this != &other)
        {
            str = std::move(other.str);
        }
        return *this;
    }

    virtual void _from_json(const json& j)
    {
        j.at("str").get_to(str);
    }

    std::string str{}; // NOLINT(readability-redundant-member-init)
};

for_3171_base::~for_3171_base() = default;

struct for_3171_derived : public for_3171_base
{
    for_3171_derived() = default;
    ~for_3171_derived() override;
    explicit for_3171_derived(const std::string& /*unused*/) { }

    for_3171_derived(const for_3171_derived& other) // NOLINT(hicpp-use-equals-default,modernize-use-equals-default)
        : for_3171_base(other)
    {}

    for_3171_derived& operator=(const for_3171_derived& other)
    {
        if (this != &other)
        {
            for_3171_base::operator=(other); // Call base class assignment operator
        }
        return *this;
    }

    for_3171_derived(for_3171_derived&& other) noexcept
        : for_3171_base(std::move(other))
    {}

    for_3171_derived& operator=(for_3171_derived&& other) noexcept
    {
        if (this != &other)
        {
            for_3171_base::operator=(std::move(other)); // Call base class move assignment operator
        }
        return *this;
    }
};

for_3171_derived::~for_3171_derived() = default;

inline void from_json(const json& j, for_3171_base& tb) // NOLINT(misc-use-internal-linkage)
{
    tb._from_json(j);
}

/////////////////////////////////////////////////////////////////////
// for #3312
/////////////////////////////////////////////////////////////////////

#ifdef JSON_HAS_CPP_20
struct for_3312
{
    std::string name;
};

inline void from_json(const json& j, for_3312& obj) // NOLINT(misc-use-internal-linkage)
{
    j.at("name").get_to(obj.name);
}
#endif

/////////////////////////////////////////////////////////////////////
// for #3204
/////////////////////////////////////////////////////////////////////

struct for_3204_foo
{
    for_3204_foo() = default;
    explicit for_3204_foo(std::string /*unused*/) {} // NOLINT(performance-unnecessary-value-param)
};

struct for_3204_bar
{
    enum constructed_from_t // NOLINT(cppcoreguidelines-use-enum-class)
    {
        constructed_from_none = 0,
        constructed_from_foo = 1,
        constructed_from_json = 2
    };

    explicit for_3204_bar(std::function<void(for_3204_foo)> /*unused*/) noexcept // NOLINT(performance-unnecessary-value-param)
        : constructed_from(constructed_from_foo) {}
    explicit for_3204_bar(std::function<void(json)> /*unused*/) noexcept // NOLINT(performance-unnecessary-value-param)
        : constructed_from(constructed_from_json) {}

    constructed_from_t constructed_from = constructed_from_none;
};

/////////////////////////////////////////////////////////////////////
// for #3333
/////////////////////////////////////////////////////////////////////

struct for_3333 final
{
    for_3333(int x_ = 0, int y_ = 0) : x(x_), y(y_) {}

    template <class T>
    for_3333(const T& /*unused*/)
    {
        CHECK(false);
    }

    int x = 0;
    int y = 0;
};

template <>
inline for_3333::for_3333(const json& j)
    : for_3333(j.value("x", 0), j.value("y", 0))
{}

/////////////////////////////////////////////////////////////////////
// for #3810
/////////////////////////////////////////////////////////////////////

struct Example_3810
{
    int bla{};

    Example_3810() = default;
};

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Example_3810, bla) // NOLINT(misc-use-internal-linkage)

/////////////////////////////////////////////////////////////////////
// for #4740
/////////////////////////////////////////////////////////////////////

#ifdef JSON_HAS_CPP_17
struct Example_4740
{
    std::optional<std::string> host = std::nullopt;
    std::optional<int> port = std::nullopt;
    NLOHMANN_DEFINE_TYPE_INTRUSIVE_WITH_DEFAULT(Example_4740, host, port)
};
#endif

namespace issue_6106
{
// an object key type without a std::hash specialization
class unhashable_key
{
  public:
    unhashable_key() = default;
    unhashable_key(const char* s) : m_value(s) {} // NOLINT(google-explicit-constructor,hicpp-explicit-conversions)
    unhashable_key(std::string s) : m_value(std::move(s)) {} // NOLINT(google-explicit-constructor,hicpp-explicit-conversions)

    operator std::string() const // NOLINT(google-explicit-constructor,hicpp-explicit-conversions)
    {
        return m_value;
    }
    const char* data() const noexcept
    {
        return m_value.data();
    }

    friend bool operator<(const unhashable_key& lhs, const unhashable_key& rhs) noexcept
    {
        return lhs.m_value < rhs.m_value;
    }
    friend bool operator==(const unhashable_key& lhs, const unhashable_key& rhs) noexcept
    {
        return lhs.m_value == rhs.m_value;
    }

  private:
    std::string m_value{}; // NOLINT(readability-redundant-member-init): needed for GCC -Weffc++
};

// the allocator ordered_map uses for its entries, spelled once so astyle does
// not trip over a trailing '>>>' in the base-class list
template<typename Value, typename Allocator>
using unhashable_alloc = typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const unhashable_key, Value>>;

// an object type that appends members without a key check, like ordered_map,
// but whose keys cannot be hashed
template<typename Key, typename Value, typename Compare, typename Allocator>
struct unhashable_key_map : nlohmann::ordered_map<unhashable_key, Value, Compare,
    unhashable_alloc<Value, Allocator>>
{
    using base_type = nlohmann::ordered_map<unhashable_key, Value, Compare, unhashable_alloc<Value, Allocator>>;
    using base_type::base_type;
    using base_type::operator=;
};

using unhashable_key_json = nlohmann::basic_json<unhashable_key_map>;
} // namespace issue_6106

TEST_CASE("regression tests 3")
{
#if JSON_HAS_FILESYSTEM || JSON_HAS_EXPERIMENTAL_FILESYSTEM
    // JSON_HAS_CPP_17 (do not remove; see note at top of file)
    SECTION("issue #3070 - Version 3.10.3 breaks backward-compatibility with 3.10.2 ")
    {
        nlohmann::detail::std_fs::path text_path("/tmp/text.txt");
        const json j(text_path);

        const auto j_path = j.get<nlohmann::detail::std_fs::path>();
        CHECK(j_path == text_path);

#if DOCTEST_CLANG || DOCTEST_GCC >= DOCTEST_COMPILER(8, 4, 0)
        // only known to work on Clang and GCC >=8.4
        CHECK_THROWS_WITH_AS(nlohmann::detail::std_fs::path(json(1)), "[json.exception.type_error.302] type must be string, but is number", json::type_error);
#endif
    }
#endif

    SECTION("issue #3077 - explicit constructor with default does not compile")
    {
        json j;
        j[0]["value"] = true;
        std::vector<FooBar> foo;
        j.get_to(foo);
    }

    SECTION("issue #3108 - ordered_json doesn't support range based erase")
    {
        ordered_json j = {1, 2, 2, 4};

        auto last = std::unique(j.begin(), j.end());
        j.erase(last, j.end());

        CHECK(j.dump() == "[1,2,4]");

        j.erase(std::remove_if(j.begin(), j.end(), [](const ordered_json & val)
        {
            return val == 2;
        }), j.end());

        CHECK(j.dump() == "[1,4]");
    }

    SECTION("issue #3343 - json and ordered_json are not interchangeable")
    {
        json::object_t jobj({ { "product", "one" } });
        ordered_json::object_t ojobj({{"product", "one"}});

        auto jit = jobj.begin();
        auto ojit = ojobj.begin();

        CHECK(jit->first == ojit->first);
        CHECK(jit->second.get<std::string>() == ojit->second.get<std::string>());
    }

    SECTION("issue #3171 - if class is_constructible from std::string wrong from_json overload is being selected, compilation failed")
    {
        const json j{{ "str", "value"}};

        // failed with: error: no match for ‘operator=’ (operand types are ‘for_3171_derived’ and ‘const nlohmann::basic_json<>::string_t’
        //                                               {aka ‘const std::__cxx11::basic_string<char>’})
        //                  s = *j.template get_ptr<const typename BasicJsonType::string_t*>();
        auto td = j.get<for_3171_derived>();

        CHECK(td.str == "value");
    }

#ifdef JSON_HAS_CPP_20
    SECTION("issue #3312 - Parse to custom class from unordered_json breaks on G++11.2.0 with C++20")
    {
        // see test for #3171
        const ordered_json j = {{"name", "class"}};
        for_3312 obj{};

        j.get_to(obj);

        CHECK(obj.name == "class");
    }
#endif

#if defined(JSON_HAS_CPP_17) && JSON_USE_IMPLICIT_CONVERSIONS
    SECTION("issue #3428 - Error occurred when converting nlohmann::json to std::any")
    {
        const json j;
        const std::any a1 = j;
        std::any&& a2 = j;

        CHECK(a1.type() == typeid(j));
        CHECK(a2.type() == typeid(j));
    }
#endif

    SECTION("issue #3204 - ambiguous regression")
    {
        const for_3204_bar bar_from_foo([](for_3204_foo) noexcept {}); // NOLINT(performance-unnecessary-value-param)
        const for_3204_bar bar_from_json([](json) noexcept {}); // NOLINT(performance-unnecessary-value-param)

        CHECK(bar_from_foo.constructed_from == for_3204_bar::constructed_from_foo);
        CHECK(bar_from_json.constructed_from == for_3204_bar::constructed_from_json);
    }

    SECTION("issue #3333 - Ambiguous conversion from nlohmann::basic_json<> to custom class")
    {
        const json j
        {
            {"x", 1},
            {"y", 2}
        };
        const for_3333 p = j;

        CHECK(p.x == 1);
        CHECK(p.y == 2);
    }

    SECTION("issue #3810 - ordered_json doesn't support construction from C array of custom type")
    {
        Example_3810 states[45]; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)

        // fix "not used" warning
        states[0].bla = 1;

        const auto* const expected = R"([{"bla":1},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0},{"bla":0}])";

        // This works:
        nlohmann::json j;
        j["test"] = states;
        CHECK(j["test"].dump() == expected);

        // This doesn't compile:
        nlohmann::ordered_json oj;
        oj["test"] = states;
        CHECK(oj["test"].dump() == expected);
    }

#ifdef JSON_HAS_CPP_17
    SECTION("issue #4740 - build issue with std::optional")
    {
        const auto t1 = Example_4740();
        const auto j1 = nlohmann::json(t1);
        CHECK(j1.dump() == "{\"host\":null,\"port\":null}");
        const auto t2 = j1.get<Example_4740>();
        CHECK(!t2.host.has_value());
        CHECK(!t2.port.has_value());

        // improve coverage
        auto t3 = Example_4740();
        t3.port = 80;
        t3.host = "example.com";
        const auto j2 = nlohmann::json(t3);
        CHECK(j2.dump() == "{\"host\":\"example.com\",\"port\":80}");
        const auto t4 = j2.get<Example_4740>();
        CHECK(t4.host.has_value());
        CHECK(t4.port.has_value());
    }
#endif

#if !defined(_MSVC_LANG)
    // MSVC returns garbage on invalid enum values, so this test is excluded
    // there.
    SECTION("issue #4762 - json exception 302 with unhelpful explanation : type must be number, but is number")
    {
        // In #4762, the main issue was that a json object with an invalid type
        // returned "number" as type_name(), because this was the default case.
        // This test makes sure we now return "invalid" instead.
        json j;
        j.m_data.m_type = static_cast<json::value_t>(100); // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange)
        CHECK(j.type_name() == "invalid");
    }
#endif

#ifdef JSON_HAS_CPP_17
    SECTION("issue #5046 - implicit conversion of return json to std::optional no longer implicit")
    {
        const json jval{};
        auto GetValue = [](const json & valRoot) -> std::optional<json>
        {
            if (valRoot.contains("default"))
            {
                return valRoot.at("default");
            }
            return std::nullopt;
        };
        auto result = GetValue(jval);
        CHECK(!result.has_value());
    }
#endif

#if JSON_HAS_RANGES == 1
    SECTION("issue #4440 - assert when using std::views::filter and GCC 10")
    {
        auto noOpFilter = std::views::filter([](auto&&) noexcept
        {
            return true;
        });
        json j = {1, 2, 3};
        auto filtered = j | noOpFilter;
        CHECK(*filtered.begin() == 1);
    }
#endif

#if JSON_HAS_RANGE_VIEW_CONVERSION
    SECTION("issue #4916 - constructing array from C++20 ranges view does not work")
    {
        std::vector<int> nums{1, 2, 37, 42, 21};
        auto filteredNums = nums | std::views::filter([](int i)
        {
            return i > 10;
        });
        json const j(filteredNums);
        CHECK(j.type() == json::value_t::array);
        CHECK(j == json({37, 42, 21}));
    }
#endif

    // owning_view is not available in libstdc++ < 12
#if JSON_HAS_RANGE_VIEW_CONVERSION && !(defined(__GLIBCXX__) && _GLIBCXX_RELEASE < 12)
    SECTION("issue #4916 - constructing array from prvalue C++20 ranges view (owning_view)")
    {
        json const j(std::vector<int> {1, 2, 37, 42, 21} | std::views::filter([](int i)
        {
            return i > 10;
        }));
        CHECK(j.type() == json::value_t::array);
        CHECK(j == json({37, 42, 21}));
    }
#endif

#if JSON_HAS_RANGE_VIEW_CONVERSION
    SECTION("issue #4916 - constructing array from C++20 transform view (prvalue elements)")
    {
        std::vector<int> nums{1, 2, 3};
        auto t = nums | std::views::transform([](int i) noexcept
        {
            return i * 2;
        });
        json const j(t);
        CHECK(j.type() == json::value_t::array);
        CHECK(j == json({2, 4, 6}));
    }
#endif

    SECTION("issue #6106 - ordered_json built from a std::multimap keeps duplicate keys")
    {
        // the first of repeated keys wins, as for json
        const std::multimap<std::string, int> mm{{"a", 1}, {"a", 2}, {"b", 3}};
        const ordered_json oj(mm);
        CHECK(oj.size() == 2);
        CHECK(oj.dump() == R"({"a":1,"b":3})");
        CHECK(oj.dump() == json(mm).dump());
        CHECK(oj.flatten().dump() == R"({"/a":1,"/b":3})");

        // the rvalue overload moves the values
        CHECK(ordered_json(std::multimap<std::string, std::string> {{"k", "x"}, {"k", "y"}}).dump() == R"({"k":"x"})");

        const std::unordered_multimap<std::string, int> umm{{"k", 1}, {"k", 2}, {"l", 3}};
        CHECK(ordered_json(umm).size() == 2);

        // a key type without std::hash deduplicates with the object type's own
        // (linear) key check
        const std::multimap<issue_6106::unhashable_key, int> uhm{{"a", 1}, {"a", 2}, {"b", 3}};
        const issue_6106::unhashable_key_json uj(uhm);
        CHECK(uj.size() == 2);
        CHECK(uj.at("a") == 1);

#ifdef JSON_HAS_CPP_17
        // a key type that converts to string_t only explicitly
        const std::multimap<std::string_view, int> svm{{"a", 1}, {"a", 2}};
        CHECK(ordered_json(svm).dump() == R"({"a":1})");
#endif
    }
}

TEST_CASE_TEMPLATE("issue #4798 - nlohmann::json::to_msgpack() encode float NaN as double", T, double, float) // NOLINT(readability-math-missing-parentheses, bugprone-throwing-static-initialization)
{
    // With issue #4798, we encode NaN, infinity, and -infinity as float instead
    // of double to allow for smaller encodings.
    const json jx = std::numeric_limits<T>::quiet_NaN();
    const json jy = std::numeric_limits<T>::infinity();
    const json jz = -std::numeric_limits<T>::infinity();

    /////////////////////////////////////////////////////////////////////////
    // MessagePack
    /////////////////////////////////////////////////////////////////////////

    // expected MessagePack values
    const std::vector<std::uint8_t> msgpack_x = {{0xCA, 0x7F, 0xC0, 0x00, 0x00}};
    const std::vector<std::uint8_t> msgpack_y = {{0xCA, 0x7F, 0x80, 0x00, 0x00}};
    const std::vector<std::uint8_t> msgpack_z = {{0xCA, 0xFF, 0x80, 0x00, 0x00}};

    CHECK(json::to_msgpack(jx) == msgpack_x);
    CHECK(json::to_msgpack(jy) == msgpack_y);
    CHECK(json::to_msgpack(jz) == msgpack_z);

    CHECK(std::isnan(json::from_msgpack(msgpack_x).get<T>()));
    CHECK(json::from_msgpack(msgpack_y).get<T>() == std::numeric_limits<T>::infinity());
    CHECK(json::from_msgpack(msgpack_z).get<T>() == -std::numeric_limits<T>::infinity());

    // Make sure the other MessagePakc encodings for NaN, infinity, and
    // -infinity are still supported.
    const std::vector<std::uint8_t> msgpack_x_2 = {{0xCB, 0x7F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    const std::vector<std::uint8_t> msgpack_y_2 = {{0xCB, 0x7F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    const std::vector<std::uint8_t> msgpack_z_2 = {{0xCB, 0xFF, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    CHECK(std::isnan(json::from_msgpack(msgpack_x_2).get<T>()));
    CHECK(json::from_msgpack(msgpack_y_2).get<T>() == std::numeric_limits<T>::infinity());
    CHECK(json::from_msgpack(msgpack_z_2).get<T>() == -std::numeric_limits<T>::infinity());

    /////////////////////////////////////////////////////////////////////////
    // CBOR
    /////////////////////////////////////////////////////////////////////////

    // expected CBOR values
    const std::vector<std::uint8_t> cbor_x = {{0xF9, 0x7E, 0x00}};
    const std::vector<std::uint8_t> cbor_y = {{0xF9, 0x7C, 0x00}};
    const std::vector<std::uint8_t> cbor_z = {{0xF9, 0xfC, 0x00}};

    CHECK(json::to_cbor(jx) == cbor_x);
    CHECK(json::to_cbor(jy) == cbor_y);
    CHECK(json::to_cbor(jz) == cbor_z);

    CHECK(std::isnan(json::from_cbor(cbor_x).get<T>()));
    CHECK(json::from_cbor(cbor_y).get<T>() == std::numeric_limits<T>::infinity());
    CHECK(json::from_cbor(cbor_z).get<T>() == -std::numeric_limits<T>::infinity());

    // Make sure the other CBOR encodings for NaN, infinity, and -infinity are
    // still supported.
    const std::vector<std::uint8_t> cbor_x_2 = {{0xFA, 0x7F, 0xC0, 0x00, 0x00}};
    const std::vector<std::uint8_t> cbor_y_2 = {{0xFA, 0x7F, 0x80, 0x00, 0x00}};
    const std::vector<std::uint8_t> cbor_z_2 = {{0xFA, 0xFF, 0x80, 0x00, 0x00}};
    const std::vector<std::uint8_t> cbor_x_3 = {{0xFB, 0x7F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    const std::vector<std::uint8_t> cbor_y_3 = {{0xFB, 0x7F, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    const std::vector<std::uint8_t> cbor_z_3 = {{0xFB, 0xFF, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
    CHECK(std::isnan(json::from_cbor(cbor_x_2).get<T>()));
    CHECK(json::from_cbor(cbor_y_2).get<T>() == std::numeric_limits<T>::infinity());
    CHECK(json::from_cbor(cbor_z_2).get<T>() == -std::numeric_limits<T>::infinity());
    CHECK(std::isnan(json::from_cbor(cbor_x_3).get<T>()));
    CHECK(json::from_cbor(cbor_y_3).get<T>() == std::numeric_limits<T>::infinity());
    CHECK(json::from_cbor(cbor_z_3).get<T>() == -std::numeric_limits<T>::infinity());
}

TEST_CASE("regression test #5074 - portable workaround for single-element brace init")
{
    json const j_obj = {{"key", "value"}};

    json const j = json::array({j_obj});
    CHECK(j.is_array());
    CHECK(j.size() == 1);
    CHECK(j[0] == j_obj);
}

struct Example_5122
{
    float b = 2;
    nlohmann::ordered_map<std::string, std::string> c{}; // NOLINT(readability-redundant-member-init): needed for GCC -Weffc++
    int a = 1;
    NLOHMANN_DEFINE_TYPE_INTRUSIVE_WITH_DEFAULT(Example_5122, b, c, a)
};

TEST_CASE("regression test #5122 - from_json into types holding nlohmann::ordered_map")
{
    Example_5122 src;
    src.c.emplace("first", "1");
    src.c.emplace("second", "2");

    ordered_json const j = src;
    Example_5122 const dst = j.get<Example_5122>();

    CHECK(dst.b == src.b);
    CHECK(dst.a == src.a);
    REQUIRE(dst.c.size() == src.c.size());
    auto src_it = src.c.begin();
    auto dst_it = dst.c.begin();
    for (; src_it != src.c.end(); ++src_it, ++dst_it)
    {
        CHECK(dst_it->first == src_it->first);
        CHECK(dst_it->second == src_it->second);
    }
}

// -Wself-assign-overloaded was introduced in Clang 7. Gate the pragma on
// __has_warning so older Clang versions do not error with "unknown warning
// group". The __has_warning check has to stay inside the __clang__ branch
// because GCC does not provide it and would tokenize-error on the argument.
#if defined(__clang__) && defined(__has_warning)
    #if __has_warning("-Wself-assign-overloaded")
        DOCTEST_CLANG_SUPPRESS_WARNING_PUSH
        DOCTEST_CLANG_SUPPRESS_WARNING("-Wself-assign-overloaded")
    #endif
#endif

TEST_CASE("regression test #5122 - nlohmann::ordered_map copy-assignment is self-assignment safe")
{
    nlohmann::ordered_map<std::string, std::string> m;
    m.emplace("first", "1");
    m.emplace("second", "2");

    // Insertion order is preserved by ordered_map, so we can check it directly.
    m = m;

    REQUIRE(m.size() == 2);
    auto it = m.begin();
    CHECK(it->first == "first");
    CHECK(it->second == "1");
    ++it;
    CHECK(it->first == "second");
    CHECK(it->second == "2");
}

#if defined(__clang__) && defined(__has_warning)
    #if __has_warning("-Wself-assign-overloaded")
        DOCTEST_CLANG_SUPPRESS_WARNING_POP
    #endif
#endif

TEST_CASE("regression test #5122 - nlohmann::ordered_map move-assignment transfers contents")
{
    nlohmann::ordered_map<std::string, std::string> src;
    src.emplace("first", "1");
    src.emplace("second", "2");

    nlohmann::ordered_map<std::string, std::string> dst;
    dst.emplace("stale", "x");
    dst = std::move(src);

    REQUIRE(dst.size() == 2);
    auto it = dst.begin();
    CHECK(it->first == "first");
    CHECK(it->second == "1");
    ++it;
    CHECK(it->first == "second");
    CHECK(it->second == "2");

    // Re-assigning into the moved-from object must leave it in a usable state.
    src = nlohmann::ordered_map<std::string, std::string> {};
    src.emplace("after-move", "3");
    REQUIRE(src.size() == 1);
    CHECK(src.begin()->first == "after-move");
}

// Stand-in for a third-party library (e.g., Eigen as of 3.4, which added
// STL-compatible begin()/end() to its vector types), living in its own
// namespace with its own to_json overload for its vector type.
namespace issue_4320_eigen
{
// "array-compatible" from the library's point of view (it has begin()/end()),
// but for which this (fake) third-party namespace provides its own to_json.
struct vector3
{
    double v[3]; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays,cppcoreguidelines-use-default-member-init,modernize-use-default-member-init)
    vector3(double x, double y, double z) : v{x, y, z} {} // NOLINT(hicpp-member-init,cppcoreguidelines-pro-type-member-init)
    double x() const
    {
        return v[0];
    }
    double y() const
    {
        return v[1];
    }
    double z() const
    {
        return v[2];
    }
    double* begin()
    {
        return v;
    }
    double* end()
    {
        return v + 3;
    }
    const double* begin() const
    {
        return v;
    }
    const double* end() const
    {
        return v + 3;
    }
};

inline void to_json(json& j, const vector3& v) // NOLINT(misc-use-internal-linkage)
{
    j = {{"x", v.x()}, {"y", v.y()}, {"z", v.z()}};
}
} // namespace issue_4320_eigen

// The user's own namespace, using the (fake) Eigen type as an implementation
// detail behind a payload type that has nothing to do with vectors/arrays.
namespace issue_4320
{
// Publicly derives from issue_4320_eigen::vector3 but does *not* define its
// own to_json - it is only ever used as a temporary to reach the base
// class's to_json via ADL.
struct vector3_wrapper : issue_4320_eigen::vector3
{
    using issue_4320_eigen::vector3::vector3;
};

struct payload
{
    double x, y, z;
};

inline vector3_wrapper to_eigen(const payload& p) // NOLINT(misc-use-internal-linkage)
{
    return {p.x, p.y, p.z};
}

inline void to_json(json& j, const payload& p) // NOLINT(misc-use-internal-linkage)
{
    // Unqualified call, passing a *derived* vector3_wrapper: relies on ADL
    // finding issue_4320_eigen::to_json(json&, const vector3&) through the
    // vector3 base class, via a derived-to-base conversion. Must NOT resolve
    // to the library's own generic array-compatible to_json (an exact-match
    // template for vector3_wrapper, since it also has begin()/end()), which
    // would serialize this as [x, y, z] instead of {"x":x, "y":y, "z":z}.
    to_json(j, to_eigen(p));
}
} // namespace issue_4320

TEST_CASE("issue #4320 - custom base class must not leak nlohmann::detail into ADL")
{
    // Before the fix, basic_json unconditionally derived from a type living in
    // nlohmann::detail (json_default_base), which made nlohmann::detail an
    // associated namespace of every basic_json for ADL purposes. That leaked
    // the library's internal generic-array to_json overload into unqualified
    // to_json() calls made from user code, silently bypassing user-defined
    // to_json overloads reached via a derived-to-base conversion.
    const issue_4320::payload p{1.0, 2.0, 3.0};

    json j;
    to_json(j, p);
    CHECK(j == json({{"x", 1.0}, {"y", 2.0}, {"z", 3.0}}));
}

TEST_CASE("issue #5338 - truncated CBOR tagged binary subtype is rejected")
{
    const std::vector<std::vector<std::uint8_t>> truncated_tags =
    {
        {0xD8},
        {0xD9, 0x00},
        {0xDA, 0x00, 0x00, 0x00},
        {0xDB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
    };

    for (const auto& data : truncated_tags)
    {
        CAPTURE(data)
        for (const auto tag_handler :
                {
                    json::cbor_tag_handler_t::ignore, json::cbor_tag_handler_t::store
                })
        {
            CAPTURE(tag_handler)
            const auto result = json::from_cbor(data, true, false, tag_handler);
            CHECK(result.is_discarded());
        }
    }
}

TEST_CASE("issue #5676 - SAX parsing of CBOR tags")
{
    const json expected = json::binary({1, 2, 3}, 42);
    const auto cbor = json::to_cbor(expected);

    nlohmann::detail::json_sax_acceptor<json> acceptor;
    CHECK_FALSE(json::sax_parse(cbor, &acceptor, json::input_format_t::cbor));
    CHECK_FALSE(json::sax_parse(cbor, &acceptor, json::input_format_t::cbor,
                                true, false, false, json::cbor_tag_handler_t::error));

    CHECK(json::sax_parse(cbor, &acceptor, json::input_format_t::cbor,
                          true, false, false, json::cbor_tag_handler_t::ignore));

    json parsed;
    nlohmann::detail::json_sax_dom_parser<json, nlohmann::detail::string_input_adapter_type> sax(parsed);
    CHECK(json::sax_parse(cbor, &sax, json::input_format_t::cbor,
                          true, false, false, json::cbor_tag_handler_t::store));
    CHECK(parsed == expected);

    json iterator_parsed;
    nlohmann::detail::json_sax_dom_parser<json, nlohmann::detail::string_input_adapter_type> iterator_sax(iterator_parsed);
    CHECK(json::sax_parse(cbor.begin(), cbor.end(), &iterator_sax, json::input_format_t::cbor,
                          true, false, false, json::cbor_tag_handler_t::store));
    CHECK(iterator_parsed == expected);

#ifndef JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
    json span_parsed;
    nlohmann::detail::json_sax_dom_parser<json, nlohmann::detail::string_input_adapter_type> span_sax(span_parsed);
    CHECK(json::sax_parse(nlohmann::detail::span_input_adapter(cbor.data(), cbor.size()), &span_sax,
                          json::input_format_t::cbor, true, false, false, json::cbor_tag_handler_t::store));
    CHECK(span_parsed == expected);
#endif

    const std::string text = "null";
    CHECK(json::sax_parse(text, &acceptor, json::input_format_t::json,
                          true, false, false, json::cbor_tag_handler_t::store));
    CHECK(json::sax_parse(text.begin(), text.end(), &acceptor, json::input_format_t::json,
                          true, false, false, json::cbor_tag_handler_t::store));
#ifndef JSON_TEST_DEPRECATED_FUNCTIONS_DELETED
    CHECK(json::sax_parse(nlohmann::detail::span_input_adapter(text.data(), text.size()), &acceptor,
                          json::input_format_t::json, true, false, false, json::cbor_tag_handler_t::store));
#endif
}

TEST_CASE("issue #5402 - update(merge_objects=true) overwrites a primitive with an object")
{
    json t = {{"k", 1}};
    t.update(json{{"k", {{"x", 2}}}}, true);
    CHECK(t == json({{"k", {{"x", 2}}}}));

    json mixed = {{"keep", {{"a", 1}}}, {"replace", 1}};
    mixed.update(json{{"keep", {{"b", 2}}}, {"replace", {{"x", 2}}}}, true);
    CHECK(mixed == json({{"keep", {{"a", 1}, {"b", 2}}}, {"replace", {{"x", 2}}}}));
}


TEST_CASE("issue #5317 - nested indefinite-length CBOR string chunks are rejected")
{
    json _;
    CHECK_THROWS_WITH_AS(_ = json::from_cbor(std::vector<std::uint8_t>({0x7F, 0x7F, 0x61, 0x61, 0xFF, 0xFF})), "[json.exception.parse_error.113] parse error at byte 2: syntax error while parsing CBOR string: indefinite-length string is not allowed inside indefinite-length string; last byte: 0x7F", json::parse_error&);
    CHECK_THROWS_WITH_AS(_ = json::from_cbor(std::vector<std::uint8_t>({0x5F, 0x5F, 0x41, 0x61, 0xFF, 0xFF})), "[json.exception.parse_error.113] parse error at byte 2: syntax error while parsing CBOR binary: indefinite-length binary array is not allowed inside indefinite-length binary array; last byte: 0x5F", json::parse_error&);
    CHECK_THROWS_WITH_AS(_ = json::from_cbor(std::vector<std::uint8_t>({0xA1, 0x7F, 0x7F, 0xFF, 0xFF, 0x01})), "[json.exception.parse_error.113] parse error at byte 3: syntax error while parsing CBOR string: indefinite-length string is not allowed inside indefinite-length string; last byte: 0x7F", json::parse_error&);
}

TEST_CASE("issue #6237 - JSON Patch test compares object members regardless of order")
{
    const auto doc = ordered_json::parse(R"({"task":{"priority":1,"status":"open"}})");
    const auto patch = ordered_json::parse(R"([
      {"op":"test","path":"/task","value":{"status":"open","priority":1}},
      {"op":"replace","path":"/task/status","value":"closed"}
    ])");
    const auto result = doc.patch(patch);
    CHECK(result == ordered_json({{"task", {{"priority", 1}, {"status", "closed"}}}}));

    const auto nested_doc = ordered_json::parse(R"({"a":{"b":{"x":1,"y":2},"c":[{"m":1,"n":2}]}})");
    const auto nested_patch = ordered_json::parse(R"([
      {"op":"test","path":"/a","value":{"c":[{"n":2,"m":1}],"b":{"y":2,"x":1}}}
    ])");
    CHECK_NOTHROW(nested_doc.patch(nested_patch));

    const auto failing_values =
    {
        R"({"c":[{"m":1,"n":2}],"b":{"y":2,"x":1},"extra":true})",
        R"({"c":[{"m":1,"n":2}],"b":{"y":2,"z":1}})",
        R"({"c":[{"m":1,"n":2}],"b":{"y":2,"x":3}})",
        R"({"c":[{"m":1,"n":2},{"m":3,"n":4}],"b":{"y":2,"x":1}})",
        R"({"c":[{"m":1,"n":3}],"b":{"y":2,"x":1}})"
    };
    for (const char* value : failing_values)
    {
        const auto mismatched_patch = ordered_json::parse(
                                          std::string(R"([{"op":"test","path":"/a","value":)") + value + "}]");
        CHECK_THROWS_AS(nested_doc.patch(mismatched_patch), ordered_json::other_error);
    }

    const auto escaped_doc = ordered_json::parse(R"({"a/b":{"x":1,"y":2}})");
    const auto escaped_patch = ordered_json::parse(R"([
      {"op":"test","path":"/a~1b","value":{"y":2,"x":1}}
    ])");
    CHECK_NOTHROW(escaped_doc.patch(escaped_patch));

    CHECK_FALSE(ordered_json({{"a", 1}, {"b", 2}}) == ordered_json({{"b", 2}, {"a", 1}}));
}

TEST_CASE("issue #6237 - JSON Patch test on deeply nested values")
{
    const std::size_t depth = 2000;
    const std::string opening(depth, '[');
    const std::string closing(depth, ']');
    const std::string prefix = R"([{"op":"test","path":"","value":)";

    const std::string deep_doc = opening + "0" + closing;
    const auto doc = ordered_json::parse(deep_doc);
    const auto equal_patch = ordered_json::parse(prefix + deep_doc + "}]");
    CHECK_NOTHROW(doc.patch(equal_patch));

    const std::string other_doc = opening + "1" + closing;
    const auto unequal_patch = ordered_json::parse(prefix + other_doc + "}]");
    CHECK_THROWS_AS(doc.patch(unequal_patch), ordered_json::other_error);

    const std::size_t levels = 1000;
    std::string object_prefix;
    for (std::size_t i = 0; i < levels; ++i)
    {
        object_prefix += R"({"a":)";
    }
    const std::string object_closing(levels, '}');
    const auto object_doc = ordered_json::parse(object_prefix + R"({"x":1,"y":2})" + object_closing);
    const auto object_patch = ordered_json::parse(prefix + object_prefix + R"({"y":2,"x":1})" + object_closing + "}]");
    CHECK_NOTHROW(object_doc.patch(object_patch));

    const auto missing_patch = ordered_json::parse(prefix + object_prefix + R"({"y":2,"z":1})" + object_closing + "}]");
    CHECK_THROWS_AS(object_doc.patch(missing_patch), ordered_json::other_error);

    const auto changed_patch = ordered_json::parse(prefix + object_prefix + R"({"y":3,"x":1})" + object_closing + "}]");
    CHECK_THROWS_AS(object_doc.patch(changed_patch), ordered_json::other_error);
}

TEST_CASE("issue #6237 - JSON Patch test on large objects")
{
    const std::size_t members = 10000;
    const auto make_object = [&](const bool reversed)
    {
        std::string object = "{";
        for (std::size_t n = 0; n < members; ++n)
        {
            const std::size_t i = reversed ? members - 1 - n : n;
            if (n != 0)
            {
                object += ',';
            }
            object += R"("k)";
            object += std::to_string(i);
            object += R"(":)";
            object += std::to_string(i);
        }
        object += '}';
        return object;
    };

    const std::string value = make_object(false);
    const auto doc = ordered_json::parse(value);
    const auto prefix = std::string(R"([{"op":"test","path":"","value":)");

    const auto same_order_patch = ordered_json::parse(prefix + value + "}]");
    CHECK_NOTHROW(doc.patch(same_order_patch));

    const auto reversed_patch = ordered_json::parse(prefix + make_object(true) + "}]");
    CHECK_NOTHROW(doc.patch(reversed_patch));
}

namespace
{
// An object type without capacity(), so the ignore-order lookup uses find().
// Its comparator can reverse the enumeration order of two equal objects.
template<class Key>
class reverse_key_less
{
  public:
    explicit reverse_key_less(const bool reverse = false) noexcept
        : m_reverse(reverse)
    {}

    bool operator()(const Key& lhs, const Key& rhs) const
    {
        return m_reverse ? rhs < lhs : lhs < rhs;
    }

  private:
    bool m_reverse = false;
};

template<class Key, class Value, class Compare, class Allocator>
class unordered_object_type : public std::map<Key, Value, reverse_key_less<Key>, Allocator>
{
  public:
    using base_type = std::map<Key, Value, reverse_key_less<Key>, Allocator>;
    using base_type::base_type;

    friend bool operator==(const unordered_object_type& lhs, const unordered_object_type& rhs)
    {
        if (lhs.size() != rhs.size())
        {
            return false;
        }
        for (const auto& entry : lhs)
        {
            const auto it = rhs.find(entry.first);
            if (it == rhs.end() || !(it->second == entry.second))
            {
                return false;
            }
        }
        return true;
    }
};

using unordered_test_json = nlohmann::json::with_object_t<unordered_object_type>;

// key type whose < is case-insensitive but whose == is case-sensitive, so
// several keys can fall in one equivalence class of <
class case_key
{
  public:
    case_key() = default;
    case_key(const char* value)
        : m_value(value)
    {}
    case_key(std::string value)
        : m_value(std::move(value))
    {}

    operator std::string() const
    {
        return m_value;
    }

    const char* data() const noexcept
    {
        return m_value.data();
    }

    friend bool operator==(const case_key& lhs, const case_key& rhs)
    {
        return lhs.m_value == rhs.m_value;
    }

    friend bool operator!=(const case_key& lhs, const case_key& rhs)
    {
        return !(lhs == rhs);
    }

    friend bool operator<(const case_key& lhs, const case_key& rhs)
    {
        return std::lexicographical_compare(lhs.m_value.begin(), lhs.m_value.end(),
                                            rhs.m_value.begin(), rhs.m_value.end(),
                                            [](const unsigned char a, const unsigned char b)
        {
            return std::tolower(a) < std::tolower(b);
        });
    }

  private:
    std::string m_value;
};

// key type without operator<, so an ordered_map with this key uses find()
class no_less_key
{
  public:
    no_less_key() = default;
    no_less_key(const char* value)
        : m_value(value)
    {}
    no_less_key(std::string value)
        : m_value(std::move(value))
    {}

    operator std::string() const
    {
        return m_value;
    }

    const char* data() const noexcept
    {
        return m_value.data();
    }

    friend bool operator==(const no_less_key& lhs, const no_less_key& rhs)
    {
        return lhs.m_value == rhs.m_value;
    }

    friend bool operator!=(const no_less_key& lhs, const no_less_key& rhs)
    {
        return !(lhs == rhs);
    }

  private:
    std::string m_value;
};

template<class Key, class Value, class Compare, class Allocator>
using case_ordered_map = nlohmann::ordered_map<case_key, Value, Compare,
      typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const case_key, Value>>>;
      using case_test_json = nlohmann::json::with_object_t<case_ordered_map>;

      template<class Key, class Value, class Compare, class Allocator>
      using no_less_ordered_map = nlohmann::ordered_map<no_less_key, Value, Compare,
          typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const no_less_key, Value>>>;
          using no_less_test_json = nlohmann::json::with_object_t<no_less_ordered_map>;

          template<class Json>
          Json make_order_test_patch(Json value)
{
    using key_type = typename Json::object_t::key_type;
    Json operation = Json::object();
    operation[key_type("op")] = "test";
    operation[key_type("path")] = "";
    operation[key_type("value")] = std::move(value);
    Json patch = Json::array();
    patch.push_back(std::move(operation));
    return patch;
}

template<class Json>
Json wrap_in_arrays(Json value, const std::size_t depth)
{
    for (std::size_t i = 0; i < depth; ++i)
    {
        Json array = Json::array();
        array.push_back(std::move(value));
        value = std::move(array);
    }
    return value;
}
} // namespace

TEST_CASE("issue #6237 - JSON Patch test on an object type that uses find()")
{
    using key_type = unordered_test_json::object_t::key_type;
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const auto make_document = [](const bool reverse)
    {
        unordered_test_json doc = unordered_test_json::object_t(reverse_key_less<key_type>(reverse));
        doc[key_type("a")] = 1;
        doc[key_type("b")] = 2;
        return doc;
    };

    SECTION("below the recursion depth limit")
    {
        const auto doc = make_document(true);
        const auto value = make_document(false);
        const auto patch = make_order_test_patch(value);
        CHECK_NOTHROW(doc.patch(patch));

        unordered_test_json missing = unordered_test_json::object_t(reverse_key_less<key_type>(false));
        missing[key_type("a")] = 1;
        const auto failing_patch = make_order_test_patch(missing);
        CHECK_THROWS_AS(doc.patch(failing_patch), unordered_test_json::other_error);
    }

    SECTION("beyond the recursion depth limit")
    {
        const auto doc = wrap_in_arrays(make_document(true), beyond);
        const auto value = wrap_in_arrays(make_document(false), beyond);
        const auto patch = make_order_test_patch(value);
        CHECK_NOTHROW(doc.patch(patch));

        unordered_test_json missing = unordered_test_json::object_t(reverse_key_less<key_type>(false));
        missing[key_type("a")] = 1;
        const auto failing_patch = make_order_test_patch(wrap_in_arrays(missing, beyond));
        CHECK_THROWS_AS(doc.patch(failing_patch), unordered_test_json::other_error);
    }
}

TEST_CASE("issue #6237 - JSON Patch test on an ordered_map with a key type without operator<")
{
    using key_type = no_less_test_json::object_t::key_type;
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const auto make_document = [](const bool reverse)
    {
        no_less_test_json doc = no_less_test_json::object();
        if (reverse)
        {
            doc[key_type("b")] = 2;
            doc[key_type("a")] = 1;
        }
        else
        {
            doc[key_type("a")] = 1;
            doc[key_type("b")] = 2;
        }
        return doc;
    };

    SECTION("below the recursion depth limit")
    {
        const auto doc = make_document(true);
        const auto value = make_document(false);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(value)));
    }

    SECTION("beyond the recursion depth limit")
    {
        const auto doc = wrap_in_arrays(make_document(true), beyond);
        const auto value = wrap_in_arrays(make_document(false), beyond);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(value)));
    }
}

TEST_CASE("issue #6237 - JSON Patch test scans equivalent keys in an ordered_map")
{
    using key_type = case_test_json::object_t::key_type;
    const std::size_t beyond = nlohmann::detail::recursion_depth_limit() + 10;

    const auto make_document = [](const bool reverse, const int second)
    {
        case_test_json doc = case_test_json::object();
        if (reverse)
        {
            doc[key_type("a")] = second;
            doc[key_type("A")] = 1;
        }
        else
        {
            doc[key_type("A")] = 1;
            doc[key_type("a")] = second;
        }
        return doc;
    };

    SECTION("below the recursion depth limit")
    {
        const auto doc = make_document(false, 2);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(make_document(true, 2))));
        CHECK_THROWS_AS(doc.patch(make_order_test_patch(make_document(true, 3))), case_test_json::other_error);
    }

    SECTION("beyond the recursion depth limit")
    {
        const auto doc = wrap_in_arrays(make_document(false, 2), beyond);
        const auto value = wrap_in_arrays(make_document(true, 2), beyond);
        CHECK_NOTHROW(doc.patch(make_order_test_patch(value)));

        const auto failing = wrap_in_arrays(make_document(true, 3), beyond);
        CHECK_THROWS_AS(doc.patch(make_order_test_patch(failing)), case_test_json::other_error);
    }
}

#ifndef SKIP_TESTS_FOR_ENUM_SERIALIZATION
TEST_CASE("issue #6111 - Reading a map with enum keys from a wrong type says 'type must be array' although an object is accepted too")
{
    enum class color_t { red, green, blue };
    std::map<color_t, int> m;
    CHECK_THROWS_WITH_AS(nlohmann::json("invalid").get_to(m),
                         "[json.exception.type_error.302] type must be array or object, but is string", nlohmann::json::type_error&);
    CHECK_THROWS_WITH_AS(nlohmann::json(123).get_to(m),
                         "[json.exception.type_error.302] type must be array or object, but is number", nlohmann::json::type_error&);
}
#endif

#if defined(__MINGW32__) && (defined(__x86_64__) || defined(__i386__)) && (!defined(__clang__) || __clang_major__ < 19)
TEST_CASE("issue #6234 - <intrin.h> can be included after json.hpp with MinGW-w64")
{
    std::array<int, 4> regs {{}};
    __cpuid(regs.data(), 0);
    CHECK(regs[0] > 0);
}
#endif

DOCTEST_CLANG_SUPPRESS_WARNING_POP
