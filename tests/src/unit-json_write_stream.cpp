//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// basic_json::write_to() with a stream: whatever the size of the buffer, the
// chunks passed on must add up to what dump() writes.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <ios>
#include <map>
#include <ostream>
#include <sstream>
#include <streambuf>
#include <string>
#include <vector>

namespace json_write_stream_test
{
// the generated functions have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
struct Empty {};
NLOHMANN_JSON_TYPE(Empty)

struct Item
{
    std::string text = "{},[]\"\n";
    std::vector<int> numbers{1, -20, 300};
    std::map<std::string, std::vector<std::string>> map{{"", {}}, {"k\"", {"a", ""}}};
};
NLOHMANN_JSON_TYPE(Item, text, numbers, map)

struct OnItem : Item
{
    std::vector<Item> items = std::vector<Item>(2);
    Empty empty{};
};
NLOHMANN_JSON_TYPE(OnItem, options(base(Item)), (items, "the \"items\""), empty)

struct OnEmpty : Empty
{
    int x = 1;
};
NLOHMANN_JSON_TYPE(OnEmpty, options(base(Empty)), x)

struct OnlyEmpty : Empty {};
NLOHMANN_JSON_TYPE(OnlyEmpty, options(base(Empty)))

// a base that makes no object: its text is taken back, so it must not be passed on
struct ArrayBase
{
    std::vector<int> a = std::vector<int>(50, 7);
};
template<typename BasicJsonType>
void to_json(BasicJsonType& j, const ArrayBase& b)
{
    j = b.a;
}
struct OnArray : ArrayBase {};
NLOHMANN_JSON_TYPE(OnArray, options(base(ArrayBase), only_serialize))
struct OnOnArray : OnArray {};
NLOHMANN_JSON_TYPE(OnOnArray, options(base(OnArray), only_serialize))

struct NullBase {};
template<typename BasicJsonType>
void to_json(BasicJsonType& j, const NullBase& /*unused*/) noexcept
{
    j = nullptr;
}
struct OnNull : NullBase
{
    std::string s = "text";
};
NLOHMANN_JSON_TYPE(OnNull, options(base(NullBase), only_serialize), s)

struct All
{
    OnItem on_item{};
    OnEmpty on_empty{};
    OnlyEmpty only_empty{};
    OnOnArray on_array{};
    OnNull on_null{};
    std::vector<std::vector<Empty>> nested = std::vector<std::vector<Empty>>(3, std::vector<Empty>(1));
    nlohmann::json value = nlohmann::json::array({1, "two", nullptr, {{"three", 3.5}}});
};
NLOHMANN_JSON_TYPE(All, options(only_serialize), on_item, on_empty, only_empty, on_array, on_null, nested, value)
// NOLINTEND(misc-use-internal-linkage)

// every kind of base and container behind a text whose length the test chooses
struct Padded
{
    std::vector<int> pad{}; // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    std::string shift{};    // NOLINT(readability-redundant-member-init) for GCC's -Weffc++
    All all{};
};
// NOLINTBEGIN(misc-use-internal-linkage)
NLOHMANN_JSON_TYPE(Padded, options(only_serialize), pad, shift, all)
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_write_stream_test

namespace
{
/// write @a v through a buffer of @a size bytes (which grows if it has to)
template<typename Json, typename T>
std::string in_chunks(const T& v, const std::size_t size)
{
    std::string buffer(size, '\0');
    std::string result;
    nlohmann::detail::output_string_adapter<char> sink(result);
    nlohmann::detail::basic_json_writer<Json> w(buffer, sink);
    w.value(v);
    w.finish_sink();
    return result;
}

/// a stream buffer that keeps only the sizes of what it gets
class counting_buffer : public std::streambuf
{
  public:
    std::size_t total = 0;
    std::size_t largest = 0;

  protected:
    std::streamsize xsputn(const char* /*unused*/, std::streamsize n) override
    {
        total += static_cast<std::size_t>(n);
        largest = (std::max)(largest, static_cast<std::size_t>(n));
        return n;
    }
};
} // namespace

TEST_CASE_TEMPLATE("write_to() a stream", Json, nlohmann::json, nlohmann::ordered_json)
{
    using namespace json_write_stream_test; // NOLINT(google-build-using-namespace)

    SECTION("the chunks add up to the text for any size of the buffer")
    {
        const All all = All();
        const std::string expected = Json::write(all);
        CHECK(nlohmann::json::parse(expected) == nlohmann::json(all));
        CHECK(nlohmann::ordered_json::write(all) == nlohmann::ordered_json(all).dump());
        for (std::size_t size = 2; size < 200; ++size)
        {
            CAPTURE(size)
            CHECK(in_chunks<Json>(all, size) == expected);
        }
        CHECK(in_chunks<Json>(std::vector<OnOnArray>(5), 16) == Json(std::vector<OnOnArray>(5)).dump());
        CHECK(in_chunks<Json>(std::vector<std::vector<std::vector<int>>>(300), 7) == Json(std::vector<std::vector<std::vector<int>>>(300)).dump());
    }

    SECTION("streams")
    {
        std::ostringstream o;
        o << "x";
        Json::write_to(o, All());
        CHECK(o.str() == "x" + Json::write(All()));

        o.str("");
        Json::write_to(o, 42);
        Json::write_to(o, std::string("a\n"));
        CHECK(o.str() == "42\"a\\n\"");
    }

    SECTION("the output is not collected first")
    {
        const std::vector<OnItem> many(5000);
        counting_buffer b;
        std::ostream o(&b);
        Json::write_to(o, many);
        CHECK(b.total == Json::write(many).size());
        CHECK(b.largest <= nlohmann::detail::write_buffer_size);
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("exceptions")
    {
        std::vector<std::string> v(10000, "some text");
        v.emplace_back("ok \xff");
        std::ostringstream o;
        CHECK_THROWS_WITH_AS(Json::write_to(o, v), "[json.exception.type_error.316] invalid UTF-8 byte at index 3: 0xFF", typename Json::type_error&);
        // what was passed on before stays in the stream
        CHECK(!o.str().empty());
        v.pop_back();
        CHECK(Json::write(v).compare(0, o.str().size(), o.str()) == 0);
    }
#endif
}

TEST_CASE_TEMPLATE("write_to() a stream around the sizes of its buffers", Json, nlohmann::json, nlohmann::ordered_json)
{
    using namespace json_write_stream_test; // NOLINT(google-build-using-namespace)
    // write_to() collects the first 4096 bytes on the stack, then up to 16384
    // in a string, which it passes on whenever it is full. The ends of both are
    // moved over every byte of a value with all kinds of bases.
    const std::string all = Json::write(All());
    Padded value;
    std::size_t mismatches = 0;
    std::size_t first_mismatch = 0;
    for (const std::size_t around :
            {
                std::size_t{4096}, std::size_t{16384}
            })
    {
        CHECK(all.size() + 200 < around);
        for (std::size_t offset = around - all.size() - 200; offset < around + 50; ++offset)
        {
            // the value starts at about this offset: each number takes two bytes
            value.pad.assign(offset / 2, 1);
            value.shift.assign(offset % 2, 'x');
            std::string expected = R"({"pad":[1)";
            for (std::size_t i = 1; i < value.pad.size(); ++i)
            {
                expected += ",1";
            }
            expected += R"(],"shift":")" + value.shift + R"(","all":)" + all + "}";

            std::ostringstream o;
            Json::write_to(o, value);
            if (o.str() != expected && mismatches++ == 0)
            {
                first_mismatch = offset;
            }
        }
    }
    CAPTURE(first_mismatch)
    CHECK(mismatches == 0);

#if !defined(JSON_NOEXCEPTION)
    // a short text is not passed on before it is complete
    for (const std::size_t numbers :
            {
                0u, 100u, 2040u, 2100u, 7000u
            })
    {
        CAPTURE(numbers)
        value.pad.assign(numbers, 1);
        value.shift = "ok \xff";
        std::ostringstream o;
        CHECK_THROWS_WITH_AS(Json::write_to(o, value), "[json.exception.type_error.316] invalid UTF-8 byte at index 3: 0xFF", typename Json::type_error&);
        CHECK(o.str().empty());
    }
#endif
}

TEST_CASE_TEMPLATE("write_to() a string around the size of the stack buffer", Json, nlohmann::json, nlohmann::ordered_json)
{
    // a value that is no class is collected in 4096 bytes on the stack, and in
    // the string itself when they are full
    std::size_t mismatches = 0;
    for (const std::string& prefix :
            {
                std::string(), std::string("ab"), std::string(5000, 'p')
            })
    {
        for (const std::size_t around :
                {
                    std::size_t{256}, std::size_t{4096}, std::size_t{8192}, std::size_t{16384}
                })
        {
            for (std::size_t length = around - 40; length < around + 10; ++length)
            {
                const std::string text(length, 'x');
                const char* const c_string = text.c_str();
                std::string out = prefix;
                Json::write_to(out, c_string);
                mismatches += out == prefix + '"' + text + '"' ? 0u : 1u; // NOLINT(performance-inefficient-string-concatenation)
#if !defined(JSON_NOEXCEPTION)
                // an error leaves the string as it was
                const std::string invalid = text + '\xFF';
                const char* const invalid_c_string = invalid.c_str();
                out = prefix;
                CHECK_THROWS_AS(Json::write_to(out, invalid_c_string), typename Json::type_error&);
                mismatches += out == prefix ? 0u : 1u;
#endif
            }
        }
        std::array<int, 3000> numbers{};
        numbers.fill(-123456);
        int c_array[3000]; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        std::copy(numbers.begin(), numbers.end(), c_array);
        std::string out = prefix;
        Json::write_to(out, c_array);
        mismatches += out == prefix + Json(numbers).dump() ? 0u : 1u;
    }
    CHECK(mismatches == 0);
}
