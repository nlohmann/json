//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// Rare inputs of json_view, with basic_json as the reference.

#include "doctest_compatibility.h"

#define JSON_TESTS_PRIVATE
#include <nlohmann/json_view.hpp>
using nlohmann::json;
using nlohmann::json_document;
using nlohmann::json_editable_document;
using nlohmann::json_editable_view;

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <sstream>
#include <streambuf>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
    #include <stdlib.h> // mkstemp // NOLINT(hicpp-deprecated-headers,modernize-deprecated-headers)
    #include <sys/types.h> // off_t
    #include <unistd.h>
#endif

// images are little-endian: there is no save() or load() elsewhere
#if !(defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
    #define JSON_VIEW_TEST_IMAGES 1
#else
    #define JSON_VIEW_TEST_IMAGES 0
#endif

namespace
{
// root() cannot be called for a temporary document
template<typename Document>
json value_of(const Document& document)
{
    return document.root().materialize();
}

// a document is accepted, and has the same value, as with basic_json; the
// input is passed with and without a null byte after it
void check_as_json(const std::string& text, bool comments = false, bool trailing_commas = false);
void check_as_json(const std::string& text, const bool comments, const bool trailing_commas)
{
    CAPTURE(text)
    const json expected = json::parse(text, nullptr, false, comments, trailing_commas);
    const std::vector<char> bytes(text.begin(), text.end());

    const json_document terminated = json_document::parse(text, false, comments, trailing_commas);
    const json_document unterminated = json_document::parse(bytes, false, comments, trailing_commas);
    CHECK(json_document::accept(text, comments, trailing_commas) == !expected.is_discarded());
    CHECK(json_document::accept(bytes, comments, trailing_commas) == !expected.is_discarded());
    REQUIRE(terminated.is_discarded() == expected.is_discarded());
    REQUIRE(unterminated.is_discarded() == expected.is_discarded());
    if (!expected.is_discarded())
    {
        CHECK(terminated.root().materialize() == expected);
        CHECK(unterminated.root().materialize() == expected);
        CHECK(terminated.root().dump() == expected.dump());
        CHECK(terminated.root().dump(2, ' ', true) == expected.dump(2, ' ', true));
#if JSON_VIEW_TEST_IMAGES
        CHECK(value_of(json_document::load(terminated.save())) == expected);
#endif
    }
}

// a stream buffer that does not know how much input is left
class unknown_size_buffer : public std::streambuf
{
  public:
    explicit unknown_size_buffer(std::string s) : text(std::move(s)) {}

  protected:
    int_type underflow() override
    {
        if (position == text.size())
        {
            return traits_type::eof();
        }
        current = text[position++];
        setg(&current, &current, &current + 1);
        return traits_type::to_int_type(current);
    }

  private:
    std::string text;
    std::size_t position = 0;
    char current = '\0';
};

// a stream buffer that claims to have more input than any string can hold
class wrong_size_buffer : public unknown_size_buffer
{
  public:
    using unknown_size_buffer::unknown_size_buffer;

  protected:
    std::streamsize showmanyc() override
    {
        return (std::numeric_limits<std::streamsize>::max)();
    }
};
} // namespace

TEST_CASE("json_view parser corner cases")
{
    SECTION("an input that ends right after an escape")
    {
        // check_as_json() parses a copy without a terminator, so that
        // AddressSanitizer reports a read behind it
        check_as_json("\"\\n");
    }

    SECTION("every character after a backslash")
    {
        for (int c = 1; c < 128; ++c)
        {
            const std::string escape = std::string("\\") + static_cast<char>(c);
            check_as_json("\"" + escape + "\"");
            check_as_json("\"a longer string before the escape " + escape + " and after it\"");
            check_as_json("{\"" + escape + "\": 1}");
        }
    }

    SECTION("surrogates")
    {
        for (const char* first :
                {"d7ff", "d800", "dbff", "dc00", "dfff", "e000"
                })
        {
            for (const char* second :
                    {"", "x", "\\n", "\\u0041", "\\ud7ff", "\\udbff", "\\udc00", "\\udfff", "\\ue000", "\\u12", "\\udc0g"
                    })
            {
                const std::string escape = std::string("\\u") + first + second;
                check_as_json("\"" + escape + "\"");
                check_as_json("\"\\n" + escape + "\"");
                check_as_json("{\"" + escape + "\": 1}");
            }
        }
    }

    SECTION("byte order marks")
    {
        for (const char* text :
                {"\xEF\xBB\xBF" "1", "\xEF\xBB\xBF", "\xEF\xBB" "1", "\xEF\xBB", "\xEF" "12", "\xEF", "\xEF\xBB" "12", "123"
                })
        {
            check_as_json(text);
        }
    }

    SECTION("whitespace and comments")
    {
        for (const char* text :
                {"[1, 2]", "[1, /**/ 2]", "[1, /**/2]", "[1, // c\n 2]", "[1, // c\r 2]", "[1, // c", "[1 /* * / **/, 2]", "[1, /* *", "[1, /*", "[1, /", "[1, / 2]", "{\"a\": /**/1}", "{\"a\": //\n1, }", "[ ]", "[ /**/ ]", "1 ", "1 //", "1 /**/", " "
                })
        {
            for (const bool comments :
                    {
                        false, true
                    })
            {
                check_as_json(text, comments, false);
                check_as_json(text, comments, true);
            }
        }

        // a null byte ends the input
        check_as_json(std::string("1 // a\0b", 8), true);
        check_as_json(std::string("1 /* a\0b */", 11), true);
    }

    SECTION("numbers with many digits")
    {
        for (const auto digits : std::vector<std::size_t> {15, 16, 17, 18, 19, 20, 254, 255, 256, 300})
        {
            const std::string many(digits, '1');
            check_as_json("0." + many);
            check_as_json("-1." + many);
            check_as_json(many + ".5");
            check_as_json(many + "e-300");
            check_as_json("[1." + many + ", 1." + std::string(digits, '0') + "]");
        }
    }

    SECTION("every character after a number")
    {
        for (int c = 1; c < 256; ++c)
        {
            const std::string after(1, static_cast<char>(c));
            check_as_json("1" + after + "5");
            check_as_json("1.5" + after + "5");
            check_as_json("[1" + after + "5]");
        }
    }

    SECTION("text that is not ASCII")
    {
        for (const char* text :
                {"\"\xC3\xA9\"", "\"\xE1\x80\x80\"", "\"\xE3\x81\x82\"", "\"\xED\x9F\xBF\"", "\"\xEF\xBF\xBD\"", "\"\xE0\xA0\x80\"", "\"\xF0\x9F\x98\x80\"", "\"\xE3\x81\"", "\"\xE3\"", "\"\xE3\x81x\"", "\"\xE3xx\""
                })
        {
            check_as_json(text);
        }
    }
}

TEST_CASE("json_view input corner cases")
{
    SECTION("arrays")
    {
        const std::array<char, 3> brackets = {{'[', '1', ']'}};
        CHECK(value_of(json_document::parse(brackets)) == json({1}));
        const char unterminated[] = {'[', '1', ']'}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        CHECK(value_of(json_document::parse(unterminated)) == json({1}));
        const unsigned char terminated[] = {'[', '1', ']', 0}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        // (rejected with JSON_STRICT_NUL_HANDLING)
        CHECK(json_document::parse(terminated, false).is_discarded() == !json::accept(terminated));
    }

    SECTION("empty input")
    {
        const std::vector<char> empty;
        CHECK_FALSE(json_document::accept(empty));
        CHECK(json_document::parse(empty.begin(), empty.end(), false).is_discarded());
        const char* const no_text = "";
        CHECK(json_document::parse(no_text, no_text, false).is_discarded());
        std::istringstream stream;
        CHECK_FALSE(json_document::accept(stream));
    }

    SECTION("stream of unknown size")
    {
        unknown_size_buffer buffer("[1, 2]");
        std::istream stream(&buffer);
        CHECK(value_of(json_document::parse(stream)) == json({1, 2}));

        // (libc++ allows longer strings than that on some targets)
        if (std::string().max_size() <= static_cast<std::size_t>((std::numeric_limits<std::streamsize>::max)()))
        {
            wrong_size_buffer wrong_buffer("[1, 2]");
            std::istream wrong_stream(&wrong_buffer);
            CHECK(value_of(json_document::parse(wrong_stream)) == json({1, 2}));
        }
    }

    SECTION("C streams")
    {
        std::FILE* const file = std::tmpfile(); // NOLINT(cppcoreguidelines-owning-memory)
        REQUIRE(file != nullptr);
        const std::string text = "[\"" + std::string(100000, 'x') + "\"]";
        CHECK(std::fwrite(text.data(), 1, text.size(), file) == text.size());
        CHECK(std::fseek(file, 0, SEEK_SET) == 0);
        CHECK(value_of(json_document::parse(file)) == json::parse(text));

        // the file is at its end now
        CHECK(json_document::parse(file, false).is_discarded());
        CHECK(std::fclose(file) == 0); // NOLINT(cppcoreguidelines-owning-memory)
    }

#if defined(__unix__) || defined(__APPLE__)
    SECTION("pipe")
    {
        // the size of the input is not known, and it arrives in parts
        std::array<int, 2> ends = {{-1, -1}};
        REQUIRE(::pipe(ends.data()) == 0); // NOLINT(android-cloexec-pipe)
        REQUIRE(::write(ends[1], "[1, 2]", 6) == 6);
        REQUIRE(::close(ends[1]) == 0);
        std::FILE* const file = ::fdopen(ends[0], "r");
        REQUIRE(file != nullptr);
        CHECK(value_of(json_document::parse(file)) == json({1, 2}));
        CHECK(std::fclose(file) == 0); // NOLINT(cppcoreguidelines-owning-memory)
    }

    SECTION("C stream of the largest file")
    {
        // The size of the file is only a hint, and must not be used if no
        // string can be that long. The file is sparse, and reading it fails at
        // once, as it is only open for writing. Not every file system supports
        // the size (with a 64-bit off_t, tmpfs does).
        const off_t size = (std::numeric_limits<off_t>::max)();
        for (const char* const pattern :
                {
                    "/dev/shm/json_view_XXXXXX", "/tmp/json_view_XXXXXX"
                })
        {
            std::string name = pattern;
            const int descriptor = ::mkstemp(&name[0]); // NOLINT(android-cloexec-mkstemp,readability-container-data-pointer): data() is const in C++11
            if (descriptor == -1)
            {
                continue;
            }
            CHECK(::close(descriptor) == 0);
            std::FILE* const file = std::fopen(name.c_str(), "w"); // NOLINT(cppcoreguidelines-owning-memory)
            CHECK(::unlink(name.c_str()) == 0);
            REQUIRE(file != nullptr);
            // (libc++ allows longer strings than that on some targets)
            if (::ftruncate(::fileno(file), size) == 0 && std::string().max_size() - 1 <= static_cast<std::uint64_t>(size))
            {
                CHECK(json_document::parse(file, false).is_discarded());
            }
            CHECK(std::fclose(file) == 0); // NOLINT(cppcoreguidelines-owning-memory)
        }
    }

    SECTION("C stream without a file")
    {
        std::string text = "[\"" + std::string(500000, 'x') + "\"]";
        std::FILE* const file = ::fmemopen(&text[0], text.size(), "r"); // NOLINT(cppcoreguidelines-owning-memory,readability-container-data-pointer): data() is const in C++11
        REQUIRE(file != nullptr);
        CHECK(value_of(json_document::parse(file)) == json::parse(text));
        CHECK(std::fclose(file) == 0); // NOLINT(cppcoreguidelines-owning-memory)
    }
#endif
}

TEST_CASE("json_view documents: storage corner cases")
{
    SECTION("owned and borrowed input")
    {
        const std::string text = "[1, 2]";
        CHECK_FALSE(json_document().owns_source());
        json_document d = json_document::parse(text);
        CHECK_FALSE(d.owns_source());
        d.read(std::string("[1, 2, 3]"));
        CHECK(d.owns_source());
        d.read(text);
        CHECK_FALSE(d.owns_source());
        std::istringstream stream(text);
        d.read(stream);
        CHECK(d.owns_source());
    }

    SECTION("shrink_to_fit")
    {
        std::string large = R"(["\n")";
        for (int i = 0; i < 5000; ++i)
        {
            large += R"(,{"a\t":[)" + std::to_string(i) + "]}";
        }
        large += "]";

        // the document keeps the capacity for the large text
        for (const char* text :
                {"1", R"([1,"\n"])", "[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40]"
                })
        {
            CAPTURE(text)
            json_document d = json_document::parse(large);
            d.read(text);
            const std::size_t before = d.memory_usage();
            d.shrink_to_fit();
            CHECK(d.memory_usage() < before);
            CHECK(d.root().materialize() == json::parse(text));
            d.shrink_to_fit();
            CHECK(d.root().materialize() == json::parse(text));
            d.read(large);
            CHECK(d.root().materialize() == json::parse(large));
        }

        // nothing is stored for a text that is rejected at its beginning
        json_document rejected = json_document::parse(large);
        rejected.read("", false);
        rejected.shrink_to_fit();
        CHECK(rejected.is_discarded());

        // edits refer to the index
        json_editable_document edited = json_editable_document::parse(large);
        edited.set(edited.root(), 0, "x");
        edited.shrink_to_fit();
        json expected = json::parse(large);
        expected[0] = "x";
        CHECK(edited.root().materialize() == expected);
        json_document().shrink_to_fit();
    }

#if JSON_VIEW_TEST_IMAGES
    SECTION("shrink_to_fit of a loaded image")
    {
        const json value = {{"a\n", "b\t"}, {"c", {1, 2.5}}};
        const std::string text = value.dump();
        json_document d = json_document::load(json_document::parse(text).save());
        d.shrink_to_fit();
        CHECK(d.root().materialize() == value);

        // the memory for decoded strings is still there after an image is loaded
        std::string escapes = "[";
        for (int i = 0; i < 100; ++i)
        {
            escapes += R"("\n\t\r",)";
        }
        escapes += "1]";
        json_document e = json_document::parse(escapes);
        e.read(R"(["\n"])");
        json_document loaded = json_document::load(e.save());
        loaded.shrink_to_fit();
        CHECK(loaded.root().materialize() == json({"\n"}));
    }
#endif
}

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("json_view edits: strings of 4 GiB")
{
    using nlohmann::detail::view::document_data;
    const std::unique_ptr<document_data, document_data::deleter> d(document_data::create(0));
    nlohmann::detail::view::editor<json, json_editable_view> edits(*d);

    const std::string text = "text";
    CHECK(edits.string_node(text.data(), text.size()).len == 4);

    // the length is checked before the text is read
    CHECK_THROWS_WITH_AS(edits.string_node(text.data(), 0xFFFFFFFFu), "[json.exception.out_of_range.416] strings of 4 GiB or more are not supported by json_document", json::out_of_range&);
}
#endif

TEST_CASE("json_view edits: corner cases")
{
    SECTION("numbers that are not finite")
    {
        const double infinity = std::numeric_limits<double>::infinity();
        const std::vector<double> values = {std::numeric_limits<double>::quiet_NaN(), infinity, -infinity, -1.0, 2.0, 1e300, -1.5};
        for (const double value : values)
        {
            CAPTURE(value)
            json_editable_document d = json_editable_document::parse("[1]");
            d.set(d.root(), 0, value);
            const json expected = {value};
            CHECK(d.root().dump() == expected.dump());
            CHECK(d.root().dump(2) == expected.dump(2));
            const std::string source = d.root().dump(-1, ' ', false, json_editable_view::number_format::source);
            CHECK(value_of(json_document::parse(source)) == json::parse(expected.dump()));
            const bool equal = !std::isnan(value);
            CHECK((json(d.root()[0].get<double>()) == json(value)) == equal);
            CHECK((d.root().materialize() == expected) == equal);
            CHECK((d.root() == expected) == equal);
            CHECK((d.root() == d.root()) == equal); // NOLINT(misc-redundant-expression)

#if JSON_VIEW_TEST_IMAGES
            // infinity and NaN become null
            CHECK(value_of(json_editable_document::load(d.save())) == json::parse(expected.dump()));
#endif

            // copies of the value
            json_editable_document copy = json_editable_document::parse("[1]");
            copy.push_back(copy.root(), d.root()[0]);
            CHECK(copy.root().dump() == json({1, value}).dump());
        }
    }

    SECTION("equal numbers with different text")
    {
        const std::vector<std::string> texts = {"[1.5]", "[1.50]", "[15e-1]", "[0.15e1]", "[1.6]", "[1]", "[1.0]", "[\"1.5\"]", "[nul]", "[1.5,2]"};
        for (const auto& a : texts)
        {
            for (const auto& b : texts)
            {
                CAPTURE(a)
                CAPTURE(b)
                const json_editable_document x = json_editable_document::parse(a, false);
                const json_editable_document y = json_editable_document::parse(b, false);
                const json_document z = json_document::parse(b, false);
                const json expected_x = json::parse(a, nullptr, false);
                const json expected_y = json::parse(b, nullptr, false);
                CHECK((x.root() == y.root()) == (expected_x == expected_y));
                CHECK((x.root() == z.root()) == (expected_x == expected_y));
                CHECK((x.root() == expected_y) == (expected_x == expected_y));
            }
        }
    }

    SECTION("back() of edited arrays and objects")
    {
        json_editable_document d = json_editable_document::parse(R"({"a": [1, 2], "b": 3})");
        d.set(d.root(), "c", 4);
        CHECK(d.root().back() == 4);
        d.push_back(d.root()["a"], 5);
        CHECK(d.root()["a"].back() == 5);
        CHECK(d.root().dump() == R"({"a":[1,2,5],"b":3,"c":4})");
    }

    SECTION("scalars of every type replace every type")
    {
        const std::vector<json> values = {nullptr, true, false, -1, 1u, 1.5, "s", "\n", json::array(), json::object(), {1, {2}}, {{"a", {{"b", 1}}}}};
        json document = json::array();
        for (const auto& value : values)
        {
            document.push_back(value);
        }
        const std::string text = document.dump();

        for (std::size_t to = 0; to < values.size(); ++to)
        {
            for (std::size_t from = 0; from < values.size(); ++from)
            {
                CAPTURE(to)
                CAPTURE(from)
                json expected = document;
                expected[to] = document[from];
                json_editable_document by_view = json_editable_document::parse(text);
                by_view.set(by_view.root(), to, by_view.root()[from]);
                CHECK(by_view.root().materialize() == expected);
                json_editable_document by_value = json_editable_document::parse(text);
                by_value.set(by_value.root(), to, values[from]);
                CHECK(by_value.root().materialize() == expected);
#if JSON_VIEW_TEST_IMAGES
                CHECK(value_of(json_document::load(by_value.save())) == expected);
#endif
            }
        }
    }

    SECTION("a document without a value cannot be edited")
    {
        const json_editable_document other = json_editable_document::parse("[1]");
        json_editable_document discarded = json_editable_document::parse("[1", false);
        REQUIRE(discarded.is_discarded());
        CHECK_THROWS_AS(discarded.set(other.root(), 2), json::invalid_iterator&);
        json_editable_document empty;
        CHECK_THROWS_AS(empty.set(other.root(), 2), json::invalid_iterator&);
    }

    SECTION("values that cannot be stored")
    {
        json_editable_document d = json_editable_document::parse("[1]");
        CHECK_THROWS_AS(d.set(d.root(), 0, json::binary({1})), json::type_error&);
        CHECK_THROWS_AS(d.set(d.root(), 0, json(json::value_t::discarded)), json::type_error&);
        CHECK(d.root().dump() == "[1]");
    }

    SECTION("nested below the recursion limit after edits")
    {
        json_editable_document d = json_editable_document::parse("[]");
        json expected = json::array();
        json* innermost = &expected;
        auto view = d.root();
        for (int i = 0; i < 100; ++i)
        {
            view = d.push_back(view, json::array({i}));
            innermost->push_back(json::array({i}));
            innermost = &innermost->back();
        }
        CHECK(d.root().materialize() == expected);
        CHECK(d.root().dump() == expected.dump());
#if JSON_VIEW_TEST_IMAGES
        CHECK(value_of(json_document::load(d.save())) == expected);
#endif
    }
    SECTION("assignment to a value of a container that is no longer in the document")
    {
        for (const bool new_value :
                {
                    false, true
                })
        {
            CAPTURE(new_value)
            json_editable_document d = json_editable_document::parse("[[1, [2, 3], [4, 5], 6], 7]");
            if (new_value)
            {
                d.set(d.root(), 0, json({1, {2, 3}, {4, 5}, 6}));
            }
            const auto dropped = d.root()[0];
            const auto inner = dropped[2];
            d.set(d.root(), 0, "x");
            d.set(inner, 8);
            CHECK(inner == 8);
            CHECK(d.root().dump() == R"(["x",7])");
        }

        // the same for a value that is erased from a new array
        json_editable_document d = json_editable_document::parse("[]");
        const auto pushed = d.push_back(d.root(), json({{1, {2, 3}, {4, 5}}, 6}));
        const auto inner = pushed[0][2];
        d.erase(pushed, 0);
        d.set(inner, 8);
        CHECK(inner == 8);
        CHECK(d.root().dump() == "[[6]]");
    }

    SECTION("a container after new containers replaced by a scalar")
    {
        // new values are stored apart from the parsed ones, before or after them
        for (int count = 0; count < 20; ++count)
        {
            CAPTURE(count)
            json expected = json::parse("[[[1, 2], 3], {\"a\": [4]}]");
            json_editable_document d = json_editable_document::parse(expected.dump());
            for (int i = 0; i < count; ++i)
            {
                const json value = json::array({json::array({i, json::array({i})}), std::vector<int>(static_cast<std::size_t>(i * 50), i)});
                d.insert(d.root(), 0, value);
                expected.insert(expected.begin(), value);
            }
            const auto last = static_cast<std::size_t>(count);
            d.set(d.root()[last][0], "x");
            expected[last][0] = "x";
            d.set(d.root()[last + 1]["a"], 5);
            expected[last + 1]["a"] = 5;
            for (std::size_t i = 0; i < last; ++i)
            {
                // within a new value
                d.set(d.root()[i][0][1], i);
                expected[i][0][1] = i;
            }
            CHECK(d.root().materialize() == expected);
            CHECK(d.root().dump() == expected.dump());
        }
    }
}

TEST_CASE("json_view comparison of deeply nested documents")
{
    // the difference is within, at, and beyond the levels that are compared first
    for (const int depth :
            {
                1, 2, 5, 10, 30, 63, 64, 65, 100, 127, 128, 129, 200
            })
    {
        CAPTURE(depth)
        for (const bool object :
                {
                    false, true
                })
        {
            CAPTURE(object)
            const auto nest = [&](const std::string & innermost)
            {
                const std::string opening = object ? R"({"a":1.5,"b":)" : "[1.5,";
                const std::string closing = object ? R"(,"c":"x"})" : R"(,"x"])";
                std::string result;
                for (int i = 0; i < depth; ++i)
                {
                    result += opening;
                }
                result += innermost;
                for (int i = 0; i < depth; ++i)
                {
                    result += closing;
                }
                return result;
            };

            const std::vector<std::string> innermost = {"[1.5,2.5]", "[1.5,3.5]", "[1.5]", "{\"a\":1}", "{\"b\":1}", "1", "1.0", "\"1\""};
            for (const auto& a : innermost)
            {
                for (const auto& b : innermost)
                {
                    CAPTURE(a)
                    CAPTURE(b)
                    const std::string text_a = nest(a);
                    const std::string text_b = nest(b);
                    const bool expected = json::parse(a) == json::parse(b);
                    const json_document x = json_document::parse(text_a);
                    const json_document y = json_document::parse(text_b);
                    const json_editable_document z = json_editable_document::parse(text_b);
                    const json_editable_document w = json_editable_document::parse(text_a);
                    CHECK((x.root() == y.root()) == expected);
                    CHECK((x.root() == z.root()) == expected);
                    CHECK((w.root() == z.root()) == expected);
                }
            }
        }
    }
}

TEST_CASE("json_view dump of numbers with 16 and 17 digits")
{
    for (const char* token :
            {"123456789012345.0", "1234567890123456.0", "123456789012345.6", "100000000000000.0", "1000000000000000.0", "12345678901234.50", "123456789012.0000", "1.500000000000000", "0.3000000000000000", "-1234567890123456.0", "1.234567890123450", "12.34567890123000"
            })
    {
        std::string array = "[";
        for (int i = 0; i < 20; ++i)
        {
            array += token;
            array += ',';
        }
        array += "1]";
        check_as_json(token);
        check_as_json(array);
    }
}

TEST_CASE("json_view: scanning empty tokens")
{
    // the callers check the length before
    const std::array<unsigned char, 4> text = {{'1', '.', '5', 0}};
    nlohmann::detail::view::number_token token{};
    CHECK_FALSE(nlohmann::detail::view::scan_number_token(text.data(), 0, token));
    CHECK_FALSE(nlohmann::detail::view::plain_float_token(text.data(), 0, 0x0101));
    CHECK(nlohmann::detail::view::plain_float_token(text.data(), 3, 0x0101));

    const char* const empty = "";
    std::size_t int_digits = 0;
    std::size_t frac_digits = 0;
    CHECK_FALSE(nlohmann::detail::view::float_token_layout(empty, empty, int_digits, frac_digits));

    const std::array<unsigned char, 2> other = {{'2', 0}};
    CHECK(nlohmann::detail::view::same_short_bytes(text.data(), other.data(), 0));
    CHECK(nlohmann::detail::view::same_short_bytes(text.data(), text.data(), 1));
    CHECK_FALSE(nlohmann::detail::view::same_short_bytes(text.data(), other.data(), 1));
}

TEST_CASE("json_view: number of object indexes")
{
    using nlohmann::detail::view::document_data;
    const std::unique_ptr<document_data, document_data::deleter> data(document_data::create(0));
    nlohmann::detail::view::node object{};
    object.kind = nlohmann::detail::view::node_kind::object;

    // the number of an index has 16 bits: no index beyond that
    data->indexes.resize(0xFFFFu);
    nlohmann::detail::view::build_object_index(*data, &object);
    CHECK(data->indexes.size() == 0xFFFFu);
    CHECK(data->index_slots.empty());
}

TEST_CASE("json_view: integers as index")
{
    using nlohmann::detail::view::to_index;

    // with the size_t of a 32-bit platform, a 64-bit integer may not fit
    constexpr auto none = (std::numeric_limits<std::uint32_t>::max)();
    CHECK(to_index<std::uint32_t>(std::int64_t{7}) == 7);
    CHECK(to_index<std::uint32_t>(std::int64_t{-1}) == none);
    CHECK(to_index<std::uint32_t>(std::int64_t{0x100000007}) == none);
    CHECK(to_index<std::uint32_t>(std::uint64_t{0x100000007}) == none);
}

// (the Windows C runtime fails ungetc() before the first read)
#if !defined(_WIN32)
TEST_CASE("json_view: file without a position")
{
    // ungetc() at the beginning of a file: ftell() can fail
    std::FILE* const file = std::tmpfile(); // NOLINT(cppcoreguidelines-owning-memory)
    REQUIRE(file != nullptr);
    CHECK(std::fputs("1,2]", file) >= 0);
    std::rewind(file); // NOLINT(bugprone-unsafe-functions,cert-err33-c,cert-msc24-c,cert-msc33-c)
    CHECK(std::ungetc('[', file) == '[');
    const json_document document = json_document::parse(file);
    CHECK(document.root().dump() == "[1,2]");
    static_cast<void>(std::fclose(file)); // NOLINT(cppcoreguidelines-owning-memory)
}
#endif

TEST_CASE("json_view corner cases: functions that no document needs")
{
    // parse_failure is thrown by a parser of JSON, which has no binary values
    nlohmann::detail::view::throwing_sax<json> sax;
    json::binary_t binary;
    CHECK(sax.binary(binary));

    // a view has no binary values
    const json_document document = json_document::parse("1");
    CHECK(nlohmann::detail::binary_value(document.root()).empty());
}

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("json_view corner cases: an error that parse() does not find")
{
    // the view would report its own failure
    const std::string text = "[\n1]";
    nlohmann::detail::view::parse_failure failure;
    failure.offset = 2;
    CHECK_THROWS_WITH_AS(nlohmann::detail::view::throw_parse_failure<json>(failure, text.data(), text.size(), false, false),
                         "[json.exception.parse_error.101] parse error at line 2, column 1: syntax error while parsing value", json::parse_error&);
}
#endif
