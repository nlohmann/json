//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

// the library undefines its configuration macros at the end of the header
#if defined(JSON_DISABLE_STREAM_BULK_SCAN) && JSON_DISABLE_STREAM_BULK_SCAN
    #define TEST_STREAM_BULK_SCAN 0
#else
    #define TEST_STREAM_BULK_SCAN 1
#endif

#include <nlohmann/json.hpp>
using nlohmann::json;

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <istream>
#include <limits>
#include <list>
#include <memory>
#include <random>
#include <sstream>
#include <streambuf>
#include <string>
#include <utility>
#include <vector>

// The lexer scans the characters in the get area of a std::istream's
// streambuf directly instead of reading them one at a time. These tests pin
// that this is not observable: for any get area size - including a streambuf
// without a get area, which still takes the character-at-a-time path - the
// parsed values, the exception messages (including the "last read" token),
// the stream state, and the characters left in the stream are the same. See
// unit-stream-bulk-scan-disabled.cpp for JSON_DISABLE_STREAM_BULK_SCAN.

namespace
{
// A streambuf that serves its input in get areas of a fixed size, so that
// tokens, numbers, UTF-8 sequences, and indentation cross the end of the get
// area at every possible offset. With a size of 0, it keeps no get area at all
// and serves every character from underflow()/uflow().
class chunked_streambuf : public std::streambuf
{
  public:
    // The first @a unbuffered characters are served without a get area, the
    // rest in get areas of @a chunk_size.
    chunked_streambuf(std::string s, std::size_t chunk_size, std::size_t unbuffered = 0)
        : m_data(std::move(s)), m_chunk_size(chunk_size), m_unbuffered(unbuffered)
    {}

  protected:
    int_type underflow() override
    {
        if (m_chunk_size == 0 || m_pos < m_unbuffered)
        {
            return m_pos < m_data.size() ? traits_type::to_int_type(m_data[m_pos]) : traits_type::eof();
        }
        if (gptr() < egptr())
        {
            return traits_type::to_int_type(*gptr());
        }
        // the previous get area has been consumed
        m_pos += static_cast<std::size_t>(egptr() - eback());
        if (m_pos >= m_data.size())
        {
            setg(nullptr, nullptr, nullptr);
            return traits_type::eof();
        }
        char* const begin = &m_data[m_pos];
        setg(begin, begin, begin + (std::min)(m_chunk_size, m_data.size() - m_pos));
        return traits_type::to_int_type(*gptr());
    }

    int_type uflow() override
    {
        if (m_chunk_size == 0 || m_pos < m_unbuffered)
        {
            return m_pos < m_data.size() ? traits_type::to_int_type(m_data[m_pos++]) : traits_type::eof();
        }
        return std::streambuf::uflow();
    }

  private:
    std::string m_data;
    std::size_t m_pos = 0;
    std::size_t m_chunk_size;
    std::size_t m_unbuffered;
};

#if TEST_STREAM_BULK_SCAN
// A streambuf that claims a get area of several gigabytes, of which only the
// first bytes exist. It is only used to move the read position of the adapter,
// never to read beyond them, so that skipping more than gbump() can bump at
// once can be tested without allocating that much.
class oversized_get_area_streambuf : public std::streambuf
{
  public:
    explicit oversized_get_area_streambuf(std::size_t claimed_size)
    {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        setg(m_data.data(), m_data.data(), m_data.data() + claimed_size);
    }

    // Give the get area back its real size, so that the adapter may read the
    // character at the read position when it is destroyed (with
    // JSON_PRECISE_STREAM_POSITION, it consumes the last character returned).
    void restore_get_area()
    {
        setg(m_data.data(), m_data.data(), m_data.data() + m_data.size());
    }

  private:
    std::array<char, 8> m_data{{'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}};
};

#endif

// A streambuf that can give up its get area at any time, as std::filebuf does
// when it is asked for the position. Every get area has memory of its own, so
// that sanitizers detect the use of an earlier one.
class replacing_streambuf : public std::streambuf
{
  public:
    replacing_streambuf(std::string s, std::size_t area_size)
        : m_data(std::move(s)), m_area_size(area_size)
    {}

    // the next character read stays the same
    void drop_get_area()
    {
        m_next -= static_cast<std::size_t>(egptr() - gptr());
        setg(nullptr, nullptr, nullptr);
        m_area.reset();
    }

    void replace_get_area()
    {
        drop_get_area();
        static_cast<void>(sgetc());
    }

  protected:
    int_type underflow() override
    {
        if (gptr() != egptr())
        {
            return traits_type::to_int_type(*gptr());
        }
        if (m_next == m_data.size())
        {
            return traits_type::eof();
        }
        const std::size_t size = (std::min)(m_area_size, m_data.size() - m_next);
        m_area.reset(new char[size]); // NOLINT(cppcoreguidelines-owning-memory)
        std::copy_n(m_data.data() + m_next, size, m_area.get());
        m_next += size;
        setg(m_area.get(), m_area.get(), m_area.get() + size);
        return traits_type::to_int_type(*gptr());
    }

  private:
    std::string m_data;
    std::size_t m_area_size;
    std::size_t m_next = 0; // the first character after the get area
    std::unique_ptr<char[]> m_area{}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays,readability-redundant-member-init)
};

// A SAX handler that writes down all events and calls a function after each of
// them, as user code that looks at the input while it is parsed
template<typename Function>
class recording_sax : public nlohmann::json_sax<json>
{
  public:
    recording_sax(std::string& events, Function function)
        : m_events(events), m_function(std::move(function))
    {}

    bool null() override
    {
        return record("null");
    }
    bool boolean(bool val) override
    {
        return record(val ? "true" : "false");
    }
    bool number_integer(number_integer_t val) override
    {
        return record(std::to_string(val));
    }
    bool number_unsigned(number_unsigned_t val) override
    {
        return record(std::to_string(val));
    }
    bool number_float(number_float_t /*val*/, const string_t& s) override
    {
        return record(s);
    }
    bool string(string_t& val) override
    {
        return record(val);
    }
    bool binary(binary_t& /*val*/) override
    {
        return record("binary");
    }
    bool start_object(std::size_t /*elements*/) override
    {
        return record("{");
    }
    bool key(string_t& val) override
    {
        return record(val);
    }
    bool end_object() override
    {
        return record("}");
    }
    bool start_array(std::size_t /*elements*/) override
    {
        return record("[");
    }
    bool end_array() override
    {
        return record("]");
    }
    bool parse_error(std::size_t position, const std::string& /*last_token*/, const nlohmann::detail::exception& ex) override
    {
        // without the text read since the last token: it is incomplete if the
        // input was moved in between
        const std::string message = ex.what();
        m_events += std::to_string(position) + "|" + message.substr(0, message.find("; last read: ")) + "|";
        return false;
    }

  private:
    bool record(const std::string& event)
    {
        m_events += event + "|";
        m_function();
        return true;
    }

    std::string& m_events;
    Function m_function;
};

template<typename Input, typename Function>
std::string sax_events(Input&& input, Function function, json::input_format_t format = json::input_format_t::json)
{
    std::string events;
    recording_sax<Function> sax(events, std::move(function));
    const bool result = json::sax_parse(std::forward<Input>(input), &sax, format);
    return events + (result ? "accepted" : "rejected");
}

// valid and invalid inputs: tokens and whitespace after a callback, with and
// without a number whose end is only known from the next character
std::vector<std::string> inputs_for_callbacks()
{
    return
    {
        R"([10, 20, {"a": [30, 40]}, 50, ")" + std::string(100, 'x') + "\", 60]",
        "[1,\n          2,\n          -3 ,\n          4.5e1\n          ]",
        R"([true, null, "a", {}, [], {"b": false}])",
        "10",
        "10 ",
        "[10, x]",
        "[10, 20 x]",
        "[1-2]",
        "[10-",
        "[1,\n          2           truncated]",
        R"({"a": 10 "b": 20})",
        R"(["a" ")" + std::string(50, 'b') + "\"]",
        "[1, 2",
        "[1, 2] 3"
    };
}

// how a test reads from the stream
enum class read_mode
{
    extract,         // up to four times operator>>, as for concatenated values
    parse,           // json::parse(stream)
    parse_lenient,   // json::parse(stream) with comments
};

// Read @a input from a chunked_streambuf and describe everything observable:
// the values or the exception, the stream state after each value, and the
// characters left in the stream.
std::string observe(const std::string& input, std::size_t chunk_size, read_mode mode, std::size_t unbuffered = 0)
{
    chunked_streambuf buf(input, chunk_size, unbuffered);
    std::istream is(&buf);
    std::string result;
    for (int i = 0; i < 4; ++i)
    {
        json j;
        try
        {
            if (mode == read_mode::extract)
            {
                is >> j;
            }
            else
            {
                j = json::parse(is, nullptr, true, mode == read_mode::parse_lenient);
            }
            result += "value " + j.dump() + "; state " + std::to_string(static_cast<unsigned int>(is.rdstate())) + "\n";
        }
        catch (const json::exception& e)
        {
            result += std::string("exception ") + e.what() + "\n";
            break;
        }
        if (mode != read_mode::extract)
        {
            break;
        }
        is.clear();
    }

    is.clear();
    result += "remaining ";
    char c = 0;
    while (is.get(c))
    {
        result += c;
    }
    return result;
}

// get area sizes that put every boundary everywhere in short inputs, plus one
// that holds most inputs completely
std::vector<std::size_t> chunk_sizes()
{
    return {1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 64, 4096};
}

// valid and invalid inputs covering every token type and every bulk path:
// strings (plain runs, escapes, UTF-8), numbers (all grammar parts, too large
// for an integer), and indentation
std::vector<std::string> corpus()
{
    return
    {
        // numbers, terminated in every way
        "0", "-0", "123", "-123", "1.5", "-1.5e+10", "2E-3", "123456789012345678901234567890",
        "18446744073709551615", "18446744073709551616", "-9223372036854775809",
        "123 456", "123,456", "123]", "1true", "42\nfoo", "1.25e3}", "7\t8\r9",
        // malformed numbers
        "1.", "-", "1e", "1e+", "01", "-a", "1.x", "1ee5",
        // strings
        R"("")", R"("abc")", R"("a long string with a run of ordinary characters to scan in bulk")",
        R"("escapes \" \\ \/ \b \f \n \r \t é 😀")",
        "\"UTF-8: \xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80 done\"",
        // malformed strings
        R"("unterminated)", "\"control\x01character\"", "\"ill-formed \xc3\x28 UTF-8\"", R"("bad \x escape")",
        R"("\ud800 lone surrogate")",
        // literals
        "true", "false", "null", "tru", "nul", "falsey", "[true,false,null]", "nulL", "truex", "[fals e]", "t",
        "true1", "null null", "[false]",
        // structures
        "[]", "{}", "[1,2,3]", R"({"a":1,"b":[true,false,null],"c":{"d":"e"}})", "[1,]", R"({"a" 1})", "[[[[[]]]]]",
        // pretty-printed
        "{\n    \"key\": [\n        1,\n        -2.5,\n        \"three\"\n    ]\n}",
        "[\n                                \"deep\"\n                                ]",
        "{\n    \"a\": 1,\n    \"b\": 2x\n}",
        // concatenated values and whitespace
        "1 2 3", R"("a""b")", "[1][2]", "{}{}", " \n\t 42 \n\t ", "",
        // comments (only accepted by parse_lenient)
        "/* comment */ 1", "// comment\n[1, /* c */ 2]",
        // byte order mark
        "\xef\xbb\xbf[1]",
    };
}
}  // namespace

TEST_CASE("parsing from a std::istream scans the get area in bulk")
{
#if !defined(JSON_NOEXCEPTION)
    SECTION("results do not depend on the get area")
    {
        const std::vector<read_mode> read_modes = {read_mode::extract, read_mode::parse, read_mode::parse_lenient};
        for (const auto& input : corpus())
        {
            for (const read_mode mode : read_modes)
            {
                // no get area: the character-at-a-time path
                const std::string expected = observe(input, 0, mode);
                for (const std::size_t chunk_size : chunk_sizes())
                {
                    CAPTURE(input)
                    CAPTURE(chunk_size)
                    CAPTURE(static_cast<int>(mode))
                    CHECK(observe(input, chunk_size, mode) == expected);
                }
            }
        }
    }

    SECTION("results do not depend on a get area that appears late")
    {
        // the first characters come without a get area, then the streambuf
        // starts to use one: the token that is read at that point is complete
        for (const auto& input : corpus())
        {
            const std::string expected = observe(input, 0, read_mode::extract);
            for (const std::size_t unbuffered :
                    {
                        1u, 2u, 3u, 5u, 8u, 13u, 21u
                    })
            {
                for (const std::size_t chunk_size :
                        {
                            1u, 2u, 3u, 7u, 64u
                        })
                {
                    CAPTURE(input)
                    CAPTURE(unbuffered)
                    CAPTURE(chunk_size)
                    CHECK(observe(input, chunk_size, read_mode::extract, unbuffered) == expected);
                }
            }
        }
    }
#endif // !defined(JSON_NOEXCEPTION)

    SECTION("values are the same as when parsing from a string")
    {
        const std::string input = R"({"name": "nlohmann::json", "numbers": [1, -2, 3.5, 4e10, 18446744073709551615],)"
                                  "\n    \"text\": \"caf\xc3\xa9 \\u00e9 \\\"quoted\\\"\", \"nested\": [[{}], [[]]], \"flags\": [true, false, null]}";
        const json expected = json::parse(input);
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(input, chunk_size);
            std::istream is(&buf);
            CHECK(json::parse(is) == expected);
        }

        std::istringstream ss(input);
        CHECK(json::parse(ss) == expected);
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("a token that spans several get areas is reported completely")
    {
        // the error is found after the string has crossed many get areas; the
        // token string holds everything since the start of the last token
        const std::string input = R"(["this string is longer than every get area", tru])";
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(input, chunk_size);
            std::istream is(&buf);
            json j;
            CHECK_THROWS_WITH_AS(is >> j,
                                 "[json.exception.parse_error.101] parse error at line 1, column 50: syntax error while parsing value - invalid literal; last read: '\"this string is longer than every get area\", tru]'",
                                 json::parse_error&);
        }

        const std::string unterminated = R"("this string is longer than every get area)";
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(unterminated, chunk_size);
            std::istream is(&buf);
            json j;
            CHECK_THROWS_WITH_AS(is >> j,
                                 "[json.exception.parse_error.101] parse error at line 1, column 43: syntax error while parsing value - invalid string: missing closing quote; last read: '\"this string is longer than every get area'",
                                 json::parse_error&);
        }
    }

    SECTION("an error before the first token reports everything read")
    {
        chunked_streambuf buf("  \n  x", 2);
        std::istream is(&buf);
        json j;
        CHECK_THROWS_WITH_AS(is >> j,
                             "[json.exception.parse_error.101] parse error at line 2, column 3: syntax error while parsing value - invalid literal; last read: '  <U+000A>  x'",
                             json::parse_error&);
    }

    SECTION("lines and columns are counted across get areas")
    {
        const std::string input = "[\n    1,\n    \"two\",\n    3.0,\n    x\n]";
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(input, chunk_size);
            std::istream is(&buf);
            json j;
            CHECK_THROWS_WITH_AS(is >> j,
                                 "[json.exception.parse_error.101] parse error at line 5, column 5: syntax error while parsing value - invalid literal; last read: '3.0,<U+000A>    x'",
                                 json::parse_error&);
        }
    }

#endif // !defined(JSON_NOEXCEPTION)

    SECTION("many values from one stream")
    {
        std::string input;
        for (int i = 0; i < 200; ++i)
        {
            input += R"({"id":)" + std::to_string(i) + R"(,"name":"user)" + std::to_string(i) + R"(","score":)" + std::to_string(i) + ".5}\n";
            input += std::to_string(i * 7919) + "\n";
        }

        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(input, chunk_size);
            std::istream is(&buf);
            json j;
            int count = 0;
            while (!(is >> std::ws).eof())
            {
                is >> j;
                if (count % 2 == 0)
                {
                    CHECK(j["id"] == count / 2);
                }
                else
                {
                    CHECK(j == (count / 2) * 7919);
                }
                ++count;
            }
            CHECK(count == 400);
        }
    }

    SECTION("the stream can be used after parsing")
    {
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(R"({"a": "some text"} trailing words 42)", chunk_size);
            std::istream is(&buf);
            json j;
            is >> j;
            CHECK(j == json({{"a", "some text"}}));

            std::string word;
            int number = 0;
            is >> word;
            CHECK(word == "trailing");
            is >> word >> number;
            CHECK(word == "words");
            CHECK(number == 42);
        }
    }

    SECTION("std::stringstream and std::ifstream")
    {
        const std::string input = R"([1, 2.5, "three", {"four": [true, null]}] 5)";

        std::stringstream ss(input);
        json j1;
        json j2;
        ss >> j1 >> j2;
        CHECK(j1 == json::parse(R"([1, 2.5, "three", {"four": [true, null]}])"));
        CHECK(j2 == 5);
        CHECK(ss.eof());

        // a file name of its own for every run: the test runs for several C++
        // standards and configurations at the same time, in the same directory
        std::random_device rd;
        const std::string temp_name = "unit-stream-bulk-scan-" + std::to_string(rd()) + ".tmp";
        const char* const filename = temp_name.c_str();
        {
            std::ofstream file(filename);
            file << input;
        }
        {
            std::ifstream file(filename);
            json k1;
            json k2;
            file >> k1 >> k2;
            CHECK(k1 == j1);
            CHECK(k2 == j2);
        }
        static_cast<void>(std::remove(filename));
    }

    SECTION("binary formats read from a stream")
    {
        const json j = {{"string", std::string(300, 'x')}, {"array", {1, 2, 3}}, {"number", 1.5}};
        const std::vector<std::uint8_t> cbor = json::to_cbor(j);
        const std::string bytes(reinterpret_cast<const char*>(cbor.data()), cbor.size());
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(bytes, chunk_size);
            std::istream is(&buf);
            CHECK(json::from_cbor(is) == j);
        }
    }

#if TEST_STREAM_BULK_SCAN
    SECTION("the adapter keeps no token unless the lexer starts one")
    {
        // the binary readers read through the same adapter, but never start a
        // token; refilling the get area must then not collect the input
        chunked_streambuf buf(std::string(1000, 'x'), 7);
        std::istream is(&buf);
        nlohmann::detail::input_stream_adapter ia(is);
        for (int i = 0; i < 1000; ++i)
        {
            CHECK(ia.get_character() == 'x');
        }

        std::vector<char> token;
        ia.copy_token(token, false);
        CHECK(token.empty());
    }

#if SIZE_MAX > UINT32_MAX
    // a get area larger than an int needs a 64-bit std::size_t (checked by the
    // preprocessor, as a constant condition triggers MSVC's C4127)
    SECTION("skipping more characters than gbump() takes at once")
    {
        // gbump() takes an int, but a get area can be larger
        const std::size_t claimed = std::size_t{3} << 30u;
        oversized_get_area_streambuf buf(claimed);
        if (static_cast<std::size_t>(buf.in_avail()) != claimed)
        {
            // a standard library whose streambuf stores the size of the get
            // area in an int (MSVC)
            MESSAGE("a get area larger than an int is not supported");
        }
        else
        {
            std::istream is(&buf);
            nlohmann::detail::input_stream_adapter ia(is);
            CHECK(ia.get_character() == 'a');
            CHECK(ia.bulk_remaining() == claimed - 1);

            const std::size_t skipped = static_cast<std::size_t>((std::numeric_limits<int>::max)()) + 10;
            ia.bulk_skip(skipped);
            CHECK(ia.bulk_remaining() == claimed - 1 - skipped);

            ia.bulk_skip(ia.bulk_remaining());
            CHECK(ia.bulk_remaining() == 0);

            buf.restore_get_area();
        }
    }
#endif
#endif

    SECTION("SAX parsing from a stream")
    {
        const std::string input = R"({"a": [1, "two", 3.5]} rest)";
        for (const std::size_t chunk_size : chunk_sizes())
        {
            CAPTURE(chunk_size)
            chunked_streambuf buf(input, chunk_size);
            std::istream is(&buf);
            json j;
            nlohmann::detail::json_sax_dom_parser<json, nlohmann::detail::string_input_adapter_type> sax(j);
            CHECK(json::sax_parse(is, &sax, json::input_format_t::json, false));
            CHECK(j == json::parse(R"({"a": [1, "two", 3.5]})"));
        }
    }
}

TEST_CASE("callbacks may move the input that is parsed")
{
    const std::vector<std::string> inputs = inputs_for_callbacks();
    const std::vector<std::size_t> area_sizes = {1, 2, 3, 5, 7, 16, 1000};

    SECTION("the get area is replaced in a SAX handler")
    {
        for (const std::string& input : inputs)
        {
            CAPTURE(input)
            for (const std::size_t area_size : area_sizes)
            {
                CAPTURE(area_size)
                replacing_streambuf expected_buf(input, area_size);
                std::istream expected_is(&expected_buf);
                const std::string expected = sax_events(expected_is, [] {});

                replacing_streambuf dropping_buf(input, area_size);
                std::istream dropping_is(&dropping_buf);
                CHECK(sax_events(dropping_is, [&dropping_buf]
                {
                    dropping_buf.drop_get_area();
                }) == expected);

                replacing_streambuf buf(input, area_size);
                std::istream is(&buf);
                CHECK(sax_events(is, [&buf]
                {
                    buf.replace_get_area();
                }) == expected);
            }
        }
    }

    SECTION("the get area is replaced in a parser callback")
    {
        const std::string& input = inputs.front();
        for (const std::size_t area_size : area_sizes)
        {
            CAPTURE(area_size)
            replacing_streambuf buf(input, area_size);
            std::istream is(&buf);
            CHECK(json::parse(is, [&buf](int /*depth*/, json::parse_event_t /*event*/, json& /*parsed*/)
            {
                buf.replace_get_area();
                return true;
            }) == json::parse(input));
        }
    }

    SECTION("binary formats")
    {
        json numbers = json::array();
        json floats = json::array();
        for (int i = 0; i < 3000; ++i)
        {
            numbers.push_back(100000 + i);
            floats.push_back(i + 0.5);
        }
        const json value = {{"numbers", numbers}, {"floats", floats}, {"strings", {"a", std::string(300, 'b')}}, {"small", {1, 2, -3}}};

        using bytes = std::vector<std::uint8_t>;
        const std::vector<std::pair<json::input_format_t, bytes>> documents =
        {
            {json::input_format_t::cbor, json::to_cbor(value)},
            {json::input_format_t::msgpack, json::to_msgpack(value)},
            {json::input_format_t::bson, json::to_bson(value)},
            {json::input_format_t::bon8, json::to_bon8(value)},
            {json::input_format_t::ubjson, json::to_ubjson(value)},
            {json::input_format_t::bjdata, json::to_bjdata(value)},
            // optimized arrays of numbers are read in a loop of their own
            {json::input_format_t::ubjson, json::to_ubjson(value, true, true)},
            {json::input_format_t::bjdata, json::to_bjdata(value, true, true)}
        };

        std::random_device rd;
        const std::string name = "unit-stream-bulk-scan-binary-" + std::to_string(rd()) + ".tmp";
        for (const auto& document : documents)
        {
            const json::input_format_t format = document.first;
            CAPTURE(static_cast<int>(format))
            const std::string input(document.second.begin(), document.second.end());
            const std::string expected = sax_events(document.second, [] {}, format);

            const std::vector<std::size_t> binary_area_sizes = {7, 1000, input.size()};
            for (const std::size_t area_size : binary_area_sizes)
            {
                CAPTURE(area_size)
                replacing_streambuf buf(input, area_size);
                std::istream is(&buf);
                const bool same = sax_events(is, [&buf]
                {
                    buf.replace_get_area();
                }, format) == expected;
                CHECK(same);
            }

            {
                std::ofstream file(name, std::ios::binary);
                file << input;
            }
            std::ifstream is(name, std::ios::binary);
            const bool same = sax_events(is, [&is]
            {
                static_cast<void>(is.tellg());
            }, format) == expected;
            CHECK(same);

            std::FILE* const file = std::fopen(name.c_str(), "rb"); // NOLINT(cppcoreguidelines-owning-memory)
            REQUIRE(file != nullptr);
            const bool same_file = sax_events(file, [file]
            {
                static_cast<void>(std::ftell(file));
            }, format) == expected;
            CHECK(same_file);
            static_cast<void>(std::fclose(file)); // NOLINT(cppcoreguidelines-owning-memory)
        }
        static_cast<void>(std::remove(name.c_str()));
    }

    SECTION("a SAX handler moves the input to another character")
    {
        // the comma after the first number was read before the input changes:
        // it is not in the new get area
        std::istringstream is("[1,2]");
        int calls = 0;
        const std::string events = sax_events(is, [&is, &calls]
        {
            ++calls;
            if (calls == 2)
            {
                is.str("7,8]");
            }
        });
        CHECK(events.substr(0, 4) == "[|1|");
    }

    SECTION("std::ifstream")
    {
        std::random_device rd;
        const std::string name = "unit-stream-bulk-scan-callback-" + std::to_string(rd()) + ".tmp";
        for (const std::string& input : inputs)
        {
            CAPTURE(input)
            {
                std::ofstream file(name, std::ios::binary);
                file << input;
            }
            std::ifstream expected_is(name, std::ios::binary);
            const std::string expected = sax_events(expected_is, [] {});

            std::ifstream tellg_is(name, std::ios::binary);
            CHECK(sax_events(tellg_is, [&tellg_is]
            {
                static_cast<void>(tellg_is.tellg());
            }) == expected);

            std::ifstream seekg_is(name, std::ios::binary);
            CHECK(sax_events(seekg_is, [&seekg_is]
            {
                seekg_is.seekg(0, std::ios::cur);
            }) == expected);
        }
        static_cast<void>(std::remove(name.c_str()));
    }
}

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("line and column of an error are the same for streams and strings")
{
    // The lexer counts the lines and columns of a stream while it reads, but
    // finds them in the text for contiguous input. An "!" at each position of
    // texts with line breaks in every place - between tokens, right after a
    // number (where the character that ends the number is given back), several
    // in a row, and inside comments - must yield the same message.
    const auto message = [](const std::function<json()>& parse)
    {
        try
        {
            return parse().dump();
        }
        catch (const json::parse_error& e)
        {
            return std::to_string(e.byte) + " " + e.what();
        }
    };

    const std::vector<std::string> texts =
    {
        "\n1\n",
        "[1\n,\n\n-2.5e3\n\n\n,true\n,\r\n\"ab\"\r\n]\n\n",
        "{\n\"a\"\n:\n12\n,\"b\":{\n\n\"c\":0\n}\n}\n",
        "/* a\nb */[ // c\n1/*\n\n*/\n,2// d\n\n]",
        "\xEF\xBB\xBF\n[\n  7\n]",
    };

    std::string mismatches;
    for (const auto& text : texts)
    {
        for (std::size_t pos = 0; pos <= text.size(); ++pos)
        {
            for (const std::string& inserted : std::vector<std::string> {"", "!", "\n!", "!\n", "\"\n", "5\n!", "5\n\n6"})
            {
                // without an insertion, the text ends at pos
                const std::string input = text.substr(0, pos) + inserted + (inserted.empty() ? "" : text.substr(pos));
                for (const bool ignore_comments : std::vector<bool> {false, true})
                {
                    const std::string expected = message([&]()
                    {
                        return json::parse(input, nullptr, true, ignore_comments);
                    });

                    for (const std::size_t chunk_size :
                            {
                                0u, 1u, 2u, 5u, 8u, 64u
                            })
                    {
                        const std::string actual = message([&]()
                        {
                            chunked_streambuf buf(input, chunk_size);
                            std::istream is(&buf);
                            return json::parse(is, nullptr, true, ignore_comments);
                        });
                        if (actual != expected)
                        {
                            mismatches.append("chunk size ").append(std::to_string(chunk_size)).append(": ").append(actual).append("\nexpected: ").append(expected).append("\n");
                        }
                    }

                    // iterators that are not contiguous
                    const std::list<char> chars(input.begin(), input.end());
                    const std::string actual = message([&]()
                    {
                        return json::parse(chars.begin(), chars.end(), nullptr, true, ignore_comments);
                    });
                    if (actual != expected)
                    {
                        mismatches.append("list: ").append(actual).append("\nexpected: ").append(expected).append("\n");
                    }
                }
            }
        }
    }
    CHECK(mismatches == "");

    // the position after a line break was given back
    std::istringstream stream("[1\n\n2]");
    json _;
    CHECK_THROWS_WITH_AS(_ = json::parse(stream), "[json.exception.parse_error.101] parse error at line 3, column 1: syntax error while parsing array - unexpected number literal; expected ']'", json::parse_error&);
}
#endif // !defined(JSON_NOEXCEPTION)

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("arrays and objects are the same for every size of the get area")
{
    // a get area may end anywhere: in or after a string that contains commas and
    // brackets, in a number, between a key and its colon, or in whitespace
    const std::vector<std::string> documents =
    {
        R"({"a": 1, "b": [1, 2.5, -3e2, [], {}, [ ], { }], "c,]}": {"d": "x, y] z}", "e": null},"f":true ,"g" : false})",
        "{\n  \"id\": 123456789,\n  \"text\": \"a, \\\"b\\\" [c] {d}\",\n  \"list\": [\n    1,\n    2,\n\n    {\n      \"k\": \"v\"\n    }\n  ],\t\"z\":  0\r\n}\n",
        R"([[1.25,2.5],[3.75,4],[[[]]],[[[5]]], "long string without any structure at all in it", [], 7])",
        "[" + std::string(20, ' ') + "1 ," + std::string(20, ' ') + "2" + std::string(20, ' ') + "]" + std::string(9, ' '),
        std::string(70, '[') + R"({"a":[1,2]})" + std::string(70, ']')
    };
    std::string mismatches;
    const auto check = [&mismatches](const std::string & input)
    {
        const std::string expected = observe(input, 0, read_mode::extract);
        for (std::size_t chunk_size = 16; chunk_size <= input.size() + 1; ++chunk_size)
        {
            if (observe(input, chunk_size, read_mode::extract) != expected)
            {
                mismatches.append("chunk size ").append(std::to_string(chunk_size)).append(": ").append(input).append("\n");
            }
        }
    };

    for (const auto& document : documents)
    {
        check(document);
        for (std::size_t i = 1; i < document.size(); i += 3)
        {
            // cut off, and with a character that doesn't belong there
            check(document.substr(0, i));
            check(document.substr(0, i) + ",]:\"x"[i % 5] + document.substr(i));
        }
    }
    CHECK(mismatches == "");
}
#endif // !defined(JSON_NOEXCEPTION)
