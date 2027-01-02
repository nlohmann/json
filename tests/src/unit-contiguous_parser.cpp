//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// parse() and accept() read text in one block of memory with
// detail::contiguous_parser, and everything else (here: std::list iterators)
// with the lexer's byte path. These tests check that the two agree on every
// input: the same value, with the same number types and float bits, or the
// same exception with the same message.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;
using nlohmann::ordered_json;

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <list>
#include <map>
#include <random>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace
{

/// the value with its number types and float bits; below 100 levels, the
/// library's dump() (whose recursion is bounded) describes the rest
template<typename Json>
std::string describe_value(const Json& j, int depth = 0)
{
    std::string out;
    if (depth >= 100)
    {
        out = j.dump();
        return out;
    }
    switch (j.type())
    {
        case Json::value_t::number_float:
        {
            const double d = j.template get<double>();
            std::uint64_t bits = 0;
            std::memcpy(&bits, &d, sizeof(bits));
            out += "f" + std::to_string(bits);
            break;
        }
        case Json::value_t::number_integer:
            out += "i" + j.dump();
            break;
        case Json::value_t::number_unsigned:
            out += "u" + j.dump();
            break;
        case Json::value_t::array:
            out += "[";
            for (const auto& e : j)
            {
                out += describe_value(e, depth + 1) + ",";
            }
            out += "]";
            break;
        case Json::value_t::object:
            out += "{";
            for (auto it = j.begin(); it != j.end(); ++it)
            {
                out += Json(it.key()).dump() + ":" + describe_value(it.value(), depth + 1) + ",";
            }
            out += "}";
            break;
        case Json::value_t::null:
        case Json::value_t::boolean:
        case Json::value_t::string:
        case Json::value_t::binary:
        case Json::value_t::discarded:
        default:
            out += j.dump();
            break;
    }
    return out;
}

#if !defined(JSON_NOEXCEPTION)
template<typename Json, typename Parse>
std::string outcome(Parse parse)
{
    try
    {
        return describe_value(parse());
    }
    catch (const typename Json::exception& e)
    {
        return std::string("exception: ") + e.what();
    }
}
#endif

/// every SAX event with its values, the text of float tokens, and the parse
/// error with its position, token and message; returns false after
/// @a stop_after events (to stop the parse)
class event_log : public nlohmann::json_sax<json>
{
  public:
    explicit event_log(std::size_t stop_after_ = static_cast<std::size_t>(-1), bool continue_after_error_ = false)
        : stop_after(stop_after_), continue_after_error(continue_after_error_)
    {}

    bool null() override
    {
        return add("null");
    }
    bool boolean(bool val) override
    {
        return add(val ? "true" : "false");
    }
    bool number_integer(number_integer_t val) override
    {
        return add("i" + std::to_string(val));
    }
    bool number_unsigned(number_unsigned_t val) override
    {
        return add("u" + std::to_string(val));
    }
    bool number_float(number_float_t val, const string_t& s) override
    {
        std::uint64_t bits = 0;
        std::memcpy(&bits, &val, sizeof(bits));
        return add("f" + std::to_string(bits) + " " + s);
    }
    bool string(string_t& val) override
    {
        return add("s" + val);
    }
    bool binary(binary_t& /*val*/) override
    {
        return add("binary");
    }
    bool start_object(std::size_t elements) override
    {
        return add("{" + std::to_string(elements));
    }
    bool key(string_t& val) override
    {
        return add("k" + val);
    }
    bool end_object() override
    {
        return add("}");
    }
    bool start_array(std::size_t elements) override
    {
        return add("[" + std::to_string(elements));
    }
    bool end_array() override
    {
        return add("]");
    }
    bool parse_error(std::size_t position, const std::string& last_token, const nlohmann::detail::exception& ex) override
    {
        events.push_back("error " + std::to_string(position) + " " + last_token + " " + ex.what());
        return continue_after_error;
    }

    const std::vector<std::string>& log() const noexcept
    {
        return events;
    }

  private:
    bool add(const std::string& event)
    {
        events.push_back(event);
        return events.size() != stop_after;
    }

    std::vector<std::string> events {}; // NOLINT(readability-redundant-member-init)
    std::size_t stop_after;
    bool continue_after_error;
};

/// sax_parse() of the contiguous path against the byte path, also with a
/// handler that stops the parse
void check_same_events(const std::string& text, const std::list<char>& bytes)
{
    for (const std::size_t stop_after :
            {
                static_cast<std::size_t>(-1), std::size_t{1}, std::size_t{3}
            })
    {
        CAPTURE(stop_after)
        event_log contiguous(stop_after);
        event_log byte_path(stop_after);
        const bool r1 = json::sax_parse(text, &contiguous);
        const bool r2 = json::sax_parse(bytes.begin(), bytes.end(), &byte_path);
        CHECK(r1 == r2);
        CHECK(contiguous.log() == byte_path.log());
    }
    // a handler that asks to go on after an error (the default parser then
    // reports what follows, e.g., the missing end of the input)
    event_log contiguous(static_cast<std::size_t>(-1), true);
    event_log byte_path(static_cast<std::size_t>(-1), true);
    const bool r1 = json::sax_parse(text, &contiguous);
    const bool r2 = json::sax_parse(bytes.begin(), bytes.end(), &byte_path);
    CHECK(r1 == r2);
    CHECK(contiguous.log() == byte_path.log());
}

/// the contiguous path (a std::string) against the byte path (std::list iterators)
template<typename Json>
void check_same(const std::string& text)
{
    CAPTURE(text)
    const std::list<char> bytes(text.begin(), text.end());

#if !defined(JSON_NOEXCEPTION)
    // with exceptions: the value, or the same exception for both
    const std::string contiguous = outcome<Json>([&]
    {
        return Json::parse(text);
    });
    const std::string byte_path = outcome<Json>([&]
    {
        return Json::parse(bytes.begin(), bytes.end());
    });
    CHECK(contiguous == byte_path);
#endif

    // without exceptions: the value, or discarded for both
    const Json c = Json::parse(text, nullptr, false);
    const Json b = Json::parse(bytes.begin(), bytes.end(), nullptr, false);
    CHECK(c.is_discarded() == b.is_discarded());

    CHECK(Json::accept(text) == Json::accept(bytes.begin(), bytes.end()));
    if (std::is_same<Json, json>::value)
    {
        check_same_events(text, bytes);
    }
    // a pointer range without a terminating NUL
    std::vector<char> exact(text.begin(), text.end());
    if (!exact.empty())
    {
        CHECK(Json::accept(exact.data(), exact.data() + exact.size()) == Json::accept(bytes.begin(), bytes.end()));
    }
}

void check_both(const std::string& text)
{
    check_same<json>(text);
    check_same<ordered_json>(text);
}

/// counts its live instances, so that a value that is replaced or moved from
/// without being destroyed shows up
struct counted_base
{
    static std::int64_t& live() noexcept
    {
        static std::int64_t count = 0;
        return count;
    }
    counted_base() noexcept
    {
        ++live();
    }
    counted_base(const counted_base& /*unused*/) noexcept
    {
        ++live();
    }
    counted_base(counted_base&& /*unused*/) noexcept
    {
        ++live();
    }
    counted_base& operator=(const counted_base&) = default;
    counted_base& operator=(counted_base&&) = default;
    ~counted_base()
    {
        --live();
    }
};

using counted_json = json::with_base_class_t<counted_base>;

/// parse() of an object against inserting the members one by one with
/// operator[]; @a members are pairs of a key and the text of a value
template<typename Json>
void check_members(const std::vector<std::pair<std::string, std::string>>& members)
{
    std::string text = "{";
    for (const auto& member : members)
    {
        text += (text.size() == 1 ? "\"" : ",\"") + member.first + "\":" + member.second;
    }
    text += "}";
    CAPTURE(text)

    const std::int64_t before = counted_base::live();
    {
        Json expected = Json::object();
        for (const auto& member : members)
        {
            expected[member.first] = Json::parse(member.second);
        }
        const Json parsed = Json::parse(text);
        CHECK(parsed == expected);
        CHECK(parsed.dump() == expected.dump());
        // the object as an element, and as a member
        const Json in_array = Json::parse("[0," + text + ",{\"o\":" + text + "}]");
        CHECK(in_array.at(1).dump() == expected.dump());
        CHECK(in_array.at(2).at("o").dump() == expected.dump());
    }
    CHECK(counted_base::live() == before);
}

/// arrays with @a size elements, parsed and built with push_back
template<typename Json>
void check_array_of_size(const std::size_t size)
{
    CAPTURE(size)
    const std::int64_t before = counted_base::live();
    {
        // numbers, strings that do not fit into the string object, and
        // containers (all of which are moved when the elements are)
        for (int kind = 0; kind < 3; ++kind)
        {
            CAPTURE(kind)
            Json expected = Json::array();
            std::string text = "[";
            for (std::size_t i = 0; i < size; ++i)
            {
                const std::string number = std::to_string(i);
                Json element = i;
                if (kind == 1)
                {
                    element = "a string that is too long to be stored in place " + number;
                }
                else if (kind == 2)
                {
                    element = i % 2 == 0 ? Json({{"key", number}}) : Json::array({i, "x"});
                }
                text += (i == 0 ? "" : ",") + element.dump();
                expected.push_back(std::move(element));
            }
            const Json parsed = Json::parse(text + "]");
            CHECK((parsed == expected));
            // an error after the elements, with and without a closing bracket
            for (const char* const tail :
                    {"", ",x]", " 1]", "}"
                    })
            {
                CAPTURE(tail)
                CHECK(Json::parse(text + tail, nullptr, false).is_discarded());
                CHECK_FALSE(Json::accept(text + tail));
            }
        }

        // nested arrays that each stay small and together exceed 32 elements
        Json expected = Json::array();
        std::string text;
        Json* level = &expected;
        for (std::size_t i = 0; i < 4; ++i)
        {
            text += "[";
            for (std::size_t k = 0; k < size % 40; ++k)
            {
                level->push_back(k);
                text += std::to_string(k) + ",";
            }
            level->push_back(Json::array());
            level = &level->back();
        }
        text += "[]]]]]";
        CHECK(Json::parse(text) == expected);
    }
    CHECK(counted_base::live() == before);
}

/// a random JSON text, mostly valid, with the corner cases of the parser
class generator
{
  public:
    explicit generator(std::uint32_t seed) : rng(seed) {}

    std::string document(int depth)
    {
        std::string out;
        value(out, depth);
        return out;
    }

  private:
    std::uint32_t pick(std::uint32_t n)
    {
        return static_cast<std::uint32_t>(rng() % n);
    }

    void whitespace(std::string& out)
    {
        static const char* const choices[] = {"", "", "", " ", "\n", "\n        ", "\t", "\r\n  ", "\n                  ", "  "}; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        out += choices[pick(10)];
    }

    void number(std::string& out)
    {
        static const char* const choices[] = // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        {
            "0", "-0", "1", "-1", "42", "123456789012345678", "-123456789012345678", "1234567890123456789",
            "-1234567890123456789", "9223372036854775807", "-9223372036854775808", "-9223372036854775809",
            "18446744073709551615", "18446744073709551616", "123456789012345678901234567890", "0.0", "-0.0",
            "1.5", "-65.613616999999977", "1e10", "1E+10", "1e-10", "2.2250738585072014e-308", "4.9e-324",
            "1e-400", "1.7976931348623157e308", "1e308", "1e309", "-1e309", "123.456e-789", "0.1e1",
            "12345678901234567890.5", "1.00000000000000011102230246251565404236316680908203125",
            "9007199254740993", "0.30000000000000004", "1e22", "1e23", "100000000000000000000000",
            "00", "01", "-", "1.", ".5", "1e", "1e+", "--1", "+1", "1.5e3.2", "0x10", "1_000"
        };
        out += choices[pick(sizeof(choices) / sizeof(choices[0]))];
    }

    void string(std::string& out)
    {
        static const char* const pieces[] = // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        {
            "a", "key", "a longer piece of plain ASCII text for the vector paths", "\\n", "\\t", "\\\"",
            "\\\\", "\\/", "\\b", "\\f", "\\r", "\\u0000", "\\u00e4", "\\u20AC", "\\uD83D\\uDE00",
            "\\uD83D", "\\uDE00", "\\uD83Dx", "\\u12", "\\x", "\xC3\xA4", "\xE2\x82\xAC", "\xF0\x9F\x98\x80",
            "\xC0\xAF", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\x80", "\xFF", "\x01", "\x1F", "\x7F", "\t"
        };
        out += '"';
        const auto n = pick(6);
        for (std::uint32_t i = 0; i < n; ++i)
        {
            // mostly well-formed pieces
            out += pieces[pick(5) == 0 ? pick(sizeof(pieces) / sizeof(pieces[0])) : pick(20)];
        }
        out += '"';
    }

    void value(std::string& out, int depth)
    {
        const auto kind = depth > 0 ? pick(9) : 3 + pick(6);
        switch (kind)
        {
            case 0:
            case 1:
            {
                out += '[';
                whitespace(out);
                const auto n = pick(6);
                for (std::uint32_t i = 0; i < n; ++i)
                {
                    if (i != 0)
                    {
                        out += ',';
                        whitespace(out);
                    }
                    value(out, depth - 1);
                    whitespace(out);
                }
                out += ']';
                break;
            }
            case 2:
            {
                out += '{';
                whitespace(out);
                const auto n = pick(6);
                for (std::uint32_t i = 0; i < n; ++i)
                {
                    if (i != 0)
                    {
                        out += ',';
                        whitespace(out);
                    }
                    // a few duplicate keys
                    if (pick(4) == 0)
                    {
                        out += "\"dup\"";
                    }
                    else
                    {
                        string(out);
                    }
                    whitespace(out);
                    out += pick(2) == 0 ? ":" : ": ";
                    whitespace(out);
                    value(out, depth - 1);
                    whitespace(out);
                }
                out += '}';
                break;
            }
            case 3:
            case 4:
                number(out);
                break;
            case 5:
            case 6:
                string(out);
                break;
            case 7:
                out += pick(2) == 0 ? "true" : "false";
                break;
            default:
                out += "null";
                break;
        }
    }

    std::mt19937 rng;
};

} // namespace

TEST_CASE("contiguous parser")
{
    SECTION("fixed inputs")
    {
        const char* const inputs[] = // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        {
            "", " ", "\n", "null", "true", "false", "nul", "tru", "fals", "nullx", "[]", "{}", "[", "{", "]", "}",
            "[1,]", "[,1]", R"({"a":1,})", R"({"a" 1})", R"({"a":})", "{1:2}", "[1 2]", R"("")", R"("abc)", R"("\")",
            "\xEF\xBB\xBF[1]", "\xEF\xBB[1]", "\xEF[1]", "\xEF\xBB\xBF", " [1] ", "[1]x", "[1] [2]", "1 2",
            R"({"a":1,"a":2})", R"({"b":1,"a":2,"b":3})", R"(["\u0000"])", "[1e400]", "[-1e400]",
            R"({"a": [1, 2, {"b": null}], "c": "d"})", "[true,false,null]", "[[[[[]]]]]",
        };
        for (const char* input : inputs)
        {
            check_both(input);
        }

        // NUL bytes: by default the end of the input (between values), else an error
        check_both(std::string("[1]\0garbage", 11));
        check_both(std::string("[1,\0]", 5));
        check_both(std::string("\"a\0b\"", 5));
        check_both(std::string("\0", 1));
        check_both(std::string("1\0", 2));
    }

    SECTION("deep nesting")
    {
        // across the 64-level words of the nesting stack
        const std::vector<std::size_t> depths = {63, 64, 65, 127, 128, 129, 200, 1000, 10000};
        for (const std::size_t depth : depths)
        {
            check_both(std::string(depth, '[') + std::string(depth, ']'));
            std::string objects;
            for (std::size_t i = 0; i < depth; ++i)
            {
                objects += (i % 2 == 0) ? "{\"k\":" : "[";
            }
            objects += "1";
            for (std::size_t i = depth; i-- > 0;)
            {
                objects += (i % 2 == 0) ? "}" : "]";
            }
            check_both(objects);
            // unbalanced
            check_both(std::string(depth, '[') + std::string(depth - 1, ']'));
            check_both(std::string(depth, '[') + std::string(depth + 1, ']'));
        }
        // a value after a container that closes a 64-level word
        std::string mixed = std::string(64, '[') + "1" + std::string(63, ']') + ",{\"a\":2}]";
        check_both(mixed);
        mixed = "{\"x\":" + std::string(64, '[') + std::string(64, ']') + ",\"y\":[1]}";
        check_both(mixed);
    }

    SECTION("generated documents and their mutations")
    {
        generator gen(20261105u);
        std::mt19937 rng(42u); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
        const char alphabet[] = "{}[]:,\"\\ \t\n\r0123456789-+.eEtrufalsn/u\x80\xbf\xc3\xe2\xed\xf0\xff"; // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        for (int round = 0; round < 1500; ++round)
        {
            const std::string text = gen.document(1 + (round % 5));
            check_both(text);
            // every truncation of short documents, and a few mutations
            if (text.size() < 60)
            {
                for (std::size_t n = 0; n < text.size(); ++n)
                {
                    check_same<json>(text.substr(0, n));
                }
            }
            for (int m = 0; m < 3 && !text.empty(); ++m)
            {
                std::string mutated = text;
                const std::size_t pos = rng() % mutated.size();
                switch (rng() % 3)
                {
                    case 0:
                        mutated[pos] = alphabet[rng() % (sizeof(alphabet) - 1)];
                        break;
                    case 1:
                        mutated.insert(pos, 1, alphabet[rng() % (sizeof(alphabet) - 1)]);
                        break;
                    default:
                        mutated.erase(pos, 1);
                        break;
                }
                check_same<json>(mutated);
            }
        }
    }

    SECTION("narrow number types")
    {
        // integers that do not fit become floats, floats are converted to float
        using narrow_json = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int32_t, std::uint32_t, float>;
        const std::vector<std::string> inputs =
        {
            "[2147483647, 2147483648, -2147483648, -2147483649, 4294967295, 4294967296, 18446744073709551615]",
            "[1.5, 3.4028234663852886e38, 3.4028235677973366e38, 1e39, -1e39, 1e-46, 0.1, 16777217]",
            "[-0, 0.0, 123456789012345678901234567890, -9223372036854775809]", "1e39", "4294967296", "-2147483649"
        };
        for (const auto& input : inputs)
        {
            check_same<narrow_json>(input);
        }
        generator gen(17u);
        for (int round = 0; round < 200; ++round)
        {
            check_same<narrow_json>(gen.document(1 + (round % 4)));
        }
    }

    SECTION("number corner cases at the end of the input")
    {
        // the number ends at the end of the block (no closing bracket after it)
        for (const char* number :
                {"0", "-0", "1", "12345678", "123456789", "1234567890123456789", "18446744073709551616",
                 "1.5", "1e5", "1e", "1.", "-", "1.5e-3", "123456789012345678901234567890e-10"
                })
        {
            check_both(number);
            check_both(std::string("[") + number + "]");
            check_both(std::string("{\"n\":") + number + "}");
        }
    }

    SECTION("accept() of floats near the largest value")
    {
        // accept() skips digits without their value and computes it only for
        // a float whose exponent may reach the largest value
        for (const char* number :
                {"17976931348623158e292", "17976931348623159e292", "1797693134862315.8e293", "1797693134862315.9e293",
                 "0.17976931348623158e309", "0.17976931348623159e309", "-17976931348623159e292", "9999999999999999999e289"
                })
        {
            check_both(number);
            check_both(std::string("[") + number + "]");
        }
        CHECK(json::accept("17976931348623158e292"));
        CHECK_FALSE(json::accept("17976931348623159e292"));
        CHECK(json::accept("[1797693134862315.8e293]"));
        CHECK_FALSE(json::accept("[1797693134862315.9e293]"));
        CHECK(json::accept("0.17976931348623158e309"));
        CHECK_FALSE(json::accept("0.17976931348623159e309"));
        CHECK_FALSE(json::accept("-17976931348623159e292"));

        using narrow_json = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int32_t, std::uint32_t, float>;
        check_same<narrow_json>("34028235e31");
        check_same<narrow_json>("34028236e31");
        CHECK(narrow_json::accept("34028235e31"));
        CHECK_FALSE(narrow_json::accept("34028236e31"));
    }

    SECTION("adjacent escapes")
    {
        // runs of escapes that directly follow one another (decoded without
        // scanning for a run in between), after a prefix of 0 to 69 bytes so
        // that they start at every offset of a vector, checked against the
        // text they encode: in the contiguous parser, in the lexer's bulk path
        // (comments allowed) and in its byte path (std::list iterators)
        struct piece
        {
            const char* escaped;
            const char* decoded;
        };
        const piece pieces[] = // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        {
            {R"(\")", "\""}, {R"(\\)", "\\"}, {R"(\/)", "/"}, {R"(\b)", "\b"}, {R"(\f)", "\f"},
            {R"(\n)", "\n"}, {R"(\r)", "\r"}, {R"(\t)", "\t"}, {R"(\u0041)", "A"}, {R"(\u00e9)", "\xC3\xA9"},
            {R"(\ud83d\ude00)", "\xF0\x9F\x98\x80"}, {"a", "a"},
        };
        std::mt19937 rng(20261210u); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
        for (int round = 0; round < 700; ++round)
        {
            const std::string prefix(static_cast<std::size_t>(round % 70), 'x');
            std::string text = "[" + std::string(1, '"') + prefix;
            std::string expected = prefix;
            const std::size_t count = 1 + (rng() % 40);
            for (std::size_t i = 0; i < count; ++i)
            {
                // mostly simple escapes, now and then a plain character between them
                std::size_t pick = rng() % 32;
                if (pick >= 30)
                {
                    pick = 11; // the plain character
                }
                else if (pick >= 11)
                {
                    pick %= 8; // one of the simple escapes
                }
                const piece& pc = pieces[pick];
                text += pc.escaped;
                expected += pc.decoded;
            }
            CAPTURE(text)
            const std::string valid = text + std::string(1, '"') + "]";
            const std::list<char> bytes(valid.begin(), valid.end());
            CHECK(json::parse(valid, nullptr, false) == json::array({expected}));
            CHECK(json::parse(valid, nullptr, false, true) == json::array({expected}));
            CHECK(json::parse(bytes.begin(), bytes.end(), nullptr, false) == json::array({expected}));
            CHECK(json::accept(valid));
            CHECK(json::accept(valid, true));

            // an invalid escape, a truncated \u escape, a lone backslash at
            // the end, or a raw tab (a control character) right after the run
            for (const char* tail :
                    {
                        R"(\q")", R"(\u12")", "\\", "\t\"]"
                    })
            {
                const std::string invalid = text + tail;
                CAPTURE(invalid)
                check_same<json>(invalid);
                CHECK(json::parse(invalid, nullptr, false, true).is_discarded());
                CHECK(!json::accept(invalid, true));
            }
        }
    }

    SECTION("callbacks, comments and trailing commas take the default parser")
    {
        // (the results are those of the options; the contiguous parser does not support them)
        CHECK(json::parse("[1,]", nullptr, true, false, true) == json({1}));
        CHECK(json::parse("[1/*c*/]", nullptr, true, true) == json({1}));
        CHECK(json::accept("[1,]", false, true));
        CHECK(json::accept("// c\n[1]", true));
        int calls = 0;
        const json j = json::parse("[1,2]", [&calls](int /*depth*/, json::parse_event_t /*event*/, json& /*parsed*/) noexcept
        {
            ++calls;
            return true;
        });
        CHECK(j == json({1, 2}));
        CHECK(calls == 4);
    }
}

TEST_CASE("contiguous parser: an array or object ends at its last closing bracket")
{
    // parse() and accept() look for the last closing bracket of the text first
    // and then read up to it without testing for the end. The byte path does
    // not do so. The text is in a block of exactly its size, so that sanitizers
    // see a read behind it.
    const auto same = [](const std::string & text)
    {
        const std::vector<char> exact(text.begin(), text.end());
        const char* const first = exact.data();
        const char* const last = first + exact.size();
        const std::list<char> bytes(text.begin(), text.end());
        const json expected = json::parse(bytes.begin(), bytes.end(), nullptr, false);
        const json actual = json::parse(first, last, nullptr, false);
        return actual.is_discarded() == expected.is_discarded()
               && (expected.is_discarded() || describe_value(actual) == describe_value(expected))
               && json::accept(first, last) == !expected.is_discarded();
    };
    std::size_t checked = 0;
    std::size_t mismatches = 0;
    std::string first_mismatch;
    const auto check = [&](const std::string & text)
    {
        ++checked;
        if (!same(text) && mismatches++ == 0)
        {
            first_mismatch = text;
        }
    };

    // brackets in strings, in the wrong place, or missing; tokens cut off by a
    // bracket; and NUL bytes, which end the input unless JSON_STRICT_NUL_HANDLING is set
    const std::vector<std::string> pieces =
    {
        "[", "]", "{\"a\":", "}", "1", "-", "tru", "\"", "\"]\"", " ", "\n", ",", std::string(1, '\0')
    };

    SECTION("every short sequence of tokens")
    {
        const std::size_t n = pieces.size();
        for (std::size_t i = 0; i < n * n * n * n; ++i)
        {
            // (also in an array, so that the depth is not 0 at the last bracket)
            const std::string text = pieces[i % n] + pieces[i / n % n] + pieces[i / n / n % n] + pieces[i / n / n / n];
            check(text);
            if (i < n * n * n)
            {
                check("[" + text);
                check("[[" + text + "]");
            }
        }
        CHECK(checked == n * n * n * (n + 2));
    }

    SECTION("random longer sequences")
    {
        std::mt19937 rng(20261226u); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
        for (int round = 0; round < 10000; ++round)
        {
            std::string text = "[";
            for (std::size_t i = 4 + (rng() % 8); i > 0; --i)
            {
                text += pieces[rng() % pieces.size()];
            }
            check(text);
        }
        CHECK(checked == 10000);
    }

    SECTION("what follows the last bracket")
    {
        // only spaces, newlines, carriage returns, and tabs may follow (and a NUL byte with anything after it)
        for (const std::string document :
                {"[]", "{}", "[1]", R"([[1,2],{"a":"]"}])", "[1", "[[1]", "{\"a\":[]", "[\"]", "[1]]", "[1}"
                })
        {
            for (int c = 0; c < 256; ++c)
            {
                const std::string byte(1, static_cast<char>(c));
                check(document + byte);
                check(document + " \n" + byte + "\r\t"); // NOLINT(performance-inefficient-string-concatenation)
                check(document + byte + "]");
                check(document + std::string(1, '\0') + byte); // NOLINT(performance-inefficient-string-concatenation)
            }
            for (std::size_t n = 0; n <= 40; ++n)
            {
                std::string spaces;
                for (std::size_t i = 0; i < n; ++i)
                {
                    spaces += " \n\r\t"[(i + n) % 4];
                }
                check(document + spaces);
                check(spaces + document + spaces); // NOLINT(performance-inefficient-string-concatenation)
                check(document + spaces + "x");
                check(document + spaces + std::string(1, '\0') + spaces); // NOLINT(performance-inefficient-string-concatenation)
                check(document + spaces + std::string(1, '\0') + "]" + spaces); // NOLINT(performance-inefficient-string-concatenation)
            }
        }
        CHECK(checked == 10 * ((256 * 4) + (41 * 5)));
    }

    CAPTURE(first_mismatch)
    CHECK(mismatches == 0);
}

TEST_CASE("contiguous parser: a repeated key replaces the earlier value")
{
    const std::string long_string = "\"a string that is too long to be stored in place\"";
    const std::vector<std::string> earlier = {"null", "1", long_string, "[1,[2]," + long_string + "]", "{\"x\":[1]}"};
    const std::vector<std::string> later = {"2", "-2", "2.5", "true", long_string, "[3,[4]]", "{\"y\":{}}"};
    // enough other members to reach the sizes where objects are stored differently
    for (const std::size_t fillers :
            {
                std::size_t{0}, std::size_t{20}, std::size_t{70}
            })
    {
        for (const auto& first : earlier)
        {
            for (const auto& second : later)
            {
                std::vector<std::pair<std::string, std::string>> members = {{"k", first}, {"m", "[5]"}};
                for (std::size_t i = 0; i < fillers; ++i)
                {
                    members.emplace_back("f" + std::to_string(i), "0");
                }
                members.emplace_back("k", second);
                members.emplace_back("z", "null");
                check_members<json>(members);
                check_members<ordered_json>(members);
                check_members<counted_json>(members);
            }
        }
    }
}

TEST_CASE("contiguous parser: keys in ascending, descending and mixed order")
{
    const std::vector<std::string> values = {"1", "-1", "true", "null", "\"s\"", "[1]", "{}", "1.5"};
    for (std::size_t size = 1; size <= 40; ++size)
    {
        for (int order = 0; order < 3; ++order)
        {
            std::vector<std::pair<std::string, std::string>> members;
            for (std::size_t i = 0; i < size; ++i)
            {
                // (17 and 41 have no common divisor, so the keys are distinct)
                const std::size_t n = order == 0 ? i : (order == 1 ? size - i : (i * 17) % 41); // NOLINT(readability-avoid-nested-conditional-operator)
                members.emplace_back(std::string(n < 10 ? "key0" : "key") + std::to_string(n), values[i % values.size()]);
            }
            check_members<json>(members);
            check_members<ordered_json>(members);
            check_members<counted_json>(members);
        }
    }
}

TEST_CASE("contiguous parser: arrays around the sizes of the element stack")
{
    for (const std::size_t size :
            {
                std::size_t{1}, std::size_t{31}, std::size_t{32}, std::size_t{33}, std::size_t{64}, std::size_t{65}, std::size_t{1000}
            })
    {
        check_array_of_size<json>(size);
        check_array_of_size<counted_json>(size);
        check_array_of_size<json::with_array_t<std::deque>>(size);
    }

#if !defined(JSON_NOEXCEPTION)
    json _;
    CHECK_THROWS_WITH_AS(_ = json::parse("[1,2,x"), "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - invalid literal; last read: '2,x'", json::parse_error&);
    CHECK_THROWS_WITH_AS(_ = json::parse("[1,2"), "[json.exception.parse_error.101] parse error at line 1, column 5: syntax error while parsing array - unexpected end of input; expected ']'", json::parse_error&);
    CHECK_THROWS_WITH_AS(_ = json::parse("[1,2,]"), "[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - unexpected ']'; expected '[', '{', or a literal", json::parse_error&);
#endif
}

TEST_CASE("contiguous parser: fractions of 1 to 25 digits")
{
    std::mt19937 rng(20261226u); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
    std::string mismatches;
    for (std::size_t length = 1; length <= 25; ++length)
    {
        for (int round = 0; round < 4; ++round)
        {
            std::string fraction;
            for (std::size_t i = 0; i < length; ++i)
            {
                fraction += static_cast<char>('0' + (rng() % 10));
            }
            for (const char* const sign :
                    {"", "-"
                    })
            {
                for (const char* const integer :
                        {"0", "7", "123456789"
                        })
                {
                    for (const char* const exponent :
                            {"", "e5", "E+30", "e-7"
                            })
                    {
                        const std::string number = std::string(sign) + integer + "." + fraction + exponent;
                        const double expected = std::strtod(number.c_str(), nullptr);
                        const auto same = [&expected](const json & j)
                        {
                            const double actual = j.get<double>();
                            return std::memcmp(&actual, &expected, sizeof(double)) == 0; // NOLINT(bugprone-suspicious-memory-comparison,cert-exp42-c,cert-flp37-c)
                        };
                        // at the end of the input, and with more text behind it
                        const std::vector<char> exact(number.begin(), number.end());
                        if (!same(json::parse(exact.data(), exact.data() + exact.size()))
                                || !same(json::parse("[" + number + "]")[0])
                                || !same(json::parse("[" + number + std::string(20, ' ') + "]")[0])
                                || !json::accept("[" + number + "]"))
                        {
                            mismatches += number + " ";
                        }
                    }
                }
            }
        }
    }
    CHECK(mismatches.empty());
}

namespace
{
/// fractions of @a from to @a to digits (without @a from_skip to @a to_skip)
/// followed by bytes around the digits, exponents, a comma and a bracket
void check_followers_of_fractions(const std::size_t from, const std::size_t to, const std::size_t from_skip, const std::size_t to_skip)
{
    // what follows the fraction: bytes next to the digits in ASCII, bytes that
    // differ from a digit only in the top bit, 0xff, an exponent, a comma and
    // a bracket
    std::vector<std::string> followers = {"/", ":", std::string(1, static_cast<char>(0x80)), std::string(1, static_cast<char>(0xff))};
    for (int byte = 0xb0; byte <= 0xb9; ++byte)
    {
        followers.emplace_back(1, static_cast<char>(byte));
    }
    const std::size_t bad_followers = followers.size();
    for (const char* const good :
            {"e5", "E-3", ",", "]"
            })
    {
        followers.emplace_back(good);
    }

    std::mt19937 rng(20261227u); // NOLINT(cert-msc32-c,cert-msc51-cpp,bugprone-random-generator-seed): reproducible
    const std::string padding(20, ' ');
    std::string mismatches;
    for (std::size_t length = from; length <= to; ++length)
    {
        if (length >= from_skip && length <= to_skip)
        {
            continue;
        }
        std::string number = length % 2 == 0 ? "-7." : "12345678.";
        for (std::size_t i = 0; i < length; ++i)
        {
            number += static_cast<char>('0' + (rng() % 10));
        }
        for (std::size_t f = 0; f < followers.size(); ++f)
        {
            const std::string& follower = followers[f];
            const bool bad = f < bad_followers;
            const bool exponent = follower[0] == 'e' || follower[0] == 'E';
            const std::string value = exponent ? number + follower : number;
            const double expected = std::strtod(value.c_str(), nullptr);

            // the text ends right after the follower (or the closing bracket
            // is 20 bytes away), at the top level and in an array
            struct input
            {
                std::string text;
                bool valid;
                bool in_array;
            };
            const std::string tail = follower == "," ? "7" + padding + "]" : (follower == "]" ? padding : ",7" + padding + "]"); // NOLINT(readability-avoid-nested-conditional-operator)
            const std::vector<input> inputs =
            {
                {number + follower, exponent, false},
                {number + follower + padding, exponent, false}, // NOLINT(performance-inefficient-string-concatenation)
                {"[" + number + follower, follower == "]", true}, // NOLINT(performance-inefficient-string-concatenation)
                {"[" + number + follower + tail, !bad, true} // NOLINT(performance-inefficient-string-concatenation)
            };
            for (std::size_t i = 0; i < inputs.size(); ++i)
            {
                // a heap buffer of exactly the size of the text
                const std::vector<char> exact(inputs[i].text.begin(), inputs[i].text.end());
                const char* const first = exact.data();
                const char* const last = first + exact.size();
                bool ok = json::accept(first, last) == inputs[i].valid;
                if (ok && inputs[i].valid)
                {
                    const json j = json::parse(first, last, nullptr, false);
                    ok = !j.is_discarded();
                    if (ok)
                    {
                        const double actual = inputs[i].in_array ? j.at(0).get<double>() : j.get<double>();
                        ok = std::memcmp(&actual, &expected, sizeof(double)) == 0; // NOLINT(bugprone-suspicious-memory-comparison,cert-exp42-c,cert-flp37-c)
                    }
                }
                else if (ok)
                {
#if defined(JSON_NOEXCEPTION)
                    ok = json::parse(first, last, nullptr, false).is_discarded();
#else
                    ok = false;
                    try
                    {
                        json _;
                        _ = json::parse(first, last);
                    }
                    catch (const json::parse_error&)
                    {
                        ok = true;
                    }
#endif
                }
                if (!ok)
                {
                    mismatches += std::to_string(length) + "/" + std::to_string(f) + "/" + std::to_string(i) + " ";
                }
            }
        }
    }
    // fraction length / follower / input
    CHECK(mismatches == "");
}
} // namespace

TEST_CASE("contiguous parser: bytes and exponents right after a fraction of 9 to 23 digits")
{
    check_followers_of_fractions(9, 23, 16, 16);
}

TEST_CASE("contiguous parser: bytes and exponents right after a fraction of 26 to 40 digits")
{
    check_followers_of_fractions(26, 40, 0, 0);
}

#if !defined(JSON_NOEXCEPTION)
TEST_CASE("contiguous parser: error messages for what follows the digits")
{
    for (const std::string digits :
            {"1", "1234567", "12345678", "123456789", "1234567890123456", "12345678901234567", "1234567890123456789012345", "1.5", "1.1234567890123456789", "1e5"
            })
    {
        for (const char* const bad :
                {"/", ":", "\x80", "\xff"
                })
        {
            for (int where = 0; where < 3; ++where)
            {
                const std::string prefix = where == 0 ? "" : (where == 1 ? "[" : "{\"a\":"); // NOLINT(readability-avoid-nested-conditional-operator)
                const std::string context = where == 0 ? "value" : (where == 1 ? "array" : "object"); // NOLINT(readability-avoid-nested-conditional-operator)
                const std::string expected_token = where == 0 ? "end of input" : (where == 1 ? "']'" : "'}'"); // NOLINT(readability-avoid-nested-conditional-operator)
                const std::string problem = *bad == ':' ? std::string("unexpected ':'") : "invalid literal; last read: '" + digits + bad + "'";
                const std::string message = "[json.exception.parse_error.101] parse error at line 1, column "
                                            + std::to_string(prefix.size() + digits.size() + 1) + ": syntax error while parsing " + context
                                            + " - " + problem + "; expected " + expected_token; // NOLINT(performance-inefficient-string-concatenation)
                // with and without a closing bracket after it
                for (const char* const tail :
                        {"", "]}"
                        })
                {
                    const std::string text = prefix + digits + bad + tail;
                    CAPTURE(text)
                    json _;
                    CHECK_THROWS_WITH_AS(_ = json::parse(text), message.c_str(), json::parse_error&);
                    CHECK_FALSE(json::accept(text));
                }
            }
        }
    }
}
#endif
