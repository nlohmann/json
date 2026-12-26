//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// The binary readers must stop when the input ends early, when the SAX consumer
// rejects an event, and - if the error handler is strict - when a string is not
// valid UTF-8. Check this for every kind of value of every format.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;

#include <cstddef>
#include <cstdint>
#include <list>
#include <string>
#include <vector>
#include "sax_countdown.hpp"

namespace
{
using bytes = std::vector<std::uint8_t>;
using tag_handler_t = json::cbor_tag_handler_t;

// parse with a SAX consumer that accepts the given number of events; from
// contiguous memory and from a list, as the readers have separate code for both
bool parse(const bytes& input, const json::input_format_t format, const int events, const tag_handler_t tag_handler)
{
    utils::SaxCountdown contiguous(events);
    const bool result = json::sax_parse(input, &contiguous, format, true, false, false, tag_handler);

    const std::list<std::uint8_t> list(input.begin(), input.end());
    utils::SaxCountdown other(events);
    CHECK(json::sax_parse(list.begin(), list.end(), &other, format, true, false, false, tag_handler) == result);
    return result;
}

void check_valid(const std::vector<bytes>& inputs, const json::input_format_t format,
                 const bool check_prefixes = true, const tag_handler_t tag_handler = tag_handler_t::error)
{
    constexpr int all_events = 1000;

    for (const auto& input : inputs)
    {
        CAPTURE(input)
        REQUIRE(parse(input, format, all_events, tag_handler));

        // the consumer rejects one of the events
        int events = 0;
        while (events < all_events && !parse(input, format, events, tag_handler))
        {
            ++events;
        }
        CHECK(events > 0);
        CHECK(events < all_events);

        // the input ends early
        for (std::size_t size = 0; check_prefixes && size < input.size(); ++size)
        {
            CAPTURE(size)
            CHECK_FALSE(parse(bytes(input.begin(), input.begin() + static_cast<std::ptrdiff_t>(size)), format, all_events, tag_handler));
        }
    }
}

void check_invalid(const std::vector<bytes>& inputs, const json::input_format_t format,
                   const tag_handler_t tag_handler = tag_handler_t::error)
{
    for (const auto& input : inputs)
    {
        CAPTURE(input)
        CHECK_FALSE(parse(input, format, 1000, tag_handler));
    }
}

// strings that are not valid UTF-8 are accepted unless the error handler is strict
template<typename FromBinary>
void check_ill_formed(const std::vector<bytes>& inputs, FromBinary from_binary)
{
    for (const auto& input : inputs)
    {
        CAPTURE(input)
        CHECK_FALSE(from_binary(input, json::error_handler_t::keep).is_discarded());
        CHECK(from_binary(input, json::error_handler_t::strict).is_discarded());
    }
}

// a BSON document with one element with the key "a"
bytes bson(const std::uint8_t type, const bytes& value, const std::uint8_t key = 'a')
{
    bytes result = {static_cast<std::uint8_t>(value.size() + 8), 0, 0, 0, type, key, 0};
    result.insert(result.end(), value.begin(), value.end());
    result.push_back(0);
    return result;
}

bytes text(const std::string& s)
{
    bytes result;
    result.reserve(s.size());
    for (const char c : s)
    {
        result.push_back(static_cast<std::uint8_t>(c));
    }
    return result;
}
} // namespace

TEST_CASE("binary readers: early end of input, rejected events, and invalid UTF-8")
{
    SECTION("BSON")
    {
        check_valid(
        {
            bson(0x01, {0, 0, 0, 0, 0, 0, 0xF8, 0x3F}),       // double
            bson(0x02, {2, 0, 0, 0, 'x', 0}),                 // string
            bson(0x03, bson(0x0A, {})),                       // object
            bson(0x04, bson(0x0A, {}, '0')),                  // array
            bson(0x05, {2, 0, 0, 0, 0x80, 1, 2}),             // binary
            bson(0x08, {1}),                                  // boolean
            bson(0x0A, {}),                                   // null
            bson(0x10, {1, 0, 0, 0}),                         // int32
            bson(0x11, {1, 0, 0, 0, 0, 0, 0, 0}),             // uint64
            bson(0x12, {1, 0, 0, 0, 0, 0, 0, 0}),             // int64
        }, json::input_format_t::bson);

        check_ill_formed(
        {
            bson(0x0A, {}, 0xFF),                             // key
            bson(0x02, {2, 0, 0, 0, 0xFF, 0}),                // string
        }, [](const bytes & input, const json::error_handler_t error_handler)
        {
            return json::from_bson(input, true, false, error_handler);
        });

        // the key is read byte by byte if the memory is not contiguous
        const bytes ill_formed_key = bson(0x0A, {}, 0xFF);
        const std::list<std::uint8_t> list(ill_formed_key.begin(), ill_formed_key.end());
        CHECK_FALSE(json::from_bson(list, true, false, json::error_handler_t::keep).is_discarded());
        CHECK(json::from_bson(list, true, false, json::error_handler_t::strict).is_discarded());
    }

    SECTION("CBOR")
    {
        check_valid(
        {
            {0x41, 1}, {0x58, 1, 1}, {0x59, 0, 1, 1}, {0x5A, 0, 0, 0, 1, 1}, {0x5B, 0, 0, 0, 0, 0, 0, 0, 1, 1},
            {0x5F, 0x41, 1, 0xFF},                            // binary, indefinite length
            {0x82, 0x01, 0x20}, {0x9F, 0xF6, 0xFF},           // arrays
            {0xA1, 0x61, 'a', 0xF5}, {0xBF, 0x61, 'a', 0xF4, 0xFF}, // objects
        }, json::input_format_t::cbor);

        // tagged byte strings, and a tag before another value
        check_valid({{0xD8, 0x18, 0x41, 1}, {0xD8, 0x18, 0x5F, 0x41, 1, 0xFF}, {0xD8, 0x18, 0x61, 'a'}},
        json::input_format_t::cbor, true, tag_handler_t::store);

        check_invalid(
        {
            {0x5F, 0x61, 'a', 0xFF},                          // a string in a binary value
            {0x8C, 0x1C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},    // unknown head at the begin of a long array
        }, json::input_format_t::cbor);

        check_ill_formed({{0x61, 0xFF}, {0xA1, 0x61, 0xFF, 0xF6}, {0x7F, 0x61, 0xFF, 0xFF}}, [](const bytes & input, const json::error_handler_t error_handler)
        {
            return json::from_cbor(input, true, false, tag_handler_t::error, error_handler);
        });
    }

    SECTION("MessagePack")
    {
        std::vector<bytes> inputs =
        {
            {0xDC, 0, 1, 0xC0}, {0xDD, 0, 0, 0, 1, 0xC0},     // arrays
            {0xDE, 0, 1, 0xA1, 'a', 0xC0}, {0xDF, 0, 0, 0, 1, 0xA1, 'a', 0xC0}, // maps
            {0xC4, 1, 1}, {0xC5, 0, 1, 1}, {0xC6, 0, 0, 0, 1, 1}, // bin
            {0xC7, 1, 5, 1}, {0xC8, 0, 1, 5, 1}, {0xC9, 0, 0, 0, 1, 5, 1}, // ext
        };
        for (std::uint8_t i = 0; i < 5; ++i)                  // fixext 1, 2, 4, 8, 16
        {
            bytes fixext = {static_cast<std::uint8_t>(0xD4 + i), 5};
            fixext.resize(2 + (std::size_t{1} << i), 1);
            inputs.push_back(fixext);
        }
        check_valid(inputs, json::input_format_t::msgpack);

        check_ill_formed({{0xA1, 0xFF}, {0x81, 0xA1, 0xFF, 0xC0}, {0xD9, 1, 0xFF}}, [](const bytes & input, const json::error_handler_t error_handler)
        {
            return json::from_msgpack(input, true, false, error_handler);
        });
    }

    SECTION("UBJSON")
    {
        check_valid(
        {
            text("SU\x01""a"), text("Si\x01""a"),             // strings, by type of the length
            {'S', 'I', 0, 1, 'a'}, {'S', 'l', 0, 0, 0, 1, 'a'}, {'S', 'L', 0, 0, 0, 0, 0, 0, 0, 1, 'a'},
            {'U', 1}, {'i', 1}, {'I', 0, 1}, {'l', 0, 0, 0, 1}, {'L', 0, 0, 0, 0, 0, 0, 0, 1},
            {'d', 0x3F, 0x80, 0, 0}, {'D', 0x3F, 0xF0, 0, 0, 0, 0, 0, 0},
            text("Ca"), text("Hi\x01""1"), text("Hi\x02-1"), text("Hi\x03""1.5"),
            text("[TFZ]"), text("[#i\x02TF"), text("[$i#i\x02""ab"), text("{i\x01""aT}"), text("{$i#i\x01i\x01""ab"),
        }, json::input_format_t::ubjson);

        check_invalid(
        {
            // JSON tokens that are not numbers
            text("Hi\x04true"), text("Hi\x05""false"), text("Hi\x04null"), text("Hi\x03\"a\""), text("Hi\x01["), text("Hi\x01]"),
            text("Hi\x01{"), text("Hi\x01}"), text("Hi\x01:"), text("Hi\x01,"), text("Hi\x01 "), text("Hi\x01x"),
        }, json::input_format_t::ubjson);

        check_ill_formed(
        {
            text("SU\x01\xFF"), text("Si\x01\xFF"), {'S', 'I', 0, 1, 0xFF}, {'S', 'l', 0, 0, 0, 1, 0xFF},
            {'S', 'L', 0, 0, 0, 0, 0, 0, 0, 1, 0xFF},
        }, [](const bytes & input, const json::error_handler_t error_handler)
        {
            return json::from_ubjson(input, true, false, error_handler);
        });
    }

    SECTION("BJData")
    {
        check_valid(
        {
            {'S', 'u', 1, 0, 'a'}, {'S', 'm', 1, 0, 0, 0, 'a'}, {'S', 'M', 1, 0, 0, 0, 0, 0, 0, 0, 'a'},
            {'S', 'I', 1, 0, 'a'}, {'S', 'l', 1, 0, 0, 0, 'a'}, {'S', 'L', 1, 0, 0, 0, 0, 0, 0, 0, 'a'},
            {'B', 1}, {'u', 1, 0}, {'m', 1, 0, 0, 0}, {'M', 1, 0, 0, 0, 0, 0, 0, 0},
            {'h', 0, 0x3C}, {'d', 0, 0, 0x80, 0x3F}, {'D', 0, 0, 0, 0, 0, 0, 0xF0, 0x3F},
            {'[', '$', 'B', '#', 'i', 2, 1, 2},               // binary
            {'[', '$', 'i', '#', '[', 'i', 1, 'i', 2, ']', 1, 2}, // ndarray
        }, json::input_format_t::bjdata);

        check_ill_formed(
        {
            {'S', 'u', 1, 0, 0xFF}, {'S', 'm', 1, 0, 0, 0, 0xFF}, {'S', 'M', 1, 0, 0, 0, 0, 0, 0, 0, 0xFF},
            {'S', 'I', 1, 0, 0xFF}, {'S', 'l', 1, 0, 0, 0, 0xFF}, {'S', 'L', 1, 0, 0, 0, 0, 0, 0, 0, 0xFF},
        }, [](const bytes & input, const json::error_handler_t error_handler)
        {
            return json::from_bjdata(input, true, false, error_handler);
        });
    }

    SECTION("BJData: ND-array whose number of elements is the value reserved for an unknown size")
    {
        // 3 * 0x5555555555555555 = 2^64 - 1
        const bytes input = {'[', '$', 'U', '#', '[', 'i', 3, 'L', 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, ']'};
        json _;
        CHECK_THROWS_AS(_ = json::from_bjdata(input), json::out_of_range&);
        CHECK(json::from_bjdata(input, true, false).is_discarded());
    }

    SECTION("BON8")
    {
        // the end of the input ends a string, so a prefix may be valid
        check_valid({json::to_bon8("a"), json::to_bon8("\xC3\xA4"), json::to_bon8({1, -1, 1.5, true, nullptr, "x"}), json::to_bon8({{"a", "b"}, {"c", {1, 2}}})},
        json::input_format_t::bon8, false);
    }
}
