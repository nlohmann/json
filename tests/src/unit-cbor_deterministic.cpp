//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// The deterministic serialization of to_cbor. These tests are kept apart from
// unit-cbor.cpp, whose object file would otherwise have too many sections for
// MinGW.

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "test_utils.hpp"

TEST_CASE("CBOR deterministic serialization")
{
    // RFC 8949, section 4.2.1, with the choices of draft-ietf-cbor-cde-13 (CDE)
    const auto keep = json::error_handler_t::keep;
    const auto deterministic = json::cbor_serialization_t::deterministic;
    const auto hex = [](const std::string & s)
    {
        std::vector<std::uint8_t> bytes;
        for (std::size_t i = 0; i < s.size(); i += 2)
        {
            bytes.push_back(static_cast<std::uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
        }
        return bytes;
    };
    const auto from_bits = [](const std::uint64_t bits)
    {
        double d = 0;
        std::memcpy(&d, &bits, sizeof(d));
        return d;
    };

    SECTION("standard is the default")
    {
        for (const auto& j : std::vector<json> {json(1.0), json(-0.0), json(std::numeric_limits<double>::quiet_NaN()), json::parse(R"({"b": 1, "aa": [1.5]})")})
        {
            CAPTURE(j)
            CHECK(json::to_cbor(j) == json::to_cbor(j, keep, json::cbor_serialization_t::standard));
        }
        CHECK(json::to_cbor(json(1.0)) == hex("fa3f800000"));
        CHECK(json::to_cbor(json::parse(R"({"b": 1, "aa": 2})")) == hex("a262616102616201"));
    }

    SECTION("floats: examples from CDE, Appendix D.2")
    {
        const std::vector<std::pair<std::string, std::string>> examples =
        {
            {"0.0", "f90000"},
            {"-0.0", "f98000"},
            {"5.960464477539063e-8", "f90001"},
            {"0.00006097555160522461", "f903ff"},
            {"0.00006103515625", "f90400"},
            {"65504.0", "f97bff"},
            {"1.401298464324817e-45", "fa00000001"},
            {"1.1754942106924411e-38", "fa007fffff"},
            {"1.1754943508222875e-38", "fa00800000"},
            {"3.4028234663852886e+38", "fa7f7fffff"},
            {"5.0e-324", "fb0000000000000001"},
            {"2.225073858507201e-308", "fb000fffffffffffff"},
            {"2.2250738585072014e-308", "fb0010000000000000"},
            {"1.7976931348623157e+308", "fb7fefffffffffffff"},
            {"-0.0000033333333333333333", "fbbecbf647612f3696"},
            {"10.559998512268066", "fa4128f5c1"},
            {"10.559998512268068", "fb40251eb820000001"},
            {"295147905179352830000.0", "fa61800000"},
            {"2.0", "f94000"},
            {"-5.960464477539063e-8", "f98001"},
            {"-5.960464477539062e-8", "fbbe6fffffffffffff"},
            {"-5.960464477539064e-8", "fbbe70000000000001"},
            {"-5.960465188081798e-8", "fab3800001"},
            {"0.0000609755516052246", "fb3f0ff7ffffffffff"},
            {"0.000060975551605224616", "fb3f0ff80000000001"},
            {"0.000060975555243203416", "fa387fc001"},
            {"0.00006103515624999999", "fb3f0fffffffffffff"},
            {"0.00006103515625000001", "fb3f10000000000001"},
            {"0.00006103516352595761", "fa38800001"},
            {"65503.99999999999", "fb40effbffffffffff"},
            {"65504.00000000001", "fb40effc0000000001"},
            {"65504.00390625", "fa477fe001"},
            {"1.4012984643248169e-45", "fb369fffffffffffff"},
            {"1.4012984643248174e-45", "fb36a0000000000001"},
            {"1.175494210692441e-38", "fb380fffffbfffffff"},
            {"1.1754942106924412e-38", "fb380fffffc0000001"},
            {"1.1754943508222874e-38", "fb380fffffffffffff"},
            {"1.1754943508222878e-38", "fb3810000000000001"},
            {"3.4028234663852882e+38", "fb47efffffdfffffff"},
            {"3.402823466385289e+38", "fb47efffffe0000001"},
        };
        for (const auto& example : examples)
        {
            CAPTURE(example.first)
            const json j = json::parse(example.first);
            const auto encoded = json::to_cbor(j, keep, deterministic);
            CHECK(encoded == hex(example.second));
            CHECK(json::from_cbor(encoded) == j);
        }

        CHECK(json::to_cbor(json(std::numeric_limits<double>::infinity()), keep, deterministic) == hex("f97c00"));
        CHECK(json::to_cbor(json(-std::numeric_limits<double>::infinity()), keep, deterministic) == hex("f9fc00"));
    }

    SECTION("NaN keeps its sign and payload")
    {
        // the NaN examples of CDE, Appendix D.2, given there as binary16 or
        // binary32 values, widened to binary64
        CHECK(json::to_cbor(from_bits(0x7FF8000000000000u), keep, deterministic) == hex("f97e00"));
        CHECK(json::to_cbor(from_bits(0x7FF8040000000000u), keep, deterministic) == hex("f97e01"));
        // a negative NaN, and one whose payload needs binary64
        CHECK(json::to_cbor(from_bits(0xFFF8000000000000u), keep, deterministic) == hex("f9fe00"));
        CHECK(json::to_cbor(from_bits(0x7FF8000000000001u), keep, deterministic) == hex("fb7ff8000000000001"));
        CHECK(json::to_cbor(from_bits(0x7FF8000020000000u), keep, deterministic) == hex("fa7fc00001"));
#if JSON_TEST_SIGNALING_NAN_KEPT
        // signaling NaNs keep their quiet bit clear
        CHECK(json::to_cbor(from_bits(0x7FF0000020000000u), keep, deterministic) == hex("fa7f800001"));
        CHECK(json::to_cbor(from_bits(0x7FF7FC0000000000u), keep, deterministic) == hex("f97dff"));
        CHECK(json::to_cbor(from_bits(0x7FF7FE0000000000u), keep, deterministic) == hex("fa7fbff000"));
#endif
    }

    SECTION("elements of an array of floats")
    {
        CHECK(json::to_cbor(json::parse("[1.0, 1.5, 1.1, -0.0, 100000.0]"), keep, deterministic)
              == hex("85f93c00f93e00fb3ff199999999999af98000fa47c35000"));
    }

    SECTION("map keys are sorted by their encodings")
    {
        // shorter first, then bytewise
        CHECK(json::to_cbor(json::parse(R"({"b": 1, "aa": 2})"), keep, deterministic) == hex("a261620162616102"));
        // already in that order
        CHECK(json::to_cbor(json::parse(R"({"a": 1, "b": 2})"), keep, deterministic) == hex("a2616101616202"));
        // in nested objects, also inside arrays
        CHECK(json::to_cbor(json::parse(R"({"b": {"zz": 1, "y": 2}, "aa": [{"cc": 0, "d": 1}]})"), keep, deterministic)
              == hex("a26162a2617902627a7a0162616181a261640162636300"));
        // a key of 23 bytes has a one-byte head (0x77), one of 24 bytes a
        // two-byte head (0x78 0x18), so the shorter key comes first
        const json j = {{std::string(24, 'a'), 1}, {std::string(23, 'b'), 2}};
        std::vector<std::uint8_t> expected = {0xA2, 0x77};
        expected.insert(expected.end(), 23, 'b');
        expected.insert(expected.end(), {0x02, 0x78, 0x18});
        expected.insert(expected.end(), 24, 'a');
        expected.push_back(0x01);
        CHECK(json::to_cbor(j, keep, deterministic) == expected);
    }

    SECTION("objects nested deeper than the recursion depth limit")
    {
        // below detail::recursion_depth_limit(), objects are written by
        // write_cbor_iterative; each level is {"b": <next level>, "aa": 0}
        const std::size_t depth = nlohmann::detail::recursion_depth_limit() + 10;
        json value = 1;
        for (std::size_t i = 0; i < depth; ++i)
        {
            json::object_t object;
            object.emplace("b", std::move(value));
            object.emplace("aa", 0);
            value = json(std::move(object));
        }

        std::vector<std::uint8_t> expected;
        for (std::size_t i = 0; i < depth; ++i)
        {
            expected.insert(expected.end(), {0xA2, 0x61, 0x62});
        }
        expected.push_back(0x01);
        for (std::size_t i = 0; i < depth; ++i)
        {
            expected.insert(expected.end(), {0x62, 0x61, 0x61, 0x00});
        }
        CHECK(json::to_cbor(value, keep, deterministic) == expected);
    }

    SECTION("all overloads")
    {
        const json j = json::parse(R"({"b": 1.0, "aa": 2})");
        const auto expected = hex("a26162f93c0062616102");
        CHECK(json::to_cbor(j, keep, deterministic) == expected);

        std::vector<std::uint8_t> bytes;
        json::to_cbor(j, bytes, keep, deterministic);
        CHECK(bytes == expected);

        std::string chars;
        json::to_cbor(j, chars, keep, deterministic);
        std::vector<std::uint8_t> chars_as_bytes;
        for (const char c : chars)
        {
            chars_as_bytes.push_back(static_cast<std::uint8_t>(c));
        }
        CHECK(chars_as_bytes == expected);
    }

    SECTION("binary subtypes have the shortest tag head")
    {
        // a subtype 0..23 is the tag number in the head (0xC0..0xD7); the
        // standard serialization keeps writing 0xD8 0xnn, as before
        const std::vector<std::pair<std::uint64_t, std::string>> examples =
        {
            {0, "c04101"},
            {23, "d74101"},
            {24, "d8184101"},
            {255, "d8ff4101"},
            {256, "d901004101"},
            {65536, "da000100004101"},
            {4294967296u, "db00000001000000004101"},
        };
        for (const auto& example : examples)
        {
            CAPTURE(example.first)
            const json j = json::binary({0x01}, example.first);
            const auto encoded = json::to_cbor(j, keep, deterministic);
            CHECK(encoded == hex(example.second));
            CHECK(json::from_cbor(encoded, true, true, json::cbor_tag_handler_t::store) == j);
        }
        CHECK(json::to_cbor(json::binary({0x01}, 0)) == hex("d8004101"));
        // without a subtype, no tag
        CHECK(json::to_cbor(json::binary({0x01}), keep, deterministic) == hex("4101"));
    }

    SECTION("UTF-8 is checked strictly")
    {
        const json invalid_value = std::string("\xFF");
        json invalid_key = json::object();
        invalid_key[std::string("\xFF")] = 1;

        // keep, the default, is upgraded to strict
        json _;
        CHECK_THROWS_WITH_AS(_ = json::to_cbor(invalid_value, keep, deterministic),
                             "[json.exception.type_error.316] invalid UTF-8 byte at index 0: 0xFF", json::type_error&);
        CHECK_THROWS_AS(_ = json::to_cbor(invalid_key, keep, deterministic), json::type_error&);
        CHECK_THROWS_AS(_ = json::to_cbor(invalid_value, json::error_handler_t::strict, deterministic), json::type_error&);
        CHECK(json::to_cbor(json("\xC3\xA9"), json::error_handler_t::strict, deterministic) == hex("62c3a9"));

        // replace and ignore could change the order of the keys, or make two equal
        CHECK_THROWS_WITH_AS(_ = json::to_cbor(json(1), json::error_handler_t::replace, deterministic),
                             "[json.exception.other_error.503] cbor_serialization_t::deterministic requires error_handler_t::strict", json::other_error&);
        CHECK_THROWS_AS(_ = json::to_cbor(json(1), json::error_handler_t::ignore, deterministic), json::other_error&);
    }
}
