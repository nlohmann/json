//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
#include <nlohmann/json_view.hpp>
using nlohmann::json;

#include <climits> // SIZE_MAX
#include <cstdint> // uint64_t
#include "json_view_test_helpers.hpp"

// JSON_32bitTest=ONLY builds only this file, so it must keep its own
// include of the shared trait/TEST_CASE_TEMPLATE_DEFINE rather than relying
// on unit-bjdata.cpp to provide it
#include "value_in_range_of_test.hpp"

TEST_CASE("32bit")
{
    REQUIRE(SIZE_MAX == 0xffffffff);
}

#if !defined(JSON_NOEXCEPTION)
TEST_CASE_TEMPLATE("issue #6214 - editing rejects wide indices in the 32-bit coverage suite", Document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    REQUIRE(SIZE_MAX == 0xffffffff);
    auto document = Document::parse(R"({"array":[10,20]})");
    const auto array = document.root()["array"];
    const std::uint64_t index = UINT64_C(4294967296);
    const auto message = json_view_test::message("out_of_range.401", "/array", 9, 16,
                         "array index 4294967296 is out of range");
    CHECK_THROWS_WITH_AS(document.set(array, index, 99), message.c_str(), json::out_of_range&);
    CHECK(array.dump() == "[10,20]");
    CHECK_THROWS_WITH_AS(document.insert(array, index, 99), message.c_str(), json::out_of_range&);
    CHECK(array.dump() == "[10,20]");
    CHECK_THROWS_WITH_AS(document.erase(array, index), message.c_str(), json::out_of_range&);
    CHECK(array.dump() == "[10,20]");
}
#endif

TEST_CASE_TEMPLATE_INVOKE(value_in_range_of_test, \
                          trait_test_arg<std::size_t, std::int32_t, false, true>, \
                          trait_test_arg<std::size_t, std::uint32_t, true, true>, \
                          trait_test_arg<std::size_t, std::int64_t, false, false>, \
                          trait_test_arg<std::size_t, std::uint64_t, true, false>);

TEST_CASE("BJData")
{
    SECTION("parse errors")
    {
        SECTION("array")
        {
            SECTION("optimized array: negative size")
            {
                std::vector<uint8_t> const vM = {'[', '$', 'M', '#', '[', 'I', 0x00, 0x20, 'M', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0xFF, ']'};
                std::vector<uint8_t> const vMX = {'[', '$', 'U', '#', '[', 'M', 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 'U', 0x01, ']'};

                json _;
                CHECK_THROWS_WITH_AS(_ = json::from_bjdata(vM), "[json.exception.out_of_range.408] syntax error while parsing BJData size: integer value overflow", json::out_of_range&);
                CHECK(json::from_bjdata(vM, true, false).is_discarded());

                CHECK_THROWS_WITH_AS(_ = json::from_bjdata(vMX), "[json.exception.out_of_range.408] syntax error while parsing BJData size: integer value overflow", json::out_of_range&);
                CHECK(json::from_bjdata(vMX, true, false).is_discarded());
            }

            SECTION("optimized array: integer value overflow")
            {
                std::vector<uint8_t> const vL = {'[', '#', 'L', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7F};
                std::vector<uint8_t> const vM = {'[', '$', 'M', '#', '[', 'I', 0x00, 0x20, 'M', 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0xFF, ']'};

                json _;
                CHECK_THROWS_WITH_AS(_ = json::from_bjdata(vL), "[json.exception.out_of_range.408] syntax error while parsing BJData size: integer value overflow", json::out_of_range&);
                CHECK(json::from_bjdata(vL, true, false).is_discarded());

                CHECK_THROWS_WITH_AS(_ = json::from_bjdata(vM), "[json.exception.out_of_range.408] syntax error while parsing BJData size: integer value overflow", json::out_of_range&);
                CHECK(json::from_bjdata(vM, true, false).is_discarded());
            }
        }
    }
}

TEST_CASE("CBOR")
{
    SECTION("parse errors")
    {
        SECTION("array/map size larger than std::size_t")
        {
            // declared lengths do not fit in a 32-bit std::size_t and must not be truncated
            std::vector<uint8_t> const varr = {0x9B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05};
            std::vector<uint8_t> const vmap = {0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05};

            json _;
            CHECK_THROWS_WITH_AS(_ = json::from_cbor(varr), "[json.exception.out_of_range.408] syntax error while parsing CBOR size: excessive array size", json::out_of_range&);
            CHECK(json::from_cbor(varr, true, false).is_discarded());

            CHECK_THROWS_WITH_AS(_ = json::from_cbor(vmap), "[json.exception.out_of_range.408] syntax error while parsing CBOR size: excessive map size", json::out_of_range&);
            CHECK(json::from_cbor(vmap, true, false).is_discarded());
        }

        SECTION("array/map size equal to the indefinite-length sentinel")
        {
            // on 32-bit platforms a four-byte length of 0xFFFFFFFF aliases unknown_size()
            std::vector<uint8_t> const varr = {0x9A, 0xFF, 0xFF, 0xFF, 0xFF};
            std::vector<uint8_t> const vmap = {0xBA, 0xFF, 0xFF, 0xFF, 0xFF};

            json _;
            CHECK_THROWS_WITH_AS(_ = json::from_cbor(varr), "[json.exception.out_of_range.408] syntax error while parsing CBOR size: excessive array size", json::out_of_range&);
            CHECK(json::from_cbor(varr, true, false).is_discarded());

            CHECK_THROWS_WITH_AS(_ = json::from_cbor(vmap), "[json.exception.out_of_range.408] syntax error while parsing CBOR size: excessive map size", json::out_of_range&);
            CHECK(json::from_cbor(vmap, true, false).is_discarded());
        }
    }
}

TEST_CASE("MessagePack")
{
    SECTION("parse errors")
    {
        SECTION("array/map size equal to the unknown-size sentinel")
        {
            // on 32-bit platforms an array 32/map 32 length of 0xFFFFFFFF aliases unknown_size()
            std::vector<uint8_t> const varr = {0xDD, 0xFF, 0xFF, 0xFF, 0xFF};
            std::vector<uint8_t> const vmap = {0xDF, 0xFF, 0xFF, 0xFF, 0xFF};

            json _;
            CHECK_THROWS_WITH_AS(_ = json::from_msgpack(varr), "[json.exception.out_of_range.408] syntax error while parsing MessagePack size: excessive array size", json::out_of_range&);
            CHECK(json::from_msgpack(varr, true, false).is_discarded());

            CHECK_THROWS_WITH_AS(_ = json::from_msgpack(vmap), "[json.exception.out_of_range.408] syntax error while parsing MessagePack size: excessive map size", json::out_of_range&);
            CHECK(json::from_msgpack(vmap, true, false).is_discarded());
        }
    }
}

TEST_CASE("BJData ND-array with a dimension that does not fit into size_t")
{
    // written as a plain object, as no reader could read the array
    const json j = {{"_ArrayType_", "uint8"}, {"_ArraySize_", {2, 4294967296u}}, {"_ArrayData_", {1, 2}}};
    CHECK(json::from_bjdata(json::to_bjdata(j, true, true)) == j);
}

TEST_CASE("json_view floating-point numbers")
{
    // 32-bit x86 has no SSE2 by default
    const auto document = nlohmann::json_document::parse("[0.1,12345.678901234567,1e300]");
    CHECK(document.root().dump() == "[0.1,12345.678901234567,1e+300]");
}

TEST_CASE("json_view index that does not fit into size_t")
{
    const auto document = nlohmann::json_document::parse("[10,20]");
    const std::uint64_t index = UINT64_C(4294967296);
    CHECK(document.root().at(UINT64_C(1)).get<int>() == 20);
    CHECK_THROWS_AS(document.root().at(index), json::out_of_range&);
}

TEST_CASE("multiplication of 64-bit integers without a 128-bit type")
{
    const std::uint64_t max = 0xFFFFFFFFFFFFFFFFu;
    const auto check = [](std::uint64_t a, std::uint64_t b, std::uint64_t high, std::uint64_t low)
    {
        const auto product = nlohmann::detail::full_multiplication(a, b);
        CHECK(product.high == high);
        CHECK(product.low == low);
    };
    check(0, max, 0, 0);
    check(1, max, 0, max);
    check(max, max, 0xFFFFFFFFFFFFFFFEu, 1);
    check(0x100000000u, 0x100000000u, 1, 0);
    check(0x123456789ABCDEF0u, 0xFEDCBA9876543210u, 0x121FA00AD77D7422u, 0x236D88FE5618CF00u);

    // reading and writing floating-point numbers use it
    for (const char* text :
            {"0.1", "1.7976931348623157e+308", "5e-324", "123456789.12345679", "9007199254740993.5"
            })
    {
        CAPTURE(text)
        CHECK(json::parse(json::parse(text).dump()) == json::parse(text));
    }
    CHECK(json::parse("0.1").dump() == "0.1");
}

TEST_CASE("BJData ND-array dimension that does not fit std::size_t")
{
    const json j = {{"_ArrayType_", "uint8"}, {"_ArraySize_", {UINT64_C(4294967296)}}, {"_ArrayData_", json::array()}};
    CHECK(json::from_bjdata(json::to_bjdata(j)) == j);
}
