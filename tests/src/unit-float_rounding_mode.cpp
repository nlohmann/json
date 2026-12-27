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
using nlohmann::json_document;

#include <array>
#include <cfenv>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <list>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifdef FE_TONEAREST
namespace
{
using float_json = nlohmann::basic_json<std::map, std::vector, std::string, bool, std::int64_t, std::uint64_t, float>;

// Restore the caller's mode even if a check throws.
class rounding_mode_guard
{
  public:
    explicit rounding_mode_guard(int mode) noexcept
        : previous(std::fegetround()), ok(previous != -1 && std::fesetround(mode) == 0)
    {}
    ~rounding_mode_guard()
    {
        if (ok)
        {
            std::fesetround(previous);
        }
    }
    rounding_mode_guard(const rounding_mode_guard&) = delete;
    rounding_mode_guard& operator=(const rounding_mode_guard&) = delete;
    rounding_mode_guard(rounding_mode_guard&&) = delete;
    rounding_mode_guard& operator=(rounding_mode_guard&&) = delete;

    int previous;
    bool ok;
};

std::uint64_t bits(double value)
{
    return nlohmann::detail::bit_cast<std::uint64_t>(value);
}

std::uint64_t bits(float value)
{
    return nlohmann::detail::bit_cast<std::uint32_t>(value);
}

// the values of a token through every input path of the parsers
template<typename BasicJson>
std::vector<std::uint64_t> parsed_bits(const std::string& token)
{
    using float_type = typename BasicJson::number_float_t;
    std::vector<std::uint64_t> result;
    const std::string text = "[" + token + "]";
    result.push_back(bits(BasicJson::parse(text)[0].template get<float_type>())); // contiguous input
    std::istringstream stream(text);
    result.push_back(bits(BasicJson::parse(stream)[0].template get<float_type>())); // stream (lexer)
    const std::list<char> chars(text.begin(), text.end());
    result.push_back(bits(BasicJson::parse(chars.begin(), chars.end())[0].template get<float_type>())); // iterators
    return result;
}

std::uint64_t view_bits(const std::string& token)
{
    const std::string text = "[" + token + "]";
    const auto d = json_document::parse(text);
    return bits(d.root()[0].get<double>());
}

constexpr std::array<const char*, 20> tokens =
{
    {
        // Clinger's fast path: at most 15 digits, small exponents
        "0.3", "0.1", "-0.1", "123.456", "2.5", "1e22", "1e-22", "-1e-22", "3.14159", "9007199254740991.0",
        "0.0", "-0.0", "1.0",
        // Exercises decimal_to_float when dumping a view.
        "123456789012345.6",
        // Eisel-Lemire, with and without truncated digits
        "0.30000000000000000", "1e23", "4.9e-324", "2.2250738585072014e-308", "1.7976931348623157e308",
        "0.1000000000000000055511151231257827021181583404541015625"
    }
};
} // namespace

TEST_CASE("float parsing does not depend on the rounding mode")
{
    const rounding_mode_guard nearest(FE_TONEAREST);
    REQUIRE(nearest.ok);
    std::vector<int> modes;
#ifdef FE_UPWARD
    modes.push_back(FE_UPWARD);
#endif
#ifdef FE_DOWNWARD
    modes.push_back(FE_DOWNWARD);
#endif
#ifdef FE_TOWARDZERO
    modes.push_back(FE_TOWARDZERO);
#endif

    for (const char* token : tokens)
    {
        CAPTURE(token)
        // expected values: computed at run time in the default mode
        const std::vector<std::uint64_t> expected_double = parsed_bits<json>(token);
        // (binary32 cannot hold the largest double)
        const bool fits_float = std::fabs(std::strtod(token, nullptr)) < 3e38;
        const std::vector<std::uint64_t> expected_float = fits_float ? parsed_bits<float_json>(token) : std::vector<std::uint64_t> {};
        const std::uint64_t expected_view = view_bits(token);
        CHECK(expected_view == expected_double[0]);
        const std::string expected_dump = json::parse(token).dump();
        const auto doc = json_document::parse(token);
        const std::string expected_view_dump = doc.root().dump();

        for (const int mode : modes)
        {
            CAPTURE(mode)
            const rounding_mode_guard guard(mode);
            if (!guard.ok)
            {
                continue; // the mode is not supported
            }
            CHECK((parsed_bits<json>(token) == expected_double));
            if (fits_float)
            {
                CHECK((parsed_bits<float_json>(token) == expected_float));
            }
            CHECK(view_bits(token) == expected_view);
            CHECK(json::parse(token).dump() == expected_dump);
            CHECK(doc.root().dump() == expected_view_dump);
        }
    }

    SECTION("views use the mode at the time of conversion")
    {
        const auto doc = json_document::parse("[0.3,0.1,123.456]");
        const auto expected = doc.root().dump();
        const auto first = bits(doc.root()[0].get<double>());
        for (const int mode : modes)
        {
            CAPTURE(mode)
            const rounding_mode_guard guard(mode);
            if (guard.ok)
            {
                CHECK(bits(doc.root()[0].get<double>()) == first);
                CHECK(doc.root().dump() == expected);
                CHECK(std::fegetround() == mode);
                CHECK(json::parse("0.3").dump() == "0.3");
                CHECK(json::parse("[0.1, 123.456]").dump() == "[0.1,123.456]");
            }
        }
    }
}
#endif // FE_TONEAREST
