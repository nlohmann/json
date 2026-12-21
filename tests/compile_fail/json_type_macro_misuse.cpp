//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// Misuses of NLOHMANN_JSON_TYPE and NLOHMANN_JSON_ENUM that must not compile, one per value
// of JSON_MISUSE_CASE (see CMakeLists.txt, which also checks the error message). Case 0 is
// the correct use and must compile, so that the other cases fail for their own reason.

#include <nlohmann/json.hpp>

// NLOHMANN_JSON_ENUM uses a static std::pair array
#if defined(__clang__)
    #pragma clang diagnostic ignored "-Wexit-time-destructors"
#endif

namespace json_misuse
{
// the generated functions and the test helpers have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
#if JSON_MISUSE_CASE == 0
struct T
{
    int a = 0;
};
NLOHMANN_JSON_TYPE(T, options(defaults), a)
struct U
{
    int a = 0;
    NLOHMANN_JSON_TYPE(U, options(intrusive), a)
    enum class E { x, y };
    NLOHMANN_JSON_ENUM(E, options(intrusive, strict), (E::x, "x"), (E::y, "y"))
};
#elif JSON_MISUSE_CASE == 1 || JSON_MISUSE_CASE == 2
// strict is reserved for types (rejecting unknown keys)
struct T
{
    int a = 0;
};
NLOHMANN_JSON_TYPE(T, options(strict), a)
#elif JSON_MISUSE_CASE == 3 || JSON_MISUSE_CASE == 4
// defaults is an option of NLOHMANN_JSON_TYPE only
enum class E { x, y };
NLOHMANN_JSON_ENUM(E, options(defaults), (E::x, "x"), (E::y, "y"))
#elif JSON_MISUSE_CASE == 5
// empty parentheses: leave options() out
struct T
{
    int a = 0;
};
NLOHMANN_JSON_TYPE(T, options(), a)
#elif JSON_MISUSE_CASE == 6
// inside a class without options(intrusive)
struct T
{
    int a = 0;
    NLOHMANN_JSON_TYPE(T, a)
};
#elif JSON_MISUSE_CASE == 7
// an enum inside a class without options(intrusive)
struct T
{
    enum class E { x, y };
    NLOHMANN_JSON_ENUM(E, (E::x, "x"), (E::y, "y"))
};
#endif
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_misuse

int main() // NOLINT(bugprone-exception-escape) a failing conversion may end the test
{
#if JSON_MISUSE_CASE == 0
    static_cast<void>(nlohmann::json(json_misuse::T {}));
    static_cast<void>(nlohmann::json::parse("{}").get<json_misuse::T>());
    static_cast<void>(nlohmann::json(json_misuse::U{}));
    static_cast<void>(nlohmann::json(json_misuse::U::E::x));
#elif JSON_MISUSE_CASE == 1 || JSON_MISUSE_CASE == 5 || JSON_MISUSE_CASE == 6
    static_cast<void>(nlohmann::json(json_misuse::T {}));                    // writes only
#elif JSON_MISUSE_CASE == 2
    static_cast<void>(nlohmann::json::parse("{}").get<json_misuse::T>());    // reads only
#elif JSON_MISUSE_CASE == 3
    static_cast<void>(nlohmann::json(json_misuse::E::x));                    // writes only
#elif JSON_MISUSE_CASE == 4
    static_cast<void>(nlohmann::json::parse("\"x\"").get<json_misuse::E>()); // reads only
#endif
    return 0;
}
