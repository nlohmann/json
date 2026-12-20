// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// Must NOT compile, once per case (-DCASE=1 ... -DCASE=4): an option that belongs to the
// other macro fails at its first use, whether that use writes or only reads JSON. This keeps
// "strict" on types free for rejecting unknown keys later.
#include "define_type.hpp"

#if CASE == 1 || CASE == 2
struct T { int a = 0; };
NLOHMANN_JSON_TYPE(T, options(strict), a)
#elif CASE == 3 || CASE == 4
enum class E { x, y };
NLOHMANN_JSON_ENUM(E, options(defaults), (E::x, "x"), (E::y, "y"))
#endif

int main()
{
#if CASE == 1
    static_cast<void>(nlohmann::json(T{}));                     // writes only
#elif CASE == 2
    static_cast<void>(nlohmann::json::parse("{}").get<T>());    // reads only
#elif CASE == 3
    static_cast<void>(nlohmann::json(E::x));                    // writes only
#elif CASE == 4
    static_cast<void>(nlohmann::json::parse("\"x\"").get<E>()); // reads only
#endif
}
