# Prototype: `NLOHMANN_JSON_TYPE`, `NLOHMANN_JSON_ENUM`

Prototype for the proposal in [discussion #6246](https://github.com/nlohmann/json/discussions/6246): two macros
that take options instead of encoding each feature in the macro name. They cover the 24 `NLOHMANN_DEFINE_*TYPE*`
macros and the two `NLOHMANN_JSON_SERIALIZE_ENUM` macros. Nothing in `include/` is changed; the prototype is a
separate header on top of the library.

```cpp
#include "define_type.hpp"

struct Person { std::string name; int age = 0; };
NLOHMANN_JSON_TYPE(Person, options(defaults), name, (age, "Age"))

class Secret { int s = 0; NLOHMANN_JSON_TYPE(Secret, options(intrusive), s) };  // inside the class

class Lamp  // an enum declared in a class: its mapping goes inside the class, too
{
    enum class Mode { off, on };
    NLOHMANN_JSON_ENUM(Mode, options(intrusive), (Mode::off, "off"), (Mode::on, "on"))
    Mode mode = Mode::off;
    NLOHMANN_JSON_TYPE(Lamp, options(intrusive), mode)
};

enum class Color { red, green };
NLOHMANN_JSON_ENUM(Color, options(strict), (Color::red, "red"), (Color::green, "green"))
```

Every form takes up to 64 members, with or without options, and enums take up to 64 pairs.

Inside a class, both macros need `options(intrusive)`: the generated functions are then friends, so the
class's members and member enums may be private, and member enums of class templates work. Without it, both
macros fail at compile time with an error that names `..._inside_a_class_needs_options_intrusive`. (Today's
`NLOHMANN_JSON_SERIALIZE_ENUM` inside a class compiles and silently writes integers, see #3715.)

`nlohmann_json_options(...)` is the same as `options(...)`. Use it where a macro named `options` exists, which
would be expanded before the type macros can recognize the short spelling. Every option has such a
spelling, too: `nlohmann_json_defaults`, `nlohmann_json_only_serialize`, `nlohmann_json_base(B)`,
`nlohmann_json_intrusive` and `nlohmann_json_strict`, for code that has a macro named like the short one. Short and
long spellings may be mixed. The macros' own internal tokens carry the library prefix, so a user macro named `none`,
`base` or `defaults` doesn't affect a type or enum without options.

This is a prototype for discussion, not a supported API: names, options and spelling may change.

## Files

| File | Content |
| --- | --- |
| `define_type.hpp` | the two macros and their helpers |
| `gen_equiv.py` | writes `equiv.cpp`: every old type macro next to its new spelling, decoded from `json` and `json_view` (569 checks), plus types with 63 and 64 members and enums with 64 pairs (62 checks) |
| `enum_equiv.cpp` | `NLOHMANN_JSON_ENUM` against both enum macros (192 checks) |
| `bitfield.cpp` | bit-field members with `options(defaults)` |
| `options_macro.cpp` | `nlohmann_json_options(...)` next to a user macro named `options`, types and enums without options next to user macros named `none`, `base` and `defaults`, and every `nlohmann_json_` option spelling next to user macros named like the short ones |
| `options_misuse.cpp` | must not compile, once per `-DCASE=1..4`: `strict` on a type and `defaults` on an enum, each used only for writing and only for reading |
| `enum_intrusive.cpp` | `NLOHMANN_JSON_ENUM(E, options(intrusive), ...)` inside a class: against the old macro at namespace scope, and private and class-template member enums (115 checks) |

## Running the tests

From the repository root (the prototype needs `develop`, which has `json_view`):

```sh
cd prototypes/json_type_macros
python3 gen_equiv.py
for t in equiv enum_equiv bitfield options_macro enum_intrusive; do
    c++ -std=c++11 -Wall -Wextra -pedantic -I ../../include $t.cpp -o $t && ./$t
done
# the equivalence test again on ordered_json (old and new must also agree on key order) and with diagnostics
c++ -std=c++11 -DEQUIV_ORDERED -DJSON_DIAGNOSTICS=1 -I ../../include equiv.cpp -o equiv_od && ./equiv_od
# each case must fail with a static_assert
for c in 1 2 3 4; do ! c++ -std=c++11 -fsyntax-only -DCASE=$c -I ../../include options_misuse.cpp 2>/dev/null || echo "case $c compiled"; done
```

Expected output: `json: 36 variant pairs, 631 checks, 0 failures` (`ordered_json: ...` for `equiv_od`) `4 enum pairs, 192 checks, 0 failures` and `enum intrusive: 115 checks, 0 failures`;
`bitfield` and `options_macro` print nothing and exit with 0.

`SMALL=1 python3 gen_equiv.py` writes `equiv_small.cpp`, a variant without `json_view` and with three inputs, small
enough for Compiler Explorer's MSVC.
