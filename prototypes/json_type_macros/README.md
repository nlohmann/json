# Prototype: `NLOHMANN_JSON_TYPE`, `NLOHMANN_JSON_TYPE_INTRUSIVE`, `NLOHMANN_JSON_ENUM`

Prototype for the proposal in [discussion #6246](https://github.com/nlohmann/json/discussions/6246): three macros
that take options instead of encoding each feature in the macro name. They cover the 24 `NLOHMANN_DEFINE_*TYPE*`
macros and the two `NLOHMANN_JSON_SERIALIZE_ENUM` macros. Nothing in `include/` is changed; the prototype is a
separate header on top of the library.

```cpp
#include "define_type.hpp"

struct Person { std::string name; int age = 0; };
NLOHMANN_JSON_TYPE(Person, options(defaults), name, (age, "Age"))

enum class Color { red, green };
NLOHMANN_JSON_ENUM(Color, options(strict), (Color::red, "red"), (Color::green, "green"))
```

This is a prototype for discussion, not a supported API: names, options and spelling may change.

## Files

| File | Content |
| --- | --- |
| `define_type.hpp` | the three macros and their helpers |
| `gen_equiv.py` | writes `equiv.cpp`: every old type macro next to its new spelling, decoded from `json` and `json_view` (569 checks) |
| `enum_equiv.cpp` | `NLOHMANN_JSON_ENUM` against both enum macros (192 checks) |
| `bitfield.cpp` | bit-field members with `options(defaults)` |

## Running the tests

From the repository root (the prototype needs `develop`, which has `json_view`):

```sh
cd prototypes/json_type_macros
python3 gen_equiv.py
for t in equiv enum_equiv bitfield; do
    c++ -std=c++11 -Wall -Wextra -pedantic -I ../../include $t.cpp -o $t && ./$t
done
```

Expected output: `36 variant pairs, 569 checks, 0 failures` and `4 enum pairs, 192 checks, 0 failures`;
`bitfield` prints nothing and exits with 0.

`SMALL=1 python3 gen_equiv.py` writes `equiv_small.cpp`, a variant without `json_view` and with three inputs, small
enough for Compiler Explorer's MSVC.
