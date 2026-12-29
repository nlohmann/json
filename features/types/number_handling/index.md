# Number Handling

This document describes how the library is handling numbers.

## Background

This section briefly summarizes how the JSON specification describes how numbers should be handled.

### JSON number syntax

JSON defines the syntax of numbers as follows:

[RFC 8259](https://tools.ietf.org/html/rfc8259#section-6), Section 6

The representation of numbers is similar to that used in most programming languages. A number is represented in base 10 using decimal digits. It contains an integer component that may be prefixed with an optional minus sign, which may be followed by a fraction part and/or an exponent part. Leading zeros are not allowed.

A fraction part is a decimal point followed by one or more digits.

An exponent part begins with the letter E in uppercase or lowercase, which may be followed by a plus or minus sign. The E and optional sign are followed by one or more digits.

The following railroad diagram from [json.org](https://json.org) visualizes the number syntax:

Read the diagram from left to right: every path along the lines spells a valid number, made of an optional minus sign, an integer part, an optional fraction, and an optional exponent.

### Number interoperability

On number interoperability, the following remarks are made:

[RFC 8259](https://tools.ietf.org/html/rfc8259#section-6), Section 6

This specification allows implementations to set limits on the range and precision of numbers accepted. Since software that implements IEEE 754 binary64 (double precision) numbers [IEEE754] is generally available and widely used, good interoperability can be achieved by implementations that expect no more precision or range than these provide, in the sense that implementations will approximate JSON numbers within the expected precision. A JSON number such as 1E400 or 3.141592653589793238462643383279 may indicate potential interoperability problems, since it suggests that the software that created it expects receiving software to have greater capabilities for numeric magnitude and precision than is widely available.

Note that when such software is used, numbers that are integers and are in the range [-253+1, 253-1] are interoperable in the sense that implementations will agree exactly on their numeric values.

## Library implementation

This section describes how this library implements the above number specification.

### Number storage

In the default [`json`](https://json.nlohmann.me/api/json/index.md) type, numbers are stored as `std::uint64_t`, `std::int64_t`, and `double`, respectively. Thereby, `std::uint64_t` and `std::int64_t` are used only if they can store the number without loss of precision. If this is impossible (e.g., if the number is too large), the number is stored as `double`.

Positive integers are stored as `std::uint64_t`, while negative integers are stored as `std::int64_t`. This distinction is determined at parse time: if the JSON number has a leading minus sign, it uses signed integer storage; otherwise, it uses unsigned integer storage.

```
flowchart TD
    A["number literal"] --> B{{"has a fraction (.) or exponent (e/E)?"}}
    B -->|"yes"| F["number_float_t"]
    B -->|"no"| C{{"has a leading minus sign?"}}
    C -->|"yes"| D["try number_integer_t"]
    C -->|"no"| E["try number_unsigned_t"]
    D -->|"overflow"| F
    E -->|"overflow"| F
```

How the parser picks the storage type of a number literal: a fraction or exponent always gives `number_float_t`; otherwise the sign selects the signed or unsigned integer type, and a value that overflows it is stored as `number_float_t`.

Notes

- Numbers with a decimal digit or scientific notation are always stored as `double`.
- The number types can be changed, see [Template number types](#template-number-types).
- The library converts integers and floating-point numbers itself, independent of the locale. Floating-point numbers are correctly rounded (to nearest, ties to even). Only a `long double` that is not IEEE 754 binary64 (e.g., the 80-bit x87 format) is converted with `std::from_chars` where available, or else with [`std::strtold`](https://en.cppreference.com/w/cpp/string/byte/strtof). For that call, the library temporarily replaces the `.` with the decimal point of the current locale (which may be longer than one byte, e.g., in `fa_IR.UTF-8`), so the result does not depend on the locale either. Changing the locale in another thread during parsing is undefined behavior of the C library, though. Before version 3.13.0 unreleased, the conversion was realized by [`std::strtoull`](https://en.cppreference.com/w/cpp/string/byte/strtoul), [`std::strtoll`](https://en.cppreference.com/w/cpp/string/byte/strtol), and `std::strtod`, respectively.

Examples

- Integer `-12345678912345789123456789` is smaller than `INT64_MIN` and will be stored as floating-point number `-1.2345678912345788e+25`.
- Integer `1E3` will be stored as floating-point number `1000.0`.

### Number limits

- Any 64-bit signed or unsigned integer can be stored without loss of precision.
- Numbers exceeding the limits of `double` (i.e., numbers whose rounded value is not satisfying [`std::isfinite`](https://en.cppreference.com/w/cpp/numeric/math/isfinite) such as `1E400`) will throw exception [`json.exception.out_of_range.406`](https://json.nlohmann.me/home/exceptions/#jsonexceptionout_of_range406) during parsing. Numbers too small for `double` (such as `1E-400`) become zero, with the sign of the number.
- Floating-point numbers are rounded to the next number representable as `double`. For instance `3.141592653589793238462643383279` is stored as [`0x400921fb54442d18`](https://float.exposed/0x400921fb54442d18). This is the same behavior as the code `double x = 3.141592653589793238462643383279;`.

Interoperability

- The library is interoperable with respect to the specification, because its supported range [-263, 264-1] is larger than the described range [-253+1, 253-1].
- All integers outside the range [-263, 264-1], as well as floating-point numbers are stored as `double`. This also concurs with the specification above.

### Zeros

The JSON number grammar allows for different ways to express zero, and this library will store zeros differently:

| Literal | Stored value and type | Serialization |
| ------- | --------------------- | ------------- |
| `0`     | `std::uint64_t(0)`    | `0`           |
| `-0`    | `std::int64_t(0)`     | `0`           |
| `0.0`   | `double(0.0)`         | `0.0`         |
| `-0.0`  | `double(-0.0)`        | `-0.0`        |
| `0E0`   | `double(0.0)`         | `0.0`         |
| `-0E0`  | `double(-0.0)`        | `-0.0`        |

That is, `-0` is stored as a signed integer, but the serialization does not reproduce the `-`.

The literals mentioned on this page, parsed with `json::parse` and serialized with `dump()` (checked against the library; pick one or type it to see the row):

| Literal                            | Stored as (`type()`)                | `dump()`                  |
| ---------------------------------- | ----------------------------------- | ------------------------- |
| `0`                                | `number_unsigned` (`std::uint64_t`) | `0`                       |
| `-0`                               | `number_integer` (`std::int64_t`)   | `0`                       |
| `-0.0`                             | `number_float` (`double`)           | `-0.0`                    |
| `1E3`                              | `number_float` (`double`)           | `1000.0`                  |
| `-12345678912345789123456789`      | `number_float` (`double`)           | `-1.2345678912345788e+25` |
| `18446744073709551615`             | `number_unsigned` (`std::uint64_t`) | `18446744073709551615`    |
| `18446744073709551616`             | `number_float` (`double`)           | `1.8446744073709552e+19`  |
| `-9223372036854775808`             | `number_integer` (`std::int64_t`)   | `-9223372036854775808`    |
| `1E400`                            | exception `out_of_range.406`        | (nothing, parsing fails)  |
| `1E-400`                           | `number_float` (`double`)           | `0.0`                     |
| `3.141592653589793238462643383279` | `number_float` (`double`)           | `3.141592653589793`       |
| `2555.5599999999999`               | `number_float` (`double`)           | `2555.56`                 |
| `0.0000972439793401814`            | `number_float` (`double`)           | `9.72439793401814e-05`    |
| `12345E-5`                         | `number_float` (`double`)           | `0.12345`                 |

Each row shows how a literal is stored and how `dump()` writes it back. The explorer only knows the literals in this list; other input is reported as not in the verified list.

### Number serialization

- Integer numbers are serialized as is; that is, no scientific notation is used.
- Floating-point numbers are serialized with the fewest digits that read back as the same value (the closest such digits if there are several), in the layout of the `%g` printf modifier: `1.5`, `100.0`, `1e+100`. Doubles and floats are converted with the algorithm of [Żmij](https://github.com/vitaut/zmij).

Notes regarding precision of floating-point numbers

As described above, floating-point numbers are rounded to the nearest double and serialized with the shortest representation to allow round-tripping. This can yield confusing examples:

- The serialization can have fewer decimal places than the input: `2555.5599999999999` will be serialized as `2555.56`. The reverse can also be true.

- The serialization can be in scientific notation even if the input is not: `0.0000972439793401814` will be serialized as `9.72439793401814e-05`. The reverse can also be true: `12345E-5` will be serialized as `0.12345`.

- Conversions from `float` to `double` can also introduce rounding errors:

  ```
  float f = 0.3;
  json j = f;
  std::cout << j << '\n';
  ```

  yields `0.30000001192092896`.

The digits that `printf` writes with a fixed precision can differ: with

```
std::printf("%.*g\n", std::numeric_limits<double>::max_digits10, double_value);
```

the first example is written as `2555.5599999999999` rather than `2555.56`. Both read back as the same `double`; the library writes the shorter one.

#### NaN handling

NaN (not-a-number) cannot be expressed with the number syntax described above and are in fact explicitly excluded:

[RFC 8259](https://tools.ietf.org/html/rfc8259#section-6), Section 6

Numeric values that cannot be represented in the grammar below (such as Infinity and NaN) are not permitted.

That is, there is no way to *parse* a NaN value. However, assignments can store NaN values in a JSON value.

This library serializes NaN values as `null`. This corresponds to the behavior of JavaScript's [`JSON.stringify`](https://www.w3schools.com/js/js_json_stringify.asp) function.

Example

The following example shows how a NaN value is stored in a `json` value.

```
int main()
{
    double val = std::numeric_limits<double>::quiet_NaN();
    std::cout << "val=" << val << std::endl;
    json j = val;
    std::cout << "j=" << j.dump() << std::endl;
    val = j;
    std::cout << "val=" << val << std::endl;
}
```

output:

```
val=nan
j=null
val=nan
```

### Number comparison

Floating-point numbers inside JSON values are compared with `json::number_float_t::operator==` which is `double::operator==` by default.

Alternative comparison functions

To compare floating-point while respecting an epsilon, an alternative [comparison function](https://github.com/mariokonrad/marnav/blob/master/include/marnav/math/floatingpoint.hpp#L34-#L39) could be used, for instance

```
template<typename T, typename = typename std::enable_if<std::is_floating_point<T>::value, T>::type>
inline bool is_same(T a, T b, T epsilon = std::numeric_limits<T>::epsilon()) noexcept
{
    return std::abs(a - b) <= epsilon;
}
```

Or you can self-define an operator equal function like this:

```
bool my_equal(const_reference lhs, const_reference rhs)
{
    const auto lhs_type = lhs.type();
    const auto rhs_type = rhs.type();
    if (lhs_type == rhs_type)
    {
        switch(lhs_type)
        {
            // self_defined case
            case value_t::number_float:
                return std::abs(lhs - rhs) <= std::numeric_limits<float>::epsilon();

            // other cases remain the same with the original
            ...
        }
    }
    ...
}
```

(see [#703](https://github.com/nlohmann/json/issues/703) for more information.)

Note

NaN values never compare equal to themselves or to other NaN values. See [#514](https://github.com/nlohmann/json/issues/514).

### Number conversion

Just like the C++ language itself, the `get` family of functions allows conversions between unsigned and signed integers, and between integers and floating-point values. This behavior may be surprising.

Unconditional number conversions

```
double d = 42.3;                          // non-integer double value 42.3
json jd = d;                              // stores double value 42.3
std::int64_t i = jd.get<std::int64_t>();  // now i==42; no warning or error is produced
```

Note the last line with throw a [`json.exception.type_error.302`](https://json.nlohmann.me/home/exceptions/#jsonexceptiontype_error302) exception if `jd` is not a numerical type, for instance a string.

Numeric conversions are performed according to the corresponding C++ conversion rules. The library does not perform range checks when converting between numeric types.

In particular, conversions from floating-point values to integer types, or conversions to integer types with a smaller range than the stored value, may produce implementation-defined or undefined behavior if the source value cannot be represented by the target type.

Applications requiring checked conversions should inspect the stored number type with [`is_number_float()`](https://json.nlohmann.me/api/basic_json/is_number_float/index.md), [`is_number_integer()`](https://json.nlohmann.me/api/basic_json/is_number_integer/index.md), [`is_number_unsigned()`](https://json.nlohmann.me/api/basic_json/is_number_unsigned/index.md), or [`type()`](https://json.nlohmann.me/api/basic_json/type/index.md), and perform explicit range checks before converting to a narrower type.

The rationale is twofold:

1. JSON does not define a number type or precision (see above).
1. C++ also allows silently converting between number types.

Conditional number conversion

The code above can be solved by explicitly checking the nature of the value with members such as [`is_number_integer()`](https://json.nlohmann.me/api/basic_json/is_number_integer/index.md) or [`is_number_unsigned()`](https://json.nlohmann.me/api/basic_json/is_number_unsigned/index.md):

```
// check if jd is really integer-valued
if (jd.is_number_integer())
{
    // if so, do the conversion and use i
    std::int64_t i = jd.get<std::int64_t>();
    // ...
}
else
{
    // otherwise, take appropriate action
    // ...
}
```

Note this approach also has the advantage that it can react on non-numerical JSON value types such as strings.

(Example taken from [#777](https://github.com/nlohmann/json/issues/777#issuecomment-459968458).)

### Determine number types

As the example in [Number conversion](#number-conversion) shows, there are different functions to determine the type of the stored number:

- [`is_number()`](https://json.nlohmann.me/api/basic_json/is_number/index.md) returns `true` for any number type
- [`is_number_integer()`](https://json.nlohmann.me/api/basic_json/is_number_integer/index.md) returns `true` for signed and unsigned integers
- [`is_number_unsigned()`](https://json.nlohmann.me/api/basic_json/is_number_unsigned/index.md) returns `true` for unsigned integers only
- [`is_number_float()`](https://json.nlohmann.me/api/basic_json/is_number_float/index.md) returns `true` for floating-point numbers
- [`type_name()`](https://json.nlohmann.me/api/basic_json/type_name/index.md) returns `"number"` for any number type
- [`type()`](https://json.nlohmann.me/api/basic_json/type/index.md) returns a different enumerator of [`value_t`](https://json.nlohmann.me/api/basic_json/value_t/index.md) for all number types

| function                                                                                      | unsigned integer  | signed integer   | floating-point | string     |
| --------------------------------------------------------------------------------------------- | ----------------- | ---------------- | -------------- | ---------- |
| [`is_number()`](https://json.nlohmann.me/api/basic_json/is_number/index.md)                   | `true`            | `true`           | `true`         | `false`    |
| [`is_number_integer()`](https://json.nlohmann.me/api/basic_json/is_number_integer/index.md)   | `true`            | `true`           | `false`        | `false`    |
| [`is_number_unsigned()`](https://json.nlohmann.me/api/basic_json/is_number_unsigned/index.md) | `true`            | `false`          | `false`        | `false`    |
| [`is_number_float()`](https://json.nlohmann.me/api/basic_json/is_number_float/index.md)       | `false`           | `false`          | `true`         | `false`    |
| [`type_name()`](https://json.nlohmann.me/api/basic_json/type_name/index.md)                   | `"number"`        | `"number"`       | `"number"`     | `"string"` |
| [`type()`](https://json.nlohmann.me/api/basic_json/type/index.md)                             | `number_unsigned` | `number_integer` | `number_float` | `string`   |

Return value of each function for a value that stores an unsigned integer, a signed integer, or a floating-point number, and for a string for comparison.

### Template number types

The number types can be changed with template parameters.

| position | number type       | default type    | possible values                        |
| -------- | ----------------- | --------------- | -------------------------------------- |
| 5        | signed integers   | `std::int64_t`  | `std::int32_t`, `std::int16_t`, etc.   |
| 6        | unsigned integers | `std::uint64_t` | `std::uint32_t`, `std::uint16_t`, etc. |
| 7        | floating-point    | `double`        | `float`, `long double`                 |

Constraints on number types

- The type for signed integers must be convertible from `long long`. The type for floating-point numbers is used in case of overflow.
- The type for unsigned integers must be convertible from `unsigned long long`. The type for floating-point numbers is used in case of overflow.
- The type for unsigned integers can also be the same signed type as the type for signed integers (e.g., `std::int64_t` for both). Then every integer is stored as a signed integer, and [`is_number_unsigned()`](https://json.nlohmann.me/api/basic_json/is_number_unsigned/index.md) is always `false`, see [Template Parameter Requirements](https://json.nlohmann.me/features/types/template_parameters/#same-type-for-both).
- The type for floating-point numbers must be distinct from the integer types.
- Only `double`, `float`, and `long double` are supported for floating-point numbers.

Example

A `basic_json` type that uses `long double` as floating-point type.

```
using json_ld = nlohmann::json::with_float_t<long double>;
```

Note values should then be parsed with `json_ld::parse` rather than `json::parse` as the latter would parse floating-point values to `double` before then converting them to `long double`.

## See also

- [Types](https://json.nlohmann.me/features/types/index.md) - how all value types are stored
- [Converting values](https://json.nlohmann.me/features/conversions/index.md) - convert numbers to C++ types
- [`number_integer_t`](https://json.nlohmann.me/api/basic_json/number_integer_t/index.md) - the signed integer type
- [`number_unsigned_t`](https://json.nlohmann.me/api/basic_json/number_unsigned_t/index.md) - the unsigned integer type
- [`number_float_t`](https://json.nlohmann.me/api/basic_json/number_float_t/index.md) - the floating-point type
- [`is_number`](https://json.nlohmann.me/api/basic_json/is_number/index.md) - check for a number of any kind
