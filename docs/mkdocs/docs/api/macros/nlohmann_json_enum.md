# NLOHMANN_JSON_ENUM

```cpp
#define NLOHMANN_JSON_ENUM(type, (enumerator, json_value)...)
#define NLOHMANN_JSON_ENUM(type, options(option...), (enumerator, json_value)...)
```

This macro defines the `to_json()` and `from_json()` functions of an enum that is serialized as the given JSON values
instead of integers. It replaces [`NLOHMANN_JSON_SERIALIZE_ENUM`](nlohmann_json_serialize_enum.md) and
[`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`](nlohmann_json_serialize_enum_strict.md).

```cpp
NLOHMANN_JSON_ENUM(Color, (Color::red, "red"), (Color::green, "green"))
NLOHMANN_JSON_ENUM(Color, options(strict), (Color::red, "red"), (Color::green, "green"))
class Lamp { enum class Mode { off, on };  // an enum inside a class
             NLOHMANN_JSON_ENUM(Mode, options(intrusive), (Mode::off, "off"), (Mode::on, "on")) };
```

## Parameters

`type` (in)
:   name of the enum to serialize/deserialize

`option` (in)
:   an option; any number of options can be given in any order (see below)

`enumerator`, `json_value` (in)
:   a parenthesized pair of an enumerator (the C++ name comes first) and the JSON value it is mapped to; any number of
    pairs can be given as a comma-separated list, at most 64

### Options

`strict`
:   Throw [`out_of_range.410`](../../home/exceptions.md#jsonexceptionout_of_range410) in both directions for values that
    are not mapped, with the same message as
    [`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`](nlohmann_json_serialize_enum_strict.md). Without this option, an unmapped
    enum value is serialized as, and an unmapped JSON value is deserialized from, the first pair.

`intrusive`
:   Use the macro **inside** the class that declares the enum. The generated functions are `friend` functions. This
    works for private member enums and for member enums of class templates. Without this option, the macro must be used
    at namespace scope, in the namespace of the enum. Using it inside a class without `intrusive` fails to compile with
    an error that names `NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive`. (The old macro compiled there, but
    the enum was silently written as an integer; see [#3715](https://github.com/nlohmann/json/issues/3715).)

`options(...)` is optional, must directly follow the type, and cannot be empty. `nlohmann_json_options(...)`,
`nlohmann_json_strict`, and `nlohmann_json_intrusive` are alternative spellings, see
[`NLOHMANN_JSON_TYPE`](nlohmann_json_type.md#long-spellings).

### Mapping from the existing macros

| Existing macro | `NLOHMANN_JSON_ENUM` |
|----------------|----------------------|
| `NLOHMANN_JSON_SERIALIZE_ENUM(E, {{E::a, "a"}, {E::b, "b"}})` | `NLOHMANN_JSON_ENUM(E, (E::a, "a"), (E::b, "b"))` |
| `NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(E, {{E::a, "a"}})` | `NLOHMANN_JSON_ENUM(E, options(strict), (E::a, "a"))` |

Replace the outer braces by nothing and the braces around each pair by parentheses.

## Default definition

The macro adds two functions that take care of the serialization and deserialization:

```cpp
template<typename BasicJsonType>
void to_json(BasicJsonType& j, const type& e);
template<typename BasicJsonType>
void from_json(const BasicJsonType& j, type& e);
```

## Notes

!!! important "Important notes"

    - If an enumerator or JSON value occurs in several pairs, the first matching pair from the top of the list is used.
    - Maps with enum keys are stored as arrays of `[key, value]` pairs by default; see
      [`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](json_use_objects_for_enum_keyed_maps.md).
    - The macros need `#include <nlohmann/json.hpp>`: `import nlohmann.json;` does not export macros.
    - The macro does not change `NLOHMANN_JSON_SERIALIZE_ENUM`, which remains available and is not deprecated.

!!! info "Views"

    The generated `from_json()` also reads the views of [`json_document`](../json_document.md)s
    (`<nlohmann/json_view.hpp>`).

## Examples

??? example "Example: Basic usage"

    The example maps the enumerators to strings and one enumerator to `null`. The first pair is the result for JSON
    values that are not mapped.

    ```cpp hl_lines="16 17 18 19 20"
    --8<-- "examples/nlohmann_json_enum.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_enum.output"
    ```

??? example "Example: `options(strict)`"

    `Color::unknown` is not mapped, so serializing it throws. Deserializing `"what"` throws as well.

    ```cpp hl_lines="16 17 18 19"
    --8<-- "examples/nlohmann_json_enum_strict.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_enum_strict.output"
    ```

??? example "Example: `options(intrusive)` for a private enum inside a class"

    ```cpp hl_lines="19 20 21"
    --8<-- "examples/nlohmann_json_enum_intrusive.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_enum_intrusive.output"
    ```

## See also

- [`NLOHMANN_JSON_TYPE`](nlohmann_json_type.md) - the corresponding macro for classes and structs
- [`NLOHMANN_JSON_SERIALIZE_ENUM`](nlohmann_json_serialize_enum.md),
  [`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`](nlohmann_json_serialize_enum_strict.md) - the macros this macro replaces
- [Specializing enum conversion](../../features/enum_conversion.md) - serializing enums as JSON strings
- [`JSON_DISABLE_ENUM_SERIALIZATION`](json_disable_enum_serialization.md) - disable the default enum conversion

## Version history

- Added in version 3.13.0.
