# NLOHMANN_JSON_SERIALIZE_ENUM_STRICT

```cpp
#define NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(type, conversion...)
```

!!! note "Use the new macro for new code"

    This macro remains supported, and existing code keeps working. New code should use
    [`NLOHMANN_JSON_ENUM`](nlohmann_json_enum.md) instead:
    `NLOHMANN_JSON_ENUM(type, options(strict), (e1, "a"), (e2, "b"))`.

By default, enum values are serialized to JSON as integers. In some cases, this could result in undesired behavior. If
an enum is modified or re-ordered after data has been serialized to JSON, the later deserialized JSON data may be
undefined or a different enum value than was originally intended.

`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT` allows to define a user-defined serialization for every enumerator that
throws an exception on undefined input.

## Parameters

`type` (in)
:   name of the enum to serialize/deserialize

`conversion` (in)
:   a pair of an enumerator and a JSON serialization; arbitrary pairs can be given as a comma-separated list

## Default definition

The macro adds two functions to the namespace which take care of the serialization and deserialization:

```cpp
template<typename BasicJsonType>
inline void to_json(BasicJsonType& j, const type& e);
template<typename BasicJsonType>
inline void from_json(const BasicJsonType& j, type& e);
```

## Notes

!!! info "Prerequisites"

    The macro must be used inside the namespace of the enum.

!!! important "Important notes"

    - Undefined input throws [`out_of_range.410`](../../home/exceptions.md#jsonexceptionout_of_range410) in both
      directions: when serializing an enum value not listed in the conversions, and when deserializing (e.g., via
      [`get<ENUM_TYPE>()`](../basic_json/get.md)) a JSON value that matches no conversion. The message is
      `"enum value out of range for <type>"`; when deserializing, it also contains the JSON value.
    - If an enum or JSON value is specified in multiple conversions, the first matching conversion from the top of the
      list will be returned when converting to or from JSON. See example 2 below.
    - Maps with enum keys (e.g., `std::map<ENUM_TYPE, T>`) are stored as arrays of `[key, value]` pairs by default.
      Define [`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](json_use_objects_for_enum_keyed_maps.md) to store them as objects
      with the converted keys. Such maps can be read from both forms.

!!! info "Views"

    The generated `from_json()` also reads the views of [`json_document`](../json_document.md)s
    (`<nlohmann/json_view.hpp>`), comparing the view with the entries of the mapping, without building a `json` value
    first.

## Examples

??? example "Example: Basic usage"

    The example shows how `NLOHMANN_JSON_SERIALIZE_ENUM_STRICT` can be used to serialize/deserialize both classical enums and
    C++11 enum classes:

    ```cpp hl_lines="16 17 18 19 20 21 22 29 30 31 32 33"
    --8<-- "examples/nlohmann_json_serialize_enum_strict.cpp"
    ```

    Output:
    
    ```json
    --8<-- "examples/nlohmann_json_serialize_enum_strict.output"
    ```

??? example "Example: Multiple conversions for one enumerator"

    The example shows how to use multiple conversions for a single enumerator. In the example, `Color::red` will always
    be *serialized* to `"red"`, because the first occurring conversion. The second conversion, however, offers an
    alternative *deserialization* from `"rot"` to `Color::red`.

    ```cpp hl_lines="17"
    --8<-- "examples/nlohmann_json_serialize_enum_strict_2.cpp"
    ```

    Output:
    
    ```json
    --8<-- "examples/nlohmann_json_serialize_enum_strict_2.output"
    ```

??? example "Example: exceptions on invalid serialization"
    
    The example shows how an invalid serialization causes an exception to be thrown. In the example,
    Color::unknown is not defined in the mapping used to call `NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`
    so causes an exception when used to serialize. Similarly, "what" does not refer to an enum
    value so also causes an exception when deserialization is attempted.

    ```cpp hl_lines="14 32 33 43 44 45"
    --8<-- "examples/nlohmann_json_serialize_enum_strict_err.cpp"
    ```

    Output:
    ```json
    --8<-- "examples/nlohmann_json_serialize_enum_strict_err.output"
    ```

## See also

- [`NLOHMANN_JSON_ENUM`](nlohmann_json_enum.md) - the macro to use in new code
- [Specializing enum conversion](../../features/enum_conversion.md) - serializing enums as JSON strings
- [`NLOHMANN_JSON_SERIALIZE_ENUM`](./nlohmann_json_serialize_enum.md) - non-strict variant that uses the first mapping
  as default
- [`JSON_DISABLE_ENUM_SERIALIZATION`](json_disable_enum_serialization.md) - disable the default enum conversion
- [`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](json_use_objects_for_enum_keyed_maps.md) - serialize maps with enum keys as
  objects
- [Arbitrary Type Conversions](../../features/arbitrary_types.md) - converting your own types

## Version history

Added in version 3.13.0.
