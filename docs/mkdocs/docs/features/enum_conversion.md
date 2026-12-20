# Specializing enum conversion

By default, enum values are serialized to JSON as integers. In some cases, this could result in undesired behavior. If
the integer values of any enum values are changed after data using those enum values has been serialized to JSON, then
deserializing that JSON would result in a different enum value being restored, or the value not being found at all.

It is possible to more precisely specify how a given enum is mapped to and from JSON as shown below:

```cpp
// example enum type declaration
enum TaskState {
    TS_STOPPED,
    TS_RUNNING,
    TS_COMPLETED,
    TS_INVALID=-1,
};

// map TaskState values to JSON as strings
NLOHMANN_JSON_SERIALIZE_ENUM( TaskState, {
    {TS_INVALID, nullptr},
    {TS_STOPPED, "stopped"},
    {TS_RUNNING, "running"},
    {TS_COMPLETED, "completed"},
})
```

The [`NLOHMANN_JSON_SERIALIZE_ENUM()` macro](../api/macros/nlohmann_json_serialize_enum.md) declares a set of
`to_json()` / `from_json()` functions for type `TaskState` while avoiding repetition and boilerplate serialization code.

## Usage

Serialization converts an enum value to its mapped string, deserialization does the reverse, and an unrecognized JSON
value deserializes to the first pair in the map:

```cpp
// enum to JSON as string
json j = TS_STOPPED;
assert(j == "stopped");

// json string to enum
json j3 = "running";
assert(j3.get<TaskState>() == TS_RUNNING);

// undefined json value to enum (where the first map entry above is the default)
json jPi = 3.14;
assert(jPi.get<TaskState>() == TS_INVALID );
```

??? example "Example: serializing/deserializing enums, including a second enum type"

    ```cpp
    --8<-- "examples/nlohmann_json_serialize_enum.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_serialize_enum.output"
    ```

## One macro with options

!!! tip "New in version 3.13.0"

    [`NLOHMANN_JSON_ENUM`](../api/macros/nlohmann_json_enum.md) replaces `NLOHMANN_JSON_SERIALIZE_ENUM` and
    `NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`. The pairs are parenthesized, with the enumerator first, and the strict
    variant is an option. The old macros remain available.

```cpp
NLOHMANN_JSON_ENUM(TaskState,
                   (TS_INVALID, nullptr),
                   (TS_STOPPED, "stopped"),
                   (TS_RUNNING, "running"),
                   (TS_COMPLETED, "completed"))

NLOHMANN_JSON_ENUM(TaskState, options(strict), (TS_STOPPED, "stopped"), (TS_RUNNING, "running"))
```

With `options(intrusive)`, the macro can be used inside the class that declares the enum. This works for private
enums and for enums of class templates. The old macro compiles inside a class, but then silently serializes the enum as
an integer ([#3715](https://github.com/nlohmann/json/issues/3715)).

```cpp
class lamp
{
    enum class mode { off, on };
    NLOHMANN_JSON_ENUM(mode, options(intrusive), (mode::off, "off"), (mode::on, "on"))
};
```

??? example "Example"

    ```cpp
    --8<-- "examples/nlohmann_json_enum_intrusive.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_enum_intrusive.output"
    ```

## Maps with enum keys

By default, maps with enum keys, such as `std::map<TaskState, std::string>`, are stored as arrays of `[key, value]`
pairs, because JSON object keys must be strings. Define
[`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](../api/macros/json_use_objects_for_enum_keyed_maps.md) before including the
library to store them as objects, with the keys converted by the enum's `to_json()` function:

```cpp
std::map<TaskState, std::string> m = {{TS_STOPPED, "aa"}, {TS_COMPLETED, "bb"}};

json j = m;
// default:                                   [["stopped","aa"],["completed","bb"]]
// with JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS: {"completed":"bb","stopped":"aa"}
```

Either form can be read back, with or without the macro.

## Notes

Just as in [Arbitrary Type Conversions](arbitrary_types.md) above,

- [`NLOHMANN_JSON_SERIALIZE_ENUM()`](../api/macros/nlohmann_json_serialize_enum.md) MUST be declared in your enum type's
  namespace (which can be the global namespace), or the library will not be able to locate it, and it will default to
  integer serialization.
- It MUST be available (e.g., proper headers must be included) everywhere you use the conversions.

Other Important points:

- When using [`get<ENUM_TYPE>()`](../api/basic_json/get.md), undefined JSON values will default to the first pair
  specified in your map. Select this default pair carefully. If you desire an exception in this circumstance use
  [`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT()`](../api/macros/nlohmann_json_serialize_enum_strict.md) which behaves
  identically except for throwing an
  [`out_of_range.410`](../home/exceptions.md#jsonexceptionout_of_range410) exception on unrecognized values, both when
  serializing an enum value not listed in the map and when deserializing a JSON value that matches none of the map's
  entries.
- If an enum or JSON value is specified more than once in your map, the first matching occurrence from the top of the
  map will be returned when converting to or from JSON.
- To disable the default serialization of enumerators as integers and force a compiler error instead, see [`JSON_DISABLE_ENUM_SERIALIZATION`](../api/macros/json_disable_enum_serialization.md).

??? example "Example: `NLOHMANN_JSON_SERIALIZE_ENUM_STRICT` throwing on unrecognized values"

    ```cpp
    --8<-- "examples/nlohmann_json_serialize_enum_strict_err.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_serialize_enum_strict_err.output"
    ```

## See also

- [Arbitrary Type Conversions](arbitrary_types.md) - convert your own types
- [Converting values](conversions.md) - the general overview of `get`/`get_to`
- [`NLOHMANN_JSON_ENUM`](../api/macros/nlohmann_json_enum.md) - define the enum-to-JSON mapping with options
- [`NLOHMANN_JSON_SERIALIZE_ENUM`](../api/macros/nlohmann_json_serialize_enum.md) - define the enum-to-JSON mapping
- [`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`](../api/macros/nlohmann_json_serialize_enum_strict.md) - throw on unmapped values
- [`JSON_DISABLE_ENUM_SERIALIZATION`](../api/macros/json_disable_enum_serialization.md) - disable the default enum conversion
- [`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](../api/macros/json_use_objects_for_enum_keyed_maps.md) - serialize maps with enum keys as objects
