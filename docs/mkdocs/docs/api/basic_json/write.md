# <small>nlohmann::basic_json::</small>write

```cpp
// (1)
template<typename T>
static string_t write(const T& value);

// (2)
template<typename T>
static void write(const T& value, string_t& out);
```

Writes a value of any type that converts to `basic_json` as JSON text, without building a `basic_json` value first.

1. Returns the text.
2. Appends the text to `out`.

Types defined with [`NLOHMANN_JSON_TYPE`](../macros/nlohmann_json_type.md) and
[`NLOHMANN_JSON_ENUM`](../macros/nlohmann_json_enum.md), and the standard types listed below, are written directly.
Every other value is written as `basic_json(value).dump()`, so every type that converts to `basic_json` can be written.

The text is what [`dump()`](dump.md) writes with its defaults (compact, `ensure_ascii` false,
[`error_handler_t::strict`](error_handler_t.md)), with one difference: the members of a type are written in the order
they are listed in the macro. For [`ordered_json`](../ordered_json.md), the result therefore equals
`ordered_json(value).dump()` byte for byte. For `json`, whose `dump()` sorts the keys of objects, the result is the same
JSON value with the members of types in declaration order: `json::parse(json::write(value)) == json(value)`.

## Template parameters

`T`
:   a type that converts to `basic_json`

## Parameters

`value` (in)
:   the value to write

`out` (in, out)
:   the string to append the text to

## Return value

1. the JSON text of `value`
2. (none)

## Exception safety

Strong guarantee: if an exception is thrown, `out` is unchanged.

## Exceptions

Throws [`type_error.316`](../../home/exceptions.md#jsonexceptiontype_error316) if a string is not UTF-8 encoded, as
`dump()` does. Exceptions thrown by a `to_json()` function of a type written through `basic_json` are passed on.

## Complexity

Linear in the size of the result.

## Notes

!!! info "What is written directly"

    - types with `NLOHMANN_JSON_TYPE` or `NLOHMANN_JSON_ENUM`, including their bases;
    - `basic_json` values (through `dump()`);
    - `std::nullptr_t`, `bool`, integers (but not the character types), floating-point numbers (if `number_float_t`
      is `double`);
    - `string_t`, `std::string_view`, `const char*`, `char*` and arrays of `char`;
    - `std::optional`;
    - `std::vector`, `std::array`, `std::deque`, `std::list`, `std::forward_list`, `std::set`, `std::multiset`,
      `std::unordered_set`, `std::unordered_multiset`, `std::valarray` and arrays of known size, as arrays;
    - `std::map` and `std::unordered_map` with `string_t` keys, as objects in the order of the map;
    - `std::pair` and `std::tuple` with at least one element of the types in the first three items, as arrays.

    Everything else, for example types with a hand-written `to_json()`, types with a specialization of
    [`adl_serializer`](../adl_serializer/index.md), maps with other keys, and multimaps, is written as
    `basic_json(value).dump()`. A type whose `NLOHMANN_JSON_TYPE` repeats a key, for example a member that shadows a
    member of its base, is written as `basic_json(value).dump()` as well, so that the later member wins as with
    `to_json()`.

!!! info "Output"

    The text is only written directly if `string_t` is `std::string`; other string types write
    `basic_json(value).dump()`. The function does not take the formatting parameters of `dump()`.

!!! note "Recursion"

    A recursive type, such as `#!cpp struct node { std::vector<node> children; };`, is written with one recursion per
    level, as `to_json()` converts it.

## Examples

??? example

    The example shows the order of members for `json` and `ordered_json`, and how text is appended to a string.

    ```cpp
    --8<-- "examples/write.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/write.output"
    ```

## See also

- [`dump`](dump.md) - serialization of a `basic_json` value
- [`NLOHMANN_JSON_TYPE`](../macros/nlohmann_json_type.md) - define the conversions of a type
- [Arbitrary Type Conversions](../../features/arbitrary_types.md) - overview of type conversion mechanisms

## Version history

- Added in version 3.14.0.
