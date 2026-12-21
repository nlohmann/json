# <small>nlohmann::basic_json::</small>write_to

```cpp
template<typename T>
static void write_to(const T& value, string_t& out);
```

Appends a value of any type that converts to `basic_json` as JSON text to `out`, without building a `basic_json` value
first. The appended text is the one [`write`](write.md) returns; see there for the types that are written directly and the
order of the members.

## Template parameters

`T`
:   a type that converts to `basic_json`

## Parameters

`value` (in)
:   the value to write

`out` (in, out)
:   the string to append the text to; its current content is kept

## Exception safety

Strong guarantee: if an exception is thrown, `out` is unchanged.

## Exceptions

Throws [`type_error.316`](../../home/exceptions.md#jsonexceptiontype_error316) if a string is not UTF-8 encoded, as
`dump()` does. Exceptions thrown by a `to_json()` function of a type written through `basic_json` are passed on.

## Complexity

Linear in the size of the appended text.

## Notes

!!! tip "Reusing a buffer"

    To write many values without allocating a new string for each of them, call `out.clear()` between the calls: this
    keeps the capacity of the string in all common standard library implementations.

## Examples

??? example

    The example appends several values to the same string, one per line.

    ```cpp
    --8<-- "examples/write_to.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/write_to.output"
    ```

## See also

- [`write`](write.md) - return a value of any type as JSON text
- [`dump`](dump.md) - serialization of a `basic_json` value
- [`NLOHMANN_JSON_TYPE`](../macros/nlohmann_json_type.md) - define the conversions of a type

## Version history

- Added in version 3.14.0.
