# <small>nlohmann::basic_json::</small>write_to

```cpp
// (1)
template<typename T>
static void write_to(const T& value, string_t& out);

// (2)
template<typename T>
static void write_to(const T& value, std::ostream& o);
```

1. Appends a value of any type that converts to `basic_json` as JSON text to `out`, without building a `basic_json` value
   first.
2. Writes the same text to the stream `o`. The text is passed on in chunks, so it is never held in memory as a whole.

The text is the one [`write`](write.md) returns; see there for the types that are written directly and the
order of the members.

## Template parameters

`T`
:   a type that converts to `basic_json`

## Parameters

`value` (in)
:   the value to write

`out` (in, out)
:   the string to append the text to; its current content is kept

`o` (in, out)
:   the stream to write the text to

## Exception safety

1. Strong guarantee: if an exception is thrown, `out` is unchanged.
2. Basic guarantee: if an exception is thrown, `o` may have received a part of the text.

## Exceptions

Throws [`type_error.316`](../../home/exceptions.md#jsonexceptiontype_error316) if a string is not UTF-8 encoded, as
`dump()` does. Exceptions thrown by a `to_json()` function of a type written through `basic_json` are passed on.

## Complexity

Linear in the size of the text.

## Notes

!!! tip "Reusing a buffer"

    To write many values without allocating a new string for each of them, call `out.clear()` between the calls: this
    keeps the capacity of the string in all common standard library implementations.

!!! info "Streams"

    - Overload (2) collects up to 16 KiB before it writes to `o`. A long string needs a larger buffer, of up to six times
      its length, and a value that is not written directly (see [`write`](write.md)) is still converted to `basic_json`.
    - The width and fill character of `o` are ignored; unlike [`operator<<`](../operator_ltlt.md), the output is always
      compact.
    - Errors of the stream are not reported by `write_to`; check the state of `o` afterward.
    - Overload (2) is not available if [`JSON_NO_IO`](../macros/json_no_io.md) is defined.

## Examples

??? example "Example: (1) append to a string"

    The example appends several values to the same string, one per line.

    ```cpp
    --8<-- "examples/write_to.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/write_to.output"
    ```

??? example "Example: (2) write to a stream"

    The example writes a vector to `std::cout`.

    ```cpp
    --8<-- "examples/write_to__stream.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/write_to__stream.output"
    ```

## See also

- [`write`](write.md) - return a value of any type as JSON text
- [`dump`](dump.md) - serialization of a `basic_json` value
- [`NLOHMANN_JSON_TYPE`](../macros/nlohmann_json_type.md) - define the conversions of a type

## Version history

- Added in version 3.14.0.
