# <small>nlohmann::basic_json::</small>to_cbor

```cpp
// (1)
static std::vector<std::uint8_t> to_cbor(const basic_json& j,
                                          const error_handler_t error_handler = error_handler_t::keep,
                                          const cbor_serialization_t serialization = cbor_serialization_t::standard);

// (2)
static void to_cbor(const basic_json& j, detail::output_adapter<std::uint8_t> o,
                     const error_handler_t error_handler = error_handler_t::keep,
                     const cbor_serialization_t serialization = cbor_serialization_t::standard);
static void to_cbor(const basic_json& j, detail::output_adapter<char> o,
                     const error_handler_t error_handler = error_handler_t::keep,
                     const cbor_serialization_t serialization = cbor_serialization_t::standard);
```

Serializes a given JSON value `j` to a byte vector using the CBOR (Concise Binary Object Representation) serialization
format. CBOR is a binary serialization format that aims to be more compact than JSON itself, yet more efficient to
parse.

1. Returns a byte vector containing the CBOR serialization.
2. Writes the CBOR serialization to an output adapter.

The exact mapping and its limitations are described on a [dedicated page](../../features/binary_formats/cbor.md).

## Parameters

`j` (in)
:   JSON value to serialize

`o` (in)
:   output adapter to write serialization to

`error_handler` (in)
:   how to treat a string or object key in `j` that is not valid UTF-8; see [`error_handler_t`](error_handler_t.md).
    The default, `keep`, writes the ill-formed bytes to the output as is, as every version of `to_cbor` did before
    this parameter was added; `strict` throws; `replace`/`ignore` sanitize it the same way [`dump`](dump.md) would.
    If [`JSON_STRICT_BINARY_UTF8`](../macros/json_strict_binary_utf8.md) is enabled, the default is `strict` instead.
    With `serialization` set to `deterministic`, `keep` is treated as `strict`, and `replace` and `ignore` throw.

`serialization` (in)
:   how to serialize `j`; see [`cbor_serialization_t`](cbor_serialization_t.md). The default, `standard`, writes the
    same bytes as before this parameter was added; `deterministic` writes the deterministic encoding of
    [RFC 8949, Section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1).

## Return value

1. CBOR serialization as a byte vector
2. (none)

## Exception safety

Strong guarantee: if an exception is thrown, there are no changes in the JSON value. Bytes that were already written to
the output adapter are not taken back.

## Exceptions

- Throws [`out_of_range.407`](../../home/exceptions.md#jsonexceptionout_of_range407) if `j` contains an integer
  outside [-2^64, 2^64-1], which is only possible with a number type wider than 64 bits; example:
  `"integer number 18446744073709551616 cannot be represented by CBOR as it does not fit [-2^64, 2^64-1]"`
- Throws [type_error.316](../../home/exceptions.md#jsonexceptiontype_error316) if a string or object key in `j` is
  not valid UTF-8 and `error_handler` is `strict` (the default only if
  [`JSON_STRICT_BINARY_UTF8`](../macros/json_strict_binary_utf8.md) is enabled), or `keep` and `serialization` is
  `deterministic`
- Throws [other_error.503](../../home/exceptions.md#jsonexceptionother_error503) if `serialization` is
  `deterministic` and `error_handler` is `replace` or `ignore`
- Throws [other_error.504](../../home/exceptions.md#jsonexceptionother_error504) if `serialization` is
  `deterministic` and an object in `j` has two keys with the same encoding, which is only possible with a custom
  object or key type
- Throws [type_error.321](../../home/exceptions.md#jsonexceptiontype_error321) if `j` or a value nested in it is
  discarded; example: `"cannot serialize discarded value to CBOR"`

## Complexity

Linear in the size of the JSON value `j`.

## Examples

??? example

    The example shows the serialization of a JSON value to a byte vector in CBOR format.
     
    ```cpp
    --8<-- "examples/to_cbor.cpp"
    ```
    
    Output:
    
    ```json
    --8<-- "examples/to_cbor.output"
    ```

## See also

- [CBOR](../../features/binary_formats/cbor.md) - the format, its byte layout and how values are mapped
- [`cbor_serialization_t`](cbor_serialization_t.md) - how to serialize CBOR, including deterministically
- [Binary formats](../../features/binary_formats/index.md) - overview and comparison of the supported binary formats
- [Binary values](../../features/binary_values.md) - how binary values and subtypes are handled
- [`from_cbor`](from_cbor.md) - create a JSON value from an input in CBOR format
- [`to_msgpack`](to_msgpack.md) - create a MessagePack serialization of a JSON value
- [`to_bson`](to_bson.md) - create a BSON serialization of a JSON value
- [`to_ubjson`](to_ubjson.md) - create a UBJSON serialization of a JSON value
- [`to_bjdata`](to_bjdata.md) - create a BJData serialization of a JSON value
- [`to_bon8`](to_bon8.md) - create a BON8 serialization of a JSON value

## Version history

- Added in version 2.0.9.
- Compact representation of floating-point numbers added in version 3.8.0.
- Added `error_handler` parameter in version 3.13.0. Its default, `keep`, writes the bytes of a string or object key
  that is not valid UTF-8 unchanged, as before; `strict` (the default if
  [`JSON_STRICT_BINARY_UTF8`](../macros/json_strict_binary_utf8.md) is enabled) throws `type_error.316`.
- Throws `type_error.321` for a discarded value since version 3.13.0; previously, a discarded value nested in an
  array or object was silently skipped, producing invalid CBOR.
- Throws `out_of_range.407` for integers that do not fit 64 bits since version 3.13.0; previously, integers of a
  number type wider than 64 bits were silently truncated.
- Added `serialization` parameter in version 3.13.0.
