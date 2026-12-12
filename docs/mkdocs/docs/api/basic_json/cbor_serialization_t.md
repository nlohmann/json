# <small>nlohmann::basic_json::</small>cbor_serialization_t

```cpp
enum class cbor_serialization_t
{
    standard,
    deterministic
};
```

This enumeration is used in [`to_cbor`](to_cbor.md) to choose how a JSON value is serialized:

standard
:   The serialization of previous versions (the default). It is valid CBOR, but not deterministically encoded: a
    floating-point number is written in single or double precision, object members in the order of `object_t`, and a
    binary subtype 0..23 as `d8 xx`.

deterministic
:   Deterministically encoded CBOR, following the core requirements of
    [RFC 8949, Section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1), with the choices left open
    by its Section 4.2.2 made as in the draft
    [CBOR Common Deterministic Encoding (CDE)](https://datatracker.ietf.org/doc/draft-ietf-cbor-cde/). Every JSON value
    then has exactly one encoding, so encoded values can be compared or hashed byte by byte:

    - a floating-point number is written in the shortest of half, single, and double precision that keeps its value
      exactly, including half-precision subnormals (`1.0` is `f9 3c 00`); `-0.0` stays `-0.0`, a number with an
      integral value stays a floating-point number, and a NaN keeps its sign and payload;
    - object members are sorted by the bytes of their encoded keys: the shorter key first, then bytewise; two keys with
      the same encoding throw [`other_error.504`](../../home/exceptions.md#jsonexceptionother_error504);
    - strings and object keys must be valid UTF-8: [`error_handler_t::keep`](error_handler_t.md), the default, is
      treated as `strict`, and `replace` or `ignore` throw
      [`other_error.503`](../../home/exceptions.md#jsonexceptionother_error503);
    - a binary subtype is written with the shortest tag head, so 0..23 as the one-byte tag 0xC0..0xD7 (`c1 41 01` for
      subtype 1); [`from_cbor`](from_cbor.md) with `cbor_tag_handler_t::store` reads it back.

    Normalizing values is left to the application: `-0.0` and `0.0`, NaNs with different payloads, and strings in
    different Unicode normalization forms all have different encodings.

Only the writer is affected. [`from_cbor`](from_cbor.md) reads both serializations, and does not check that its input
is deterministically encoded.

## Examples

??? example

    The example below shows how the values of `cbor_serialization_t` change the serialization of a JSON value with
    [`to_cbor`](to_cbor.md).

    ```cpp
    --8<-- "examples/cbor_serialization_t.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/cbor_serialization_t.output"
    ```

## See also

- [to_cbor](to_cbor.md) serializes a JSON value to CBOR
- [CBOR](../../features/binary_formats/cbor.md) - the article on the CBOR format

## Version history

- Added in version 3.13.0.
