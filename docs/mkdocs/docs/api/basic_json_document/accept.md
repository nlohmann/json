# <small>nlohmann::basic_json_document::</small>accept

```cpp
template<typename InputType>
static bool accept(InputType&& input,
                   const bool ignore_comments = false,
                   const bool ignore_trailing_commas = false);
```

Checks whether the input is valid JSON, accepting and rejecting exactly what
[`BasicJsonType::accept()`](../basic_json/accept.md) does, with the same options. Unlike [`parse()`](parse.md), this
function never throws an exception for invalid input, and the returned `#!cpp bool` is the only result — no document
is returned.

The result is the same as that of `BasicJsonType::accept()` by design; the difference is how the check is made. This
function runs the document's builder, which checks the text as [`parse()`](parse.md) does, while
`BasicJsonType::accept()` runs the SAX parser with a handler that ignores every event. Use this one if you go on to
parse the same input with [`parse()`](parse.md) anyway, so that both use the same code; either is fine for a plain
yes/no answer.

When both `ignore_comments` and `ignore_trailing_commas` are `#!cpp false` (the default), the builder writes no index.
With either option set, it builds the index as [`parse()`](parse.md) does and discards it: the result is the same, only
the time differs. (Neither option needs the index; the variant that skips it exists only for the default options to
keep the code size down.)

## Template parameters

`InputType`
:   A compatible input; see [`parse`](parse.md#template-parameters).

## Parameters

`input` (in)
:   Input to check.

`ignore_comments` (in)
:   whether comments should be ignored and treated like whitespace (`#!cpp true`) or yield a parse error
    (`#!cpp false`); (optional, `#!cpp false` by default)

`ignore_trailing_commas` (in)
:   whether trailing commas in arrays or objects should be ignored and treated like whitespace (`#!cpp true`) or
    yield a parse error (`#!cpp false`); (optional, `#!cpp false` by default)

## Return value

Whether the input is valid JSON.

## Exception safety

Strong guarantee: if an exception is thrown, there are no changes to any document.

## Exceptions

This function does not throw for invalid JSON. It can only throw

- an exception thrown by a stream itself while it is read, for instance `#!cpp std::ios_base::failure` if `eofbit` is
  part of its [`exceptions()`](https://en.cppreference.com/w/cpp/io/basic_ios/exceptions) mask, or
- `#!cpp std::bad_alloc` if allocating memory fails.

## Complexity

Linear in the length of the input.

## Notes

In two cases, the result differs from that of [`BasicJsonType::accept()`](../basic_json/accept.md):

- An input of 4294967280 bytes (4 GiB minus 16 bytes) or more is rejected, because [`parse()`](parse.md) does not
  support it.
- For a null pointer (to characters or a `#!cpp FILE`) and for a stream without a stream buffer, this function returns
  `#!cpp false`, whereas `BasicJsonType::accept()` throws `parse_error.101`.

An integer argument that is not a `#!cpp bool` where the flags are expected, such as `#!cpp accept(ptr, len)`, does not
compile; see [`parse`](parse.md#notes).

## Examples

??? example

    ```cpp
    --8<-- "examples/basic_json_document__accept.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/basic_json_document__accept.output"
    ```

## See also

- [`parse`](parse.md) - deserialize from a compatible input
- [`BasicJsonType::accept`](../basic_json/accept.md) - the corresponding function of `basic_json`
- [Zero-copy JSON views](../../features/json_view/differences.md#what-is-the-same) - how parsing a document differs from, and matches, basic_json::parse

## Version history

- Added in version 3.13.0.
