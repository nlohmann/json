# <small>nlohmann::basic_json_document::</small>is_discarded

```cpp
bool is_discarded() const noexcept;
```

Returns whether the document holds no value. This is the case if

- it was default-constructed or moved from,
- it was returned by a call to [`parse()`](parse.md) or [`parse_copy()`](parse_copy.md) that failed with
  `allow_exceptions` set to `#!cpp false`, or
- the last call to [`read()`](read.md) failed, whether or not it threw an exception.

## Return value

`#!cpp true` if the document is discarded, `#!cpp false` otherwise.

## Exception safety

No-throw guarantee: this function never throws exceptions.

## Complexity

Constant.

## Notes

When the document is discarded, [`root()`](root.md) returns a discarded view (its
[`is_discarded()`](../basic_json_view/is_discarded.md) is also `#!cpp true`).

## Examples

??? example

    ```cpp
    --8<-- "examples/basic_json_document__is_discarded.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/basic_json_document__is_discarded.output"
    ```

## See also

- [`parse`](parse.md) - deserialize from a compatible input
- [`basic_json_view::is_discarded`](../basic_json_view/is_discarded.md) - return whether a view is invalid
- [Zero-copy JSON views](../../features/json_view/differences.md#what-is-the-same) - how a discarded document arises

## Version history

- Added in version 3.13.0.
