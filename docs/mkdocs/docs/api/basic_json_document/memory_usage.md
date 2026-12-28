# <small>nlohmann::basic_json_document::</small>memory_usage

```cpp
std::size_t memory_usage() const noexcept;
```

Returns the number of bytes held by the document: the node index, the decoded-string buffer (for strings that
contain escapes), the hash indexes of large objects, the memory used by edits, and, for an owned document, its copy of
the source text or the [image](load.md).

## Return value

The number of bytes the document holds, `0` for a default-constructed or moved-from document. After a failed parse, the
document is [discarded](is_discarded.md), but keeps its memory for the next call of [`read()`](read.md), so the
result is not `0`.

## Exception safety

No-throw guarantee: this function never throws exceptions.

## Complexity

Constant.

## Notes

The exact value depends on the platform, the allocator, and the library's own layout, and may change between
versions; do not rely on it being a specific number, and do not compare it across different builds or platforms.
Compare it for the same document over time, or between documents built with the same binary, instead — for instance
to observe the effect of [`shrink_to_fit()`](shrink_to_fit.md).

## Examples

??? example

    ```cpp
    --8<-- "examples/basic_json_document__memory_usage.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/basic_json_document__memory_usage.output"
    ```

## See also

- [`node_count`](node_count.md) - the number of index entries
- [`shrink_to_fit`](shrink_to_fit.md) - release unused index capacity
- [Zero-copy JSON views](../../features/json_view/index.md#the-idea) - the flat node index and its memory

## Version history

- Added in version 3.13.0.
