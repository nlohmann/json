# <small>nlohmann::basic_json_view::</small>count

```cpp
size_type count(string_view_t key) const;
size_type count(const char* key) const;
size_type count(const string_t& key) const;
```

Returns the number of members with key `key` if the value is an object, `#!cpp 0` otherwise. Members with a repeated
key are all counted.

## Parameters

`key` (in)
:   key value of the element to count

## Return value

the number of members of the object with key `key` (duplicates included), or `#!cpp 0` if the value is not an object
or has no such member.

## Exception safety

No-throw guarantee: this function never throws exceptions.

## Complexity

Linear in the number of members in the worst case: unlike the lookup functions, `count()` has to count every
member with the key. Each comparison first checks the key's length before comparing its content.

If the object has a hash index (normally for 128 or more members, until its member sequence is edited), that index
locates the first occurrence. A missing key returns `#!cpp 0` after the lookup, without scanning any members. For a
present key, only the members after its first occurrence are scanned for further matches. The index lookup takes
constant time in the number of members, plus the cost of hashing and comparing the key; see
[`operator[]`](operator[].md#complexity). Objects without a usable index are scanned from the beginning.

## Notes

This method always returns `#!cpp 0` when the value is not an object — including a [discarded](is_discarded.md)
view.

If the source text repeats a key, `count()` returns more than `#!cpp 1` for it, even though the
[materialized](materialize.md) value (like the result of `parse()`) would have only one member with that key. Hence
`#!cpp count(key) > 1` detects duplicate keys. This is unlike the lookup functions
([`operator[]`](operator[].md), [`at`](at.md), [`find`](find.md), [`contains`](contains.md)), which resolve to the
*first* member; see the [Notes on duplicate keys](operator[].md#notes) of `operator[]`.

## Examples

??? example

    The example below validates that every transaction of a batch carries exactly one `amount` field, using
    `count()` before deciding whether to materialize a transaction at all. It reports a transaction with no `amount`
    field and one with a duplicated `amount` field.

    ```cpp
    --8<-- "examples/basic_json_view__count.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/basic_json_view__count.output"
    ```

## See also

- [`find`](find.md) - find a value in an object
- [`contains`](contains.md) - checks whether a key exists
- [`BasicJsonType::count`](../basic_json/count.md) - the corresponding function of `basic_json`

## Version history

- Added in version 3.13.0.
