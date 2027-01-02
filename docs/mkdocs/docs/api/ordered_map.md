# <small>nlohmann::</small>ordered_map

```cpp
template<class Key, class T, class IgnoredLess = std::less<Key>,
         class Allocator = std::allocator<std::pair<const Key, T>>>
struct ordered_map : std::vector<std::pair<const Key, T>, Allocator>;
```

A minimal map-like container that preserves insertion order for use within [`nlohmann::ordered_json`](ordered_json.md)
(`nlohmann::basic_json<ordered_map>`).

## Template parameters

`Key`
:   key type

`T`
:   mapped type

`IgnoredLess`
:   comparison function (ignored and only added to ensure compatibility with `#!cpp std::map`)

`Allocator`
:   allocator type

## Iterator invalidation

The type uses a `std::vector` to store object elements. Therefore, adding elements can yield a reallocation in which
case all iterators (including the `end()` iterator) and all references to the elements are invalidated. Erasing elements
invalidates all iterators and references at or after the first erased element.

When the storage grows, the keys are copied and the mapped values are moved to the new storage. A plain `std::vector`
would copy the whole elements instead, because their `#!cpp const` keys make them not nothrow move constructible; for
[`ordered_json`](ordered_json.md), this would be a deep copy of every nested value. The values are only copied if
`T` is not default constructible or not nothrow move assignable.

## Member types

- **key_type** - key type (`Key`)
- **mapped_type** - mapped type (`T`)
- **Container** - base container type (`#!cpp std::vector<std::pair<const Key, T>, Allocator>`)
- **iterator**
- **const_iterator**
- **size_type**
- **value_type**
- **key_compare** - key comparison function
```cpp
std::equal_to<Key>  // until C++14

std::equal_to<>     // since C++14
```

## Member functions

- (constructor)
- (destructor)
- **emplace**
- **emplace_new_key** - appends an element without checking whether its key is already contained and returns
  nothing (the new element is the last one); the caller must guarantee that the key is not contained, otherwise the
  container holds duplicate keys
- **operator\[\]**
- **at**
- **erase**
- **count**
- **find**
- **insert**

!!! note "The range and initializer-list constructors do not check for repeated keys"

    The range and initializer-list constructors append the elements as given: the caller must pass unique keys, as
    for `emplace_new_key`. A source that can hold repeated keys, such as `#!cpp std::multimap` or
    `#!cpp std::unordered_multimap`, produces a container with duplicate keys, which violates the one-member-per-key
    invariant the other members rely on. Building an [`ordered_json`](ordered_json.md) from a `#!cpp std::multimap`
    or `#!cpp std::unordered_multimap` is safe: the conversion keeps the first of repeated keys, as `#!cpp std::map` does.

## Exception safety

**emplace**, **emplace_new_key**, **operator\[\]**, and **insert(value)** have the strong exception guarantee: if an
exception is thrown (for instance, because copying a key or allocating memory fails), the contents of the container are
unchanged.

**erase** has the basic exception guarantee if `Key` and `T` are nothrow move-constructible, as the key and the values of
an [`ordered_json`](ordered_json.md) object are. The elements behind the erased ones are moved down one by one, and their
keys are copied. If copying a key fails, the container can still be used, but some elements may have moved down already,
and an element with a moved-from value and the same key as another element may remain. For other types, an exception from
the copy or move constructor of an element leaves the container in an unspecified state. Erasing the last elements copies
no key.

## Complexity

Because the elements are stored in a `std::vector` in insertion order, there is no index to look a key up by. Every
key-based operation performs a **linear scan** over the stored elements. With `n` denoting the number of elements in the
container:

| Operation                              | Complexity     | Note                                                     |
|----------------------------------------|----------------|----------------------------------------------------------|
| **emplace**                            | O(n)           | scans for an existing key, then appends (amortized O(1)) |
| **emplace_new_key**                    | amortized O(1) | appends without a scan; the key must not be contained    |
| **operator\[\]**                       | O(n)           | delegates to **emplace** (non-const) or **at** (const)   |
| **at**                                 | O(n)           | throws `#!cpp std::out_of_range` if the key is not found |
| **find**                               | O(n)           |                                                          |
| **count**                              | O(n)           | the result is always 0 or 1                              |
| **erase(key)**                         | O(n)           | scan, then move the remaining elements one position down |
| **erase(pos)**, **erase(first, last)** | O(n)           | moves all elements after the erased range                |
| **insert(value)**                      | O(n)           | equivalent to **emplace**                                |
| **insert(first, last)**                | O((n + m) * m) | for `m` inserted elements                                |

This differs from `#!cpp std::map`, where the same operations are O(log n).

!!! warning "Quadratic cost of building large objects"

    Because every insertion scans all elements inserted so far, building an object of `n` distinct keys costs
    **O(n²)** in total. This applies to filling an [`ordered_json`](ordered_json.md) object key by key (with
    `operator[]`, `emplace`, or `insert`). Parsing is not affected: the parsers find the keys of an object with
    many members in a hash table and take linear time, for JSON text as well as for the binary formats such as
    [`from_cbor`](basic_json/from_cbor.md).

    The cost is negligible for the object sizes typically found in configuration files or API payloads, but it grows
    steeply for machine-generated objects with many thousands of keys. Measured with Apple clang 21, `-O2 -DNDEBUG`,
    arm64, for a flat object of `n` keys (best of seven runs):

    | `n`    | `json::parse` | `ordered_json::parse` | `ordered_json`, key by key |
    |--------|---------------|-----------------------|----------------------------|
    | 2000   | 0.3 ms        | 0.1 ms                | 4.5 ms                     |
    | 4000   | 0.5 ms        | 0.2 ms                | 17.1 ms                    |
    | 8000   | 0.9 ms        | 0.3 ms                | 67.0 ms                    |
    | 16 000 | 2.0 ms        | 0.7 ms                | 282.4 ms                   |

    If key order matters for objects of that size, consider a container with a lookup index, such as
    [`nlohmann::fifo_map`](https://github.com/nlohmann/fifo_map)
    ([integration](https://github.com/nlohmann/json/issues/485#issuecomment-333652309)), as the object type — see
    [object order](../features/object_order.md).

## Examples

??? example

    The example shows the different behavior of `std::map` and `nlohmann::ordered_map`.
     
    ```cpp
    --8<-- "examples/ordered_map.cpp"
    ```
    
    Output:
    
    ```json
    --8<-- "examples/ordered_map.output"
    ```

## See also

- [`ordered_json`](ordered_json.md) - JSON specialization preserving insertion order
- [Object Order](../features/object_order.md) - the article on object key order

## Version history

- Added in version 3.9.0 to implement [`nlohmann::ordered_json`](ordered_json.md).
- Added **key_compare** member in version 3.11.0.
- Added **emplace_new_key** member in version 3.13.0.
- Changed in version 3.13.0: growing the storage moves the mapped values instead of copying them.
