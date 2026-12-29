# Iterators

## Overview

A `basic_json` value is a container and allows access via iterators. Depending on the value type, `basic_json` stores zero or more values.

As for other containers, [`begin()`](https://json.nlohmann.me/api/basic_json/begin/index.md) returns an iterator to the first value and [`end()`](https://json.nlohmann.me/api/basic_json/end/index.md) returns an iterator to the value following the last value. The latter iterator is a placeholder and cannot be dereferenced. In case of null values, empty arrays, or empty objects, `begin()` will return `end()`. Likewise, `rbegin()` will return `rend()`. Accessing a null value through an iterator with `*` or `->` throws [`invalid_iterator.214`](https://json.nlohmann.me/home/exceptions/#jsonexceptioninvalid_iterator214).

The range of `begin()` and `end()`: `begin()` refers to the first element, `end()` to the position after the last element, which must not be dereferenced.

### Iteration order for objects

When iterating over objects, values are ordered with respect to the `object_comparator_t` type which defaults to `std::less`. An [`ordered_json`](https://json.nlohmann.me/api/ordered_json/index.md) object keeps the insertion order instead. See the [types documentation](https://json.nlohmann.me/features/types/#key-order) for more information.

Example: iteration order of object values

```
// create JSON object {"one": 1, "two": 2, "three": 3}
json j;
j["one"] = 1;
j["two"] = 2;
j["three"] = 3;

for (auto it = j.begin(); it != j.end(); ++it)
{
    std::cout << *it << std::endl;
}
```

Output:

```
1
3
2
```

The reason for the order is the lexicographic ordering of the object keys "one", "three", "two".

### Access object keys during iteration

The JSON iterators have two member functions, `key()` and `value()` to access the object key and stored value, respectively. When calling `key()` on a non-object iterator, an [invalid_iterator.207](https://json.nlohmann.me/home/exceptions/#jsonexceptioninvalid_iterator207) exception is thrown.

Example: access object keys with `key()` and `value()`

```
// create JSON object {"one": 1, "two": 2, "three": 3}
json j;
j["one"] = 1;
j["two"] = 2;
j["three"] = 3;

for (auto it = j.begin(); it != j.end(); ++it)
{
    std::cout << it.key() << " : " << it.value() << std::endl;
}
```

Output:

```
one : 1
three : 3
two : 2
```

### Range-based for loops

C++11 allows using range-based for loops to iterate over a container.

```
for (auto& el : j_object)
{
    // "el" is a reference to the JSON value and has no key() member
    std::cout << "value: " << el << '\n';
}
```

For this reason, the [`items()`](https://json.nlohmann.me/api/basic_json/items/index.md) function allows accessing `iterator::key()` and `iterator::value()` during range-based for loops. In these loops, a reference to the JSON values is returned, so there is no access to the underlying iterator.

```
for (auto& el : j_object.items())
{
    std::cout << "key: " << el.key() << ", value:" << el.value() << '\n';
}
```

The items() function also allows using structured bindings (C++17):

```
for (auto& [key, val] : j_object.items())
{
    std::cout << "key: " << key << ", value:" << val << '\n';
}
```

Note

When iterating over an array, `key()` will return the index of the element as string. For primitive types (e.g., numbers), `key()` returns an empty string.

Warning

Using `items()` on temporary objects is dangerous. Make sure the object's lifetime exceeds the iteration. See [#2040](https://github.com/nlohmann/json/issues/2040) for more information.

### Reverse iteration order

[`rbegin()`](https://json.nlohmann.me/api/basic_json/rbegin/index.md) and [`rend()`](https://json.nlohmann.me/api/basic_json/rend/index.md) return iterators in the reverse sequence.

The range of `rbegin()` and `rend()` over the same elements: `rbegin()` refers to the last element and `rend()` to the position before the first one. Each reverse iterator stores an iterator to the element after the one it refers to.

Example: reverse iteration with `rbegin()` and `rend()`

```
json j = {1, 2, 3, 4};

for (auto it = j.rbegin(); it != j.rend(); ++it)
{
    std::cout << *it << std::endl;
}
```

Output:

```
4
3
2
1
```

### Iterating strings and binary values

Note that "value" means a JSON value in this setting, not values stored in the underlying containers. That is, `*begin()` returns the complete string or binary array and is also safe if the underlying string or binary array is empty.

Example: iterate over a string value

```
json j = "Hello, world";
for (auto it = j.begin(); it != j.end(); ++it)
{
    std::cout << *it << std::endl;
}
```

Output:

```
"Hello, world"
```

## Iterator invalidation

The following table shows which iterators, pointers, and references to the elements of an array or object become invalid when the array or object is changed. The elements of an [`ordered_json`](https://json.nlohmann.me/api/ordered_json/index.md) object are stored in a `std::vector`, so the rules are the same as for arrays.

| Operation                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Arrays, and objects of `ordered_json`                                                                 | Objects of `json`                 |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------------- |
| add an element with [`push_back`](https://json.nlohmann.me/api/basic_json/push_back/index.md), [`operator+=`](https://json.nlohmann.me/api/basic_json/operator%2B%3D/index.md), [`emplace_back`](https://json.nlohmann.me/api/basic_json/emplace_back/index.md), [`emplace`](https://json.nlohmann.me/api/basic_json/emplace/index.md), [`update`](https://json.nlohmann.me/api/basic_json/update/index.md), or [`operator[]`](https://json.nlohmann.me/api/basic_json/operator%5B%5D/index.md) with a new index or key | all if the storage is reallocated, otherwise only `end()`                                             | none                              |
| [`insert`](https://json.nlohmann.me/api/basic_json/insert/index.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                     | all if the storage is reallocated, otherwise those at or after the insertion point, including `end()` | none                              |
| [`erase`](https://json.nlohmann.me/api/basic_json/erase/index.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                       | those at or after the first erased element, including `end()`                                         | only those to the erased elements |
| [`clear`](https://json.nlohmann.me/api/basic_json/clear/index.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                       | all                                                                                                   | all                               |
| [`swap`](https://json.nlohmann.me/api/basic_json/swap/index.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                         | only `end()` (see below)                                                                              | only `end()` (see below)          |

Replacing the value of an existing element does not invalidate iterators to the elements of the surrounding array or object, but all iterators, pointers, and references to elements *inside* the replaced value.

After a `swap`, iterators can still be dereferenced and refer to the same elements, which now belong to the other JSON value. However, the library checks an iterator against the value it was created from: passing it to a function of the other value, such as `erase()`, throws [`invalid_iterator.202`](https://json.nlohmann.me/home/exceptions/#jsonexceptioninvalid_iterator202), and comparing it with an iterator of the other value throws [`invalid_iterator.212`](https://json.nlohmann.me/home/exceptions/#jsonexceptioninvalid_iterator212). Get new iterators from the other value instead.

Example: erase elements during iteration

`erase()` returns an iterator to the element after the erased one, which can be used to continue the iteration.

```
json j = {1, 2, 3, 4};

for (auto it = j.begin(); it != j.end();)
{
    if (*it == 2 || *it == 3)
    {
        it = j.erase(it);
    }
    else
    {
        ++it;
    }
}

std::cout << j << std::endl;
```

Output:

```
[1,4]
```

## See also

- [`begin`](https://json.nlohmann.me/api/basic_json/begin/index.md) - / [`end`](https://json.nlohmann.me/api/basic_json/end/index.md) - iterators to the first and one past the last element
- [`rbegin`](https://json.nlohmann.me/api/basic_json/rbegin/index.md) - / [`rend`](https://json.nlohmann.me/api/basic_json/rend/index.md) - reverse iterators
- [`cbegin`](https://json.nlohmann.me/api/basic_json/cbegin/index.md) - / [`cend`](https://json.nlohmann.me/api/basic_json/cend/index.md) - const iterators
- [`items`](https://json.nlohmann.me/api/basic_json/items/index.md) - iterate over keys and values
- [Object Order](https://json.nlohmann.me/features/object_order/index.md) - iteration order of object keys
- [Element Access](https://json.nlohmann.me/features/element_access/index.md) - access single elements
- [Modifying values](https://json.nlohmann.me/features/modifying_values/index.md) - add and remove elements
