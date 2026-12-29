# <small>nlohmann::basic_json::</small>get_to

```cpp
// (1)
template<typename ValueType>
ValueType& get_to(ValueType& v) const noexcept(
    noexcept(JSONSerializer<ValueType>::from_json(
        std::declval<const basic_json_t&>(), v)));

// (2)
template<typename BasicJsonType>
BasicJsonType& get_to(BasicJsonType& v) const;

// (3)
template<typename T, std::size_t N, typename Array = T (&)[N]>
Array get_to(T (&v)[N]) const noexcept(
    noexcept(JSONSerializer<Array>::from_json(
        std::declval<const basic_json_t&>(), v)));
```

1. Explicit type conversion between the JSON value and a compatible value. The value is filled into the input parameter
   by calling the [`json_serializer<ValueType>`](json_serializer.md) `from_json()` method.

    The function is equivalent to executing
    ```cpp
    ValueType v;
    JSONSerializer<ValueType>::from_json(*this, v);
    ```

    This overload is chosen if:

    - `ValueType` is not `basic_json`,
    - `json_serializer<ValueType>` has a `from_json()` method of the form
      `void from_json(const basic_json&, ValueType&)`

2. Assigns a copy of the JSON value to `v`, converted to `BasicJsonType` if that is a different specialization of
   `basic_json`.

3. Fills the C array `v` from a JSON array. Elements of the JSON array beyond the first `N` are ignored.

`v` must not be `const`. Passing a `const` object is a compile-time error. For types such as arithmetic types, enums,
and C arrays, the error is a `static_assert` that names the problem. For other types, the overload is not viable, and
the compiler reports that no matching `get_to` was found.

## Template parameters

`ValueType`
:   the value type to return

`BasicJsonType`
:   a specialization of `basic_json`

`T`
:   the element type of the C array

`N`
:   the number of elements of the C array

## Return value

the input parameter, allowing chaining calls

## Exception safety

Depends on what `json_serializer<ValueType>` `from_json()` method throws; the JSON value itself is never modified,
since `get_to()` is a `#!cpp const` member function.

## Exceptions

1. Depends on what `json_serializer<ValueType>` `from_json()` method throws. The conversions that the library provides
   throw [`type_error.302`](../../home/exceptions.md#jsonexceptiontype_error302) if the type of the JSON value does not
   match, for instance if a string is converted to a number.
2. Does not throw exceptions of its own; copying the value can throw `#!cpp std::bad_alloc`.
3. As (1) for the elements. In addition, throws
   [`type_error.304`](../../home/exceptions.md#jsonexceptiontype_error304) if the JSON value is not an array, and
   [`out_of_range.401`](../../home/exceptions.md#jsonexceptionout_of_range401) if the JSON array has fewer than `N`
   elements.

## Complexity

Depends on the `json_serializer<ValueType>::from_json()` implementation for overloads (1) and (3); linear in the
size of the JSON value for overload (2).

## Examples

??? example

    The example below shows several conversions from JSON values to other types. There a few things to note: (1)
    Floating-point numbers can be converted to integers, (2) A JSON array can be converted to a standard
    `#!cpp std::vector<short>`, (3) A JSON object can be converted to C++ associative containers such as
    `#!cpp std::map<std::string, json>`.
        
    ```cpp
    #include <iostream>
    #include <map>
    #include <nlohmann/json.hpp>
    
    using nlohmann::json;
    
    int main()
    {
        // create a JSON value with different types
        json json_types =
        {
            {"boolean", true},
            {
                "number", {
                    {"integer", 42},
                    {"floating-point", 17.23}
                }
            },
            {"string", "Hello, world!"},
            {"array", {1, 2, 3, 4, 5}},
            {"null", nullptr}
        };
    
        bool v1;
        int v2;
        short v3;
        float v4;
        int v5;
        std::string v6;
        std::vector<short> v7;
        std::map<std::string, json> v8;
    
        // use explicit conversions
        json_types["boolean"].get_to(v1);
        json_types["number"]["integer"].get_to(v2);
        json_types["number"]["integer"].get_to(v3);
        json_types["number"]["floating-point"].get_to(v4);
        json_types["number"]["floating-point"].get_to(v5);
        json_types["string"].get_to(v6);
        json_types["array"].get_to(v7);
        json_types.get_to(v8);
    
        // print the conversion results
        std::cout << v1 << '\n';
        std::cout << v2 << ' ' << v3 << '\n';
        std::cout << v4 << ' ' << v5 << '\n';
        std::cout << v6 << '\n';
    
        for (auto i : v7)
        {
            std::cout << i << ' ';
        }
        std::cout << "\n\n";
    
        for (const auto& i : v8)
        {
            std::cout << i.first << ": " << i.second << '\n';
        }
    }
    
    ```
    
    Output:
    
    ```json
    1
    42 42
    17.23 17
    Hello, world!
    1 2 3 4 5 
    
    array: [1,2,3,4,5]
    boolean: true
    null: null
    number: {"floating-point":17.23,"integer":42}
    string: "Hello, world!"
    
    ```

## See also

- [`get`](get.md) - get a value (explicit conversion)
- [`get_ref`](get_ref.md) - get a reference to the stored value
- [`get_ptr`](get_ptr.md) - get a pointer to the stored value
- [Converting values](../../features/conversions.md) - the type conversions article
- [`basic_json_view::get_to`](../basic_json_view/get_to.md) - the same conversion on a zero-copy view
- [Arbitrary Type Conversions](../../features/arbitrary_types.md) - make your own types usable with `get_to`

## Version history

1. Added in version 3.3.0.
2. Added in version 3.9.0.
3. Added in version 3.7.0.

- Added a `static_assert` with a clear message for `const` arguments in version 3.13.0.
