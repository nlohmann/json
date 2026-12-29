# <small>nlohmann::basic_json::</small>get

```cpp
// (1)
template<typename ValueType>
ValueType get() const noexcept(
    noexcept(JSONSerializer<ValueType>::from_json(
        std::declval<const basic_json_t&>(), std::declval<ValueType&>())));

// (2)
template<typename BasicJsonType>
BasicJsonType get() const;

// (3)
template<typename PointerType>
PointerType get() noexcept;

template<typename PointerType>
const PointerType get() const noexcept;  // constexpr since C++14
```

1. Explicit type conversion between the JSON value and a compatible value which is
   [CopyConstructible](https://en.cppreference.com/w/cpp/named_req/CopyConstructible) and
   [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible). The value is converted by
   calling the [`json_serializer<ValueType>`](json_serializer.md) `from_json()` method.
   
    The function is equivalent to executing
    ```cpp
    ValueType ret;
    JSONSerializer<ValueType>::from_json(*this, ret);
    return ret;
    ```

    This overload is chosen if:
    
    - `ValueType` is not `basic_json`,
    - `json_serializer<ValueType>` has a `from_json()` method of the form
      `void from_json(const basic_json&, ValueType&)`, and
    - `json_serializer<ValueType>` does not have a `from_json()` method of the form
      `ValueType from_json(const basic_json&)`

    If the type is **not** [CopyConstructible](https://en.cppreference.com/w/cpp/named_req/CopyConstructible) and
    **not** [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible), the value is
    converted by calling the `json_serializer<ValueType>` `from_json()` method.
   
    The function is then equivalent to executing
    ```cpp
    return JSONSerializer<ValueTypeCV>::from_json(*this);
    ``` 
   
    This overload is chosen if:
    
    - `ValueType` is not `basic_json` and
    - `json_serializer<ValueType>` has a `from_json()` method of the form
     `ValueType from_json(const basic_json&)`

    If `json_serializer<ValueType>` has both overloads of `from_json()`, the latter one is chosen.

2. Overload for `basic_json` specializations. The function is equivalent to executing
    ```cpp
    return *this;
    ```

3. Explicit pointer access to the internally stored JSON value. No copies are made.

## Template parameters

`ValueType`
:   the value type to return

`BasicJsonType`
:   a specialization of `basic_json`

`PointerType`
:   pointer type; must be a pointer to [`array_t`](array_t.md), [`object_t`](object_t.md), [`string_t`](string_t.md),
    [`boolean_t`](boolean_t.md), [`number_integer_t`](number_integer_t.md), or
    [`number_unsigned_t`](number_unsigned_t.md), [`number_float_t`](number_float_t.md), or [`binary_t`](binary_t.md).
    Other types will not compile.

## Return value

1. copy of the JSON value, converted to `ValueType`
2. a copy of `#!cpp *this`, converted into `BasicJsonType`
3. pointer to the internally stored JSON value if the requested pointer type fits to the JSON value; `#!cpp nullptr`
   otherwise

## Exception safety

Depends on what `json_serializer<ValueType>` `from_json()` method throws for overloads (1) and (2); the JSON value
itself is never modified, since `get()` is a `#!cpp const` member function. No-throw guarantee for overload (3): this
function never throws exceptions.

## Exceptions

Depends on what `json_serializer<ValueType>` `from_json()` method throws; for the conversions the library provides, this
is [`type_error.302`](../../home/exceptions.md#jsonexceptiontype_error302) if the type of the JSON value does not match
(e.g., a string is converted to a number).

## Complexity

Depends on the `json_serializer<ValueType>::from_json()` implementation for overloads (1) and (2); constant for
overload (3).

## Notes

!!! danger "Undefined behavior for pointers"

    Writing data to the pointee (overload 3) of the result yields an undefined state.

!!! danger "Undefined behavior for numeric conversions"

    Conversions between numeric types are performed by the corresponding
    `from_json()` implementation using the target C++ type. When converting
    between numeric types, the library does not check whether the source
    value is representable by the target type.
    
    If the source value is outside the range of the target type, the behavior
    is the same as the corresponding C++ conversion. In particular, converting
    a floating-point value to an integer type that cannot represent the value
    results in undefined behavior.

    See [Number conversion](../../features/types/number_handling.md#number-conversion)
    for more information.

!!! note "Booleans as numbers"

    A JSON boolean converts to `#!cpp 0` or `#!cpp 1` for every arithmetic type **except** [`number_integer_t`](number_integer_t.md),
    [`number_unsigned_t`](number_unsigned_t.md) and [`number_float_t`](number_float_t.md) (by default `#!cpp std::int64_t`,
    `#!cpp std::uint64_t`, and `#!cpp double`), for which `#!cpp get<T>()` throws
    [`type_error.302`](../../home/exceptions.md#jsonexceptiontype_error302) ("type must be number, but is boolean"). So
    `#!cpp json(true).get<int>()` is `#!cpp 1`, while `#!cpp json(true).get<std::int64_t>()` and
    `#!cpp json(true).get<double>()` throw. This is the behavior of all 3.x versions;
    [`basic_json_view::get<T>()`](../basic_json_view/get.md) behaves the same.

!!! note "`std::u8string` conversions"

    Since version 3.13.0, `#!cpp get<std::u8string>()` (C++20) reads a JSON string; it also accepts an array of numbers,
    the form in which version 3.12.0 stored a `#!cpp std::u8string`. Any other JSON type throws
    [`type_error.302`](../../home/exceptions.md#jsonexceptiontype_error302) ("type must be string or array").

!!! note "`std::optional` conversions"

    Prior to version 3.13.0, `#!cpp get<std::optional<T>>()` (and other conversions to `std::optional<T>`) failed to
    compile in every configuration, due to an internal implementation bug that made the `from_json` overload for
    `std::optional` unreachable regardless of the [`JSON_USE_IMPLICIT_CONVERSIONS`](../macros/json_use_implicit_conversions.md)
    setting. This has been fixed.

## Examples

??? example "Example: (1) explicit conversion to compatible types"

    The example below shows several conversions from JSON values
    to other types. There a few things to note: (1) Floating-point numbers can
    be converted to integers, (2) A JSON array can be converted to a standard
    `std::vector<short>`, (3) A JSON object can be converted to C++
    associative containers such as `std::map<std::string, json>`.
        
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
    
        // use explicit conversions
        auto v1 = json_types["boolean"].get<bool>();
        auto v2 = json_types["number"]["integer"].get<int>();
        auto v3 = json_types["number"]["integer"].get<short>();
        auto v4 = json_types["number"]["floating-point"].get<float>();
        auto v5 = json_types["number"]["floating-point"].get<int>();
        auto v6 = json_types["string"].get<std::string>();
        auto v7 = json_types["array"].get<std::vector<short>>();
        auto v8 = json_types.get<std::map<std::string, json>>();
    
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

??? example "Example: (2) explicit conversion to another `basic_json` specialization"

    The example below shows how a `json` value is converted to an `ordered_json` value using `get<BasicJsonType>()`.

    ```cpp
    #include <iostream>
    #include <nlohmann/json.hpp>
    
    using nlohmann::json;
    using nlohmann::ordered_json;
    
    int main()
    {
        // create a JSON value
        json j = {{"one", 1}, {"two", 2}, {"three", 3}};
    
        // convert to a different basic_json specialization
        ordered_json oj = j.get<ordered_json>();
    
        std::cout << j << '\n';
        std::cout << oj << '\n';
    }
    
    ```

    Output:

    ```json
    {"one":1,"three":3,"two":2}
    {"one":1,"three":3,"two":2}
    
    ```

??? example "Example: (3) explicit pointer access to the stored value"

    The example below shows how pointers to internal values of a JSON value can be requested. Note that no type
    conversions are made and a `#cpp nullptr` is returned if the value and the requested pointer type does not match.
        
    ```cpp
    #include <iostream>
    #include <nlohmann/json.hpp>
    
    using nlohmann::json;
    
    int main()
    {
        // create a JSON number
        json value = 17;
    
        // explicitly getting pointers
        const auto* p1 = value.get<const json::number_integer_t*>();
        auto* p2 = value.get<json::number_integer_t*>();
        auto* p3 = value.get<json::number_integer_t* const>();
        const auto* p4 = value.get<const json::number_integer_t* const>();
        auto* p5 = value.get<json::number_float_t*>();
    
        // print the pointees
        std::cout << *p1 << ' ' << *p2 << ' ' << *p3 << ' ' << *p4 << '\n';
        std::cout << std::boolalpha << (p5 == nullptr) << '\n';
    }
    
    ```
    
    Output:
    
    ```json
    17 17 17 17
    true
    
    ```

## See also

- [`get_to`](get_to.md) - convert and write into a passed value
- [`get_ptr`](get_ptr.md) - get a pointer to the stored value
- [`get_ref`](get_ref.md) - get a reference to the stored value
- [`operator ValueType`](operator_ValueType.md) - get a value via implicit conversion
- [Converting values](../../features/conversions.md) - the type conversions article
- [`basic_json_view::get`](../basic_json_view/get.md) - the same conversion on a zero-copy view (many types are
  converted without ever building a `basic_json` value)
- [Arbitrary Type Conversions](../../features/arbitrary_types.md) - make your own types usable with `get`

## Version history

1. Added in version 2.1.0.
2. Added in version 2.1.0. Extended to work with other specializations of `basic_json` in version 3.1.2.
3. Added in version 1.0.0.
