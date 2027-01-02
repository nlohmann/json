# Arbitrary Type Conversions

Every type can be serialized in JSON, not just STL containers and scalar types. Usually, you would do something along those lines:

```cpp
namespace ns {
    // a simple struct to model a person
    struct person {
        std::string name;
        std::string address;
        int age;
    };
} // namespace ns

ns::person p = {"Ned Flanders", "744 Evergreen Terrace", 60};

// convert to JSON: copy each value into the JSON object
json j;
j["name"] = p.name;
j["address"] = p.address;
j["age"] = p.age;

// ...

// convert from JSON: copy each value from the JSON object
ns::person p {
    j["name"].get<std::string>(),
    j["address"].get<std::string>(),
    j["age"].get<int>()
};
```

It works, but that's quite a lot of boilerplate... Fortunately, there's a better way:

```cpp
// create a person
ns::person p {"Ned Flanders", "744 Evergreen Terrace", 60};

// conversion: person -> json
json j = p;

std::cout << j << std::endl;
// {"address":"744 Evergreen Terrace","age":60,"name":"Ned Flanders"}

// conversion: json -> person
auto p2 = j.get<ns::person>();

// that's it
assert(p == p2);
```

## Basic usage

To make this work with one of your types, you only need to provide two functions:

```cpp
using nlohmann::json;

namespace ns {
    void to_json(json& j, const person& p) {
        j = json{ {"name", p.name}, {"address", p.address}, {"age", p.age} };
    }

    void from_json(const json& j, person& p) {
        j.at("name").get_to(p.name);
        j.at("address").get_to(p.address);
        j.at("age").get_to(p.age);
    }
} // namespace ns
```

That's all! When calling the `json` constructor with your type, your custom `to_json` method will be automatically called.
Likewise, when calling `get<your_type>()` or `get_to(your_type&)`, the `from_json` method will be called.

Some important things:

* Those methods **MUST** be in your type's namespace (which can be the global namespace), or the library will not be able to locate them (in this example, they are in namespace `ns`, where `person` is defined).
* Those methods **MUST** be available (e.g., proper headers must be included) everywhere you use these conversions. Look at [#1108](https://github.com/nlohmann/json/issues/1108) for errors that may occur otherwise.
* When using `get<your_type>()`, `your_type` **MUST** be [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible). (There is a way to bypass this requirement described later.)
* In function `from_json`, use function [`at()`](../api/basic_json/at.md) to access the object values rather than `operator[]`. In case a key does not exist, `at` throws an exception that you can handle, whereas `operator[]` exhibits undefined behavior.
* You do not need to add serializers or deserializers for STL types like `std::vector`: the library already implements these.
* If you control the type, consider defining `to_json`/`from_json` as `friend` functions inside the class ("hidden friends"). Argument-dependent lookup then only finds them for your type, which also avoids a [GCC < 11 compilation error](../home/faq.md#incomplete-detector-type-with-gcc-11).

??? example "Example: serialize a `person` to JSON with `to_json`"

    ```cpp
    --8<-- "examples/to_json.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/to_json.output"
    ```

??? example "Example: deserialize a `person` from JSON with `from_json`"

    ```cpp
    --8<-- "examples/from_json__default_constructible.cpp"
    ```

    Output:

    ```
    --8<-- "examples/from_json__default_constructible.output"
    ```

## Simplify your life with macros

If you just want to serialize/deserialize some structs, the `to_json`/`from_json` functions can be a lot of boilerplate.

The macro [`NLOHMANN_JSON_TYPE`](../api/macros/nlohmann_json_type.md) can generate both functions for a type that is
serialized as a JSON object with one key per member variable. The first parameter is the name of the class/struct,
optionally followed by an options definition, and all remaining parameters name the member variables. For the `person`
struct above, the macro is used in the namespace of the type:

```cpp
namespace ns {
    NLOHMANN_JSON_TYPE(person, name, address, age)
}
```

You choose the features you need with an optional `options(...)` argument directly after the type. The options can be
given in any order:

- `intrusive`: If you need access to private members, use the macro **inside** the class/struct. Without this option,
  the macro goes **outside** the class/struct, but inside its namespace, and can only access public members.
- `defaults`: If you want to deserialize incomplete JSON values, `from_json` sets the member variables that are absent
  in the JSON value to the values they have in a default-constructed object (also with `get_to`: the values the target
  had before are not kept). Without this option, a missing key raises an exception.
- `only_serialize`: If you do not need deserialization at all and are only interested in the `to_json` function, this
  option leaves out `from_json`. The type then need not be default constructible.
- `base(Base)`: If the type is derived from a base class, the members of `Base` are serialized first, using its own
  `to_json`/`from_json` functions. They must exist, for instance defined with a macro of their own. `base` can be given
  only once, so a type with several base classes needs hand-written functions.

Repeating any other option has no further effect.

If the JSON key of a member variable should differ from its name, write the member as `(member, "key")`. You can mix
such pairs with plain member names.

```cpp
NLOHMANN_JSON_TYPE(person, name, age)                                      // outside the class
NLOHMANN_JSON_TYPE(person, options(defaults), name, (age, "Age"))          // missing keys keep defaults; renamed key
NLOHMANN_JSON_TYPE(student, options(base(person), only_serialize), school) // derived type, only to_json
class secret { int s; NLOHMANN_JSON_TYPE(secret, options(intrusive), s) }; // inside the class
```

```mermaid
flowchart TD
    A["choosing the options of NLOHMANN_JSON_TYPE"] --> B{{"adding fields to a base class?"}}
    B -->|"yes"| C["options(base(Base))"]
    B -->|"no"| D["no base option"]
    C --> E{{"need access to private members?"}}
    D --> E
    E -->|"yes"| F["options(intrusive), used inside the class"]
    E -->|"no"| G["no intrusive option, used in the namespace"]
    F --> H{{"only serializing, never parsing back?"}}
    G --> H
    H -->|"yes"| I["options(only_serialize)"]
    H -->|"no"| J{{"allow missing keys when parsing?"}}
    J -->|"yes"| K["options(defaults)"]
    J -->|"no"| L["no defaults option (missing keys throw)"]
    I --> M{{"need custom JSON key names?"}}
    K --> M
    L --> M
    M -->|"yes"| N["write (member, #quot;key#quot;)"]
    M -->|"no"| O["done"]
```

<p class="nj-caption" markdown>Decision tree for choosing the options of `NLOHMANN_JSON_TYPE`: answer the questions from top to bottom; each answer adds one option or changes how a member is written. The options are combined in one `options(...)` argument.</p>

| Option | Effect |
|--------|--------|
| `intrusive` | the macro is used inside the class and can access private members |
| `defaults` | a missing key leaves the member at its default value instead of throwing |
| `only_serialize` | only `to_json` is generated |
| `base(Base)` | the members of the base class `Base` are serialized first; `Base` may contain commas |

<p class="nj-table-caption" markdown>Options of `NLOHMANN_JSON_TYPE`. Options can be combined, and the order does not matter.</p>

!!! info "Implementation limits"

    - The macro takes at most 64 member variables, with or without custom key names. If you want to
      serialize/deserialize types with more member variables, you need to define the `to_json`/`from_json` functions
      manually.
    - The name of the type cannot contain a comma. Use an alias for such a type. The base type in `base(Base)` may
      contain commas, as in `base(Pair<int, int>)`.
    - Unless `only_serialize` is given, the type must be
      [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible).

To pick the options for your own type and get code to start from, answer the questions below.

<div class="nj-macro-chooser" data-variant="full" markdown>
<div class="nj-mc-fallback" markdown>

- Use [`NLOHMANN_JSON_TYPE`](../api/macros/nlohmann_json_type.md){ data-nj-mc="type" } for the conversion.
- Members are private: add `options(intrusive)` and use the macro inside the class. If all members are public, or you cannot edit the class, use the macro in the class's namespace without this option.
- The class has a serializable base class: add `base(Base)` to the options.
- Missing keys when reading JSON in `from_json` should get their default values: add `defaults`; otherwise a missing
  key throws.
- You only convert to JSON: add `only_serialize`.
- JSON keys differ from the member names: write those members as `(member, "key")`.
- Private members of a class you cannot edit: no macro works; write the conversion by hand ([third-party types](#how-do-i-convert-third-party-types){ data-nj-mc="third_party" }).
- The type is not default constructible and is converted in both directions: no macro works; specialize `adl_serializer` with a `from_json` that returns the value, or add `only_serialize` if you only convert to JSON ([non-default-constructible types](#how-can-i-use-get-for-non-default-constructiblenon-copyable-types){ data-nj-mc="non_default" }).

</div>
</div>

<p class="nj-caption" markdown>Macro chooser: each answer selects options of `NLOHMANN_JSON_TYPE`; the generated program defines the type, calls the macro and converts a value to JSON and back. Combinations that no macro supports show the alternative instead of code.</p>

??? example "Example: using `NLOHMANN_JSON_TYPE`"

    The `to_json`/`from_json` functions for the `person` struct above can be created with:

    ```cpp
    namespace ns {
        NLOHMANN_JSON_TYPE(person, name, address, age)
    }
    ```

    If you want to inherit the `person` struct and add a field to it, it can be done with:

    ```cpp
    namespace ns {
        struct person_derived : person {
            std::string email;
        };

        NLOHMANN_JSON_TYPE(person_derived, options(base(person)), email)
    }
    ```

    Here is another example with private members, where `options(intrusive)` is needed:

    ```cpp
    namespace ns {
        class address {
          private:
            std::string street;
            int housenumber;
            int postcode;

          public:
            NLOHMANN_JSON_TYPE(address, options(intrusive), street, housenumber, postcode)
        };
    }
    ```

    Or in case if you use some naming convention that you do not want to expose to JSON:

    ```cpp
    namespace ns {
        class address {
          private:
            std::string m_street;
            int m_housenumber;
            int m_postcode;

          public:
            NLOHMANN_JSON_TYPE(address, options(intrusive),
                               (m_street, "street"),
                               (m_housenumber, "housenumber"),
                               (m_postcode, "postcode"))
        };
    }
    ```

??? example "Example: `NLOHMANN_JSON_TYPE` with renamed members"

    ```cpp
    --8<-- "examples/nlohmann_json_type.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_type.output"
    ```

!!! warning "Overriding conversions for natively-supported types"

    The library already provides built-in `to_json`/`from_json` conversions for STL containers such as
    `std::vector`, `std::array`, and `std::map`. Defining your own free-function `to_json`/`from_json` overload
    for one of these container types directly (instead of for your own type) can conflict with the built-in
    overload during overload resolution, producing compiler errors ("no matching overloaded function",
    "call is ambiguous") that vary by compiler and library version. If you need different conversion behavior
    for a container type the library already handles, wrap it in your own type (or use `adl_serializer`
    specialization, as shown [above](#how-do-i-convert-third-party-types) for `boost::optional`) instead of
    trying to re-specialize `to_json`/`from_json` for the container type itself.

!!! warning "Raw C-style arrays"

    Members declared as raw C-style arrays (e.g., `char buf[1024]`) do not round-trip safely through
    `NLOHMANN_JSON_TYPE` or the default (de)serializers: `to_json` serializes any `char` array as a
    JSON *string* (matching the `std::string`-constructible overload), but the `from_json` overload for
    fixed-size arrays expects a JSON *array* and iterates it element-wise, which fails with a `type_error` when
    given a string. Use `std::string`, `std::array<char, N>`, or a manually written `to_json`/`from_json` pair
    for such members instead.

!!! note "Macros and `nlohmann::ordered_json`"

    `NLOHMANN_JSON_TYPE` is generic over any `basic_json` specialization, including `nlohmann::ordered_json`. Simply
    use `ordered_json` as the target type and members are serialized in declaration order — no separate macro or extra
    code is needed.

    ```cpp
    namespace ns {
        NLOHMANN_JSON_TYPE(person, name, address, age)
    }

    ns::person p{"Ned Flanders", "744 Evergreen Terrace", 60};
    nlohmann::ordered_json j = p; // keys appear in declaration order: name, address, age
    ```

!!! note "Zero-member types"

    `NLOHMANN_JSON_TYPE` also accepts types with no member variables to serialize, with or without `intrusive`,
    producing/accepting an empty JSON object `{}` (or, with `base(Base)`, just the base class's own JSON
    representation):

    ```cpp
    namespace ns {
        struct marker {
            bool operator==(const marker&) const { return true; }
            NLOHMANN_JSON_TYPE(marker, options(intrusive))
        };
    }

    ns::marker m{};
    nlohmann::json j = m; // {}
    ```

!!! note "No macro for non-default-constructible types"

    There is no macro that generates `from_json` for types that are not
    [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible). Use `only_serialize` if
    you only need `to_json`; see
    [How can I use `get()` for non-default constructible/non-copyable types?](#how-can-i-use-get-for-non-default-constructiblenon-copyable-types)
    for the manual pattern to use otherwise.

### Older macros

The 24 macros `NLOHMANN_DEFINE_TYPE_*` and `NLOHMANN_DEFINE_DERIVED_TYPE_*` remain supported. They do the same as
`NLOHMANN_JSON_TYPE` and are not deprecated. The
[mapping table](../api/macros/nlohmann_json_type.md#mapping-from-the-existing-macros) shows how to write each of them
as a `NLOHMANN_JSON_TYPE` call.

## How do I convert third-party types?

This requires a bit more advanced technique. But first, let us see how this conversion mechanism works:

```mermaid
flowchart LR
    A["construct json j = t, or call j.get() for T"] --> B["JSONSerializer for T: to_json / from_json"]
    B -->|"default JSONSerializer"| C["adl_serializer for T: to_json / from_json"]
    C -->|"unqualified call, found via ADL"| D["free to_json(j, t) / from_json(j, t) in T's namespace"]
    B -->|"user specialization replaces the default"| E["user's adl_serializer specialization for T"]
```

<p class="nj-caption" markdown>How a conversion between `json` and a type `T` is dispatched: the default `adl_serializer` calls the free `to_json`/`from_json` functions found by argument-dependent lookup, while a user specialization of `adl_serializer` replaces this path.</p>

The library uses **JSON Serializers** to convert types to JSON.
The default serializer for `nlohmann::json` is `nlohmann::adl_serializer` (ADL means [Argument-Dependent Lookup](https://en.cppreference.com/w/cpp/language/adl)).

It is implemented like this (simplified):

```cpp
template <typename T>
struct adl_serializer {
    static void to_json(json& j, const T& value) {
        // calls the "to_json" method in T's namespace
    }

    static void from_json(const json& j, T& value) {
        // same thing, but with the "from_json" method
    }
};
```

This serializer works fine when you have control over the type's namespace. However, what about `boost::optional` or `std::filesystem::path` (C++17)? Hijacking the `boost` namespace is pretty bad, and it's illegal to add something other than template specializations to `std`...

To solve this, you need to add a specialization of `adl_serializer` to the `nlohmann` namespace, here's an example:

```cpp
// partial specialization (full specialization works too)
NLOHMANN_JSON_NAMESPACE_BEGIN
template <typename T>
struct adl_serializer<boost::optional<T>> {
    static void to_json(json& j, const boost::optional<T>& opt) {
        if (opt == boost::none) {
            j = nullptr;
        } else {
            j = *opt; // this will call adl_serializer<T>::to_json which will
                      // find the free function to_json in T's namespace!
        }
    }

    static void from_json(const json& j, boost::optional<T>& opt) {
        if (j.is_null()) {
            opt = boost::none;
        } else {
            opt = j.get<T>(); // same as above, but with
                              // adl_serializer<T>::from_json
        }
    }
};
NLOHMANN_JSON_NAMESPACE_END
```

!!! tip "`std::optional` needs no serializer"

    Since version 3.12.0, `std::optional<T>` is supported out of the box when compiling with C++17
    (`std::nullopt` is converted to and from `null`). Do not write an `adl_serializer` for it; this pattern is only
    needed for types such as `boost::optional` or for custom semantics. See [Conversions](conversions.md) and
    [Omitting a field when serializing `std::optional`](conversions.md#omitting-a-field-when-serializing-stdoptional).

!!! note "ABI compatibility"

    Use [`NLOHMANN_JSON_NAMESPACE_BEGIN`](../api/macros/nlohmann_json_namespace_begin.md) and `NLOHMANN_JSON_NAMESPACE_END`
    instead of `#!cpp namespace nlohmann { }` in code which may be linked with different versions of this library.

## How can I use `get()` for non-default constructible/non-copyable types?

For a type that is not [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible) but is
otherwise an ordinary value type, specialize `adl_serializer` with a `from_json` overload that returns the value instead
of writing into a reference:

??? example "Example: `get()` for a non-default-constructible type"

    ```cpp
    --8<-- "examples/from_json__non_default_constructible.cpp"
    ```

    Output:

    ```
    --8<-- "examples/from_json__non_default_constructible.output"
    ```

The same technique also works if your type is not copyable, as long as it is
[MoveConstructible](https://en.cppreference.com/w/cpp/named_req/MoveConstructible):

```cpp
struct move_only_type {
    move_only_type() = delete;
    move_only_type(int ii): i(ii) {}
    move_only_type(const move_only_type&) = delete;
    move_only_type(move_only_type&&) = default;

    int i;
};

namespace nlohmann {
    template <>
    struct adl_serializer<move_only_type> {
        // note: the return type is no longer 'void', and the method only takes
        // one argument
        static move_only_type from_json(const json& j) {
            return {j.get<int>()};
        }

        // Here's the catch! You must provide a to_json method! Otherwise, you
        // will not be able to convert move_only_type to json, since you fully
        // specialized adl_serializer on that type
        static void to_json(json& j, move_only_type t) {
            j = t.i;
        }
    };
}
```

## Why isn't my `to_json` or `from_json` found?

The library calls `to_json` and `from_json` without qualification, so the compiler finds them by
[argument-dependent lookup](https://en.cppreference.com/w/cpp/language/adl) in the namespace of the type, or in the
namespaces of its template arguments. The usual reasons for a function that is "not found" are:

- **The type is an alias of a standard type.** After `#!cpp using Hash = std::array<std::uint8_t, 6>;` the type
  *is* `std::array<std::uint8_t, 6>`, which lives in namespace `std`. A `to_json(json&, const Hash&)` in your namespace
  is never selected. Either give the type its own identity, for example `#!cpp struct Hash : std::array<std::uint8_t, 6> {};`
  (the function is then found in `Hash`'s namespace), or specialize
  [`adl_serializer<Hash>`](#how-do-i-convert-third-party-types).
- **The function is in the wrong namespace.** It must be in the namespace of the type (a global type needs a global
  function), not in the namespace of the code that calls the conversion. Specializations of `adl_serializer` belong in
  namespace `nlohmann`.
- **It is declared too late.** A conversion can only use what has been declared when it is instantiated. If
  `#!cpp json j = std::vector<third_party::string>{...};` appears before the `adl_serializer` specialization, the
  compiler reports an error such as "explicit specialization of `adl_serializer<...>` after instantiation". Put the
  specialization in a small header that every file includes **before** it uses the type with `json`.
- **It is a template.** For `template <class T> struct box`, write `template <class T> void to_json(json&, const box<T>&)`,
  not an overload for one `T`.
- **It worked by accident.** Some versions found `to_json` overloads in `nlohmann::detail` through argument-dependent
  lookup of the base class of `basic_json`. Do not rely on this; it is not part of the interface.

For smart pointers, class hierarchies, `std::variant`, and `std::chrono`, see
[Recipes for common types](type_recipes.md).

## Why can't I convert to/from `std::any`?

`std::any` is intentionally excluded from `get<T>()`/generic conversion support, so `get<std::any>()` and
containers like `std::map<std::string, std::any>` fail to compile by design — there is no way to know, from a
`json` value alone, which concrete type to store inside the `std::any`. To work with heterogeneous JSON values,
dispatch on the value's type manually and construct the `std::any` (or extract from it) yourself:

```cpp
std::any value_to_any(const json& j) {
    if (j.is_boolean())      { return j.get<bool>(); }
    if (j.is_number_integer()) { return j.get<int>(); }
    if (j.is_number_float()) { return j.get<double>(); }
    if (j.is_string())       { return j.get<std::string>(); }
    // ... handle other types (arrays, objects) as needed for your use case
    return {};
}

json any_to_json(const std::any& a) {
    if (a.type() == typeid(bool))        { return std::any_cast<bool>(a); }
    if (a.type() == typeid(int))         { return std::any_cast<int>(a); }
    if (a.type() == typeid(double))      { return std::any_cast<double>(a); }
    if (a.type() == typeid(std::string)) { return std::any_cast<std::string>(a); }
    return nullptr;
}
```

## Why does serializing a `std::map`/`std::unordered_map` with non-string keys produce an array?

A `std::map`/`std::unordered_map` whose key type is not string-like (e.g., `std::map<int, std::string>`) cannot be
serialized as a JSON object, because JSON object keys must be strings. See
[Converting maps with non-string keys](types/index.md#converting-maps-with-non-string-keys) in the types article for
what the library does instead.

## Why does `std::wstring` convert or dump incorrectly?

The library assumes UTF-8 encoding internally, so `std::wstring` is not supported out of the box — see the FAQ
entry on [wide string handling](../home/faq.md#wide-string-handling) for why, and for a UTF-8 conversion recipe.

## Can I write my own serializer? (Advanced use)

Yes. You might want to take a look at [`unit-udt.cpp`](https://github.com/nlohmann/json/blob/develop/tests/src/unit-udt.cpp) in the test suite, to see a few examples.

If you write your own serializer, you will need to do a few things:

- use a different `basic_json` alias than `nlohmann::json` (the last template parameter of `basic_json` is the `JSONSerializer`)
- use your `basic_json` alias (or a template parameter) in all your `to_json`/`from_json` methods
- use `nlohmann::to_json` and `nlohmann::from_json` when you need ADL

Here is an example, without simplifications, that only accepts types with a size <= 32, and uses ADL.

```cpp
// You should use void as a second template argument
// if you don't need compile-time checks on T
template<typename T, typename SFINAE = typename std::enable_if<sizeof(T) <= 32>::type>
struct less_than_32_serializer {
    template <typename BasicJsonType>
    static void to_json(BasicJsonType& j, T value) {
        // we want to use ADL, and call the correct to_json overload
        using nlohmann::to_json; // this method is called by adl_serializer,
                                 // this is where the magic happens
        to_json(j, value);
    }

    template <typename BasicJsonType>
    static void from_json(const BasicJsonType& j, T& value) {
        // same thing here
        using nlohmann::from_json;
        from_json(j, value);
    }
};
```

Be **very** careful when reimplementing your serializer, you can stack overflow if you don't pay attention:

```cpp
template <typename T, typename = void>
struct bad_serializer
{
    template <typename BasicJsonType>
    static void to_json(BasicJsonType& j, const T& value) {
      // this calls BasicJsonType::json_serializer<T>::to_json(j, value);
      // if BasicJsonType::json_serializer == bad_serializer ... oops!
      j = value;
    }

    template <typename BasicJsonType>
    static void from_json(const BasicJsonType& j, T& value) {
      // this calls BasicJsonType::json_serializer<T>::from_json(j, value);
      // if BasicJsonType::json_serializer == bad_serializer ... oops!
      value = j.template get<T>(); // oops!
    }
};
```

## See also

- [Recipes for common types](type_recipes.md) - smart pointers, class hierarchies, `std::variant`, and `std::chrono`
- [Converting values](conversions.md) - the general overview of `get`/`get_to` and implicit conversions
- [Specializing enum conversion](enum_conversion.md) - map enums to JSON strings instead of integers
- [Supported macros](macros.md) - reference for `NLOHMANN_JSON_TYPE` and related macros
- [`adl_serializer`](../api/adl_serializer/index.md) - the default `JSONSerializer` used in the conversion dispatch
- [`NLOHMANN_JSON_TYPE`](../api/macros/nlohmann_json_type.md) - generate the conversion functions of a class or struct
- [`NLOHMANN_JSON_ENUM`](../api/macros/nlohmann_json_enum.md) - map enum values to JSON values
- [`get`](../api/basic_json/get.md) - convert a JSON value to a C++ type
- [`get_to`](../api/basic_json/get_to.md) - convert a JSON value into an existing variable
- [`json_serializer`](../api/basic_json/json_serializer.md) - the `JSONSerializer` template parameter

