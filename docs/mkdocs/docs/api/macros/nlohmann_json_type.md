# NLOHMANN_JSON_TYPE

```cpp
#define NLOHMANN_JSON_TYPE(type, [options(option...),] member...)
```

This macro defines the `to_json()` and `from_json()` functions of a class or struct that is serialized as a JSON object
with one key per serialized member variable. It replaces the 24 `NLOHMANN_DEFINE_*TYPE*` macros: every feature that is
a suffix in their names is an option or a per-member form here.

```cpp
NLOHMANN_JSON_TYPE(Person, name, age)                                       // no options
NLOHMANN_JSON_TYPE(Person, options(defaults), name, (age, "Age"))           // default values for missing keys; renamed
NLOHMANN_JSON_TYPE(Student, options(base(Person), only_serialize), school)  // derived type; writing only, no from_json
class Secret { int s; NLOHMANN_JSON_TYPE(Secret, options(intrusive), s) };  // inside the class
```

## Parameters

`type` (in)
:   name of the type (class, struct) to serialize/deserialize; it cannot contain a comma (use an alias)

`option` (in)
:   an option; any number of options can be given in any order (see below); `options(...)` itself is optional

`member` (in)
:   either the name of a member variable, which is used in string form as the JSON object key, or a pair
    `(member, "key")` that names the JSON key explicitly; both forms can be used in the same macro, so only the members
    whose key differs from their name need the pair form

At most 64 members can be given, with or without options.

### Options

`options(...)` is optional, but if provided, it must directly follow the type and cannot be empty.

`intrusive`
:   The macro is located **inside** the class. The generated functions are `friend` functions that can access private
    members. Without this option, the macro must be used **outside** the class, but inside its namespace, and can only
    access public members. Using the macro inside a class without `intrusive` fails to compile with an error that names
    `NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive` (EDG-based compilers such as Intel's and NVIDIA's only
    report "a class-qualified name is required").

`defaults`
:   Only affects `from_json()`: a key that is missing in the JSON object does not throw an exception, but sets the
    member to the value it has in a default-constructed object. The generated `from_json()` default constructs an object
    and uses its values as the defaults when calling [`value`](../basic_json/value.md). The defaults come from this
    new object, not from the object passed in: [`get_to`](../basic_json/get_to.md) also overwrites a member whose key is
    missing with its default value. Without this option, a missing key throws
    [`out_of_range.403`](../../home/exceptions.md#jsonexceptionout_of_range403). The type must be default constructible
    either way.

`only_serialize`
:   Only `to_json()` is generated, no `from_json()`. This allows types that cannot be deserialized, for instance because
    they are not default constructible.

`base(Base)`
:   The members of the base class `Base` are serialized first, using its own `to_json()` and `from_json()`, which must
    exist. `Base` may contain commas, for instance `base(Pair<int, int>)`.

`strict`
:   Reserved for future use (rejecting unknown keys). Using it fails at compile time.

Repeating an option has no further effect, except `base`, which can be given only once: a type with several base
classes cannot list them all.

#### Long spellings

The macro recognizes `options` by name. A user macro called `options` would be expanded before that, so
`nlohmann_json_options(...)` is provided as a second spelling of `options(...)`. Likewise, each option has a spelling
with the prefix `nlohmann_json_`: `nlohmann_json_intrusive`, `nlohmann_json_defaults`, `nlohmann_json_only_serialize`,
`nlohmann_json_base(Base)`, and `nlohmann_json_strict`. Short and long spellings can be mixed. A member named `options`,
`options_count`, or `m_options` is still a member, even when it is the first member: only `options` followed by
parentheses is taken as the options.

### Mapping from the existing macros

| Existing macro | `NLOHMANN_JSON_TYPE` |
|----------------|----------------------|
| `NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(T, a, b)` | `NLOHMANN_JSON_TYPE(T, a, b)` |
| `NLOHMANN_DEFINE_TYPE_INTRUSIVE(T, a, b)` | `NLOHMANN_JSON_TYPE(T, options(intrusive), a, b)` |
| `..._WITH_DEFAULT` | `options(defaults)` |
| `..._ONLY_SERIALIZE` | `options(only_serialize)` |
| `NLOHMANN_DEFINE_DERIVED_TYPE_*(T, Base, ...)` | `options(base(Base))` |
| `..._WITH_NAMES(T, "A", a, "B", b)` | `NLOHMANN_JSON_TYPE(T, (a, "A"), (b, "B"))` |

In the `WITH_NAMES` macros the JSON key comes first; here the C++ name comes first. Options can be combined freely, so
`NLOHMANN_DEFINE_DERIVED_TYPE_INTRUSIVE_WITH_DEFAULT_WITH_NAMES(T, Base, "A", a)` becomes
`NLOHMANN_JSON_TYPE(T, options(intrusive, defaults, base(Base)), (a, "A"))`.

## Default definition

The generated functions are the same as those of the macros listed above, including the exceptions, their messages, and
the order of the keys. For `NLOHMANN_JSON_TYPE(type, member1, (member2, "key2"))`, they are equivalent to:

```cpp
template<typename BasicJsonType>
void to_json(BasicJsonType& nlohmann_json_j, const type& nlohmann_json_t)
{
    nlohmann_json_j["member1"] = nlohmann_json_t.member1;
    nlohmann_json_j["key2"] = nlohmann_json_t.member2;
}

template<typename BasicJsonType>
void from_json(const BasicJsonType& nlohmann_json_j, type& nlohmann_json_t)
{
    nlohmann_json_j.at("member1").get_to(nlohmann_json_t.member1);
    nlohmann_json_j.at("key2").get_to(nlohmann_json_t.member2);
}
```

## Notes

!!! info "Prerequisites"

    - The type must be default constructible, unless `only_serialize` is given.
    - The macro must either be used at namespace scope inside the namespace of the type, or inside the class with
      `options(intrusive)`. As nothing may be added to namespace `std`, the macro cannot be used for standard library
      types; specialize [`adl_serializer`](../adl_serializer/index.md) for them instead.
    - The macros need `#include <nlohmann/json.hpp>`: `import nlohmann.json;` does not export macros.

!!! info "Any JSON type, views"

    `to_json()` writes any [`basic_json`](../basic_json/index.md) specialization, such as `json` or `ordered_json`.
    `from_json()` also reads the views of [`json_document`](../json_document.md)s (`<nlohmann/json_view.hpp>`), like the
    `NLOHMANN_DEFINE_*TYPE*` macros.

!!! note "Bit-fields"

    Bit-field members work with `defaults`. GCC's `-Wconversion` may warn about the assignment, as it does for the
    `WITH_DEFAULT` macros.

!!! note "Existing macros"

    The `NLOHMANN_DEFINE_*TYPE*` macros remain available and are not deprecated.

!!! tip "Writing without a json value"

    The macro also defines a function that [`basic_json::write`](../basic_json/write.md) uses to write the type as JSON
    text directly, without building a `basic_json` value first. Its members are written in the order they are listed,
    so `ordered_json::write(value)` equals `ordered_json(value).dump()`. With `only_serialize`, the function is defined
    too.

## Examples

??? example "Example: Basic usage and renamed members"

    The example shows how `NLOHMANN_JSON_TYPE` is used outside the class, for a type with public members, and how
    `(address, "Address")` changes the JSON key of one member.

    ```cpp hl_lines="15"
    --8<-- "examples/nlohmann_json_type.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_type.output"
    ```

    Notes:

    - The macro is used _outside_ the class, but _inside_ its namespace `ns`.
    - A missing key "age" in the deserialization yields an exception. To fall back to the default value, use
      `options(defaults)`.

??? example "Example: `options(intrusive)` with private members"

    ```cpp hl_lines="22"
    --8<-- "examples/nlohmann_json_type_intrusive.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_type_intrusive.output"
    ```

??? example "Example: `options(defaults)`"

    The keys "Address" and "age" are missing in the JSON object. The members keep the values of a default-constructed
    `ns::person`.

    ```cpp hl_lines="15"
    --8<-- "examples/nlohmann_json_type_defaults.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_type_defaults.output"
    ```

??? example "Example: `options(base(...), only_serialize)`"

    ```cpp hl_lines="13 21"
    --8<-- "examples/nlohmann_json_type_base.cpp"
    ```

    Output:

    ```json
    --8<-- "examples/nlohmann_json_type_base.output"
    ```

## See also

- [`NLOHMANN_JSON_ENUM`](nlohmann_json_enum.md) - the corresponding macro for enums
- [`basic_json::write`](../basic_json/write.md) - write a type as JSON text without building a `basic_json` value
- [`NLOHMANN_DEFINE_TYPE_INTRUSIVE`](nlohmann_define_type_intrusive.md),
  [`NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE`](nlohmann_define_type_non_intrusive.md),
  [`NLOHMANN_DEFINE_DERIVED_TYPE_*`](nlohmann_define_derived_type.md),
  [`NLOHMANN_DEFINE_TYPE_*_WITH_NAMES`](nlohmann_define_type_with_names.md) - the macros this macro replaces
- [Arbitrary Type Conversions](../../features/arbitrary_types.md) - overview of type conversion mechanisms

## Version history

- Added in version 3.13.0.
- Defines the function that `basic_json::write` uses since version 3.14.0.
