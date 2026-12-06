# Features

This section describes the features of the library in detail. If you are new to the library, the pages below are roughly ordered along a typical workflow: create or parse a value, access and modify it, convert it to and from your own C++ types, and finally serialize it again.

## Creating and reading values

- [Creating JSON values](https://json.nlohmann.me/features/creating_values/index.md) — build values from literals, initializer lists, and STL containers, and understand the `{}` vs. `[]` ambiguity.
- [Parsing](https://json.nlohmann.me/features/parsing/index.md) — read a JSON value from a string, file, or stream, including [JSON Lines](https://json.nlohmann.me/features/parsing/json_lines/index.md), [callbacks](https://json.nlohmann.me/features/parsing/parser_callbacks/index.md), the [SAX interface](https://json.nlohmann.me/features/parsing/sax_interface/index.md), [error handling](https://json.nlohmann.me/features/parsing/parse_exceptions/index.md), [large and partial input](https://json.nlohmann.me/features/parsing/large_and_partial_input/index.md), and [parsing untrusted input](https://json.nlohmann.me/features/parsing/untrusted_input/index.md).
- [Zero-copy JSON views](https://json.nlohmann.me/features/json_view/index.md) — read a JSON text through a flat index instead of building a `json` tree; strings and numbers stay in the input and are only decoded when needed.
- [Editable documents](https://json.nlohmann.me/features/json_view/editing/index.md) — modify a parsed document without building a `json` tree.
- [Images](https://json.nlohmann.me/features/json_view/images/index.md) — save a parsed document and load it again without parsing it.
- [Comments](https://json.nlohmann.me/features/comments/index.md) and [trailing commas](https://json.nlohmann.me/features/trailing_commas/index.md) — opt-in relaxations of the JSON grammar.
- [JSON variants](https://json.nlohmann.me/features/parsing/json_variants/index.md) — which of JSONC, JSON5, JSON Lines, I-JSON, and other formats related to JSON the library supports.

## Accessing and modifying values

- [Element access](https://json.nlohmann.me/features/element_access/index.md) — unchecked ([`operator[]`](https://json.nlohmann.me/features/element_access/unchecked_access/index.md)), checked ([`at`](https://json.nlohmann.me/features/element_access/checked_access/index.md)), and access with a [default value](https://json.nlohmann.me/features/element_access/default_value/index.md).
- [JSON Pointer](https://json.nlohmann.me/features/json_pointer/index.md) — address values deep inside a document with [RFC 6901](https://tools.ietf.org/html/rfc6901) pointers.
- [Iterators](https://json.nlohmann.me/features/iterators/index.md) — traverse arrays and objects.
- [Modifying values](https://json.nlohmann.me/features/modifying_values/index.md) — add, update, merge, and remove elements.
- [JSON Patch and Diff](https://json.nlohmann.me/features/json_patch/index.md) and [JSON Merge Patch](https://json.nlohmann.me/features/merge_patch/index.md) — apply and compute structured changes.

## Converting to and from C++ types

- [Converting values](https://json.nlohmann.me/features/conversions/index.md) — get values out with [`get`](https://json.nlohmann.me/api/basic_json/get/index.md)/[`get_to`](https://json.nlohmann.me/api/basic_json/get_to/index.md), and understand implicit conversions.
- [Arbitrary types conversions](https://json.nlohmann.me/features/arbitrary_types/index.md) — teach the library about your own structs and classes.
- [Recipes for common types](https://json.nlohmann.me/features/type_recipes/index.md) — convert smart pointers, `std::variant`, `std::chrono` types, and class hierarchies, which the library deliberately leaves to you.
- [Specializing enum conversion](https://json.nlohmann.me/features/enum_conversion/index.md) — map enums to strings instead of integers.

## Serializing values

- [Serialization](https://json.nlohmann.me/features/serialization/index.md) — turn a value back into JSON text with [`dump`](https://json.nlohmann.me/api/basic_json/dump/index.md), including pretty-printing and handling of non-ASCII and invalid UTF-8.
- [Binary formats](https://json.nlohmann.me/features/binary_formats/index.md) — encode values more compactly as [BJData](https://json.nlohmann.me/features/binary_formats/bjdata/index.md), [BON8](https://json.nlohmann.me/features/binary_formats/bon8/index.md), [BSON](https://json.nlohmann.me/features/binary_formats/bson/index.md), [CBOR](https://json.nlohmann.me/features/binary_formats/cbor/index.md), [MessagePack](https://json.nlohmann.me/features/binary_formats/messagepack/index.md), or [UBJSON](https://json.nlohmann.me/features/binary_formats/ubjson/index.md).
- [Binary values](https://json.nlohmann.me/features/binary_values/index.md) — store and exchange raw byte sequences.
- [Reading and writing files](https://json.nlohmann.me/features/files/index.md) — read and write files safely, including replacing a file without corrupting it.

## How values are stored and configured

- [Types](https://json.nlohmann.me/features/types/index.md) and [number handling](https://json.nlohmann.me/features/types/number_handling/index.md) — how JSON types map to C++ types and how numbers are treated.
- [Template parameter requirements](https://json.nlohmann.me/features/types/template_parameters/index.md) — what a type passed as one of `basic_json`'s template parameters has to provide.
- [Object order](https://json.nlohmann.me/features/object_order/index.md) — keep insertion order with [`ordered_json`](https://json.nlohmann.me/api/ordered_json/index.md).
- [Performance](https://json.nlohmann.me/features/performance/index.md) — practical advice on parsing, memory use, serialization, and compile times.
- [Working without exceptions](https://json.nlohmann.me/features/no_exceptions/index.md) — what to use when exceptions are unwanted or unavailable.
- [Runtime assertions](https://json.nlohmann.me/features/assertions/index.md), [supported macros](https://json.nlohmann.me/features/macros/index.md), the [`nlohmann` namespace](https://json.nlohmann.me/features/namespace/index.md), and [C++ modules](https://json.nlohmann.me/features/modules/index.md) — build-time and runtime configuration.

Looking for a specific function?

This section gives conceptual overviews. For the precise signature, parameters, and return value of a function, see the [API Documentation](https://json.nlohmann.me/api/basic_json/index.md).

## See also

- [API documentation](https://json.nlohmann.me/api/basic_json/index.md) - reference of all classes and functions
- [FAQ](https://json.nlohmann.me/home/faq/index.md) - answers to common questions
- [Exceptions](https://json.nlohmann.me/home/exceptions/index.md) - all exceptions and their error codes
- [Design goals](https://json.nlohmann.me/home/design_goals/index.md) - the goals behind the library
- [Integration](https://json.nlohmann.me/integration/index.md) - how to add the library to a project
- [Macros](https://json.nlohmann.me/api/macros/index.md) - reference of all macros
- [`json_pointer`](https://json.nlohmann.me/api/json_pointer/index.md) - the JSON Pointer class
- [`adl_serializer`](https://json.nlohmann.me/api/adl_serializer/index.md) - customization point for type conversions
- [`json_sax`](https://json.nlohmann.me/api/json_sax/index.md) - interface of the SAX parser events
- [`json_document`](https://json.nlohmann.me/api/json_document/index.md) - an immutable document with a flat index
- [`json_view`](https://json.nlohmann.me/api/json_view/index.md) - a non-owning view of a value in a document
- [`byte_container_with_subtype`](https://json.nlohmann.me/api/byte_container_with_subtype/index.md) - binary values with a subtype
- [`ordered_json`](https://json.nlohmann.me/api/ordered_json/index.md) - a JSON type preserving insertion order
- [Supported Macros](https://json.nlohmann.me/features/macros/index.md) - all supported macros
- [`nlohmann` Namespace](https://json.nlohmann.me/features/namespace/index.md) - the library namespace
