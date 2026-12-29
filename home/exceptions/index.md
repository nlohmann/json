# Exceptions

## Overview

### Base type

All exceptions inherit from class `json::exception` (which in turn inherits from `std::exception`). It is used as the base class for all exceptions thrown by the `basic_json` class. This class can hence be used as "wildcard" to catch exceptions.

The map shows the class tree and every exception id documented on this page; click an id to jump to its section.

The exception classes from `std::exception` down to the five families, each with the ids it can throw. Every id chip links to the section that describes it.

Which exception an element access throws depends on the function and on the type of the value:

```
flowchart LR
    S{{"which call?"}} -->|"at(key)"| A{{"j is"}}
    A -->|"object, key missing"| A1["out_of_range.403"]
    A -->|"array or null"| A2["type_error.304"]
    S -->|"at(index)"| B{{"j is"}}
    B -->|"array, index >= size()"| B1["out_of_range.401"]
    B -->|"object or null"| B2["type_error.304"]
    S -->|"non-const operator[](key)"| C{{"j is"}}
    C -->|"object or null"| C1["no exception: a missing key is inserted as null"]
    C -->|"array"| C2["type_error.305"]
    S -->|"value(key, default)"| D{{"j is"}}
    D -->|"object, key missing"| D1["no exception: returns the default"]
    D -->|"object, incompatible value type"| D2["type_error.302"]
    D -->|"array or null"| D3["type_error.306"]
```

Exceptions thrown by element access. Start at the call on the left, follow the edge that matches the type of `j`, and read the exception id (or "no exception") in the box at the end.

### Switch off exceptions

Exceptions are used widely within the library. They can, however, be switched off with either using the compiler flag `-fno-exceptions` or by defining the symbol [`JSON_NOEXCEPTION`](https://json.nlohmann.me/api/macros/json_noexception/index.md). In this case, exceptions are replaced by `abort()` calls. You can further control this behavior by defining `JSON_THROW_USER` (overriding `throw`), `JSON_TRY_USER` (overriding `try`), and `JSON_CATCH_USER` (overriding `catch`).

See [Working without exceptions](https://json.nlohmann.me/features/no_exceptions/index.md) for the functions that report errors without throwing.

Note that [`JSON_THROW_USER`](https://json.nlohmann.me/api/macros/json_throw_user/index.md) should leave the current scope (e.g., by throwing or aborting), as continuing after it may yield undefined behavior.

Example: switch off exceptions and log errors before aborting

The code below switches off exceptions and creates a log entry with a detailed error message in case of errors.

```
#include <iostream>

#define JSON_TRY_USER if(true)
#define JSON_CATCH_USER(exception) if(false)
#define JSON_THROW_USER(exception)                           \
    {std::clog << "Error in " << __FILE__ << ":" << __LINE__ \
               << " (function " << __FUNCTION__ << ") - "    \
               << (exception).what() << std::endl;           \
     std::abort();}

#include <nlohmann/json.hpp>
```

Note the explanatory [`what()`](https://en.cppreference.com/w/cpp/error/exception/what) string of exceptions is not available for MSVC if exceptions are disabled, see [#2824](https://github.com/nlohmann/json/discussions/2824).

See [documentation of `JSON_TRY_USER`, `JSON_CATCH_USER` and `JSON_THROW_USER`](https://json.nlohmann.me/api/macros/json_throw_user/index.md) for more information.

### Extended diagnostic messages

Exceptions in the library are thrown in the local context of the JSON value they are detected. This makes detailed diagnostics messages, and hence debugging, difficult.

Example: standard diagnostic message

```
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;

int main()
{
    json j;
    j["address"]["street"] = "Fake Street";
    j["address"]["housenumber"] = "12";

    try
    {
        int housenumber = j["address"]["housenumber"];
    }
    catch (const json::exception& e)
    {
        std::cout << e.what() << '\n';
    }
}
```

Output:

```
[json.exception.type_error.302] type must be number, but is string
```

This exception can be hard to debug if storing the value `"12"` and accessing it is further apart.

To create better diagnostics messages, each JSON value needs a pointer to its parent value such that a global context (i.e., a path from the root value to the value that led to the exception) can be created. That global context is provided as [JSON Pointer](https://json.nlohmann.me/features/json_pointer/index.md).

As this global context comes at the price of storing one additional pointer per JSON value and runtime overhead to maintain the parent relation, extended diagnostics are disabled by default. They can, however, be enabled by defining the preprocessor symbol [`JSON_DIAGNOSTICS`](https://json.nlohmann.me/api/macros/json_diagnostics/index.md) to `1` before including `json.hpp`.

Example: extended diagnostic message with `JSON_DIAGNOSTICS`

```
#include <iostream>

# define JSON_DIAGNOSTICS 1
#include <nlohmann/json.hpp>

using nlohmann::json;

int main()
{
    json j;
    j["address"]["street"] = "Fake Street";
    j["address"]["housenumber"] = "12";

    try
    {
        int housenumber = j["address"]["housenumber"];
    }
    catch (const json::exception& e)
    {
        std::cout << e.what() << '\n';
    }
}
```

Output:

```
[json.exception.type_error.302] (/address/housenumber) type must be number, but is string
```

Now the exception message contains a JSON Pointer `/address/housenumber` that indicates which value has the wrong type.

See [documentation of `JSON_DIAGNOSTICS`](https://json.nlohmann.me/api/macros/json_diagnostics/index.md) for more information, and [Debugging](https://json.nlohmann.me/home/debugging/index.md) for the debugger integrations of the library.

## Parse errors

The library throws this exception when a parse error occurs. Parse errors can occur during the deserialization of JSON text or of one of the binary formats (BJData, BON8, BSON, CBOR, MessagePack, UBJSON), as well as when using JSON Patch.

Exceptions have ids 1xx.

Byte index

Member `byte` holds the byte index of the last read character in the input file.

For an input with n bytes, 1 is the index of the first character and n+1 is the index of the terminating null byte or the end of file. This also holds true when reading a byte vector (CBOR or MessagePack).

Example: catch a `parse_error` exception

The following code shows how a `parse_error` exception can be caught.

```
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;

int main()
{
    try
    {
        // parsing input with a syntax error
        json j = json::parse("[1,2,3,]");
    }
    catch (const json::parse_error& e)
    {
        // output exception information
        std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n'
                  << "byte position of error: " << e.byte << '\n';
    }
}
```

Output:

```
message: [json.exception.parse_error.101] parse error at line 1, column 8: syntax error while parsing value - unexpected ']'; expected '[', '{', or a literal
exception id: 101
byte position of error: 8
```

### json.exception.parse_error.101

This error indicates a syntax error while deserializing a JSON text. The error message describes that an unexpected token (character) was encountered, and the member `byte` indicates the error position.

The message ends with the last read token (`last read: '...'`), with control characters written as `<U+XXXX>`. A token of more than 8192 bytes is shown by its first and its last 4096 bytes, separated by `...`; each part is shortened by up to three bytes so that it does not end or begin within a UTF-8 character.

Example message

Input ended prematurely:

```
[json.exception.parse_error.101] parse error at 2: unexpected end of input; expected string literal
```

No input:

```
[json.exception.parse_error.101] parse error at line 1, column 1: attempting to parse an empty input; check that your input string or stream contains the expected JSON
```

Control character was not escaped:

```
[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - invalid string: control character U+0009 (HT) must be escaped to \u0009 or \\; last read: '"<U+0009>'"
```

String was not closed:

```
[json.exception.parse_error.101] parse error at line 1, column 2: syntax error while parsing value - invalid string: missing closing quote; last read: '"'
```

Invalid number format:

```
[json.exception.parse_error.101] parse error at line 1, column 3: syntax error while parsing value - invalid number; expected '+', '-', or digit after exponent; last read: '1E'
```

`\u` was not be followed by four hex digits:

```
[json.exception.parse_error.101] parse error at line 1, column 6: syntax error while parsing value - invalid string: '\u' must be followed by 4 hex digits; last read: '"\u01"'
```

Invalid UTF-8 surrogate pair:

```
[json.exception.parse_error.101] parse error at line 1, column 13: syntax error while parsing value - invalid string: surrogate U+DC00..U+DFFF must follow U+D800..U+DBFF; last read: '"\uD7FF\uDC00'"
```

Invalid UTF-8 byte:

```
[json.exception.parse_error.101] parse error at line 3, column 24: syntax error while parsing value - invalid string: ill-formed UTF-8 byte; last read: '"vous \352t'
```

Tip

- Make sure the input is correctly read. Try to write the input to standard output to check if, for instance, the input file was successfully opened.
- Paste the input to a JSON validator like <https://jsonlint.com> or a tool like [jq](https://jqlang.github.io/jq/).

Parsing a file fails at line 1, column 1 (unexpected end of input)

The messages `attempting to parse an empty input` (since version 3.11.3) and `unexpected end of input` (also the message of earlier versions for an empty input) at the very start of the input mean that the parser did not see a single character. The library only reads from the stream it is given: it does not open files and cannot tell a missing file from an empty one. The usual causes are:

- **The file was not opened.** A relative path is resolved against the *working directory of the running program*, not against the source file or the project. IDEs and build tools often start the program in a build directory (for example `build/` or `cmake-build-debug/`), so `"example.json"` may need to be `"../example.json"`. Use an absolute path to rule this out.
- **The file is empty**, or a previous run truncated it (for example when it was opened for writing).
- **The stream was already read.** A stream whose content has been consumed (by printing it with `std::cout << file.rdbuf()`, or by an earlier `accept`/`parse`/`>>`) is at its end. Parse it once, or rewind it with `seekg(0)` after clearing the state with `clear()`.

Check the stream before parsing it:

```
std::ifstream f("example.json");
if (!f.is_open())
{
    std::cerr << "cannot open example.json\n";
    return 1;
}
json data = json::parse(f);
```

### json.exception.parse_error.102

JSON uses the `\uxxxx` format to describe Unicode characters. Code points above 0xFFFF are split into two `\uxxxx` entries ("surrogate pairs"). This error indicates that the surrogate pair is incomplete or contains an invalid code point.

Example message

```
[json.exception.parse_error.102] parse error at 14: missing or wrong low surrogate
```

Note

This exception is not used any more. Instead [json.exception.parse_error.101](#jsonexceptionparse_error101) with a more detailed description is used.

### json.exception.parse_error.103

Unicode supports code points up to 0x10FFFF. Code points above 0x10FFFF are invalid.

Example message

```
[json.exception.parse_error.103] parse error: code points above 0x10FFFF are invalid
```

Note

This exception is not used any more. Instead [json.exception.parse_error.101](#jsonexceptionparse_error101) with a more detailed description is used.

### json.exception.parse_error.104

[RFC 6902](https://tools.ietf.org/html/rfc6902) requires a JSON Patch document to be a JSON document that represents an array of objects.

Example message

```
[json.exception.parse_error.104] parse error: JSON patch must be an array of objects
```

### json.exception.parse_error.105

An operation of a JSON Patch document must contain exactly one "op" member, whose value indicates the operation to perform. Its value must be one of "add", "remove", "replace", "move", "copy", or "test"; other values are errors.

Example message

```
[json.exception.parse_error.105] parse error: operation 'add' must have member 'value'
```

```
[json.exception.parse_error.105] parse error: operation 'copy' must have string member 'from'
```

```
[json.exception.parse_error.105] parse error: operation value 'foo' is invalid
```

### json.exception.parse_error.106

An array index in a JSON Pointer ([RFC 6901](https://tools.ietf.org/html/rfc6901)) may be `0` or any number without a leading `0`.

Example message

```
[json.exception.parse_error.106] parse error: array index '01' must not begin with '0'
```

### json.exception.parse_error.107

A JSON Pointer must be a Unicode string containing a sequence of zero or more reference tokens, each prefixed by a `/` character.

Example message

```
[json.exception.parse_error.107] parse error at byte 1: JSON pointer must be empty or begin with '/' - was: 'foo'
```

### json.exception.parse_error.108

In a JSON Pointer, only `~0` and `~1` are valid escape sequences.

Example message

```
[json.exception.parse_error.108] parse error: escape character '~' must be followed with '0' or '1'
```

### json.exception.parse_error.109

A JSON Pointer array index must be a number. This exception is thrown for an array index that does not begin with a digit, except for `-` and the empty reference token, which throw [`out_of_range.404`](#jsonexceptionout_of_range404) where they cannot be resolved.

Example messages

```
[json.exception.parse_error.109] parse error: array index 'one' is not a number
```

```
[json.exception.parse_error.109] parse error: array index '+1' is not a number
```

Note

Before version 3.13.0 unreleased, a one-character array index that is not a digit (e.g., `x`) threw [`out_of_range.404`](#jsonexceptionout_of_range404) instead.

### json.exception.parse_error.110

When parsing a [binary format](https://json.nlohmann.me/features/binary_formats/index.md), the byte vector ends before the complete value has been read, or (with `strict = true`) further bytes follow the value. If the input ends where only certain bytes are allowed, the message names them.

Example messages

```
[json.exception.parse_error.110] parse error at byte 5: syntax error while parsing CBOR string: unexpected end of input
```

```
[json.exception.parse_error.110] parse error at byte 2: syntax error while parsing CBOR string: unexpected end of input; expected length specification (0x60-0x7B) or indefinite string type (0x7F)
```

```
[json.exception.parse_error.110] parse error at byte 2: syntax error while parsing UBJSON value: expected end of input; last byte: 0x5A
```

```
[json.exception.parse_error.110] parse error at byte 8: syntax error while parsing BSON number: unexpected end of input
```

```
[json.exception.parse_error.110] parse error at byte 3: syntax error while parsing UBJSON size: unexpected end of input; expected length type specification (U, i, I, l, L)
```

### json.exception.parse_error.112

An unexpected byte was read in a [binary format](https://json.nlohmann.me/features/binary_formats/index.md) or length information is invalid ([BSON](https://json.nlohmann.me/features/binary_formats/bson/index.md)). In [BON8](https://json.nlohmann.me/features/binary_formats/bon8/index.md), this exception is also thrown for a key that is not a string and for ill-formed UTF-8.

Example messages

```
[json.exception.parse_error.112] parse error at byte 1: syntax error while parsing CBOR value: invalid byte: 0x1C
```

```
[json.exception.parse_error.112] parse error at byte 1: syntax error while parsing MessagePack value: invalid byte: 0xC1
```

```
[json.exception.parse_error.112] parse error at byte 4: syntax error while parsing BJData size: expected '#' after type information; last byte: 0x02
```

```
[json.exception.parse_error.112] parse error at byte 4: syntax error while parsing UBJSON size: expected '#' after type information; last byte: 0x02
```

```
[json.exception.parse_error.112] parse error at byte 10: syntax error while parsing BSON string: string length must be at least 1, is -2147483648
```

```
[json.exception.parse_error.112] parse error at byte 15: syntax error while parsing BSON binary: byte array length cannot be negative, is -1
```

```
[json.exception.parse_error.112] parse error at byte 5: syntax error while parsing BSON document: document size 6 does not match the number of bytes read (5)
```

```
[json.exception.parse_error.112] parse error at byte 2: syntax error while parsing BON8 string: invalid UTF-8 byte: 0x80
```

### json.exception.parse_error.113

A string could not be read from a [binary format](https://json.nlohmann.me/features/binary_formats/index.md): either a value that is not a string was read where one was required (for instance as a map key), the string's length specification is invalid, or the string's bytes are not valid UTF-8 and the `error_handler` parameter of the corresponding `from_*` function is set to `strict`. By default (`error_handler_t::keep`), the bytes of a string are not checked for valid UTF-8 on read. This applies to the `from_*` functions that have an `error_handler` parameter; `from_bon8` does not have one. See the ill-formed UTF-8 notes on the individual [binary format](https://json.nlohmann.me/features/binary_formats/index.md) pages for how such a string is handled depending on `error_handler`. [`from_bon8()`](https://json.nlohmann.me/api/basic_json/from_bon8/index.md) never throws this exception: BON8 non-string keys and ill-formed UTF-8 are reported as [parse_error.112](#jsonexceptionparse_error112).

CBOR and MessagePack allow map keys of any type, but JSON object keys are always strings. Maps with keys of any other type (for instance integers or `null`) are therefore not supported; see the notes on [CBOR](https://json.nlohmann.me/features/binary_formats/cbor/index.md) and [MessagePack](https://json.nlohmann.me/features/binary_formats/messagepack/index.md).

Example messages

```
[json.exception.parse_error.113] parse error at byte 2: syntax error while parsing CBOR object key: only string keys are supported, but found an unsigned integer; last byte: 0x01
```

```
[json.exception.parse_error.113] parse error at byte 2: syntax error while parsing MessagePack object key: only string keys are supported, but found nil; last byte: 0xC0
```

```
[json.exception.parse_error.113] parse error at byte 2: syntax error while parsing CBOR string: expected length specification (0x60-0x7B) or indefinite string type (0x7F); last byte: 0x7C
```

```
[json.exception.parse_error.113] parse error at byte 2: syntax error while parsing UBJSON char: byte after 'C' must be in range 0x00..0x7F; last byte: 0x82
```

```
[json.exception.parse_error.113] parse error at byte 3: syntax error while parsing BJData string: string length must not be negative
```

```
[json.exception.parse_error.113] parse error at byte 3: syntax error while parsing CBOR string: invalid string: ill-formed UTF-8 byte
```

### json.exception.parse_error.114

The parsing of the corresponding BSON record type is not implemented (yet).

Example message

```
[json.exception.parse_error.114] parse error at byte 5: Unsupported BSON record type 0xFF
```

### json.exception.parse_error.115

A UBJSON or BJData high-precision number could not be parsed.

Example messages

```
[json.exception.parse_error.115] parse error at byte 5: syntax error while parsing UBJSON high-precision number: invalid number text: 1A
```

```
[json.exception.parse_error.115] parse error at byte 5: syntax error while parsing BJData high-precision number: invalid number text: 1A
```

### json.exception.parse_error.116

[`basic_json_document::load()`](https://json.nlohmann.me/api/basic_json_document/load/index.md) rejected an [image](https://json.nlohmann.me/features/json_view/images/index.md): either the bytes are not one [`save()`](https://json.nlohmann.me/api/basic_json_document/save/index.md) could have written (too short, an unknown magic number or format version, or sizes that do not fit the buffer), or they are, but fail the requested [`image_check`](https://json.nlohmann.me/api/basic_json_document/load/#image_check).

Example message

```
[json.exception.parse_error.116] parse error: invalid json_document image: the check failed
```

Note

This exception was added in version 3.13.0 unreleased, together with [images](https://json.nlohmann.me/features/json_view/images/index.md).

## Iterator errors

This exception is thrown if iterators passed to a library function do not match the expected semantics.

Exceptions have ids 2xx.

Example: catch an `invalid_iterator` exception

The following code shows how an `invalid_iterator` exception can be caught.

```
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;

int main()
{
    try
    {
        // calling iterator::key() on non-object iterator
        json j = "string";
        json::iterator it = j.begin();
        auto k = it.key();
    }
    catch (const json::invalid_iterator& e)
    {
        // output exception information
        std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n';
    }
}
```

Output:

```
message: [json.exception.invalid_iterator.207] cannot use key() for non-object iterators
exception id: 207
```

### json.exception.invalid_iterator.201

The iterators passed to constructor `basic_json(InputIT first, InputIT last)` are not compatible, meaning they do not belong to the same container. Therefore, the range (`first`, `last`) is invalid.

Example message

```
[json.exception.invalid_iterator.201] iterators are not compatible
```

### json.exception.invalid_iterator.202

In the [erase](https://json.nlohmann.me/api/basic_json/erase/index.md) or [insert](https://json.nlohmann.me/api/basic_json/insert/index.md) function, the passed iterator `pos` does not belong to the JSON value for which the function was called. It hence does not define a valid position for the deletion/insertion.

Example messages

```
[json.exception.invalid_iterator.202] iterator does not fit current value
```

```
[json.exception.invalid_iterator.202] iterators first and last must point to objects
```

### json.exception.invalid_iterator.203

Either iterator passed to function [`erase(IteratorType first, IteratorType last`)](https://json.nlohmann.me/api/basic_json/erase/index.md) does not belong to the JSON value from which values shall be erased. It hence does not define a valid range to delete values from.

Example message

```
[json.exception.invalid_iterator.203] iterators do not fit current value
```

### json.exception.invalid_iterator.204

When an iterator range for a primitive type (number, boolean, or string) is passed to a constructor or an [erase](https://json.nlohmann.me/api/basic_json/erase/index.md) function, this range has to be exactly (`begin(),` `end()),` because this is the only way the single stored value is expressed. All other ranges are invalid.

Example message

```
[json.exception.invalid_iterator.204] iterators out of range
```

### json.exception.invalid_iterator.205

When an iterator for a primitive type (number, boolean, or string) is passed to an [erase](https://json.nlohmann.me/api/basic_json/erase/index.md) function, the iterator has to be the [`begin()`](https://json.nlohmann.me/api/basic_json/begin/index.md) iterator, because it is the only way to address the stored value. All other iterators are invalid.

Example message

```
[json.exception.invalid_iterator.205] iterator out of range
```

### json.exception.invalid_iterator.206

The iterators passed to constructor `basic_json(InputIT first, InputIT last)` belong to a JSON null value and hence to not define a valid range.

Example message

```
[json.exception.invalid_iterator.206] cannot construct with iterators from null
```

### json.exception.invalid_iterator.207

The `key()` member function can only be used on iterators belonging to a JSON object, because other types do not have a concept of a key.

Example message

```
[json.exception.invalid_iterator.207] cannot use key() for non-object iterators
```

### json.exception.invalid_iterator.208

The `operator[]` to specify a concrete offset cannot be used on iterators belonging to a JSON object, because JSON objects are unordered.

Example message

```
[json.exception.invalid_iterator.208] cannot use operator[] for object iterators
```

### json.exception.invalid_iterator.209

The offset operators (`+`, `-`, `+=`, `-=`) cannot be used on iterators belonging to a JSON object, because JSON objects are unordered.

Example message

```
[json.exception.invalid_iterator.209] cannot use offsets with object iterators
```

### json.exception.invalid_iterator.210

The iterator range passed to the insert function is not compatible, meaning they do not belong to the same container. Therefore, the range (`first`, `last`) is invalid.

Example message

```
[json.exception.invalid_iterator.210] iterators do not fit
```

### json.exception.invalid_iterator.211

The iterator range passed to the insert function must not be a subrange of the container to insert to.

Example message

```
[json.exception.invalid_iterator.211] passed iterators may not belong to container
```

### json.exception.invalid_iterator.212

When two iterators are compared, they must belong to the same container.

Example message

```
[json.exception.invalid_iterator.212] cannot compare iterators of different containers
```

### json.exception.invalid_iterator.213

The order of object iterators cannot be compared, because JSON objects are unordered.

Example message

```
[json.exception.invalid_iterator.213] cannot compare order of object iterators
```

### json.exception.invalid_iterator.214

Cannot retrieve value from iterator: The iterator either refers to a null value, or it refers to a primitive type (number, boolean, or string), but does not match the iterator returned by [`begin()`](https://json.nlohmann.me/api/basic_json/begin/index.md).

Example message

```
[json.exception.invalid_iterator.214] cannot get value
```

## Type errors

This exception is thrown in case of a type error; that is, a library function is executed on a JSON value whose type does not match the expected semantics.

Exceptions have ids 3xx.

Example: catch a `type_error` exception

The following code shows how a `type_error` exception can be caught.

```
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;

int main()
{
    try
    {
        // calling push_back() on a string value
        json j = "string";
        j.push_back("another string");
    }
    catch (const json::type_error& e)
    {
        // output exception information
        std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n';
    }
}
```

Output:

```
message: [json.exception.type_error.308] cannot use push_back() with string
exception id: 308
```

### json.exception.type_error.301

To create an object from an initializer list, the initializer list must consist only of a list of pairs whose first element is a string. When this constraint is violated, an array is created instead.

Example message

```
[json.exception.type_error.301] cannot create object from initializer list
```

### json.exception.type_error.302

During implicit or explicit value conversion, the JSON type must be compatible with the target type. For instance, a JSON string can only be converted into string types, but not into numbers or boolean types.

Example messages

```
[json.exception.type_error.302] type must be object, but is null
```

```
[json.exception.type_error.302] type must be string, but is object
```

This exception is also thrown with [`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](https://json.nlohmann.me/api/macros/json_use_objects_for_enum_keyed_maps/index.md) if a key of a map with enum keys is not converted to a string, for instance, because the enum is stored as an integer.

### json.exception.type_error.303

To retrieve a reference to a value stored in a `basic_json` object with `get_ref`, the type of the reference must match the value type. For instance, for a JSON array, the `ReferenceType` must be `array_t &`.

Example messages

```
[json.exception.type_error.303] incompatible ReferenceType for get_ref, actual type is object
```

```
[json.exception.type_error.303] incompatible ReferenceType for get_ref, actual type is number"
```

### json.exception.type_error.304

The [`at()`](https://json.nlohmann.me/api/basic_json/at/index.md) member functions can only be executed for certain JSON types.

Example messages

```
[json.exception.type_error.304] cannot use at() with string
```

```
[json.exception.type_error.304] cannot use at() with number
```

### json.exception.type_error.305

The [`operator[]`](https://json.nlohmann.me/api/basic_json/operator%5B%5D/index.md) member functions can only be executed for certain JSON types.

Example messages

```
[json.exception.type_error.305] cannot use operator[] with a string argument with array
```

```
[json.exception.type_error.305] cannot use operator[] with a numeric argument with object
```

### json.exception.type_error.306

The [`value()`](https://json.nlohmann.me/api/basic_json/value/index.md) member functions can only be executed for certain JSON types.

Example message

```
[json.exception.type_error.306] cannot use value() with number
```

### json.exception.type_error.307

The [`erase()`](https://json.nlohmann.me/api/basic_json/erase/index.md) member functions can only be executed for certain JSON types.

Example message

```
[json.exception.type_error.307] cannot use erase() with string
```

### json.exception.type_error.308

The [`push_back()`](https://json.nlohmann.me/api/basic_json/push_back/index.md) and [`operator+=`](https://json.nlohmann.me/api/basic_json/operator%2B%3D/index.md) member functions can only be executed for certain JSON types.

Example message

```
[json.exception.type_error.308] cannot use push_back() with string
```

### json.exception.type_error.309

The [`insert()`](https://json.nlohmann.me/api/basic_json/insert/index.md) member functions can only be executed for certain JSON types.

Example messages

```
[json.exception.type_error.309] cannot use insert() with array
```

```
[json.exception.type_error.309] cannot use insert() with number
```

### json.exception.type_error.310

The [`swap()`](https://json.nlohmann.me/api/basic_json/swap/index.md) member functions can only be executed for certain JSON types.

Example message

```
[json.exception.type_error.310] cannot use swap() with number
```

### json.exception.type_error.311

The [`emplace()`](https://json.nlohmann.me/api/basic_json/emplace/index.md) and [`emplace_back()`](https://json.nlohmann.me/api/basic_json/emplace_back/index.md) member functions can only be executed for certain JSON types.

Example messages

```
[json.exception.type_error.311] cannot use emplace() with number
```

```
[json.exception.type_error.311] cannot use emplace_back() with number
```

### json.exception.type_error.312

The [`update()`](https://json.nlohmann.me/api/basic_json/update/index.md) member functions can only be executed for certain JSON types.

Example message

```
[json.exception.type_error.312] cannot use update() with array
```

### json.exception.type_error.313

The [`unflatten()`](https://json.nlohmann.me/api/basic_json/unflatten/index.md) function converts an object whose keys are JSON Pointers back into an arbitrary nested JSON value. The JSON Pointers must not overlap, because then the resulting value would not be well-defined.

Example message

```
[json.exception.type_error.313] invalid value to unflatten
```

### json.exception.type_error.314

The [`unflatten()`](https://json.nlohmann.me/api/basic_json/unflatten/index.md) function only works for an object whose keys are JSON Pointers.

Example message

Calling `unflatten()` on an array `[1,2,3]`:

```
[json.exception.type_error.314] only objects can be unflattened
```

### json.exception.type_error.315

The [`unflatten()`](https://json.nlohmann.me/api/basic_json/unflatten/index.md) function only works for an object whose keys are JSON Pointers and whose values are primitive.

Example message

Calling `unflatten()` on an object `{"/1", [1,2,3]}`:

```
[json.exception.type_error.315] values in object must be primitive
```

### json.exception.type_error.316

The [`dump()`](https://json.nlohmann.me/api/basic_json/dump/index.md) function only works with UTF-8 encoded strings; that is, if you assign a `std::string` to a JSON value, make sure it is UTF-8 encoded. See the FAQ entry on [serializing untrusted or invalid UTF-8](https://json.nlohmann.me/home/faq/#serializing-untrusted-or-invalid-utf-8) for background and the recommended fix.

The binary writers [`to_cbor()`](https://json.nlohmann.me/api/basic_json/to_cbor/index.md), [`to_ubjson()`](https://json.nlohmann.me/api/basic_json/to_ubjson/index.md), [`to_bjdata()`](https://json.nlohmann.me/api/basic_json/to_bjdata/index.md), and [`to_bson()`](https://json.nlohmann.me/api/basic_json/to_bson/index.md) throw this exception as well for a string value or object key that is not valid UTF-8 if their `error_handler` is `strict` (the default if [`JSON_STRICT_BINARY_UTF8`](https://json.nlohmann.me/api/macros/json_strict_binary_utf8/index.md) is enabled). So does [`to_msgpack()`](https://json.nlohmann.me/api/basic_json/to_msgpack/index.md) if `error_handler_t::strict` is passed. [`to_bon8()`](https://json.nlohmann.me/api/basic_json/to_bon8/index.md) always throws this exception for such a string or key, regardless of [`JSON_STRICT_BINARY_UTF8`](https://json.nlohmann.me/api/macros/json_strict_binary_utf8/index.md), because the end of a BON8 string is determined from its UTF-8 encoding.

Example message

Calling `dump()` on a JSON value containing an ISO 8859-1 encoded string:

```
[json.exception.type_error.316] invalid UTF-8 byte at index 15: 0x6F
```

Tip

- Store the source file with UTF-8 encoding.
- Pass an error handler as last parameter to the `dump()` function to avoid this exception:
  - `json::error_handler_t::replace` will replace invalid bytes sequences with `U+FFFD`
  - `json::error_handler_t::ignore` will silently ignore invalid byte sequences
  - `json::error_handler_t::keep` will copy invalid byte sequences to the output unchanged

### json.exception.type_error.317

The dynamic type of the object cannot be represented in the requested serialization format (e.g., a raw `true` or `null` JSON object cannot be serialized to BSON)

Example messages

Serializing `null` to BSON:

```
[json.exception.type_error.317] to serialize to BSON, top-level type must be object, but is null
```

Serializing `[1,2,3]` to BSON:

```
[json.exception.type_error.317] to serialize to BSON, top-level type must be object, but is array
```

Tip

Encapsulate the JSON value in an object. That is, instead of serializing `true`, serialize `{"value": true}`

### json.exception.type_error.318

With [`JSON_USE_OBJECTS_FOR_ENUM_KEYED_MAPS`](https://json.nlohmann.me/api/macros/json_use_objects_for_enum_keyed_maps/index.md), a map with enum keys is stored as an object. This exception is thrown if two of its keys are converted to the same string, so one of the entries would be lost. This happens, for instance, if [`NLOHMANN_JSON_SERIALIZE_ENUM`](https://json.nlohmann.me/api/macros/nlohmann_json_serialize_enum/index.md) does not list an enumerator and it is therefore converted like the first listed one.

Example message

```
[json.exception.type_error.318] duplicate object key 'red'
```

### json.exception.type_error.319

[`basic_json_document::set`](https://json.nlohmann.me/api/basic_json_document/set/index.md), [`basic_json_document::push_back`](https://json.nlohmann.me/api/basic_json_document/push_back/index.md), and [`basic_json_document::insert`](https://json.nlohmann.me/api/basic_json_document/insert/index.md) can store any `basic_json` value except a binary one: a `json_document` has no representation for [binary values](https://json.nlohmann.me/features/binary_values/index.md), which only ever arise from parsing a binary format or from an explicit [`json::binary`](https://json.nlohmann.me/api/basic_json/binary/index.md) value, not from JSON text.

Example message

```
[json.exception.type_error.319] cannot store a binary value in a json_document
```

Note

This exception was added in version 3.13.0 unreleased, together with editable [`json_document`s](https://json.nlohmann.me/features/json_view/editing/index.md).

### json.exception.type_error.320

[`basic_json_document::save()`](https://json.nlohmann.me/api/basic_json_document/save/index.md) cannot write an [image](https://json.nlohmann.me/features/json_view/images/index.md) of a [discarded](https://json.nlohmann.me/api/basic_json_document/is_discarded/index.md) document.

Example messages

```
[json.exception.type_error.320] cannot save a discarded json_document
```

Note

This exception was added in version 3.13.0 unreleased, together with [images](https://json.nlohmann.me/features/json_view/images/index.md).

### json.exception.type_error.321

A discarded value (one created by [`parse()`](https://json.nlohmann.me/api/basic_json/parse/index.md) with a callback that returns `false` for the value, or by default-constructing a [`basic_json`](https://json.nlohmann.me/api/basic_json/index.md) with [`value_t::discarded`](https://json.nlohmann.me/api/basic_json/value_t/index.md)) was passed to a binary serialization function, either directly or nested in an array or object. There is no way to represent a discarded value in CBOR, MessagePack, UBJSON, BJData, BSON, or BON8.

Example message

Serializing `[1, 2]` to CBOR, where the second element was discarded by a parser callback:

```
[json.exception.type_error.321] cannot serialize discarded value to CBOR
```

## Out of range

This exception is thrown in case a library function is called on an input parameter that exceeds the expected range, for instance, in the case of array indices or nonexisting object keys.

Exceptions have ids 4xx.

Example: catch an `out_of_range` exception

The following code shows how an `out_of_range` exception can be caught.

```
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;

int main()
{
    try
    {
        // calling at() for an invalid index
        json j = {1, 2, 3, 4};
        j.at(4) = 10;
    }
    catch (const json::out_of_range& e)
    {
        // output exception information
        std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n';
    }
}
```

Output:

```
message: [json.exception.out_of_range.401] array index 4 is out of range
exception id: 401
```

### json.exception.out_of_range.401

The provided array index `i` is larger than `size-1`.

Example message

```
[json.exception.out_of_range.401] array index 3 is out of range
```

### json.exception.out_of_range.402

The special array index `-` in a JSON Pointer never describes a valid element of the array, but the index past the end. That is, it can only be used to add elements at this position, but not to read it.

Example message

```
[json.exception.out_of_range.402] array index '-' (3) is out of range
```

### json.exception.out_of_range.403

The provided key was not found in the JSON object.

Example message

```
[json.exception.out_of_range.403] key 'foo' not found
```

### json.exception.out_of_range.404

A reference token in a JSON Pointer could not be resolved, for instance an array index that begins with a digit but contains other characters (e.g., `1a`), or `-` where it cannot be used.

Example message

```
[json.exception.out_of_range.404] unresolved reference token 'foo'
```

### json.exception.out_of_range.405

The JSON Patch operations 'remove' and 'move' cannot be applied to the root element of the JSON value. The exception is also thrown when the parent or a reference token of an empty JSON Pointer is requested, for instance by [`front`](https://json.nlohmann.me/api/json_pointer/front/index.md), [`back`](https://json.nlohmann.me/api/json_pointer/back/index.md), [`pop_front`](https://json.nlohmann.me/api/json_pointer/pop_front/index.md), or [`pop_back`](https://json.nlohmann.me/api/json_pointer/pop_back/index.md), and when [`basic_json_document::erase`](https://json.nlohmann.me/api/basic_json_document/erase/index.md) is called with an empty JSON Pointer.

Example message

```
[json.exception.out_of_range.405] JSON pointer has no parent
```

### json.exception.out_of_range.406

A parsed number could not be stored without changing it to NaN or INF. For the binary formats, this happens when a finite floating-point number does not fit into [`number_float_t`](https://json.nlohmann.me/api/basic_json/number_float_t/index.md), for example a double-precision number when `number_float_t` is `float`.

Example messages

```
[json.exception.out_of_range.406] number overflow parsing '10E1000'
```

```
[json.exception.out_of_range.406] syntax error while parsing CBOR value: number overflow
```

### json.exception.out_of_range.407

An integer number cannot be represented by the binary format it is serialized to:

- [BON8](https://json.nlohmann.me/features/binary_formats/bon8/index.md) only stores integers that fit into int64, so [`to_bon8`](https://json.nlohmann.me/api/basic_json/to_bon8/index.md) throws for unsigned integers greater than 9223372036854775807 and, with a number type wider than 64 bits, for any integer outside the int64 range.
- [CBOR](https://json.nlohmann.me/features/binary_formats/cbor/index.md), [MessagePack](https://json.nlohmann.me/features/binary_formats/messagepack/index.md), and [BSON](https://json.nlohmann.me/features/binary_formats/bson/index.md) store integers in at most 64 bits. With the default number types, every integer fits, but a [`number_integer_t`](https://json.nlohmann.me/api/basic_json/number_integer_t/index.md) or [`number_unsigned_t`](https://json.nlohmann.me/api/basic_json/number_unsigned_t/index.md) wider than 64 bits (e.g., `__int128`) can hold values outside the range of the format: [-2^64, 2^64-1] for CBOR, [-2^63, 2^64-1] for MessagePack, and the range of int64 (signed integers) or uint64 (unsigned integers) for BSON.

[UBJSON](https://json.nlohmann.me/features/binary_formats/ubjson/index.md) and [BJData](https://json.nlohmann.me/features/binary_formats/bjdata/index.md) never throw this exception, because they serialize integers beyond 64 bits as high-precision numbers.

Former occurrences

The UBJSON and BSON writers used to throw this exception as well:

- Since version 3.9.0, integer numbers beyond int64 are serialized as high-precision UBJSON numbers.
- Since version 3.12.0, integer numbers beyond int64 are serialized as uint64 BSON numbers.

Before version 3.13.0 unreleased, CBOR, MessagePack, and BSON silently truncated integers wider than 64 bits, and BJData truncated unsigned integers wider than 64 bits that were elements of ND-arrays with `"_ArrayType_": "uint64"`.

Example messages

```
[json.exception.out_of_range.407] integer number 18446744073709551615 cannot be represented by BON8 as it does not fit int64
```

```
[json.exception.out_of_range.407] integer number 1267650600228229401496703205376 cannot be represented by CBOR as it does not fit [-2^64, 2^64-1]
```

### json.exception.out_of_range.408

The size of an array or object in a [binary format](https://json.nlohmann.me/features/binary_formats/index.md) exceeds the maximal capacity: the size following `#` for [UBJSON](https://json.nlohmann.me/features/binary_formats/ubjson/index.md)/[BJData](https://json.nlohmann.me/features/binary_formats/bjdata/index.md), or the encoded length for [CBOR](https://json.nlohmann.me/features/binary_formats/cbor/index.md).

The exception is also thrown for [UBJSON](https://json.nlohmann.me/features/binary_formats/ubjson/index.md) arrays of a type that is encoded by its marker alone (`Z`, `T` or `F`). Such an array has no payload, so its count alone decides how much memory is allocated, and a handful of bytes would otherwise describe billions of values. It is thrown if the declared count of one array exceeds 1,048,576 (`1 << 20`), and if the counts of all such arrays read so far in one input add up to more than 1,048,576 plus 4 for every byte of the input read when the header of the last array has been read. The 4 is the default of the macro [`JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE`](https://json.nlohmann.me/api/macros/json_ubjson_valueless_elements_per_byte/index.md), which raises it (for the limit of the whole input; the limit of one array stays). [`to_ubjson`](https://json.nlohmann.me/api/basic_json/to_ubjson/index.md) writes an array of these types without the `$` type annotation (the `#` count and one marker per element are kept) when it is longer, or when it would bring the total of the typed arrays written so far above 1,048,576, so everything it produces can be read back. Only input written by another encoder, or by version 3.12.0 and earlier of this library, can exceed the limit: for example, 1,100 rows of 1,000 `null` values or 210,000 rows of 25, each with a `$Z` annotation. Version 3.12.0 writes such a row in 5 bytes (6 above 255 elements, 8 above 32,767), so rows of 20 or fewer such values are never rejected at the default; define the macro to a larger value to read them.

Example messages

```
[json.exception.out_of_range.408] excessive array size: 8658170730974374167
```

```
[json.exception.out_of_range.408] syntax error while parsing CBOR size: excessive array size
```

```
[json.exception.out_of_range.408] syntax error while parsing CBOR size: excessive map size
```

```
[json.exception.out_of_range.408] syntax error while parsing UBJSON size: excessive array size
```

```
[json.exception.out_of_range.408] syntax error while parsing UBJSON size: excessive number of elements without payload
```

### json.exception.out_of_range.409

Key identifiers to be serialized to BSON cannot contain code point U+0000, since the key is stored as zero-terminated c-string.

Example message

```
[json.exception.out_of_range.409] BSON key cannot contain code point U+0000 (at byte 2)
```

### json.exception.out_of_range.410

This exception is thrown when an undefined value is used with [`NLOHMANN_JSON_SERIALIZE_ENUM_STRICT`](https://json.nlohmann.me/api/macros/nlohmann_json_serialize_enum_strict/index.md), or when an array index in a JSON pointer exceeds the range of `size_type` (e.g., on 32-bit platforms).

Example message

```
[json.exception.out_of_range.410] enum value out of range for Color: "what"
[json.exception.out_of_range.410] array index 18446744073709551615 exceeds size_type
```

The second message is thrown, for instance, by `json::parse("[1, 2]").at("/18446744073709551615"_json_pointer)` on a 64-bit platform, where `size_type` is `std::size_t` and this index is `SIZE_MAX`. An index that does not fit into 64 bits (such as `18446744073709551616`) is not reported as 410 but as [`out_of_range.404`](#jsonexceptionout_of_range404).

### json.exception.out_of_range.411

A JSON Patch `add` operation cannot be applied because the target location's parent is neither an object nor an array. Per [RFC 6902](https://datatracker.ietf.org/doc/html/rfc6902), an `add` target must reference a member of an existing object or an element of an existing array; a primitive value (string, number, boolean, etc.) cannot receive a new member or element.

Example message

```
[json.exception.out_of_range.411] cannot add value: the JSON Patch 'add' target's parent is of type string, but must be an object or array
```

Note

This exception was added in version 3.13.0 unreleased. Before that, this situation hit an internal assertion (aborting the program in debug builds) or was silently ignored when assertions were disabled.

A `null` parent is rejected as well. Before version 3.13.0 unreleased, an `add` into a `null` parent silently converted it to an object (e.g., `add` at `/foo/bar` turned `{"foo":null}` into `{"foo":{"bar":1}}`).

### json.exception.out_of_range.412

BSON stores the length of documents, arrays, strings, and binary values in a signed 32-bit integer, and MessagePack stores the length of strings, binary values, arrays, and objects in at most an unsigned 32-bit integer. This exception is thrown when a value is too large to be described by such a length field.

Example messages

```
[json.exception.out_of_range.412] BSON length 2147483661 exceeds maximum of 2147483647
```

```
[json.exception.out_of_range.412] MessagePack length 4294967296 exceeds maximum of 4294967295
```

Note

This exception was added in version 3.13.0 unreleased. Before that, the BSON length was silently truncated, and [`to_bson`](https://json.nlohmann.me/api/basic_json/to_bson/index.md) produced documents with negative length prefixes that [`from_bson`](https://json.nlohmann.me/api/basic_json/from_bson/index.md) rejected; [`to_msgpack`](https://json.nlohmann.me/api/basic_json/to_msgpack/index.md) wrote such a value without any length, producing output that could not be read back.

### json.exception.out_of_range.413

A JSON Patch `remove` operation cannot be applied because the target location's parent is neither an object nor an array. Per [RFC 6902](https://datatracker.ietf.org/doc/html/rfc6902), a `remove` target must reference a member of an existing object or an element of an existing array; a primitive value (string, number, boolean, etc.) or `null` has no members or elements to remove.

Example message

```
[json.exception.out_of_range.413] cannot remove value: the JSON Patch 'remove' target's parent is of type number, but must be an object or array
```

Note

This exception was added in version 3.13.0 unreleased. Before that, this situation was silently ignored (the `remove` operation had no effect).

### json.exception.out_of_range.414

A JSON Patch `move` operation's `"from"` location is a proper prefix of its `"path"` location. Per [RFC 6902](https://datatracker.ietf.org/doc/html/rfc6902) (section 4.4), a location cannot be moved into one of its own children.

Example message

```
[json.exception.out_of_range.414] cannot move value: 'from' path '/0' is a proper prefix of 'path' '/0/0'
```

Note

This exception was added in version 3.13.0 unreleased. Before that, this situation could succeed with a corrupted result: for an array target, removing the "from" element before the "add" step shifted subsequent indices, so "path" silently re-resolved to a different element than intended.

### json.exception.out_of_range.415

MessagePack's ext type and BSON's binary subtype are each stored in a single byte. This exception is thrown when serializing a [`byte_container_with_subtype`](https://json.nlohmann.me/api/byte_container_with_subtype/index.md) whose subtype exceeds 255, the largest value the library can store in that byte.

Example messages

```
[json.exception.out_of_range.415] subtype 70000 is too large for the MessagePack ext type (max 255)
```

```
[json.exception.out_of_range.415] subtype 70000 is too large for the BSON binary subtype (max 255)
```

Note

This exception was added in version 3.13.0 unreleased. Before that, subtypes above 255 were silently truncated modulo 256 instead of raising an error.

### json.exception.out_of_range.416

[`basic_json_document::parse()`](https://json.nlohmann.me/api/basic_json_document/parse/index.md) and the other parsing functions of [`basic_json_document`](https://json.nlohmann.me/api/basic_json_document/index.md) index a value's position in the source text in 32 bits, so they do not support an input of 4294967280 bytes (4 GiB minus 16 bytes) or more. The same 32-bit limit applies to an **editable** document's own storage: [`set`](https://json.nlohmann.me/api/basic_json_document/set/index.md) and [`push_back`](https://json.nlohmann.me/api/basic_json_document/push_back/index.md) throw this exception once the strings and number tokens written by edits reach 4 GiB in total, or once more than 4294967295 arrays/objects have had an element set or appended to them. The same limit applies to an [image](https://json.nlohmann.me/features/json_view/images/index.md): [`save()`](https://json.nlohmann.me/api/basic_json_document/save/index.md) throws it if the node count, the text, or the decoded strings it would write would individually reach 4 GiB.

Example messages

```
[json.exception.out_of_range.416] input of 4294967280 bytes or more is not supported by json_document
```

```
[json.exception.out_of_range.416] edits of 4 GiB or more are not supported by json_document
```

```
[json.exception.out_of_range.416] images of 4 GiB or more are not supported by json_document
```

Note

This exception was added in version 3.13.0 unreleased, together with [`<nlohmann/json_view.hpp>`](https://json.nlohmann.me/features/json_view/index.md). [`basic_json::parse()`](https://json.nlohmann.me/api/basic_json/parse/index.md) has no such limit.

## Further exceptions

This exception is thrown in case of errors that cannot be classified with the other exception types.

Exceptions have ids 5xx.

Example: catch an `other_error` exception

The following code shows how an `other_error` exception can be caught.

```
#include <iostream>
#include <nlohmann/json.hpp>

using nlohmann::json;
using namespace nlohmann::literals;

int main()
{
    try
    {
        // executing a failing JSON Patch operation
        json value = R"({
            "best_biscuit": {
                "name": "Oreo"
            }
        })"_json;
        json patch = R"([{
            "op": "test",
            "path": "/best_biscuit/name",
            "value": "Choco Leibniz"
        }])"_json;
        value.patch(patch);
    }
    catch (const json::other_error& e)
    {
        // output exception information
        std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n';
    }
}
```

Output:

```
message: [json.exception.other_error.501] unsuccessful: {"op":"test","path":"/best_biscuit/name","value":"Choco Leibniz"}
exception id: 501
```

### json.exception.other_error.501

A JSON Patch operation 'test' failed. The unsuccessful operation is also printed.

Example message

Executing `{"op":"test", "path":"/baz", "value":"bar"}` on `{"baz": "qux"}`:

```
[json.exception.other_error.501] unsuccessful: {"op":"test","path":"/baz","value":"bar"}
```

### json.exception.other_error.502

[`to_ubjson`](https://json.nlohmann.me/api/basic_json/to_ubjson/index.md) and [`to_bjdata`](https://json.nlohmann.me/api/basic_json/to_bjdata/index.md) were called with `use_type = true` but `use_size = false`, and the value contains a non-empty array, object, or binary value (with BJData Draft 3, any binary value, including an empty one). UBJSON requires a size marker (`#`) after a type marker (`$`); scalars and empty arrays or objects do not throw.

Example message

```
[json.exception.other_error.502] use_type requires use_size = true
```

Note

This exception was added in version 3.13.0 unreleased. Before that, debug builds aborted on an assertion and release builds wrote a `$` marker without `#`, which [`from_ubjson`](https://json.nlohmann.me/api/basic_json/from_ubjson/index.md) then rejected.

## See also

- [`exception`](https://json.nlohmann.me/api/basic_json/exception/index.md) - base class of all exceptions thrown by the library
- [`parse_error`](https://json.nlohmann.me/api/basic_json/parse_error/index.md) - exceptions indicating a parse error
- [`invalid_iterator`](https://json.nlohmann.me/api/basic_json/invalid_iterator/index.md) - exceptions indicating errors with iterators
- [`type_error`](https://json.nlohmann.me/api/basic_json/type_error/index.md) - exceptions indicating a wrong type
- [`out_of_range`](https://json.nlohmann.me/api/basic_json/out_of_range/index.md) - exceptions indicating access out of range
- [`other_error`](https://json.nlohmann.me/api/basic_json/other_error/index.md) - exceptions indicating other library errors
- [`JSON_NOEXCEPTION`](https://json.nlohmann.me/api/macros/json_noexception/index.md) - switch off exceptions
- [`JSON_DIAGNOSTICS`](https://json.nlohmann.me/api/macros/json_diagnostics/index.md) - extended exception messages with the path of the failing value
- [Working Without Exceptions](https://json.nlohmann.me/features/no_exceptions/index.md) - use the library without exceptions
