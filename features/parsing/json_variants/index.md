# JSON Variants

This library reads and writes JSON as defined by [RFC 8259](https://tools.ietf.org/html/rfc8259) and [ECMA-404](https://ecma-international.org/publications-and-standards/standards/ecma-404/). Many other formats are built around JSON: some relax its syntax (for example, to allow comments), some put several JSON values into one stream, some restrict it further, and some give certain JSON values a special meaning. This page lists the common ones and how much of each the library supports.

## Overview

| Variant                                                                                                                                                                                                                  | Kind                       | Support                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [JSON](https://tools.ietf.org/html/rfc8259) (RFC 8259, ECMA-404)                                                                                                                                                         | the standard               | default                                                                                                                                                      |
| [JSONC](https://jsonc.org)                                                                                                                                                                                               | relaxed syntax             | with `ignore_comments` (and `ignore_trailing_commas` where trailing commas are wanted)                                                                       |
| [JWCC](https://nigeltao.github.io/blog/2021/json-with-commas-comments.html) / [HuJSON](https://github.com/tailscale/hujson)                                                                                              | relaxed syntax             | with `ignore_comments` and `ignore_trailing_commas`                                                                                                          |
| [JSON5](https://spec.json5.org)                                                                                                                                                                                          | relaxed syntax             | comments and trailing commas only                                                                                                                            |
| [Hjson](https://hjson.github.io), [HOCON](https://github.com/lightbend/config/blob/main/HOCON.md), [UCL](https://github.com/vstakhov/libucl), SJSON                                                                      | configuration languages    | only input that is JSON plus `//`/`/* */` comments and trailing commas                                                                                       |
| [YAML](https://yaml.org), [Amazon Ion](https://amazon-ion.github.io/ion-docs/)                                                                                                                                           | other languages            | see [converters](#other-languages-and-converters)                                                                                                            |
| [JSON Lines](https://jsonlines.org), [NDJSON](https://github.com/ndjson/ndjson-spec)                                                                                                                                     | several values             | line by line, see [JSON Lines](https://json.nlohmann.me/features/parsing/json_lines/index.md)                                                                |
| concatenated JSON                                                                                                                                                                                                        | several values             | with `operator>>`, see [Large, streamed, and partial input](https://json.nlohmann.me/features/parsing/large_and_partial_input/#several-values-in-one-stream) |
| [JSON text sequences](https://www.rfc-editor.org/rfc/rfc7464) (RFC 7464)                                                                                                                                                 | several values             | split the input yourself, see [below](#json-text-sequences-rfc-7464)                                                                                         |
| [I-JSON](https://www.rfc-editor.org/rfc/rfc7493) (RFC 7493)                                                                                                                                                              | restricted profile         | most rules are enforced, see [below](#i-json-rfc-7493)                                                                                                       |
| [JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785) (RFC 8785)                                                                                                                                        | restricted output          | `dump()` output is close, but not canonical                                                                                                                  |
| `NaN`, `Infinity` (JavaScript, Python)                                                                                                                                                                                   | number extension           | rejected by the parser, written as `null`                                                                                                                    |
| [JSON Schema](https://json-schema.org), [JSON-LD](https://json-ld.org), [GeoJSON](https://www.rfc-editor.org/rfc/rfc7946), [MongoDB Extended JSON](https://www.mongodb.com/docs/manual/reference/mongodb-extended-json/) | conventions on top of JSON | parsed as plain JSON; interpreting them is up to you                                                                                                         |

Whatever was parsed, [`dump`](https://json.nlohmann.me/api/basic_json/dump/index.md) always writes standard JSON: no comments, no trailing commas, and no `NaN` or `Infinity`.

## Standard JSON

By default, [`parse`](https://json.nlohmann.me/api/basic_json/parse/index.md) accepts exactly the JSON grammar of RFC 8259, including values other than objects and arrays at the top level (such as `42` or `"text"`). A UTF-8 byte order mark at the very start of the input is skipped; anywhere else it is a parse error.

## Relaxed syntax

### JSONC and JWCC

**JSONC** ("JSON with comments", used, for example, by Visual Studio Code's `settings.json` and `devcontainer.json`) adds `//` and `/* */` comments to JSON. Block comments do not nest. The [JSONC specification](https://jsonc.org) lets parsers decide whether they accept trailing commas. **JWCC** ("JSON with commas and comments") adds the same comments and always allows a single trailing comma in arrays and objects; [HuJSON](https://github.com/tailscale/hujson) is Tailscale's implementation of it.

Both are fully supported by passing `ignore_comments` and `ignore_trailing_commas` to `parse`:

```
json j = json::parse(input,
                     /* callback */ nullptr,
                     /* allow_exceptions */ true,
                     /* ignore_comments */ true,
                     /* ignore_trailing_commas */ true);
```

Comments are treated as whitespace and are not kept, so they are lost when the value is written again. This also holds for a [`json_document`](https://json.nlohmann.me/api/basic_json_document/index.md): [`dump()`](https://json.nlohmann.me/api/basic_json_view/dump/index.md) of its root view writes the same text as `dump()` of the parsed `json` value, even though the document keeps the source text with the comments. See [Comments](https://json.nlohmann.me/features/comments/index.md) and [Trailing commas](https://json.nlohmann.me/features/trailing_commas/index.md) for the details. The .NET options `JsonCommentHandling.Skip` and `AllowTrailingCommas` accept the same syntax.

### JSON5

[JSON5](https://spec.json5.org) is a superset of JSON that follows the syntax of ECMAScript 5 object literals. Besides comments and trailing commas, it allows unquoted keys, single-quoted strings, line continuations in strings, more escape sequences (`\v`, `\0`, `\xHH`, ...), hexadecimal numbers, a leading `+`, a leading or trailing decimal point, and `Infinity` and `NaN`. With the two options above, the library accepts JSON5 documents that only use comments and trailing commas; using any of the other extensions is a parse error.

### Configuration languages

[Hjson](https://hjson.github.io), [HOCON](https://github.com/lightbend/config/blob/main/HOCON.md), [UCL](https://github.com/vstakhov/libucl), and SJSON (from the Bitsquid/Stingray game engine) are configuration languages that accept JSON but go much further: `#` comments, unquoted keys and values, `=` instead of `:`, optional commas and braces, multiline strings, and, in HOCON and UCL, includes and variable substitutions. The library does not support these extensions. A `#` comment in particular is always a parse error, even with `ignore_comments`.

### Other languages and converters

[YAML](https://yaml.org) and the text format of [Amazon Ion](https://amazon-ion.github.io/ion-docs/) are separate languages with their own data models, and the library does not read them. The [Ecosystem](https://json.nlohmann.me/community/ecosystem/index.md) page lists projects that convert YAML or XML to and from `nlohmann::json`.

## Several values in one input

`parse` reads exactly one value and reports anything after it as an error. Several common formats combine many values into one input:

- **[JSON Lines](https://jsonlines.org)** and **[NDJSON](https://github.com/ndjson/ndjson-spec)** put one value on each line. Read them line by line, as shown on the [JSON Lines](https://json.nlohmann.me/features/parsing/json_lines/index.md) page. The two formats differ in one detail: JSON Lines does not allow empty lines, while NDJSON parsers may skip them. Passing an empty line to `parse` is an error, so skip empty lines yourself if you read NDJSON.
- **Concatenated JSON** puts values directly after each other, optionally separated by whitespace. Read them with [`operator>>`](https://json.nlohmann.me/api/operator_gtgt/index.md), as shown in [Large, streamed, and partial input](https://json.nlohmann.me/features/parsing/large_and_partial_input/#several-values-in-one-stream).

### JSON text sequences (RFC 7464)

A [JSON text sequence](https://www.rfc-editor.org/rfc/rfc7464) (media type `application/json-seq`) starts every value with the ASCII record separator (RS, `0x1E`) and ends it with a line feed. The library does not read the record separator, but splitting the input at it is enough. The RFC asks parsers to skip a truncated or invalid value and continue with the next one, which parsing without exceptions does:

```
std::string record;
while (std::getline(input, record, '\x1e'))
{
    // the input starts with RS, and several RS in a row are allowed
    if (record.find_first_not_of(" \t\r\n") == std::string::npos)
    {
        continue;
    }

    json j = json::parse(record, nullptr, /* allow_exceptions */ false);
    if (j.is_discarded())
    {
        continue; // truncated or invalid value
    }

    // use j
}
```

To write a sequence, write `'\x1e'`, then `j.dump()`, then `'\n'` for every value.

## Restricted profiles

### I-JSON (RFC 7493)

[I-JSON](https://www.rfc-editor.org/rfc/rfc7493) ("Internet JSON") is a subset of JSON meant for interoperable protocols. The table shows how the library handles each of its rules:

| I-JSON rule                                                   | Library behavior                                                                                                                                                                                                                                                                                                                             |
| ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| text must be UTF-8                                            | enforced: invalid UTF-8 is a parse error                                                                                                                                                                                                                                                                                                     |
| no surrogate code points in strings, also not as `\u` escapes | enforced: a lone surrogate such as `"\ud800"` is a parse error                                                                                                                                                                                                                                                                               |
| no noncharacters (such as U+FFFF) in strings                  | not enforced: they are accepted                                                                                                                                                                                                                                                                                                              |
| no duplicate object keys                                      | not enforced: they are accepted; `parse` keeps the last value, while lookups in a [`json_view`](https://json.nlohmann.me/features/json_view/differences/#duplicate-keys) return the first; see the [recipe for rejecting duplicate keys](https://json.nlohmann.me/features/parsing/parser_callbacks/#recipe-rejecting-duplicate-object-keys) |
| numbers should fit into an IEEE 754 double                    | numbers that overflow a double, such as `1E400`, throw [`out_of_range.406`](https://json.nlohmann.me/home/exceptions/#jsonexceptionout_of_range406); integers are kept exactly up to 64 bits, larger ones are stored as doubles, see [number handling](https://json.nlohmann.me/features/types/number_handling/index.md)                     |
| integers should be in the range [-253+1, 253-1]               | not enforced: larger integers such as `9007199254740993` are accepted and kept exactly; see [number interoperability](https://json.nlohmann.me/features/types/number_handling/#number-interoperability)                                                                                                                                      |
| top-level values should be objects or arrays                  | not enforced: any value is accepted at the top level                                                                                                                                                                                                                                                                                         |

The same rules apply to the output of [`dump`](https://json.nlohmann.me/api/basic_json/dump/index.md), which checks only some of them:

- Strings that are not valid UTF-8, including UTF-8-encoded surrogates, throw [`type_error.316`](https://json.nlohmann.me/home/exceptions/#jsonexceptiontype_error316) with the default `error_handler`.
- Noncharacters are written as they are (or as `￿` and the like with `ensure_ascii`).
- Integers are written exactly, also outside [-253+1, 253-1], for example `18446744073709551615`. To send such numbers in I-JSON, RFC 7493 recommends encoding them as strings, which you have to do yourself before calling `dump`.
- Objects of the default `json` type cannot hold duplicate keys, so their output has none.

RFC 7493 also gives advice for protocols that use I-JSON (section 4): receivers should ignore unknown members, the top-level value should be an object, times should be RFC 3339 strings such as `"2026-12-16T10:00:00Z"`, and binary data should be base64url-encoded strings. The library has no helpers for times or base64url; note that [binary values](https://json.nlohmann.me/features/binary_values/#json) are written as an object with a byte array, not as base64url.

### JSON Canonicalization Scheme (RFC 8785)

The [JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785) (JCS) defines one exact text for each value, so that it can be hashed or signed. `dump()` without indentation comes close, as it writes no whitespace and, with the default [`std::map`](https://json.nlohmann.me/features/types/#objects), sorts the object keys. It is not canonical, though:

- JCS formats numbers like ECMAScript, so `1.0` is written as `1` and `0.000001` as `0.000001`, while `dump()` writes `1.0` and `1e-06`.
- JCS sorts keys by their UTF-16 code units, while `std::map` sorts them by their UTF-8 bytes. The two orders differ for keys that contain characters above U+FFFF.

## Non-finite numbers

`NaN`, `Infinity`, and `-Infinity` are not part of JSON, but some libraries write them, among them Python's `json` module, which does so by default (use `allow_nan=False` there to get standard JSON). This library rejects them as parse errors, and it writes the non-finite values that a `basic_json` value can hold as `null`. See [NaN handling](https://json.nlohmann.me/features/types/number_handling/#nan-handling).

## Conventions on top of JSON

Formats such as [JSON Schema](https://json-schema.org), [JSON-LD](https://json-ld.org), [GeoJSON](https://www.rfc-editor.org/rfc/rfc7946), and [MongoDB Extended JSON](https://www.mongodb.com/docs/manual/reference/mongodb-extended-json/) are standard JSON with agreed meanings for certain keys or values, such as `{"$numberLong": "42"}` or a `"$comment"` key. The library parses and writes them like any other JSON; what the values mean is up to your code. For schema validation, see the [Ecosystem](https://json.nlohmann.me/community/ecosystem/#schema-validation) page.

A few other standards built on JSON are supported directly: [JSON Pointer](https://json.nlohmann.me/features/json_pointer/index.md), [JSON Patch](https://json.nlohmann.me/features/json_patch/index.md), and [JSON Merge Patch](https://json.nlohmann.me/features/merge_patch/index.md).

For compact binary encodings of the JSON data model, such as CBOR or MessagePack, see [Binary formats](https://json.nlohmann.me/features/binary_formats/index.md).

## See also

- [Parsing](https://json.nlohmann.me/features/parsing/index.md) - overview of the parsing functions
- [Comments](https://json.nlohmann.me/features/comments/index.md) - ignore `//` and `/* */` comments while parsing
- [Trailing Commas](https://json.nlohmann.me/features/trailing_commas/index.md) - accept trailing commas in arrays and objects
- [JSON Lines](https://json.nlohmann.me/features/parsing/json_lines/index.md) - parse newline-delimited JSON
- [Large, Streamed, and Partial Input](https://json.nlohmann.me/features/parsing/large_and_partial_input/index.md) - chunked, concatenated, and very large input
- [Number handling](https://json.nlohmann.me/features/types/number_handling/index.md) - how numbers are parsed, stored, and written
- [Binary formats](https://json.nlohmann.me/features/binary_formats/index.md) - binary encodings of the JSON data model
- [Ecosystem](https://json.nlohmann.me/community/ecosystem/index.md) - projects that build on this library, including format converters
