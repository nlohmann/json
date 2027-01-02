# Parsing Untrusted Input

This page is for applications that parse JSON — or one of the supported [binary formats](../binary_formats/index.md)
(BJData, BON8, BSON, CBOR, MessagePack, UBJSON) — from a source they do not fully control, such as a network
connection, an uploaded file, or another process. It summarizes what the library already does for such input and what
remains the caller's responsibility, linking to the pages that cover each aspect in detail rather than repeating them.

For the project's threat model and the countermeasures behind these behaviors, see the
[assurance case](../../community/assurance_case.md); to report a vulnerability, see the
[security policy](../../community/security_policy.md).

## Errors without exceptions

By default, [`parse()`](../../api/basic_json/parse.md) throws a
[`parse_error`](../../home/exceptions.md#jsonexceptionparse_error101) (for instance `parse_error.101` for a syntax
error) when the input is not valid. If your environment cannot use exceptions for untrusted input, the library offers
several alternatives; see [Parsing and exceptions](parse_exceptions.md) for the full comparison:

- Pass `#!cpp false` as the third argument to `parse()` to get a discarded value
  (checked with [`is_discarded()`](../../api/basic_json/is_discarded.md)) instead of a thrown exception, with no
  diagnostic information.
- Use [`accept()`](../../api/basic_json/accept.md) to only check whether the input is valid JSON, without building a
  value.
- Implement the [SAX interface](sax_interface.md) and override `parse_error()` to react to an error yourself, with the
  byte position and the exception that would otherwise have been thrown; see the
  [example](parse_exceptions.md#user-defined-sax-interface) that overrides it to print instead of throw.

If exceptions are unavailable entirely (`-fno-exceptions`, or [`JSON_NOEXCEPTION`](../../api/macros/json_noexception.md)
defined), every `#!cpp throw` in the library becomes a call to `std::abort()`. The alternatives above do not throw, so
`parse()` with `allow_exceptions` set to `#!cpp false` (and likewise `accept()` and the `from_*` functions with
`allow_exceptions` set to `#!cpp false`) can still reject invalid input in that configuration; a plain `parse()` call
aborts on invalid input. See [Working without exceptions](../no_exceptions.md) and
[Switch off exceptions](../../home/exceptions.md#switch-off-exceptions) for the details and for overriding the abort with
`JSON_THROW_USER`.

## Nesting depth

The JSON parser and the binary readers are iterative: they keep the containers they are currently inside of on a
heap-allocated stack instead of calling themselves once per nesting level, so the native call stack does not grow with
the nesting depth of the input. A deeply nested document is therefore bounded by available memory, not by the call
stack, however deeply it is nested.

!!! warning "No built-in depth limit while parsing"

    Neither the parser nor the binary readers impose a limit on how deep the input may nest. An attacker can still
    exhaust memory (though not the call stack) with a sufficiently deep document. If you need to reject over-deep
    untrusted input outright, track the depth yourself, either with a
    [parser callback](parser_callbacks.md#recipe-max-nesting-depth-via-a-callback) for the JSON parser, or by counting
    `start_object`/`start_array` and `end_object`/`end_array` calls in a
    [SAX handler](sax_interface.md) (for the JSON parser or a binary format alike) and throwing once your limit is
    exceeded.

Once a value has been parsed, operations that walk it recursively — serializing it with
[`dump`](../../api/basic_json/dump.md), hashing it, copying it, comparing two values with `#!cpp ==`, `#!cpp <`, or (in
C++20) `#!cpp <=>`, merging with [`update`](../../api/basic_json/update.md), applying a
[`merge_patch`](../../api/basic_json/merge_patch.md), creating a patch with [`diff`](../../api/basic_json/diff.md) or
[`merge_diff`](../../api/basic_json/merge_diff.md), converting it to another `basic_json` type, destroying it, and the
binary writers (`to_cbor`, `to_msgpack`, ...) — descend at most
[`JSON_RECURSION_DEPTH_LIMIT`](../../api/macros/json_recursion_depth_limit.md) levels on the call stack, 128 by default,
and continue below that with an explicit stack on the heap. So the call stack does not grow with the nesting depth of the
value, however deeply it is nested. ([`flatten`](../../api/basic_json/flatten.md),
[`unflatten`](../../api/basic_json/unflatten.md), and [`to_bson`](../../api/basic_json/to_bson.md) never use the call
stack for the nesting.)

The call stack still needs room for the levels that are recursed into, and the default limit assumes a stack of ordinary
size. The stack that an operation needs is roughly proportional to the limit; with the default of 128 levels, the most
demanding operations (copying a value and converting it to another `basic_json` type, in an unoptimized build) needed
up to 224 KiB, and an optimized build needed 48 KiB or less, in measurements on macOS with arm64. The most demanding
operation needed this much stack at the limits `0`, `32`, `128`, and `254`:

| Stack needed, in KiB | limit 0 | limit 32 | limit 128 (default) | limit 254 |
|---|---:|---:|---:|---:|
| unoptimized build (`-O0`) | 16 or less | 64 | 224 | 448 |
| optimized build (`-O2`) | 16 or less | 16 or less | 48 | 112 |

A thread with a smaller stack (a task of a real-time operating system, a fiber, or a thread of the musl C library, whose
default stack is 128 KiB) can still overflow its stack on deeply nested input, which is why the limit can be lowered:
define `JSON_RECURSION_DEPTH_LIMIT` to a smaller value, down to `0`, before including the library. Such a limit changes
only the stack that is needed and the speed (values nested more deeply than the limit are walked more slowly), never a
result. See the [documentation of the macro](../../api/macros/json_recursion_depth_limit.md) for the complete tables,
the speed, and the rules for choosing a value. Destroying a value (its destructor) recurses over the same number of
levels and then continues without the call stack, and needs 32 KiB or less at every limit.

!!! warning "Indented output and flattened keys grow with the depth"

    Some results are larger than the value by a factor of its nesting depth.
    [`dump`](../../api/basic_json/dump.md) with an `indent` of `n` (and likewise `operator<<` with `std::setw(n)` and
    [`basic_json_view::dump`](../../api/basic_json_view/dump.md)) writes up to `n` characters per nesting level in
    front of every line, and [`flatten`](../../api/basic_json/flatten.md) repeats the path of every value in its key.
    For the 80,001-byte array `[1,[1,...[1,1]...]]` with 20,000 levels, `dump(1)` returns 600 MB, `dump(4)` 2.4 GB,
    and the keys of `flatten()` hold 400 MB. A compact `dump()` without indentation stays the size of the value. If you
    pretty-print, log, or flatten untrusted input, limit its nesting depth while parsing, for example with a
    [parser callback](parser_callbacks.md#recipe-max-nesting-depth-via-a-callback): with a limit of `d`, every line has
    at most `n * d` indentation characters, and every flattened key has at most `d` reference tokens.
    [`JSON_RECURSION_DEPTH_LIMIT`](../../api/macros/json_recursion_depth_limit.md) does not help here: it changes only
    how much of the call stack a walk uses, never its result, and it does not limit the depth that `parse()` accepts.

## Input size

The library does not limit the overall size of a JSON text; a value nested or wide enough will use memory
proportional to the input. If you parse untrusted input of unbounded size, check the size of the file or stream
yourself before — or while — handing it to `parse()`.

For the binary formats, an announced size is never trusted outright:

- Reading a string or binary value copies the input in bounded 4096-byte chunks and grows the result as bytes are
  actually consumed, rather than allocating the announced length up front — a truncated input runs out of bytes
  (reported as a parse error) instead of triggering an oversized allocation.
- When an array announces its number of elements and the array container supports `reserve()` (as `#!cpp std::vector`,
  the default, does), the DOM parser reserves storage for them before the elements are read, but for at most 16384
  elements per array, regardless of how large the announced count is; further elements still grow the container
  normally as they are read. The arrays that are open at the same time hold their storage at the same time, and an
  announcement is not backed by input when it is read, so the elements reserved for all arrays of one input together
  may not exceed 65,536 plus 2 for every byte of input read so far; an array that announces more gets what is left
  of that and grows as its elements arrive. An element takes at least one byte of input (except in the
  [UBJSON](../binary_formats/ubjson.md) arrays of type `Z`, `T` or `F` described below), so the elements of the
  arrays that were read use up what was reserved for them, and only arrays that are nested deeply, with an array as
  their first element, can announce more than is left. For a truncated or hostile input, the storage that
  announcements can hold is therefore at most (65,536 + 2 per byte of input) values, that is about 1 MiB plus 32 bytes
  per byte of input with 16-byte values (a value is larger with `JSON_DIAGNOSTICS` or `JSON_DIAGNOSTIC_POSITIONS`, 24 to
  40 bytes, and so is the bound). For example, 100,000 nested CBOR array headers `99 40 00` (300,000 bytes) that
  announce 16384 elements each peaked at 23 MiB, against 1.65 GiB if every array reserved what it announced and 12 MiB
  with version 3.12.0, which reserved nothing.
  A [SAX](../../api/json_sax/index.md) handler is not affected: it is told the announced number of elements.
- An announced array or object size that exceeds what the target container could ever hold (its `max_size()`) is
  rejected immediately as [`out_of_range.408`](../../home/exceptions.md#jsonexceptionout_of_range408), without
  attempting to allocate anything.
- A UBJSON array of the no-op type (`[$N#<n>`) is empty whatever count it declares: a SAX handler is told
  `start_array(0)` and the DOM parser reserves nothing.
- A UBJSON array of type `Z`, `T` or `F` has no payload, so its announced count is not bounded by the input. One array
  may announce at most 1,048,576 elements, and all such arrays of one input together may contain at most 1,048,576
  elements plus _K_ for every byte read so far (checked when each array's header has been read), where _K_ is the
  value of the macro
  [`JSON_UBJSON_VALUELESS_ELEMENTS_PER_BYTE`](../../api/macros/json_ubjson_valueless_elements_per_byte.md), 4 by
  default; beyond that the input is rejected as
  [`out_of_range.408`](../../home/exceptions.md#jsonexceptionout_of_range408). For a DOM that bounds the memory these
  arrays can need to about 20 _K_ bytes per byte of input (81 at the default, measured; 312 for _K_ = 16) plus about
  33 MB for the first 1,048,576 elements; a SAX handler receives at most that many events. Every other optimized array
  element, and every UBJSON object member (it has a key), takes at least one byte of input. Leave the macro at the
  default for input you do not control; raise it only to read trusted files that version 3.12.0 or earlier wrote with
  long arrays of these types, and see its page for how a value is chosen and what it costs. The limit of one array
  does not depend on the macro.

## Strings

Invalid UTF-8 is rejected while parsing JSON text, not just while serializing:

- In JSON text, an ill-formed UTF-8 byte in a string is a
  [`parse_error.101`](../../home/exceptions.md#jsonexceptionparse_error101) ("invalid string: ill-formed UTF-8 byte").
- In UTF-16 or UTF-32 input, an ill-formed sequence is a
  [`parse_error.101`](../../home/exceptions.md#jsonexceptionparse_error101) as well: a lone surrogate, a high surrogate
  that is not followed by its low surrogate, and a code point above `U+10FFFF` are all rejected.

In a binary format, a string that is not valid UTF-8 is accepted unchanged by default (none of the formats except BON8
requires a decoder to reject it). Pass [`error_handler_t::strict`](../../api/basic_json/error_handler_t.md) to the
`from_*` function to get a [`parse_error.113`](../../home/exceptions.md#jsonexceptionparse_error113) instead. BON8
always validates ([`parse_error.112`](../../home/exceptions.md#jsonexceptionparse_error112) for an ill-formed
sequence).

A `#!cpp '\0'` (NUL) byte *inside* a quoted JSON string is always rejected (it must be escaped as `\u0000`). A NUL byte
*outside* of a string is different: by default it is silently treated as the end of the input, so trailing bytes after
it — including further, otherwise well-formed JSON — are silently ignored rather than rejected. Since untrusted input
that happens to embed a NUL is a way to make part of it disappear without a parse error, see the
[FAQ entry](../../home/faq.md#nul-bytes-in-the-input) and consider defining
[`JSON_STRICT_NUL_HANDLING`](../../api/macros/json_strict_nul_handling.md) to `1` to reject a NUL byte like any other
unexpected byte instead.

Parsing is not the only place invalid UTF-8 matters: a string that reached a `#!cpp json` value some other way (for
example, constructed by application code, or read from a binary format with the default `error_handler_t::keep`)
still has to round-trip back to JSON text. By default,
[`dump()`](../../api/basic_json/dump.md) throws [`type_error.316`](../../home/exceptions.md#jsonexceptiontype_error316)
if the string is not valid UTF-8; passing
[`error_handler_t::replace`](../../api/basic_json/error_handler_t.md) or `error_handler_t::ignore` avoids the exception
instead of crashing an application that forgot to catch it. See
[Handling invalid UTF-8](../serialization.md#handling-invalid-utf-8) for the options and an example.

## Duplicate object keys

The JSON specification leaves the handling of repeated keys in an object up to the implementation. As described in
[`object_t`](../../api/basic_json/object_t.md#behavior), [`parse`](../../api/basic_json/parse.md) currently keeps the
last value for a repeated key. A [`json_document`](../../api/basic_json_document/index.md) keeps all members instead,
and looking up a repeated key in its views finds the **first** one; see
[Duplicate keys](../json_view/differences.md#duplicate-keys).

Code that reads the same text in another way may therefore see a different value, which an attacker can exploit if one
part validates the input and another one uses it. This applies to another program, but also to an application that
validates the input with a `json_document` and then uses the result of `parse`, or the other way round.

If your application must reject duplicate keys instead of silently resolving them one way or another, see the
[parser callback recipe for rejecting duplicate keys](parser_callbacks.md#recipe-rejecting-duplicate-object-keys).
`json_document::parse` does not take a parser callback; there, check the members of each object with
[`items()`](../../api/basic_json_view/items.md), which visits every occurrence of a key, or a single key with
[`count()`](../../api/basic_json_view/count.md).

## Objects with many keys in `ordered_json`

[`ordered_json`](../../api/ordered_json.md) keeps the members of an object in a vector in insertion order
([`ordered_map`](../../api/ordered_map/index.md)) and finds a key by searching all members. The parsers avoid that search
for objects with many keys — they find the keys in a hash table instead — so reading an object of `n` keys into an
`ordered_json` takes linear time, from JSON text and from the binary formats
([`from_cbor`](../../api/basic_json/from_cbor.md), [`from_msgpack`](../../api/basic_json/from_msgpack.md),
[`from_ubjson`](../../api/basic_json/from_ubjson.md), [`from_bjdata`](../../api/basic_json/from_bjdata.md),
[`from_bson`](../../api/basic_json/from_bson.md), and [`from_bon8`](../../api/basic_json/from_bon8.md)) alike.

The hash table is not seeded, though, so keys crafted to share a hash still make every lookup scan them: with
adversarial keys, reading a large object into `ordered_json` remains slow. If you read untrusted input into
`ordered_json`, bound the input size more tightly, read it into a `json`, or reject objects with many keys in a
[SAX handler](sax_interface.md). Versions up to and including 3.12.0 did not index keys at all: reading an object of
`n` keys into an `ordered_json` cost time proportional to `n²`, for JSON text as well as for the binary formats — a
flat object of 40,000 keys (about 300 KB of CBOR) took about 1.3 s, against a few milliseconds into a `json`
([#6104](https://github.com/nlohmann/json/issues/6104)); `json` was not affected.

## Numbers

A number whose value cannot be represented — for instance `1E1000`, which overflows `double` — is rejected while
parsing as [`out_of_range.406`](../../home/exceptions.md#jsonexceptionout_of_range406) rather than silently becoming
infinity. An integer that is syntactically valid but does not fit the 64-bit integer types is not rejected; it is
instead stored as a `double`, which may lose precision for very large values. See
[number limits](../types/number_handling.md#number-limits) for the exact ranges and an example.

## Comments and trailing commas

Both [comments](../comments.md) and [trailing commas](../trailing_commas.md) are rejected by default, matching the
JSON specification; they must be explicitly enabled per call with the `ignore_comments` and `ignore_trailing_commas`
parameters of [`parse()`](../../api/basic_json/parse.md) or [`accept()`](../../api/basic_json/accept.md). Do not
enable either for input whose conformance you cannot otherwise control, since interoperability with strictly
conforming JSON consumers is exactly what the default rejects.

## JSON Pointers and flattened keys

A [JSON Pointer](../json_pointer.md) can come from untrusted input as well, for instance as a path in a request or as a
key of a flattened object. The non-const [`operator[]`](../../api/basic_json/operator%5B%5D.md) with a JSON Pointer and
[`unflatten`](../../api/basic_json/unflatten.md) create missing values, and when an array index lies beyond the end of
an array, they fill the array with `#!json null` values up to that index. The memory used therefore grows with the
index, not with the size of the pointer: on a 64-bit platform, the index `10000000` allocates about 160 MB, the index
`100000000` about 1.6 GB. The library does not limit the index. For pointers from untrusted input, check the array
indices (or the pointer as a whole) before using them, or use [`at`](../../api/basic_json/at.md) or
[`contains`](../../api/basic_json/contains.md), which never add values.

## JSON Patches

A [JSON Patch](../json_patch.md) can come from untrusted input as well, for instance as the body of an HTTP `PATCH`
request. Each "copy" operation can double the size of the document, for example when it copies the whole document (an
empty "from") into a new member of itself, which [RFC 6902](https://tools.ietf.org/html/rfc6902) allows. The time and
memory used by [`patch`](../../api/basic_json/patch.md) and [`patch_inplace`](../../api/basic_json/patch_inplace.md) can
therefore grow exponentially with the number of "copy" operations: applied to an empty object, 22 operations that copy
the document from `""` to `/0`, `/1`, ..., `/21` (805 bytes) create more than four million objects, which take several
hundred megabytes on a 64-bit platform. Copying alternately between two values (`/a` to `/b/0`, then `/b` to `/a/1`, and
so on) grows exponentially as well, so it is not enough to reject an empty "from" or copies of a value into itself. The
library does not limit the number of operations or the size of the result. For patches from untrusted input, reject
"copy" operations, or limit their number as well as the size of the document and of the patch before applying it.

## Checklist

- Wrap parsing in a `#!cpp try`/`#!cpp catch` block, or use `allow_exceptions=false`/`accept()` if your environment
  cannot use exceptions; never let `JSON_NOEXCEPTION`'s `abort()` be the first time you think about error handling.
- If the input's nesting depth matters to you (for example because you pretty-print, log, or flatten it), enforce your
  own limit with a [parser callback](parser_callbacks.md#recipe-max-nesting-depth-via-a-callback) or a
  [SAX handler](sax_interface.md); the library bounds the call stack but not memory use.
- If you read untrusted input into `ordered_json`, mind that objects with many keys are
  [slow to read](#objects-with-many-keys-in-ordered_json) when the keys are crafted to share a hash.
- Bound the size of the input itself before parsing, independent of the library's own bounded allocations for binary
  format lengths.
- Decide up front how you want a string with invalid UTF-8 — from any source, not only parsing — to be serialized
  (`strict`, `replace`, or `ignore`), rather than discovering it from an uncaught `type_error.316`.
- For untrusted input in a binary format, pass `error_handler_t::strict` to the `from_*` function if the strings must be
  valid UTF-8; by default they are not checked (BON8 always checks).
- If a stray NUL byte silently truncating trailing input is a problem for your input format, define
  `JSON_STRICT_NUL_HANDLING`.
- Decide whether [duplicate object keys](#duplicate-object-keys) should be an error for your application, and add a
  callback (or, for a `json_document`, a check of the members) if so. Do not validate with `json_document` and then use
  the result of `parse`, or vice versa, unless duplicate keys are rejected.
- Do not enable `ignore_comments` or `ignore_trailing_commas` for input that must be strictly conforming JSON.
- Check the array indices of untrusted JSON Pointers and flattened keys before passing them to the non-const
  `operator[]` or `unflatten()`, which fill arrays with `#!json null` values up to the index.
- Reject "copy" operations in untrusted JSON Patches, or limit their number as well as the size of the document and of
  the patch, before passing it to `patch()` or `patch_inplace()`: each of them can double the size of the document.

For the broader design rationale and how it is tested (fuzzing, sanitizers, static analysis), see the
[assurance case](../../community/assurance_case.md) and [quality assurance](../../community/quality_assurance.md). To
report a security issue in the library itself, follow the [security policy](../../community/security_policy.md).

## See also

- [Parsing](index.md) - overview of the parsing functions
- [Parsing and exceptions](parse_exceptions.md) - error handling without exceptions
- [Parser callbacks](parser_callbacks.md) - depth limits, duplicate-key rejection, and streaming recipes
- [SAX interface](sax_interface.md) - implement a custom handler with access to parse errors and positions
- [Serialization](../serialization.md) - handling invalid UTF-8 when dumping
- [Number handling](../types/number_handling.md) - number ranges and overflow behavior
- [Assurance case](../../community/assurance_case.md) - the library's threat model and countermeasures
- [Security policy](../../community/security_policy.md) - how to report a vulnerability
- [`parse`](../../api/basic_json/parse.md) - deserialize from a compatible input
- [`accept`](../../api/basic_json/accept.md) - check if the input is valid JSON
- [`sax_parse`](../../api/basic_json/sax_parse.md) - generate SAX events
- [`parser_callback_t`](../../api/basic_json/parser_callback_t.md) - callback function type for the parser
- [`JSON_STRICT_NUL_HANDLING`](../../api/macros/json_strict_nul_handling.md) - opt in to rejecting a NUL byte in the input
- [`JSON_DIAGNOSTIC_POSITIONS`](../../api/macros/json_diagnostic_positions.md) - record start and end positions of parsed values
