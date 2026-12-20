# How nlohmann/json 3.13.0 got 3× faster

[Niels Lohmann](https://github.com/nlohmann) · October 28, 2026

Since 2016, the [README](https://github.com/nlohmann/json#readme) of this library has said this about speed:

> There are certainly faster JSON libraries out there. However, if your goal is to speed up your development by adding JSON support with a single header, then this library is the way to go.

That sentence is still true, but the gap is a lot smaller now. Swap the 3.12.0 header for the 3.13.0 one, recompile, and the 184 benchmarks of the library's own suite run 3.3× as fast on an Apple M1 Max (geometric mean; 3.3× on an Intel MacBook Pro from 2016). Not a line of your code changes. Parsing typical documents got 3.7–5.2× as fast, and writing them 3.0–7.0×. The new version also adds [`json_document`](https://json.nlohmann.me/features/json_view/index.md), a second way to hold a parsed document, which competes with the fastest C++ and Rust JSON libraries; [How it compares](#how-it-compares) has the numbers, including where it loses. The price is compile time: two small example programs take 36–72% longer to compile. A precompiled header or a C++20 module wins back most or all of that in debug builds, and 40–91% of it in optimized builds ([The price](#the-price)).

This post is about *how*. Hardly any of the techniques are new: we borrowed them from [simdjson](https://github.com/simdjson/simdjson), [yyjson](https://github.com/ibireme/yyjson), [fast_float](https://github.com/fastfloat/fast_float), [Żmij](https://github.com/vitaut/zmij), [serde_json](https://github.com/serde-rs/json), [Glaze](https://github.com/stephenberry/glaze), [SQLite](https://sqlite.org), [Boost.JSON](https://github.com/boostorg/json), [gnulib](https://www.gnu.org/software/gnulib/), or a textbook, and we name the source at each step. What is worth writing about is the *combination*, and the conditions it had to work under. It is a header-only C++11 library whose 3.x API has been stable for almost nine years, and whose value type is a template over its string, number, object, array, and allocator types. Input comes from strings, streams, `FILE*`, iterator pairs, wide strings, and user-defined adapters. Output had to stay the same byte for byte, and error messages had to keep pointing at the same byte. The few deliberate changes of output are listed in [Appendix F](#f-behavior-changes).

Every number comes from a benchmark we ran for this post or from the pull request that made the change. The [appendix](#appendix) describes the test files and the setup, has the full tables behind every chart, and lists the pull requests behind each theme.

Fast paths are where bugs hide: they run only for some inputs, so a mistake in one can go unnoticed until the right input comes along. So every fast path was tested against the slow path it replaces, on millions of generated and fuzzed inputs. Both had to return the same value, or fail with the same error message at the same byte. [Appendix J](#j-validation) lists the checks.

## The short version

The test files are the three of Milo Yip's [nativejson-benchmark](https://github.com/miloyip/nativejson-benchmark) that JSON libraries have been measured with for a decade, `twitter.json` (strings, much of it Japanese), `citm_catalog.json` (many small objects, indented) and `canada.json` (floating-point numbers), plus the 56 MB `jeopardy.json`. [Appendix A](#a-test-files) says what makes each of them hard.

Speedup of 3.13.0 over 3.12.0 for a selection of workloads: the old time divided by the new one, Google Benchmark suite on an Apple M1 Max, median of 12 runs. More is better; the vertical line at 1× is 3.12.0. The times are in [Appendix B](#b-3120-against-3130).

The rows above are chosen to show the range. All 184 benchmarks of the suite:

How many of the suite's 184 benchmarks got how much faster. The one below 1× copies `citm_catalog.json` without destroying the copy (0.95×). Every row is in [Appendix B](#b-3120-against-3130).

The median benchmark got 3.0× as fast. On an Intel MacBook Pro (Skylake), the median is 3.1×, but parsing floating-point numbers gained more (`canada.json` 7.2× instead of 4.0×) and writing integers less (`dump()` 1.7–2.6× instead of 2.3–3.9×); [Appendix B](#b-3120-against-3130) has both columns. Copying and comparing values gained the least, and the largest gains come from fixing algorithms rather than tuning them (theme [7](#theme-7 "theme 7")).

Eight themes did most of the work:

- [1](#theme-1 "theme 1") [Specialize for each input source](#theme-1): a dedicated reader for each of strings, streams, and `FILE*`, instead of one character at a time for all of them.
- [2](#theme-2 "theme 2") [Work on words, not bytes](#theme-2): 8 bytes per step with plain integer arithmetic, 16 with SSE2 and NEON.
- [3](#theme-3 "theme 3") [Own the number conversions](#theme-3): no `strtod`, no locale.
- [4](#theme-4 "theme 4") [Don't do unnecessary work](#theme-4): positions, copies, and conversions that only matter on an error or for a rare caller.
- [5](#theme-5 "theme 5") [Read the assembly](#theme-5): stack canaries, missed inlining, aliasing, and branches the compiler chose.
- [6](#theme-6 "theme 6") [Write through a cursor](#theme-6): no virtual call per character, no allocation per call, no branch per integer.
- [7](#theme-7 "theme 7") [Fix the algorithm first](#theme-7): seven operations were quadratic or worse.
- [8](#theme-8 "theme 8") [Build a different data structure](#theme-8) when the tree is the cost.

## Where the time went: a timeline

The suite compares two points. To see which change did what, we compiled one small benchmark against the header of each of the 423 commits on `develop` that changed `json.hpp` or `json_view.hpp` from 3.12.0 to 3.13.0, and ran all of them interleaved. Four of the eight workloads we followed:

- `parse()` of `citm_catalog.json`: the lexer's structure and whitespace handling, and building many small objects;
- `parse()` of `canada.json`: converting text to floating-point numbers;
- `dump()` of `twitter.json`: writing strings;
- `from_cbor()` of `twitter.json`: reading a binary format.

Each panel shows the speedup over 3.12.0 after each commit, on a logarithmic scale. The badges above the steps name the theme below that explains them. Moving code around changes a build's speed by a few percent on its own, so only the larger steps mean something.

Speedup over 3.12.0 after each of the 423 commits that changed the headers, from 3.12.0 (left) to 3.13.0 (right). More is better; each point is the median of 4 runs of one build, taken in random order (with 4 runs, the mean of the two middle ones). The badges are theme numbers; "U" is a UTF-8 check that came and went. The other four workloads, and every labeled step with its pull request and size, are in [Appendix C](#c-the-timeline).

A few things stand out. A percentage for a step is relative to the time just before that step, not to the time of 3.12.0:

- **There is no single big step.** Parsing `citm_catalog.json` got faster in about six visible steps. The largest removed a buffer that only error messages read, which alone saved 35% of the time. The next ones added the fast paths for contiguous input, derived positions only on error, and skipped indentation eight bytes at a time; most other changes moved it by a few percent.
- **Writing had a few large steps.** `dump()` of `twitter.json` lost 70% of its time in one change (a write buffer and bulk string copies), and `dump()` of `canada.json` 65% in another (Żmij).
- **Regressions happen in between.** A UTF-8 check of every text string in the binary readers, byte by byte, made `from_cbor()` of `twitter.json` 37% slower for 66 commits, until the readers were made lenient again by default, as in 3.12.0, with the check as an option. That decision was about the format specifications, which don't require a decoder to check, not about speed. The cost went with it. It never shipped in a release.
- **The input decides how big a step is.** Removing the error-message buffer measured 8% on the benchmark of its pull request; on the indented `citm_catalog.json` it saved 35%, because every space of the indentation went through that buffer.

## 1 Specialize for each input source

This is the function the 3.12.0 lexer called for **every** byte of input:

```
char_int_type get()
{
    ++position.chars_read_total;
    ++position.chars_read_current_line;

    if (next_unget)
    {
        // just reset the next_unget variable and work with current
        next_unget = false;
    }
    else
    {
        current = ia.get_character();
    }

    if (JSON_HEDLEY_LIKELY(current != char_traits<char_type>::eof()))
    {
        token_string.push_back(char_traits<char_type>::to_char_type(current));
    }

    if (current == '\n')
    {
        ++position.lines_read;
        position.chars_read_current_line = 0;
    }

    return current;
}
```

The 3.12.0 lexer's `get()`, called for every byte of input.

Two counters in memory, a branch for a pending `unget()`, a call into the input adapter, a `push_back()` into a buffer that only an error message reads, and a branch for line breaks. The counters are members of the lexer, so the compiler has to load, add, and store them for every byte. A string or a number then copied each byte a second time into their token buffer. That is a clean design: one interface works for a `std::string`, an `std::istream`, a `FILE*`, a pair of iterators over a `std::list<char>`, or a user's own adapter. But it makes every input pay for the most limited one.

3.13.0 has a dedicated reader for each kind of input and picks it at compile time:

```
flowchart LR
    src[/"input"/] --> q{{"what is it?"}}
    q -->|"std::string, std::vector,<br>their iterators, pointers,<br>contiguous ranges"| c["contiguous:<br>scan the whole buffer"]
    q -->|"std::istream"| w["window:<br>scan the streambuf's get area"]
    q -->|"FILE*"| f["window:<br>scan the FILE's buffer"]
    q -->|"other iterators,<br>user adapters"| b["byte at a time"]
```

The four kinds of input the lexer distinguishes in 3.13.0. Everything on the fast paths falls back to the byte path on anything unusual, so the result and the error messages stay the same. The `FILE*` window needs glibc or Apple's C library; elsewhere, a `FILE*` is read one character at a time with one lock per parse.

### Detecting the input in C++11

An input adapter can declare what it supports as static members (`supports_seek`, `supports_bulk_scan`, and a few more). The lexer detects them with the detection idiom, so a user's adapter that declares nothing keeps the byte path:

```
template<typename A> using detect_supports_seek = decltype(A::supports_seek);
template<typename A>
constexpr bool input_adapter_supports_seek(std::true_type) { return A::supports_seek; }
template<typename A>
constexpr bool input_adapter_supports_seek(std::false_type) { return false; }

static constexpr bool seekable = input_adapter_supports_seek<InputAdapterType>(
    is_detected<detect_supports_seek, InputAdapterType> {});
static constexpr bool lazy_position = seekable;
```

Detecting a static member of the input adapter with the detection idiom: an adapter that doesn't declare `supports_seek` is not seekable.

Without `if constexpr`, the flags select overloads by tag dispatch, `f(std::integral_constant<bool, lazy_position>{})`, which also keeps MSVC from warning about constant conditions. `get()` still looks like the old one, but its position and token bookkeeping are now calls. For an adapter that can seek, their `std::true_type` overloads are empty and cost nothing, because the position and the text of a token are derived only when an error message needs them (theme [4](#theme-4 "theme 4")). For a `std::string`, what remains is the branch on `next_unget` and the adapter's bounds check and pointer increment. For the most common calls, not even that remains: they don't use the lexer at all ([One loop instead of two](#one-loop-instead-of-two)).

### Contiguous input

Containers with `data()` and `size()` over single-byte elements now become a pointer range in every C++ standard, not only with C++20's contiguous iterators. `data()` and `size()` alone would be duck typing, so the trait also requires the container's `value_type` to be the element type behind `data()`. A type whose `size()` counts something else keeps the iterator path: slower, but correct. On a pointer range, the strings, the numbers and the indentation after a line break are scanned in bulk (themes [2](#theme-2 "theme 2") and [3](#theme-3 "theme 3")). Every fast path defers to the byte path on anything malformed, so error messages and byte positions stay the same, with one deliberate correction (the column after a number at the end of a line). [Appendix J](#j-validation) describes how that was checked.

A pair of iterators is harder. Before C++20, `s.begin()` and `s.end()` of a `std::string` can't be told from the iterators of any other random-access container, so `json::parse(s.begin(), s.end())` was read one character at a time, while `json::parse(s)` got all the bulk scans. The library now matches the iterator types of `std::string` and of a `std::vector` of one-byte integers exactly, and turns the pair into the pointer range it covers. That made `parse(s.begin(), s.end())` 1.7–2.0× as fast on the M1, and `accept()` 2.7–3.1×.

### One loop instead of two

Even on a pointer range, the parser and the lexer still talked through an interface: the parser asks for a token, the lexer finds it and hands it over, and the parser dispatches on its type. The lexer's state, the current character, a pending `unget()`, and where the token starts, lives in members, so it goes through memory on every token. After all of the above, `json::accept()` of `twitter.json` still took 2.8× as long as `json_document::accept()` (theme [8](#theme-8 "theme 8")), which reads the same bytes.

[yyjson](https://github.com/ibireme/yyjson)'s reader shows the alternative: one function that holds the input in a local pointer and in which the grammar, the whitespace and the tokens are one loop. After a `:`, it tests for the characters that can start a value right there, instead of returning a token type and dispatching on it. 3.13.0 adds such a parser for input in one block of memory, `contiguous_parser`. Its stack of open arrays and objects is a 64-bit word with one bit per level, so the kind of the enclosing container is a shift away and stays in a register; every 64 levels, the word is pushed to a vector. It doesn't build values itself: it drives the library's own SAX handlers, so `parse()` builds the same `json` with the same code as before. It is used by `parse()` without a callback, by `accept()`, and by `sax_parse()` with the user's own handler, each with the default options; everything else keeps the old parser.

The hard part was the errors. A second parser would have to produce the same exception, message and position for every malformed input, a large surface for small differences. So it doesn't report errors at all. It stops at the token the old parser would reject, before it reports that token to the handler, and the old parser runs again on the same input to report the error. `parse()` gives it a handler that only reports, and `sax_parse()` one that forwards only `parse_error()` to the user's handler, so that no event arrives twice. An error at the end of a large input costs `parse()` about 1.2× as much as before; valid input costs nothing extra.

On the M1, `accept()` got 1.6–2.0× as fast, `sax_parse()` 1.4–1.5×, and `parse()` 10–16% faster, about the same with GCC and Clang on x86-64. In `accept()`, which needs no values, the parser also skips the digits of a number without computing its value, except for the rare float whose exponent may reach the largest `double`: another 16% on `canada.json`. The cost is about 1,000 lines of header, and a translation unit that parses a string and dumps it compiles 3% slower at `-O0` and 9% at `-O2`.

### Streams

An `std::istream` already has a buffer: the get area of its `streambuf`, `gptr()` to `egptr()`. The lexer now scans that window in bulk and keeps the current token as a pointer into it. Those are protected members of `std::streambuf`, and reaching them takes neither a cast nor a derived object:

```
struct streambuf_access : std::streambuf
{
    static const char* get_ptr(std::streambuf* s) { return (s->*(&streambuf_access::gptr))(); }
    static const char* get_end(std::streambuf* s) { return (s->*(&streambuf_access::egptr))(); }
    static void bump(std::streambuf* s, int n)    { (s->*(&streambuf_access::gbump))(n); }
};
```

Reaching the protected get area of any `std::streambuf` through pointers to members, without a cast.

A derived class may name a protected member of its base in a pointer to member, as long as it qualifies the name with its own class. The resulting pointer has the type `char* (std::streambuf::*)() const`, and access is checked when the name is used, not when the pointer is called, so it works on any `std::streambuf*`. The common alternative, `static_cast<streambuf_access*>(sb)->gptr()`, is undefined behavior, because the object is not a `streambuf_access`.

Before the stream refills its get area, the adapter appends the part of the current token that is in it to a carry buffer; only an error message ever reads the token text back. Nothing is read ahead: the adapter advances `gptr()` by exactly what the lexer consumes, so the stream is left where it was before. On an M1 Max, parsing from an `std::ifstream` took 1.8–2.5× as long as reading the file into a string and parsing that, in the pull request's measurement before the change, and 9–16% longer after it. Since then, parsing a string got faster still, because the fused parser of [One loop instead of two](#one-loop-instead-of-two) needs input in one block of memory, so a stream now takes 29–37% longer than the string again (the file read with one `read()`, parsing `twitter.json`, `citm_catalog.json`, and `canada.json`).

### `FILE*`

`std::fgetc` locks the `FILE` on every call. 3.13.0 locks it once per parse (`flockfile`, then `getc_unlocked`; `_lock_file` and `_fgetc_nolock` with the Microsoft runtime). `flockfile` is recursive, so the binary readers' `fread()` and a SAX handler's own `ftell()` keep working. Whereas parsing `citm_catalog.json` from a `FILE*` got 4.4× as fast on macOS in the pull request's measurement, with glibc it got only 1.1–1.3× as fast, because glibc's per-call locking is already cheap.

That still left a call per character, while a stream had its get area scanned in bulk. But a `FILE` has a buffer too, and `getc_unlocked()` is a macro that reads it: glibc's compares `_IO_read_ptr` with `_IO_read_end`, Apple's counts down `_r` and advances `_p`. The adapter now reads those same fields and offers the lexer the rest of the buffer as a window, as for a stream. It consumes exactly the characters `getc_unlocked()` would have returned, so the file is left where it was before, and when the C library is about to refill the buffer, the part of the current token in it is kept for error messages. The idea is gnulib's [`freadptr()`](https://github.com/coreutils/gnulib/blob/master/lib/freadptr.c), which knows these fields for many C libraries. Parsing from a `FILE*` got another 2.0–2.6× faster on the M1 and 1.7–2.2× with glibc on x86-64, and `accept()` 2.9–4.4×; it is now about as fast as parsing from an `std::ifstream`. uClibc defines `__GLIBC__` but has other fields, so it is excluded, and other C libraries keep reading one character at a time.

Two details: MemorySanitizer builds keep `fgetc`, because glibc's inline `getc_unlocked` reads a buffer that uninstrumented glibc filled. And a SAX handler that waits for another thread using the same `FILE` now deadlocks, as the documentation says. Both paths can be switched off, with [`JSON_DISABLE_STREAM_BULK_SCAN`](https://json.nlohmann.me/api/macros/json_disable_stream_bulk_scan/index.md) and [`JSON_DISABLE_UNLOCKED_FILE_IO`](https://json.nlohmann.me/api/macros/json_disable_unlocked_file_io/index.md); the second turns the `FILE` window off as well, as it needs the lock for the whole parse.

## 2 Work on words, not bytes

The core of a JSON lexer is "copy bytes until something interesting happens". Theme 1 gave it ranges of bytes. This theme reads them a word at a time.

### Eight bytes in a word

In a string, the interesting bytes are the closing quote, a backslash, a control character, and anything above 0x7F (UTF-8). This test checks eight bytes at once with ordinary 64-bit arithmetic:

```
// return a word whose high bit is set in every byte of v that needs
// individual handling; zero if all 8 bytes can be copied as they are
inline std::uint64_t swar_string_special(std::uint64_t v) noexcept
{
    constexpr std::uint64_t ones = 0x0101010101010101ull;
    constexpr std::uint64_t high = 0x8080808080808080ull;
    const std::uint64_t q = v ^ 0x2222222222222222ull; // '"'
    const std::uint64_t b = v ^ 0x5C5C5C5C5C5C5C5Cull; // '\\'
    const std::uint64_t has_quote     = (q - ones) & ~q & high;
    const std::uint64_t has_backslash = (b - ones) & ~b & high;
    const std::uint64_t has_control   = (v - 0x2020202020202020ull) & ~v & high; // < 0x20
    const std::uint64_t has_non_ascii = v & high;                                // >= 0x80
    return has_quote | has_backslash | has_control | has_non_ascii;
}
```

The eight-byte test of the string scanner, in portable C++11.

XOR with the quote turns every quote byte into zero, and `(x - 0x01…01) & ~x & 0x80…80` sets the high bit of the bytes that were zero: the "determine if a word has a zero byte" trick from Sean Eron Anderson's [Bit Twiddling Hacks](https://graphics.stanford.edu/~seander/bithacks.html#ZeroInWord). The subtraction's borrow runs only upwards, so it can flag a byte *after* a real hit, but never one before it: the lowest flag is always right, and the number of trailing zero bits divided by eight is the index of the first special byte.

The code above is the readable form, and it does more work than it needs to. The `& ~x` of the zero-byte test only keeps bytes from 0x80 out of the result, and `has_non_ascii` flags exactly those bytes anyway. So all three `& ~x` terms can go, and the whole test becomes one expression:

```
return ((q - ones) | (b - ones) | (v - 0x2020202020202020ull) | v) & high;
```

The same test without the redundant `& ~x` terms.

Clang finds this reduction on its own; GCC doesn't, and emitted 24 instructions per word instead of 16. With GCC on x86-64, writing it out made validating `twitter.json` and `citm_catalog.json` 5–7% faster and `dump()` 2–3%. The masks of both forms are the same for every pair of adjacent byte values and for 1.3 billion random words.

`swar_string_special()` on the last eight bytes of `"twitter",`: one word in, one flag out, and the count of trailing zero bits says how many bytes can be copied before the quote.

Two details make this portable C++11. The word is loaded with `std::memcpy`, which compilers turn into one load and which, unlike a `reinterpret_cast`, doesn't break the aliasing rules. And the load always produces the bytes in little-endian order, so the first byte of the text is the lowest byte of the word everywhere; a big-endian target assembles the word from bytes, which compilers fold into a load and a byte swap. Every loop checks that eight bytes remain before it loads, and finishes the remaining one to seven bytes one at a time, so nothing is read past the input.

The same kind of word test now runs in several places:

- **Strings in the lexer,** including runs of well-formed multi-byte UTF-8, which are validated one sequence after the other without going back to the byte loop.
- **Numbers,** eight digits per step (theme [3](#theme-3 "theme 3")).
- **Indentation.** After a newline, `word ^ 0x2020…20` is zero for eight spaces; the first non-zero byte ends the indentation, and its trailing-zero count says how many spaces of the last word to skip as well. The idea is from [Glaze](https://github.com/stephenberry/glaze)'s `skip_matching_ws`, which compares with the previous line's indentation; comparing with spaces needs no state and works for any indentation width. A version that skipped only whole words validated 5–12% slower and gave nothing on two-space indentation, where the runs are often shorter than a word. With four-space indentation, validating `citm_catalog.json` got 22–30% faster.
- **[`dump()`](https://json.nlohmann.me/api/basic_json/dump/index.md),** for runs of characters that need no escaping, with and without [`ensure_ascii`](https://json.nlohmann.me/api/basic_json/dump/#parameters).
- **The binary formats,** for the zero byte that ends a BSON key, and for the UTF-8 check of strings with `error_handler_t::strict`. On the M1, reading `canada.json` from BSON got 14% faster, and writing `twitter.json` as UTF-8-checked CBOR 14%.

### 16 bytes with SSE2 and NEON

Where a vector unit is part of the baseline instruction set (SSE2 on x86-64, NEON on 64-bit Arm), the string paths take 16 bytes per step. Three details are worth repeating. A signed comparison `byte < 0x20` catches control characters *and* every byte from 0x80, because those are negative as `int8_t`. Flipping bit 1 first folds the quote into that comparison too: `c ^ 2` maps 0x00–0x1F onto themselves and the quote (0x22) onto 0x20, keeps the bytes from 0x80 negative, and maps every other ASCII byte to 33 or more. So `(int8_t)(c ^ 2) < 33` finds three of the four classes of bytes, and only the backslash needs a comparison of its own (Daniel Lemire, ["Detect control characters, quotes and backslashes efficiently using SWAR"](https://lemire.me/blog/2025/04/13/detect-control-characters-quotes-and-backslashes-efficiently-using-swar/), 2025; ruby/json uses the same trick in its SIMD scan). Neither GCC nor Clang finds this one on its own. And NEON has no equivalent of x86's `pmovmskb`, which turns a vector of comparison results into a bit mask. The usual replacement, by [Danila Kutenin](https://developer.arm.com/community/arm-community-blogs/b/servers-and-cloud-computing-blog/posts/porting-x86-vector-bitmask-optimizations-to-arm-neon), shifts each 16-bit lane right by four and narrows it to eight bits, which leaves four bits per input byte in a 64-bit integer:

```
while (e - p >= 16)
{
    const uint8x16_t in = vld1q_u8(p);
    // the backslash, and (c ^ 2) < 33 as int8_t for the quote, the control
    // characters and the bytes from 0x80
    const uint8x16_t special = vorrq_u8(vceqq_u8(in, vdupq_n_u8('\\')),
                                        vcltq_s8(vreinterpretq_s8_u8(veorq_u8(in, vdupq_n_u8(2))),
                                                 vdupq_n_s8(33)));
    // each byte of special is 0x00 or 0xFF; shifting each 16-bit lane right by 4 and
    // keeping its low byte leaves 4 bits per input byte
    const uint8x8_t nibbles = vshrn_n_u16(vreinterpretq_u16_u8(special), 4);
    const std::uint64_t bits = vget_lane_u64(vreinterpret_u64_u8(nibbles), 0);
    if (bits != 0)
    {
        return p + (count_trailing_zeros(bits) >> 2u);   // four bits per byte
    }
    p += 16;
}
```

The NEON string scan: two comparisons for four classes of bytes, and a narrowing shift in place of `pmovmskb`.

On `twitter.json`, the vector scan made `json::parse()` 5% faster with Clang and 9% with GCC on an M1 Max; on long strings, 19–24%. It did not win from the first byte. On the M1, starting with NEON made short strings 3–4% slower and the rest of the lexer bigger. So ARM runs four 8-byte words first and keeps the vector loop out of line, while x86-64 runs one word first. Inlining the vector code into the lexer cost 5% of validating `jeopardy.json` on the M1, although no string of that file is long enough to reach it: the scan function, which runs once per token, saved more registers and needed a stack slot.

[`json_document`](https://json.nlohmann.me/features/json_view/index.md), the new document type of `json_view.hpp`, also skips the digits after a decimal point 16 bytes at a time with SSE2: a compare and a bit mask instead of a branch per digit, about 33% of the instructions for a 12-digit fraction. Parsing `canada.json` got 22% faster on x86-64, a file of 10,000 floats 28–32%.

One row got slower: with GCC 16, `citm_catalog.json` took 8% longer with the same number of instructions, because more of its hot jumps now crossed a 32-byte boundary. The microcode fix for Intel's JCC erratum makes that slow on the virtual server we checked it on. Assembling with `-Wa,-mbranches-within-32B-boundaries` shrinks the loss to about 4%, but a header-only library can't choose the assembler flags of the programs that include it, so we left the code as it is, and all numbers in this post are measured without that flag.

### Validating UTF-8 16 bytes at a time

Validating UTF-8 16 bytes at a time uses [simdjson](https://github.com/simdjson/simdjson)'s "lookup4" algorithm ([Keiser and Lemire, 2021](https://arxiv.org/abs/2010.03090)): three 16-entry tables, indexed by nibbles of a byte and of the byte before it, each give the set of errors that nibble allows, and a pair of bytes is invalid if all three sets share an error. It needs `pshufb`, which is SSSE3 and not part of baseline x86-64. The function is compiled with `__attribute__((target("ssse3")))`, out of line, and called only if `cpuid` says so. The result of that query is cached in a constant-initialized `static std::atomic<int>`, so that neither a guarded local static nor a global constructor is needed; threads that ask at the same time all store the same answer. On an error, the code backs up to the start of the sequence and lets the byte path produce the error message. [`JSON_NO_SIMD`](https://json.nlohmann.me/api/macros/json_no_simd/index.md) turns all vector code off.

### Short strings

Short strings are a different problem. Most keys and many values are short: `citm_catalog.json` averages 8 bytes per string and `jeopardy.json` 14. For them, setting up a scan costs more than the scan. The first step took the idea of [SQLite](https://sqlite.org/src/file/src/json.c)'s `jsonAppendString()`: check each byte of a string of up to 32 bytes against a 256-entry table of bytes that can be written unchanged, and copy the string in one go if they all pass. 32 bytes was the best threshold on the M1; 16 gained less, and 64 lost again. The second step replaced the table, where SSE2 or NEON is available, with overlapping loads, the trick that `memcpy` implementations such as glibc's use for short copies:

```
// 16 <= n <= 32: two loads that overlap in the middle cover the whole string
const uint8x16_t a = vld1q_u8(p);
const uint8x16_t b = vld1q_u8(p + n - 16);
const uint8x16_t special = /* '"', '\\', < 0x20 or 0x7F, in a or in b */;
if (vmaxvq_u8(special) != 0)
{
    return false;          // nothing has been written yet; take the general path
}
vst1q_u8(d, a);
vst1q_u8(d + n - 16, b);   // the two stores overlap too, with the same bytes
```

Writing a string of 16–32 bytes with two overlapping loads and stores (NEON).

The code above on `profile_link_color`, a key of `twitter.json`.

On `twitter.json`, this cut the instructions of `dump()` by 21%. Shorter strings use the same trick with two overlapping 8-, 4-, or 2-byte loads, so no `memcpy` with a length known only at run time is left.

### Escapes from a table

When the scanner stops at a quote, a backslash, or a control character, the writer copies its escape sequence from a table of 8-byte rows, padded with zeros, with the length in the last byte:

```
{{'\\', 'u', '0', '0', '0', '0', 0, 6}},   // 0x00
{{'\\', 'n', 0, 0, 0, 0, 0, 2}},           // 0x0A
{{'\\', '"', 0, 0, 0, 0, 0, 2}},           // 0x22

std::memcpy(write_buffer.data() + write_buffer_pos, escape.data(), 8);   // always 8 bytes
write_buffer_pos += escape[7];                                         // keep only the real length
```

Three rows of the escape table, and how a row is written: always 8 bytes, then the real length.

One 8-byte store and one add, with no branch on the length; the padding lies behind the write position and is overwritten by the next write. The writer makes sure that 8 bytes are free before it copies. The idea is from [orjson](https://github.com/ijl/orjson)'s `QUOTE_TAB`, which orjson took from [sonic-rs](https://github.com/cloudwego/sonic-rs). Although dumping 100,000 log lines full of `\n`, `\t`, and quotes got 23% faster on an M1 Max, most of that came from writing straight into the write buffer instead of an intermediate one. The table alone gained 2–7%.

## 3 Own the number conversions

3.12.0 converted every floating-point number with `strtod` and every integer with `strtoull` or `strtoll`, after copying the token into a buffer. `strtod` is correct, but general: it consults the locale for the decimal point, sets `errno`, and handles any length of input. `std::from_chars` would avoid the locale, but it doesn't exist before C++17, and libc++ has its floating-point overloads without defining `__cpp_lib_to_chars`, so macOS builds could not detect it.

`canada.json`, a GeoJSON file of 111,126 numbers, shows what that costs. 108,528 of its numbers have 16 or 17 significant digits, like `-65.613616999999977`. The classic shortcut is Clinger's fast path ([Clinger, 1990](https://doi.org/10.1145/93542.93557)): write the number as its digits `w` times a power of ten, convert `w` to a `double`, and multiply or divide it by that power of ten. If both are exact as `double`, that is, `w` is at most 2⁵³ (9,007,199,254,740,992) and the power at most 10²², the operation rounds only once, and the result is the correctly rounded `double`. For most of `canada.json`'s numbers, `w` doesn't fit into 53 bits.

3.13.0 converts `float` and `double` numbers itself, without the C library and without the locale:

```
flowchart TB
    t["number token"] --> d{{"at most 19<br>significant digits?"}}
    d -->|"yes"| c{{"digits and power of ten<br>exact as double?"}}
    c -->|"yes"| cl["Clinger's fast path:<br>one multiplication or division"]
    c -->|"no"| el["Eisel-Lemire:<br>128-bit integer arithmetic"]
    d -->|"no"| el2["Eisel-Lemire on the first 19 digits"]
    el2 --> amb{{"w and w+1 round<br>to the same double?"}}
    amb -->|"yes"| done(["done"])
    amb -->|"no"| big["compare with the exact midpoint<br>(big-integer arithmetic)"]
```

How 3.13.0 converts a decimal token to a `double`. Of `canada.json`'s 111,080 floating-point numbers, 9,742 take Clinger's fast path and 101,338 Eisel-Lemire; none has more than 19 digits.

### Eight digits at a time

On contiguous input and stream windows, the lexer accumulates the value while it validates the token, so the digits are read once. The core is [fast_float](https://github.com/fastfloat/fast_float)'s eight-digit conversion: three multiplications instead of eight.

```
// v: eight ASCII digits, the first digit in the lowest byte
std::uint32_t parse_eight_digits(std::uint64_t v) noexcept
{
    v = ((v & 0x0F0F0F0F0F0F0F0Fu) * 2561u) >> 8u;            // 2561 = 10 * 2^8 + 1
    v = ((v & 0x00FF00FF00FF00FFu) * 6553601u) >> 16u;        // 6553601 = 100 * 2^16 + 1
    v = ((v & 0x0000FFFF0000FFFFu) * 42949672960001u) >> 32u; // 10000 * 2^32 + 1
    return static_cast<std::uint32_t>(v);
}
```

fast_float's conversion of eight ASCII digits to their value, with three multiplications.

`parse_eight_digits()` on `"12345678"`: multiplying by `10·2⁸ + 1` adds ten times each byte to the byte above it, and the shift and the next mask keep every second lane.

Checking that all eight bytes are digits takes one more expression. A digit is a byte from 0x30 to 0x39. In hexadecimal, its upper half is 3 and its lower half is at most 9. Adding 6 tests the lower half: 0x39 + 6 = 0x3F still has the upper half 3, but 0x3A + 6 = 0x40 carries into it. So a byte is a digit exactly if its upper half is 3 both before and after adding 6, and with masks, that is one comparison for all eight bytes. An integer of up to 18 digits always fits into an `int64_t`, and 19 digits into a `uint64_t`, so they need no overflow check.

### Clinger's fast path

Clinger's fast path is guarded by more than the two conditions above:

```
#if !defined(FLT_EVAL_METHOD) || FLT_EVAL_METHOD == 0
if (exponent >= -22 && exponent <= 22 && w <= (std::uint64_t{1} << 53))
{
    double value = static_cast<double>(w);
    value = exponent < 0 ? value / exact_power_of_ten(-exponent)
                         : value * exact_power_of_ten(exponent);
    return negative ? -value : value;
}
#endif
```

Clinger's fast path: one correctly rounded multiplication or division, only without x87 extended precision.

With x87 arithmetic (`FLT_EVAL_METHOD != 0`), the intermediate result has extended precision and is rounded twice, so those targets skip the fast path and take the integer-only route below.

### Eisel-Lemire

[Eisel-Lemire](https://arxiv.org/abs/2101.11408), adapted from fast_float's `compute_float`, handles everything else with integers only: it multiplies the digits with a 128-bit approximation of `5^q` from a table and takes the mantissa from the top of the product. For up to 19 digits, that always suffices ([Mushtak and Lemire, 2023](https://arxiv.org/abs/2212.06644)). Longer numbers, rare in JSON, are bracketed by their first 19 digits and that plus one; only if the two round differently are all digits compared with the exact midpoint. [Appendix I](#i-details-of-the-themes) has the details. Because it is integer arithmetic, the result no longer depends on the C locale. (JSON always uses `.`, but `strtod` expects the locale's decimal separator, so 3.12.0 replaced the `.` before calling it, which [failed for separators longer than one byte](https://github.com/nlohmann/json/issues/5660).) [Appendix J](#j-validation) describes how the conversion was checked against `strtod`.

### Writing: Żmij

For output, 3.12.0 used [Grisu2](https://doi.org/10.1145/1806596.1806623), which is fast but sometimes writes a 17th digit where 16 suffice. 3.13.0 ports [Żmij](https://github.com/vitaut/zmij) by Victor Zverovich to C++11. It writes the shortest decimal that reads back as the same `double`, and the closest one if there are several. Its digit conversion, by Xiang JunBo, is the parser's divide-by-multiplying idea run backwards on all lanes of a word at once ([Appendix I](#i-details-of-the-themes) shows it), and with SSE2 or NEON, Żmij's vector code (the NEON version by Dougall Johnson, the SSE version by Tobias Schlüter) converts all 16 digits in one vector register.

One stall turned up on the way. To make room for the decimal point, the code first wrote all 16 digits, as two 8-byte stores, and then moved the digits after the point one byte to the right: it loaded them and stored them one byte further. That load came right after the two stores and read part of each. A CPU can hand a load the data of one store that hasn't reached the cache yet, but it can't combine two, so the load had to wait until both stores were written. The commit measured that wait as about 25% of the time to write a `double`. The vector version avoids memory: it keeps the digits in a register, moves the ones after the point up by one byte there, puts `'.'` into the gap, and stores all 16 bytes once.

In the pull request's measurement, `dump()` of `canada.json` got about 3× as fast, on an M1 Max as well as on an x86-64 server with GCC and Clang. The changed output is listed in [Appendix F](#f-behavior-changes): 0.14% of random `double`s are written differently, all of them with the same or fewer digits, and all of them read back as the same value.

## 4 Don't do unnecessary work

A lot of what the 3.12.0 parser did was correct, cheap per call, and read by nobody in the common case.

### The token buffer

The old `get()` of theme [1](#theme-1 "theme 1") pushed every character into `token_string`, a buffer that only the "last read" part of an error message uses. For seekable input, the lexer now remembers the offset where the token started and copies the text from the input if an error happens. This is the 35% step of the timeline: in the indented `citm_catalog.json`, every space of the indentation went through the buffer. For streams, the carry buffer of theme [1](#theme-1 "theme 1") does the same job; the per-character copy had been about 20% of what was left of a stream parse.

[`accept()`](https://json.nlohmann.me/api/basic_json/accept/index.md) went one step further: it doesn't copy strings and keys at all. The lexer and the parser take a template parameter that drops values, so `accept()` gets its own instantiation without the copies. That made validating `twitter.json` 11–13% faster on x86-64, and 19 files of simdjson's examples 12% by geometric mean.

### Positions only on error

For input that can be seeked, the lexer no longer counts lines and columns. The byte offset is the distance from the start, and lines and columns are recomputed only when an error message needs them:

```
std::size_t count_consumed_lines(std::size_t last_index, std::size_t& line_start) const
{
    const auto to = std::next(begin, last_index);
    using reverse_it = std::reverse_iterator<IteratorType>;
    const auto last_newline = std::find(reverse_it(to), reverse_it(begin), '\n');
    line_start = std::distance(begin, last_newline.base());   // column: offset - line_start
    return std::count(begin, last_newline.base(), '\n');      // line: newlines before it
}
```

Line and column of an error, computed from the byte offset only when an error message needs them.

That is linear in the input, but only an error pays for it. It is what [serde_json's slice reader](https://github.com/serde-rs/json/blob/master/src/read.rs) does (`position_of_index()` with `memrchr` and a newline count). A pending `unget()` is a flag, and the offset subtracts one for it, so `unget()` does no position work at all. Measuring the two parts of the old `get()` separately on an M1 showed that the newline branch cost more than the counters: removing only the branch saved 16% of validating an indented `twitter.json`, removing only the increments 4%. Parsing `citm_catalog.json` got 12% faster.

### The text of float tokens

The lexer copied every float token into a buffer so that a SAX handler's `number_float(val, s)` could see the original text: an out-of-line `std::string::append` per float, about 10% of parsing `canada.json`. The handlers behind [`parse()`](https://json.nlohmann.me/api/basic_json/parse/index.md) and [`accept()`](https://json.nlohmann.me/api/basic_json/accept/index.md) never look at it. The parser now recognizes them by their exact type:

```
template<typename SAX> struct sax_ignores_number_text : std::false_type {};
template<typename B, typename IA, bool Collect, typename L>
struct sax_ignores_number_text<json_sax_dom_parser<B, IA, Collect, L>> : std::true_type {};
template<typename B>
struct sax_ignores_number_text<json_sax_acceptor<B>> : std::true_type {};
// json_sax_dom_callback_parser likewise

// at the call site
sax->number_float(res, number_float_text(sax));   // an empty string for the handlers above
```

Recognizing the library's own SAX handlers, which never read the text of a float token.

A class derived from `json_sax_dom_parser` does not match the specialization, so it keeps getting the exact text. For every other handler, the lexer only records a pointer to the token and its length, and copies on the first `get_string()`. That is safe for contiguous input, which has to outlive the parse anyway; in a stream's window, the next refill could overwrite the text, so there the copy is made at once. The first version put the "is there pending text?" check into the `get_string()` that keys and strings use too, and lost 2–3% on string-heavy input. Keys and strings now call a separate function without the check. Parsing `canada.json` got 9–11% faster.

### A copy that should have been a move

[`from_cbor()`](https://json.nlohmann.me/api/basic_json/from_cbor/index.md) and the other binary readers ended like this:

```
return res ? result : basic_json(value_t::discarded);   // 3.12.0
```

The end of the 3.12.0 binary readers: the conditional operator copies `result`.

`result` is a local, but the conditional operator's operand is an lvalue expression, and the implicit move on `return` applies only to a returned name. So every successfully parsed value was deep-copied once and then destroyed. 3.13.0 assigns `discarded` to `result` on failure and returns `result` by name. Decoding a 2 MB CBOR document went from 26.99 ms to 14.65 ms. The copy was also a stack-overflow risk: the copy constructor recursed once per level, for a value the reader had already accepted.

### `ordered_json` growth

[`ordered_json`](https://json.nlohmann.me/api/ordered_json/index.md) stores its members in a `std::vector<std::pair<const std::string, json>>`. Because the key is `const`, the pair's "move" constructor copies the key and can throw. When `std::vector` grows, it uses `std::move_if_noexcept` to keep the strong exception guarantee, so for this element type it copies every element, including the whole subtree behind every value. The library now grows the storage itself, in two phases:

```
// phase 1, may throw but only touches tmp:
// copy the keys, default-construct the values, add the new element
Container tmp(this->get_allocator());
tmp.reserve((std::max)(size_type{1}, 2 * this->size()));
for (const auto& element : *this)
    tmp.emplace_back(std::piecewise_construct, std::forward_as_tuple(element.first),
                     std::forward_as_tuple());
tmp.emplace_back(std::forward<Args>(args)...);
// phase 2, cannot throw: move-assign the values, adopt the storage
auto it = tmp.begin();
for (auto& element : *this) { it->second = std::move(element.second); ++it; }
Container::swap(tmp);
```

How `ordered_map` grows its storage in two phases, without copying the values.

The new element is constructed before any value is moved, so `j.emplace("new", std::move(j["old"]))` still works, and the strong guarantee holds without a `try`, which matters because the library also builds with `-fno-exceptions`. Parsing `twitter.json` into `ordered_json` needs 33% of the allocations and, in the pull request's measurement, about 50% of the time. Unfortunately, compilers with the EDG front end (Intel's icpc, NVIDIA's nvc++) consider that pair's move constructor `noexcept`. There, the vector already "moves", the new path is not taken, and a key copy that throws during growth calls `std::terminate`.

### Containers built one element at a time

The DOM parser used to `push_back` every element into its array, and insert every member into its object as soon as it was parsed. Now all open arrays share one stack of elements; when an array of up to 16 elements ends, it is constructed at its exact size from a range of move iterators, one allocation. `ordered_json` objects collect up to 32 members the same way, with a linear duplicate-key check over that short slice, and larger objects get a side table of hashes for that check from 64 members on. An `ordered_json` object with very many members went from 43 million instructions to 1.9 million, and `ordered_json` now parses 8–15% *faster* than `json` in our suite (and as fast on `canada.json`), since `json`'s `std::map` still allocates a node per member. The binary readers know their sizes up front and use a separate handler without the stack; sharing it had made them 5–12% slower with GCC.

The binary readers also stopped taking every element through their general dispatch. When an array opens, the CBOR and MessagePack readers read the numbers, booleans, and nulls that follow in one loop, and the UBJSON and BJData readers do the same for arrays with a type marker. Reading an array of a million integers from CBOR or MessagePack got 42–47% faster, and `canada.json` 10%. Arrays of one element skip the loop: in 1,000 arrays nested in each other, each entered it only to find another array, which cost 6–8%. Now the loop costs nested arrays nothing measurable, and costs 100,000 arrays `[1,2]` at most 1.5%.

### Smaller ones

The parser checks for the expected `:` or `,` before it falls into the lexer's general token switch (−7% on `citm_catalog.json`, a contribution by [@mvanslobbe](https://github.com/mvanslobbe)), and [`to_cbor()`](https://json.nlohmann.me/api/basic_json/to_cbor/index.md) no longer creates a temporary `basic_json` for every object key it writes (−55% on `twitter.json`, by [@alexprabhat99](https://github.com/alexprabhat99)). And the binary readers wrote every byte of a string twice: they grew the string with `resize()`, which fills it with zeros, and then copied the bytes over the zeros. The zero fill alone was 5% of the instructions of `from_cbor()`. A string that the input holds in one block is now appended from it directly, after its claimed length has been checked against the input, so a huge claimed length still allocates nothing. Reading `twitter.json` and `citm_catalog.json` from CBOR and MessagePack got 5–9% faster on the M1, 3–9% on x86-64.

The same idea, measured twice

The SAX interface hands the lexer's buffer to the handler as `string_t&` and allows it to be moved from; the lexer starts each token with an empty buffer anyway. In September, moving string values instead of copying them saved 2–3%. We measured moving keys too, and dropped it. The buffer is sized for the longest token so far, and keys are short while values are long. So moving a key hands a large buffer to a short string, and the next value has to grow a new one: 11.9% slower on 40,000 short strings. In October, with much of the lexer around it rewritten, moving keys was measured again: `parse()` of `twitter.json` got 3.3% faster with Clang and 5.0% with GCC, so keys are moved now too. An idea that lost once is worth measuring again when the code around it changes.

## 5 Read the assembly

A good part of 3.13.0 came from reading what the compiler made of the hot loops, with Clang's `-Rpass-missed=inline`, profiles, and instruction counts. None of the following shows up in the source as a problem.

### A stack canary on every token

The function that dispatches on the first byte of a token built the expected text of `true`, `false`, and `null` in local arrays:

```
case 't':   // 3.12.0
{
    std::array<char_type, 4> true_literal = {{'t', 'r', 'u', 'e'}};
    return scan_literal(true_literal.data(), true_literal.size(), token_type::literal_true);
}
```

The 3.12.0 lexer's dispatch for `true`: a local array, and with it a stack canary.

With `-fstack-protector-strong`, which Ubuntu's GCC enables by default and many distributions use for their packages, *any* local array gives a function a stack canary: the prologue loads a secret (on x86-64 Linux from thread-local storage) and stores it next to the locals, and every return compares it. Even worse, that happens on every call, also for the `[`, `,` and `"` tokens that never touch the array. The canary's load alone was 11% of the function's samples. (Plain `-fstack-protector` only protects character arrays of at least 8 bytes, so it didn't trigger here.) Now the literal is a string literal whose length is a template parameter, compared on contiguous input with one `memcmp` of constant size, and the dispatch has no canary and no array on the stack:

```
case 't': return scan_literal("rue", token_type::literal_true);

template<std::size_t N>
JSON_HEDLEY_NEVER_INLINE token_type scan_literal(const char (&rest)[N], token_type return_type);
```

The 3.13.0 dispatch: a string literal whose length is a template parameter.

`scan_literal()` is deliberately out of line: inlined, it made Clang's dispatch grow from 233 to 278 instructions, and slower. Together with the next change, validating `canada.json` got 10.5% faster with GCC on x86-64. The same change replaced the parser's `std::vector<bool>` nesting stack, whose `push_back` GCC called out of line, with `std::vector<std::uint8_t>`; a bit vector saves memory that a stack of nesting levels doesn't need.

### Exceptions that block inlining

A function that can throw builds the message, allocates the exception, and needs a landing pad for every temporary, even if the throw never happens:

```
if (JSON_HEDLEY_LIKELY(ptr != nullptr)) { return *ptr; }   // 3.12.0, get_ref()
JSON_THROW(type_error::create(303, detail::concat(
    "incompatible ReferenceType for get_ref, actual type is ", obj.type_name()), &obj));
```

The throw in 3.12.0's `get_ref()`: building the message makes the function too big to inline.

That made [`get_ref()`](https://json.nlohmann.me/api/basic_json/get_ref/index.md), [`operator[]`](https://json.nlohmann.me/api/basic_json/operator%5B%5D/index.md), [`at()`](https://json.nlohmann.me/api/basic_json/at/index.md) and the iterator operators too big to inline, and gave callers large frames (192 bytes for `get_ref()` with GCC). 3.13.0 moves construction and `throw` into helpers marked `[[noreturn]]` and never inlined, so the hot function keeps a test and a call:

```
if (JSON_HEDLEY_LIKELY(ptr != nullptr)) { return *ptr; }
throw_incompatible_reference_type(obj);   // JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
```

The same function in 3.13.0: a test and a call of a helper that is never inlined.

That fixed 27 throw sites. Iterator arithmetic got 6× as fast with Clang, and `std::sort` over a `json` array of 10,000 integers in user code 6–9% faster.

The value's own lifecycle had the same problem: the destructor, the copy constructor, and [`operator==`](https://json.nlohmann.me/api/basic_json/operator_eq/index.md) contained the code for every type, so they were too big to inline even for a number. Clang reported about 380 call sites where they were not inlined. Now the destructor and the copy constructor start with an inline test whether the value owns memory, which Clang compiles to one bit test (`1 << type & 0x10E`), `operator==` with one for two scalars of the same type, and the rest is out of line. `j == 5` went from 3.55 ns to 0.65 ns with Clang. It is not free: a test file of `extern "C"` wrappers around the library's functions, which we compile to check what gets inlined, grew by 13% at `-O2`, and with GCC, `operator==` on large documents got about 7% slower.

### Aliasing

C++ allows a `char` to access any object, so a store through a `char` pointer may change any object whose address the compiler can't rule out. In a writer that keeps its write position `pos` in a member, `buffer[pos++] = c` therefore costs more than it looks: the compiler can't prove that the store of `c` didn't overwrite `pos` itself, so it writes `pos` to memory before every character and loads it again after. A local variable whose address never escapes can't be reached by any store, and stays in a register:

```
std::size_t pos = write_buffer_pos;   // a local: no char store can reach it
// ... write_buffer[pos++] = digit; ...
write_buffer_pos = pos;               // published once at the end
```

Keeping the write position in a local, so that the compiler can keep it in a register.

On a 4 MiB binary value, [`dump()`](https://json.nlohmann.me/api/basic_json/dump/index.md) went from 18.0 ms to 7.4 ms with this change alone. `json_document`'s writer and the binary writers keep their cursors in locals for the same reason, and publish them before any call that could see them.

### Loop shape beats branch count

A change that removed one branch per whitespace byte made scanning long runs of indentation 1.75–3.2× *slower* with Clang and GCC. It had rewritten `do { get(); } while (is_whitespace());` into `get(); while (is_whitespace()) { get_ignoring_pending_unget(); }`, and the assembly showed why it lost: neither compiler kept the input's read and end pointers in registers any more, and both reloaded them from memory on every character. Restoring the do-while shape, `get(); if (is_whitespace()) { do { ... } while (is_whitespace()); }`, fixed it. We don't know why the while loop lost the registers, only that the do-while shape gets them back.

### Inlining that disappears

Inlining is a budget per function. Once the string writer had grown, GCC 13 and 16 stopped inlining two tiny, unchanged helpers into the pretty-printing loop, and indented output got up to 13% slower. They are now forced inline. A change in one place silently made an unrelated loop slower; only a benchmark of indented output noticed.

Forcing has a cost of its own. At `-O0`, every forced copy of a helper gets its own stack slots, and the recursive frame of `dump()` grew from 480 bytes in 3.12.0 to 2,304 bytes with Clang. The serializer's helpers are now forced inline only in optimized builds ([#6117](https://github.com/nlohmann/json/pull/6117)); at `-O2`, the machine code is byte for byte the same as before.

### Branches the compiler chose

[`json_document`](https://json.nlohmann.me/api/json_document/index.md) writes most floats of `canada.json` by deciding, from where the `double` lies relative to its source text, which of two or three candidate digit strings to write. The conditions of those selections depend on the digits, so they are as good as random:

```
const bool up = from > 37 * one;
const bool shorter = biased_distance(from - (up ? 10 * one : 0)) < radius;
const std::uint64_t a = w - r10 + (up ? 10u : 0u);
return shorter ? a : b;
```

Selecting a candidate digit string: GCC 13 compiled the conditional operators as jumps.

Clang compiled the `?:` as conditional moves; GCC 13 compiled them as jumps. With nothing to tell it that the conditions are unpredictable, a branch that skips some work looks cheaper than computing both sides. [Callgrind](https://valgrind.org/docs/manual/cl-manual.html)'s branch simulation counted 220,000 mispredictions per dump of `canada.json` with GCC, against 97,000 with Clang. Written as masks, which have no branch form to reconstruct, the selections stay branch-free with GCC and Clang:

```
// all ones or zero
std::uint64_t mask_if(bool b) { return std::uint64_t{0} - static_cast<std::uint64_t>(b); }
std::uint64_t select_if(bool b, std::uint64_t a, std::uint64_t c)
{
    return c ^ ((a ^ c) & mask_if(b));
}

const bool shorter = biased_distance(from - (mask_if(up) & (10 * one))) < radius;
const std::uint64_t a = w - r10 + (mask_if(up) & 10u);
return select_if(shorter, a, b);
```

The same selections written as masks, which stay branch-free with GCC and Clang.

With GCC on x86-64, the mispredictions went down to 98,000, and the dump of `canada.json` got about 15% faster with 5% *more* instructions. With Clang, the time stayed the same. We found this one while writing this post.

### Code size as a cost

[`get<std::array<int, 1000>>()`](https://json.nlohmann.me/api/basic_json/get/index.md) used a pack expansion, `{{ j.at(Idx).get<T>()... }}`. A pack expansion is unrolled before the optimizer decides anything, so once `at()` had become small enough to inline, Clang emitted one function of about 28,000 instructions (with 3.12.0, about 8,000): a thousand inlined copies of the bounds and type checks. Its time moved from 657 to 957 ns just by aligning the code differently. A loop needs 49 instructions.

Instruction counts, not only time

On the x86-64 machine we used for checking, moving code by a few bytes changed the time of unrelated benchmarks by up to ±5%. Many decisions were therefore made on instruction counts (callgrind on Linux, `/usr/bin/time -l` on macOS), checked against timings of builds with all functions and loops aligned to 64 bytes, and timed interleaved in one binary with several code layouts. The target, applied strictly in the later changes, was: at least 3% faster, and no benchmark more than 1% slower. Some changes accepted a small loss elsewhere and say so, such as the 7% on GCC's `operator==` above. The branch example shows the limit of that rule: it is faster with more instructions.

## 6 Write through a cursor

In 3.12.0, every [`dump()`](https://json.nlohmann.me/api/basic_json/dump/index.md) created its output adapter with `std::make_shared`, built a 512-character indentation string, and the serializer wrote every structural character through a virtual call:

```
o->write_characters("{\n", 2);
o->write_characters(indent_string.c_str(), new_indent);
o->write_character('\"');
```

How the 3.12.0 serializer wrote an object's opening brace and the start of a key: three virtual calls.

The writing side changed in five steps, one per subsection below:

```
flowchart LR
    subgraph before["3.12.0"]
        direction LR
        d1["dump()"] --> a1["make_shared<br>output adapter"] --> v1["virtual call<br>per write"] --> s1[("std::string")]
    end
    subgraph after["3.13.0"]
        direction LR
        d2["dump()"] --> a2["adapter on<br>the stack"] --> b2["1 KiB buffer,<br>bulk append"] --> s2[("std::string")]
    end
```

The text serializer's output path before and after the first two steps.

### A buffer in the serializer

All writes go into a 1 KiB buffer that is flushed in bulk, so the virtual call happens once per KiB, and neighboring writes can be merged. Runs longer than the buffer are written straight through, so they are not copied twice.

```
void put_char(char c)
{
    if (JSON_HEDLEY_UNLIKELY(write_buffer_pos == write_buffer.size())) { flush(); }   // virtual
    write_buffer[write_buffer_pos++] = c;
}
```

Writing one character: the virtual call happens only when the buffer is full.

### No allocation per call

The adapter lives on the stack, and there is no indentation string any more: `dump(4)` writes the spaces straight into the buffer. A compact `dump()` of a small object went from 4 heap allocations to 1 with libstdc++ (3 to 1 with libc++): the returned string, and none if it fits into the string's small buffer.

### A concrete sink for the binary writers

The overloads of [`to_cbor()`](https://json.nlohmann.me/api/basic_json/to_cbor/index.md) and friends that return a `std::vector` use a writer that is a template over the sink type, with no virtual call. Byte order is now swapped with `__builtin_bswap*` (or `_byteswap_*` with MSVC) instead of `std::reverse` on a byte array: compilers can recognize the reversal as a byte swap in a small function, but in the CBOR number path, Clang emitted no `bswap` at all. Writing into a vector also allows [`to_bson()`](https://json.nlohmann.me/api/basic_json/to_bson/index.md) to make one pass instead of two, because a vector can be written to at any position: BSON puts the size of every document in front of it, so the writer used to walk the value once for the sizes and once to write. It now writes a placeholder and fills in the size when the document is complete, 12–20% faster on the M1. Streams and other output adapters, which can only append, still take two passes.

### A cursor instead of `vector::insert()`

After the previous step, writing an array of integers as CBOR was still no faster than in 3.12.0, and slower with GCC. The profile said why: each number's one to eight bytes were appended with `vector::insert()`, which both standard libraries implement as an out-of-line insert-anywhere routine; it took 30% of the time, more than encoding the numbers. The sink now keeps a cursor and a limit pointer, reserves space for a whole run of numbers at once, and writes through the cursor:

```
CharType* const start = oa.reserve(max_run * integer_encoding_space);   // one check per run
CharType* out = start;
for (n = 0; n < max_run && it != end && it->is_number_integer(); ++n, ++it)
{
    out += encode_integer(out, *it);
}
oa.commit(out - start);
```

Encoding a run of integers through a cursor, with one capacity check for the whole run.

The cursor needs the vector to be as long as the space it writes into, so the sink grew it with `resize()` to its whole new capacity. That zeroes the new bytes, so every doubling zeroed megabytes of fresh memory at once: it faulted in all the pages and pushed them out of the cache before the writer got there. The writers had gained much less on x86-64 than on the M1 (writing an array of numbers as CBOR got 2.4× as fast on a Skylake laptop and 4.8× on the M1 Max), and this was part of the reason: page faults, zeroing and copies on reallocation of a 9–80 MB output were 30–76% of the 3.13.0 time on x86-64. The sink still reserves the same capacity, but now resizes the vector only to 64 KiB ahead of the cursor, a window that is still in the cache when the writer's stores arrive. On x86-64, writing large arrays of numbers got 9–26% faster; on the M1, 1–2.5%.

### Integers without branches

The last step also took the branches out of encoding an integer. After the bounds checks, mispredicted branches accounted for about 40% of the remaining time: the type, the sign, and the 1-, 2-, 4-, or 8-byte size class of each integer in a stream are hard to predict. The encoder reads signed and unsigned integers through one masked path, looks the size class up from the number of leading zero bits, and stores the head as one byte plus one 8-byte word, of which the caller keeps only as many bytes as the class needs:

```
// 1, 2, 3 or 4 if x fits 1, 2, 4 or 8 bytes, without a branch
static unsigned integer_size_class(const std::uint64_t x) noexcept
{
    static constexpr std::array<std::uint8_t, 64> size_class_by_leading_zeros = { /* ... */ };
    return size_class_by_leading_zeros[count_leading_zeros(x | 1u)];
}

std::size_t encode_first_byte_and_tail(CharType* out, std::uint8_t first_byte,
                                       unsigned size_class, std::uint64_t value) const noexcept
{
    out[0] = to_char_type(first_byte);
    const unsigned unused_bits = 64u - ((8u << size_class) >> 1u);
    const std::uint64_t tail = is_little_endian ? byteswap(value) >> unused_bits
                                                : value << unused_bits;
    // always 8 bytes; the caller keeps the first 0, 1, 2, 4 or 8
    std::memcpy(out + 1, &tail, sizeof(tail));
    return ((std::size_t{1} << size_class) >> 1u) + 1;
}
```

Encoding the head of a CBOR integer without a branch: the size class from a table, the tail as one 8-byte store.

The table is a table because Clang vectorized the equivalent comparisons into slower code, and the unconditional 8-byte store is why `reserve()` asks for 9 bytes per integer. Writing an array of small signed integers as CBOR, which had not gotten faster before, is now 4.3× as fast as with 3.12.0 with Clang on an M1 Max, and was 2.8× as fast with GCC 13 on x86-64 when the change was made. One more lesson from these changes: the loop over an array is a separate function that is never inlined. Inlined into the function that writes any value, its register needs made every call of that function save more registers, once per nested value, which cost `citm_catalog.json` 13%.

## 7 Fix the algorithm first

None of the micro-optimizations above matter much next to an algorithm that is quadratic. Seven operations were quadratic or worse in 3.12.0. They are fixes of cases most programs never hit, not tuning, so they are not part of the 3.3× above (except `flatten()`, which the suite happens to measure); [Appendix D](#d-algorithmic-fixes) has the numbers:

Operations that were quadratic or worse in 3.12.0, on a logarithmic scale; each arrow leads from the time with 3.12.0 to the time with 3.13.0. Less is better.

### Comparing in one pass

The most instructive one is [`operator<`](https://json.nlohmann.me/api/basic_json/operator_lt/index.md). Before C++20, `json`'s `operator<` on two arrays or objects called the `operator<` of `std::vector` or `std::map`, which is `std::lexicographical_compare`. For every pair of elements it asks `a < b` and, if that is false, `b < a`. When the elements are themselves containers, both questions recurse into the whole subtree, and when they are equal, both have to go all the way down. So each level of nesting doubles the work: two equal values nested 20 levels deep took 5.7 ms, 30 levels 3.8 seconds, and 40 levels would take about an hour. That matters to anyone who keeps `json` values in a `std::set`, uses them as `std::map` keys, or sorts them. Since C++20, `operator<` is derived from [`operator<=>`](https://json.nlohmann.me/api/basic_json/operator_spaceship/index.md), which asks once and was never affected.

3.13.0 compares in one pass over an explicit stack of iterator pairs and gets "less", "equal", "greater" or "unordered" for each pair at once, so the ordering question is asked once per element. We found two subtleties by comparing 68,121 results with the old code, not by reading it. `std::lexicographical_compare` steps over a pair it cannot order (a NaN) and goes on, while the three-way version stops there, so the pass has a flag for which behavior the caller needs. And object keys must be compared with `operator==` when testing equality, not with the object's comparator: for `ordered_json`, that comparator is `std::equal_to`, and using it as "less" reports every equal key as smaller. The single pass has a price: ordering flat arrays of numbers got 27% slower, while flat objects got 34% faster, in the pull request's measurement.

### Bounded recursion

The other side of this theme is depth. A value nested 100,000 levels deep used to crash `dump()`, the copy constructor, `std::hash`, [`flatten()`](https://json.nlohmann.me/api/basic_json/flatten/index.md) and the BSON and UBJSON writers with a stack overflow, and in optimized builds `operator==`, [`diff()`](https://json.nlohmann.me/api/basic_json/diff/index.md) and the other binary writers at 300,000 levels; servers that copy JSON from clients hit that. Other libraries limit the depth of what they parse ([Boost.JSON](https://github.com/boostorg/json) at 32, [serde_json](https://github.com/serde-rs/json) at 128, [simdjson](https://github.com/simdjson/simdjson) at 1024) or parse and write iteratively ([yyjson](https://github.com/ibireme/yyjson)), and [RapidJSON](https://github.com/Tencent/rapidjson) parses recursively unless asked otherwise. We tried making every walk iterative, but that made `dump()`, copying and merging up to 20% slower on ordinary documents. So 3.13.0 bounds the recursion instead:

```
constexpr std::size_t recursion_depth_limit() noexcept { return 128; }

static void destroy_bounded(basic_json& v, std::size_t depth) noexcept
{
    if (JSON_HEDLEY_UNLIKELY(depth >= detail::recursion_depth_limit()))
    {
        destroy_walk(v);   // deeper than 128 levels: no recursion at all (below)
        return;
    }
    // for each child that is a container: destroy_bounded(child, depth + 1)
    free_container(v);
}
```

Bounded recursion: recursive down to 128 levels, iterative below.

The first 128 levels run the old recursive code, and only below that does an explicit stack, or the walk below, take over. A document nested less deeply pays one comparison per container. Testing for equality walks `std::vector` and `std::map` itself and passes the depth as an argument. Copying can't do that cheaply: the containers' copy constructors call ours for every element, and a copy that inserts element by element so that it can pass the depth measured 4–16% slower, because `std::map`'s own copy clones its tree without comparing a single key. So copying counts the levels in a `thread_local` counter instead, about ten nanoseconds per copy of a small object. Three more operations use the same counter: converting a value from another `basic_json` specialization, the ordering comparisons (`<`, `<=>` and the operators derived from them), and equality for custom container types, whose own `operator==` calls ours.

128 is only the default. 128 recursive levels of `dump()` need about 290 KiB of stack in a debug build with Clang, more than a thread with a small stack has (musl gives a thread 128 KiB), so [`JSON_RECURSION_DEPTH_LIMIT`](https://json.nlohmann.me/api/macros/json_recursion_depth_limit/index.md) sets the limit from 0 to 254 ([#6081](https://github.com/nlohmann/json/pull/6081)). With 0, every walk uses its explicit stack from the first level and needs 16 KiB of stack or less; in the pull request's measurement, ordinary documents then took 1.1–2.4× as long, while a limit of 16 already cost nothing measurable.

### Destroying without a stack

The destructor's walk for deep values uses pointer reversal, the idea behind the [Schorr-Waite graph marking algorithm](https://doi.org/10.1145/363534.363554): while it empties a container, the slot of that container's last child holds the link back to the container's parent, so the way back needs no memory ([Appendix I](#i-details-of-the-themes) shows the loop). The walk allocates nothing and calls nothing that can throw, which fixed two older bugs: the previous destructor flattened children into a `std::vector`, which ignored the allocator type and could let `std::bad_alloc` escape from a `noexcept` destructor. A test checks with a counting allocator that destroying any value allocates nothing. Against 3.12.0, destroying a parsed document is 1.23–1.55× as fast in our suite, and destroying an array of one million small objects 1.39×.

### Two cliffs of our own

New algorithms bring their own worst cases. [#5886](https://github.com/nlohmann/json/pull/5886) sped up `unflatten()` by keeping the prefixes that become arrays in a hash set of key slices, and `patch()` by resuming each operation from the path it shares with the previous one. Both lookups compared whole prefixes, which made them quadratic in the length of a single key or path, where 3.12.0 was linear: on `develop`, an `unflatten()` of one key of 100,000 `/0` tokens took 2.4 seconds, and two `test` operations whose paths of 200,000 tokens share the first 100,000 took 1.2 seconds. [#6076](https://github.com/nlohmann/json/pull/6076) and [#6077](https://github.com/nlohmann/json/pull/6077) made both linear again before the release. The patch is now 4.3× as fast as with 3.12.0 (2.5 against 10.5 ms); `unflatten()` of the long key still takes 1.7× as long (12.2 against 7.2 ms), the price of the tree of long prefixes that lets the result ignore the key order.

## 8 Build a different data structure

After all of the above, [`json::parse()`](https://json.nlohmann.me/api/basic_json/parse/index.md) is still bound by what it builds: one heap allocation per string, array and object, and a `std::map` node per member, all of which have to be freed again. Many programs only parse a document, read some fields and throw it away, or change a few values and write it back. For them, 3.13.0 adds [`json_document`](https://json.nlohmann.me/features/json_view/index.md) and `json_view` in a new header, `<nlohmann/json_view.hpp>`. The two figures below show what each parser makes of this 54-byte text:

```
{"port": 6379, "price": 19.90, "tags": ["eu", "a\"b"]}
```

The example text of the next two figures.

What `json::parse()` builds: a tree in which every object, array, and string is a separate heap allocation (dashed). The float is converted to the nearest `double` while parsing, so the original text `19.90` is gone: the stored value is 19.899999999999998578…, which `dump()` writes as `19.9`, the shortest text that reads back as the same `double`.

What `json_document::parse()` builds from the same text: one flat index of nine 16-byte nodes in document order, which point back into the source text, plus a buffer for the one string with an escape. A `json_view` is two pointers, here to the array.

### One flat index

The design is not ours either. [simdjson's tape](https://github.com/simdjson/simdjson/blob/master/doc/tape.md) and [yyjson](https://github.com/ibireme/yyjson)'s immutable document are both flat arrays of fixed-size entries in document order instead of trees of separate allocations, and yyjson's entries are 16 bytes, too. Ours:

```
struct node
{
    node_kind     kind;    // object = 1, array = 2, string, number, ...
    std::uint8_t  flags;   // escaped, edited, moved, ...
    std::uint16_t extra;   // numbers: digits before and after the point; big objects: hash index
    std::uint32_t off;     // where the value starts in the source text (or in the arena)
    std::uint32_t len;     // strings and float tokens: bytes; containers: number of elements
    std::uint32_t next;    // containers: number of nodes in the subtree, including this one
};
static_assert(sizeof(node) == 16, "node must stay 16 bytes");
```

A node of `json_document`'s index: 16 bytes for every value.

- **Skipping is an addition.** A container stores the size of its subtree, so the value after it is `n + (is_container(*n) ? n->next : 1)`, and the members of an object are a key node followed by the value's subtree. There are no pointers in the parsed index (edits add links, below); the parser fills in `next` when the container closes. `is_container()` is a single subtraction and comparison, `kind - 1u <= 1u`, which is why objects and arrays are numbered 1 and 2.
- **Strings stay in the input.** Only strings with escapes are decoded, into an arena. A document makes only a handful of allocations, no matter how many values it has. The price is that the text must outlive the document, unless the document owns it: [`parse_copy()`](https://json.nlohmann.me/api/basic_json_document/parse_copy/index.md) copies the text, and parsing an rvalue `std::string` moves it into the document. Input that can't be read as one contiguous block of bytes, such as a stream or a `FILE*`, is read into a buffer that the document owns, too. Offsets are 32 bits, which limits a document to 4 GiB.
- **Integers are converted while their digits are in the cache,** into the last 8 bytes of their node.
- **Floats stay text until you read them.** The node records the number of digits before and after the point, and reading converts with the same Clinger/Eisel-Lemire code as `json::parse`. We tried converting them during the parse. Although parsing `canada.json` and reading every number got 4–7% faster, parsing alone got 36–90% slower, so we dropped it. A default `dump()` writes the shortest form of a float, as `json` does; [`number_format::source`](https://json.nlohmann.me/api/basic_json_view/number_format/index.md) copies the source text of every number instead.
- **SIMD and tables** as in theme [2](#theme-2 "theme 2"), and `\u` escapes are decoded with a table, as in yyjson.
- **A hash index for big objects,** an idea from [Boost.JSON](https://github.com/boostorg/json). An object with 128 or more members gets an open-addressing table after parsing; looking up every key of a 10,000-member object went from 59.8 ms to 0.16 ms. The hash is not seeded, so crafted keys could make building the table quadratic. Probing is therefore capped at 64 slots: a key that would need more drops the table, and that one object falls back to a linear search. Parsing can't become quadratic, and a lookup is never slower than the linear search of a small object.
- **Validating writes no index.** [`json_document::accept()`](https://json.nlohmann.me/api/basic_json_document/accept/index.md) runs a second instantiation of the same builder with a template parameter that turns every store off, so the checks are the same code, but no node is written and no escaped string is decoded. On x86-64 that made it 17–31% faster on `twitter.json`, `citm_catalog.json` and `canada.json`, and the 56 MB `jeopardy.json` no longer needs 52 MB of fresh memory just to be validated.
- **First duplicate wins.** Lookups return the first of duplicate keys, as yyjson and simdjson do, because returning the last one meant scanning every object to its end and made lookups in small objects 1.6–3.4× slower. `json::parse()` keeps the last one, so for a text with duplicate keys, the two can disagree; the documentation says so.

### It can be edited, too

A read-only index is the easy case, and a fair objection is that `json_document` is only fast because it can't change. [`json_editable_document`](https://json.nlohmann.me/features/json_view/editing/index.md) has `set()`, `insert()`, `erase()` and `push_back()`. An edit never writes into the source text and never moves the parsed index:

- a new scalar is written over its own node, with new string and number text in an append-only arena;
- new arrays and objects are allocated in chunks of nodes that never move;
- a container whose elements change is marked as moved and gets a separate list of its entries: links to the values, which stay where they are. The list doubles when it grows, so `push_back()` is amortized constant.

Views stay valid across edits, because values never move. Reading an edited container costs one flag test per container and one test per element for a link. The link case is out of line, so that it compiles to a predicted branch rather than a conditional select that would delay the following loads. Whereas a read-only document carries none of this, an editable one that hasn't been edited reads within 2% of it on most rows and within 8% on the worst. And because untouched values keep their source text, [`dump()`](https://json.nlohmann.me/api/basic_json_view/dump/index.md) with `number_format::source` writes back a patched configuration file with its member order and the spelling of every number (`19.90`) intact, which `json` (sorted keys) and `ordered_json` (`19.9`) can't.

The limits are documented: `set()` of a new key searches the object's members, so building a large object key by key is quadratic, as with `ordered_json`, and an object that was edited loses its hash index and is searched linearly. [How it compares](#how-it-compares) times the editable document against the mutable trees of other libraries.

## How it compares

"Which JSON library parses fastest?" has no answer, because "parsing" means different things in different libraries. They hold a parsed JSON text in four different ways:

| approach                 | what you get                                                                         | what it costs                                                     | libraries we measured                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------ | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **mutable tree**         | a value per JSON value, every string and number converted and owned; change anything | an allocation per container and often per string, all freed again | nlohmann/json `json`, [Boost.JSON](https://github.com/boostorg/json), [RapidJSON](https://github.com/Tencent/rapidjson), [sonic-cpp](https://github.com/bytedance/sonic-cpp), [Glaze](https://github.com/stephenberry/glaze) `generic`, [yyjson](https://github.com/ibireme/yyjson)'s mutable document; [serde_json](https://github.com/serde-rs/json), [sonic-rs](https://github.com/cloudwego/sonic-rs), [simd-json](https://github.com/simd-lite/simd-json) values |
| **flat document**        | one array of small entries in document order; read in any order, many times          | a few allocations; read-only, or extra bookkeeping to edit        | nlohmann/json `json_document` (editable as `json_editable_document`), yyjson, [simdjson](https://github.com/simdjson/simdjson) DOM                                                                                                                                                                                                                                                                                                                                    |
| **forward-only reading** | each value once, in document order: events (SAX) or a cursor                         | nothing is built; you can't go back                               | nlohmann/json [`sax_parse`](https://json.nlohmann.me/api/basic_json/sax_parse/index.md), RapidJSON `Reader`, Boost.JSON `basic_parser`, simdjson On-Demand, Glaze `lazy_json`; serde visitors in Rust                                                                                                                                                                                                                                                                 |
| **into your own types**  | the fields you declared, nothing else                                                | a struct per document shape; other fields are skipped             | Glaze reading into structs, serde with `derive`, nlohmann/json `from_json()` from `json` or from a view                                                                                                                                                                                                                                                                                                                                                               |

The kinds of representation the libraries in this comparison offer. Most libraries offer more than one.

So a comparison of parse times across the rows of this table compares different amounts of work. Instead, we compare **use cases**: tasks a program actually has, each of which every library may solve in whatever way it does best. In nlohmann/json, `json` is the mutable tree and `json_document` the flat document, so we show the library twice: its best way *with* `json_document` and its best way *without* it.

### Six use cases

Each starts from the file's text in a `std::string` (or a byte slice in Rust) and ends with everything the library built freed again:

- **validate:** is this text valid JSON? Nothing is kept, so this measures the parser alone, as in a server that checks a request before it passes it on.
- **sum:** visit every value in document order, convert every number, and add them up. This measures walking a whole document and converting all of its numbers.
- **select:** read a few fields of every record, such as the id, the user name, and the retweet count of every tweet, as a program does that needs only part of a response. A library that reads lazily can skip the rest.
- **edit:** change a value, remove a member, and add a member in every record, then write the result as compact JSON: the round trip of a program that patches a message or a configuration.
- **minify:** read the text and write it as compact JSON, without whitespace. This measures reading and writing together, without changes in between.
- **write:** write a document that was parsed beforehand as compact JSON; only the writing is timed.

Each use case runs on each of the four test files, and each library may solve it in every way it offers: in place, with a SAX handler, into structs, with a parser that is reused (measured, but not chosen). Before anything is timed, every way's result is checked: the same values, the same string bytes, the same sum of all numbers (to the last bit where they are added in the same order), and an output that reads back as the expected document. The [README of the programs](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/json_view/others) lists every way, the fields and edits per file, and the checks.

### Where the input comes from

Starting from a string in memory is how most JSON benchmarks work: it measures the library, not the disk or the operating system. It is not neutral in every detail, though:

- The string has 64 bytes of spare capacity, so simdjson, which reads up to 64 bytes past the end, can use it without a copy. A program would load the file into such a buffer in the first place.
- yyjson, RapidJSON, and simd-json can parse in place, which changes the buffer. So every call gets a fresh copy of the string, and the copy counts toward their time: about 11 µs for `twitter.json` on the Mac, and about 20 µs on x86-64, where fresh memory costs page faults. yyjson's normal read makes the same copy internally, which is why both ways take about as long. A server that validates a request and then passes it on needs the copy. A program that reads a file into a buffer it owns can skip it, so we also timed the in-place ways with the copy made before the timer starts. On the Mac, yyjson then comes 3–5% closer, and on `twitter.json` it selects 1.1% faster than `json_document` and sums as fast. On x86-64, it then takes 1.16–1.19× `json_document`'s time in *sum*.
- `json_document` reads the string in place and keeps pointing into it. A document that owns its text ([`parse_copy()`](https://json.nlohmann.me/api/basic_json_document/parse_copy/index.md)) costs one copy more: 2–7% on the Mac.
- Reading from files and streams is not part of the comparison.

```
flowchart TB
    f[/"test file"/] -->|"read once, untimed"| s["std::string with 64 spare bytes"]
    s --> timed
    subgraph timed ["timed, every call"]
        direction LR
        c["copy<br>(in-place ways)"] --> p["parse"] --> u["use case"] --> d["free<br>everything"]
    end
```

What one timed call of a use case contains. For *write*, the document is parsed before the timer starts, so only the writing is timed. Every way's result is checked before anything is timed.

### Checking less, on purpose

Some libraries can skip parts of the validation, and that is often why they are fast. A lazy reader such as simdjson's On-Demand API or Glaze's `lazy_json` only looks at what you ask for; to step over the rest, it matches brackets without looking inside, so reading a few fields of a large record costs little more than finding them. A minifier only needs to find whitespace, not understand the values. Skipping the UTF-8 check is RapidJSON's default and sonic-cpp's too. Each is a good choice for input that is known to be valid, for example text your own program wrote a moment ago. To tell these ways apart, every way is also fed four broken inputs: the file cut short by one byte, a stray comma, an invalid UTF-8 byte in a string, and garbage after the value. A way that rejects all four validates fully, and each cell shows the fastest such way. A way that checks or does less appears in the right half of the cell, with a letter that the caption explains.

A word on who set the rules: we wrote every library's benchmark code, chose the files and the rules, and tuned 3.13.0 on the same machines and files. No maintainer of the other libraries has reviewed their code. If you know a faster way for any of them, please open an issue, and we will rerun the comparison. To check ourselves, we also ran files and a conformance suite we never tuned on ([below](#files-and-checks-we-didnt-choose)).

Time per library and use case on an Apple M1 Max: each library's fastest fully validating way, as the geometric mean over `twitter.json`, `citm_catalog.json`, `canada.json` and `jeopardy.json`, so that every file counts equally, divided by the fastest library's mean, which therefore shows 1.00. Less is better. Where a way that checks or does less is at least 3% faster, it is shown in the right half of the cell: "U" trusts UTF-8, "P" reads lazily, only removes whitespace or, in one Glaze cell on x86-64, doesn't check what follows the value, and "N" copies number text instead of formatting it. "n/a" means the library has no API for the use case. Hover over or tap a cell for the times per file and the way; the tables are in [Appendix E](#e-comparison-with-other-libraries). sonic-cpp's README lists only x86-64 Linux; we show it on the Mac anyway.

### Results on the Mac

On the Apple M1 Max, among the ways that reject all four broken inputs, `json_document` has the lowest mean on the four files in all six use cases, and yyjson is the next library in every column; in *validate*, `json::accept()` comes in between (1.38× against yyjson's 1.43×). That includes editing, where the editable document is faster than yyjson's mutable document: the speed doesn't depend on being read-only.

Some caveats belong next to that:

- **The lead is not the same on every file.** On `twitter.json`, yyjson is within 5–7% in *validate*, *sum*, and *select*. Most of the lead comes from `citm_catalog.json`, the floats of `canada.json` (next point) and the size of `jeopardy.json`.
- **Floats are converted only when read.** That helps `json_document` in *validate* and *select* on `canada.json`, where most others convert 111,080 floats nobody looks at. Libraries that can skip the conversion use that mode there, but only Boost.JSON gains much: it validates `canada.json` in 47% of the time. *sum* reads every number, so it is the fair comparison for floats; there, `json_document` is still slightly ahead of yyjson.
- **Checking less pays in *select*.** If the input needn't be checked fully, simdjson's On-Demand API and Glaze reading into structs select in 0.76× and 0.82× `json_document`'s time (Glaze is faster only on `citm_catalog.json` and `canada.json`), and in 0.47–0.48× and 0.68–0.72× on x86-64: the right halves of the *select* column.
- **Indentation.** Two of the four files are indented, which theme [2](#theme-2 "theme 2") helps. On minified copies of `twitter.json` and `citm_catalog.json`, yyjson comes closer in *sum* (1.11 → 1.02) and hardly in *validate* (1.28 → 1.27), and `json_document` stays first.
- **Number text can be copied.** With [`number_format::source`](https://json.nlohmann.me/api/basic_json_view/number_format/index.md), `json_document` writes each number by copying its text instead of formatting it, and yyjson and RapidJSON can read numbers as text and write them back unchanged. The output keeps the source's spelling of each number, which is all a minifier needs. It makes writing `canada.json` with `json_document` 4.4× as fast and minifying it 2.0× as fast; the "N" halves of *edit*, *minify*, and *write* show it.
- **Small documents.** On a 2.5 KB message, the fastest libraries take about a microsecond on the Mac and 0.7–1.1 on x86-64. yyjson sums it 4% faster than `json_document` on the Mac and validates it in 1.05× its time. On x86-64, simdjson sums it 22% faster with GCC, and with GCC 16 simdjson and yyjson also validate it 9–12% faster.

### Reading into structs

A view can be converted into your own types with the same [`from_json()`](https://json.nlohmann.me/features/arbitrary_types/index.md) as `json`, including the ones the [`NLOHMANN_DEFINE_TYPE_*`](https://json.nlohmann.me/api/macros/nlohmann_define_type_non_intrusive/index.md) macros generate. That is as fast as picking the fields by hand from the view; only for the many small records of `jeopardy.json` does it take 23% longer. On the Mac, Glaze, serde_json, and Boost.JSON's `parse_into`, reading into the same structs and checking everything, take 1.7×, 2.3×, and 3.1× as long (geometric mean over the four files). On a `json` value, reading into the structs takes about as long as `json::parse()` alone.

### nlohmann/json without `json_document`

And nlohmann/json without `json_document`? `json` builds a tree of separate allocations, and it shows: for *select*, *edit*, and *minify* it takes several times as long as `json_document`, like Boost.JSON and RapidJSON. Where no tree is needed, the fused parser ([One loop instead of two](#one-loop-instead-of-two)) puts it among the fastest: [`json::accept()`](https://json.nlohmann.me/api/basic_json/accept/index.md) validates the four files in 1.38× `json_document`'s time on the Mac, ahead of every other library, and a SAX handler sums them in 1.34×, behind only yyjson and simdjson. Boost.JSON takes 1.9× and 1.5× as long as `json` there, and 1.4–1.5× and 1.3–1.5× on x86-64. `dump()` writes faster than Boost.JSON, RapidJSON and serde_json, and about as fast as Glaze.

Much of Boost.JSON's lead in building a tree comes from its allocator: here it builds the tree in a `monotonic_resource`, an arena that is freed in one go, which saves it 29–43%. With its default allocator, which allocates every string, array, and object on its own as `json` does, `boost::json::parse()` with precise numbers takes 14% longer than `json::parse()` on `twitter.json`, 22% longer on `citm_catalog.json`, and about as long (0.3% longer) on `canada.json` (on the Mac, freeing the tree included).

### Results on x86-64

On x86-64, the same programs ran on a rented bare-metal server, an Amazon EC2 `c7i.metal-24xl` with an Intel Xeon Platinum 8488C (Sapphire Rapids) and Ubuntu 26.04, pinned to one core, with nothing else running on the machine. We built them with `-march=haswell`, so nothing is compiled for AVX-512, and three compilers: the newest GCC, 16.2 (the figure below), GCC 13.4, and Clang 23 (both in [Appendix E](#e-comparison-with-other-libraries)). simdjson picks its kernel when the program starts, though, and uses AVX-512 on this CPU; no other library here does. The compiler matters less than one might think. On the Mac, GCC 16 and Clang 23 put the same library first in every column as Apple clang, and on x86-64, the three compilers disagree only about *sum*.

The same comparison on the x86-64 server with GCC 16.2, with the same cells and halves as the figure above. Less is better; hover over or tap a cell for the times and the way. The figures for GCC 13 and Clang 23 are in [Appendix E](#e-comparison-with-other-libraries).

`json_document` has the lowest mean in five of the six columns with GCC and in all six with Clang. The exception is *sum* with GCC, where simdjson takes 0.86–0.90× its time; with Clang, `json_document` is 13% ahead of simdjson. Between two runs, a library's time relative to `json_document`'s moved by 2.8–4.0% at the 95th percentile (1.8% on the Mac). In *validate*, the next ways are `json::accept()` at 1.35–1.45×, which builds nothing either ([One loop instead of two](#one-loop-instead-of-two)), and simdjson's at 1.41–1.48×; validating no longer builds an index (theme [8](#theme-8 "theme 8")). If every library may reuse its parser, simdjson comes within 1.09–1.16×. Behind those means, `json_document` loses on single files:

- **simdjson with AVX-512, on `twitter.json`.** With every compiler, simdjson validates `twitter.json` in 0.75–0.81× `json_document`'s time, sums it in 0.75–0.84×, and selects from it in 0.75–0.83× (the minified copy alike). It also selects from `citm_catalog.json` in 0.82–0.91×. With GCC, its On-Demand API sums `citm_catalog.json` in 0.71–0.77× and `canada.json` in 0.87–0.98×. On `canada.json`, `json_document` validates and selects fastest with every compiler, and on `jeopardy.json` it validates faster than a fresh simdjson parser.
- **Fresh large documents.** For the 56 MB `jeopardy.json`, a fresh document needs a fresh 52 MB index, and on Linux the page faults of that much new memory are a large part of the time. Since [#6160](https://github.com/nlohmann/json/pull/6160), `json_document` asks Linux for transparent huge pages for large indexes and arenas, which made a fresh parse of `jeopardy.json` 21% faster in the pull request's measurement; summing it with a fresh document now takes 34–35 ms, against 46 ms in our earlier run. sonic-rs, which builds nothing, still sums it in 0.93–0.94× the time; Boost.JSON's SAX parser now takes 1.15–1.23× as long, and `json`'s SAX handler 0.99–1.10×. Reusing the document cuts `json_document`'s time by 12%, to 30–31 ms, a little faster than sonic-rs's 32 ms. Validating needs no index: `json_document::accept()` takes 23 ms, `json::accept()` 24–25 ms, sonic-rs 35 ms, and a fresh simdjson parser 48–49 ms; only simdjson's reused parser is faster, at 17–19 ms. On the Mac, a fresh document costs hardly more than a reused one.
- **The minified `citm_catalog.json`.** Without the indentation, Boost.JSON's SAX parser sums it in 0.81–0.85× `json_document`'s time, and `json`'s SAX handler and yyjson in 0.83–0.94×.

The rest is close: yyjson sums and selects from the minified `twitter.json` and `citm_catalog.json` 3–12% faster with GCC, sonic-cpp writes `jeopardy.json` 1–6% faster, and yyjson writes `canada.json` 2% faster with GCC 16.

The full tables, with each library's variants, are in [Appendix E](#e-comparison-with-other-libraries).

### Files and checks we didn't choose

The four files are the ones 3.13.0 was tuned on, so we also ran *validate*, *sum*, *minify*, and *write* on the 19 other files of simdjson's [`jsonexamples`](https://github.com/simdjson/simdjson-data/tree/master/jsonexamples). By geometric mean, `json_document` stays the fastest in *minify* and *write* on every compiler, and in *validate* and *sum* on the Mac. On x86-64, simdjson with AVX-512 sums them in 0.74–0.90× its time and validates them in 0.93× and 0.99× with GCC 16 and GCC 13; with Clang, `json_document` validates them 3% faster. `json::accept()` validates them in 1.3–1.4× the time of `json_document` on x86-64. File by file, for *validate*:

*validate* on the 19 files: `json_document`'s fastest fully validating way against the fastest other library's, per file; below 1.0× it is the fastest. Less is better. The right column names the next library on x86-64 (GCC 16.2).

On the Mac, `json_document` validates 18 of the 19 files fastest; simdjson validates `apache_builds` 10% faster. On x86-64, simdjson's AVX-512 kernel validates 11–12 of them faster, up to 1.6× as fast (`random` and `apache_builds`), yyjson `google_maps_api_compact_response`, Boost.JSON `numbers`, and, with Clang, Glaze `mesh.pretty`. `json_document` stays the fastest on five files with every compiler (six with GCC 13): by 1.3–1.8× on the number-heavy `mesh`, `marine_ik`, `gsoc-2018`, and `semanticscholar-corpus`, whose floats it converts only when read, and by 2–9% on `mesh.pretty` with GCC and `twitterescaped` with Clang and GCC 13. On the virtual server without AVX-512 that we measured on before, a Haswell-class CPU, `json_document` validated all 19 files fastest with GCC 16 and Clang 23 and 18 with GCC 13. Before validating without an index (theme [8](#theme-8 "theme 8")) and skipping fraction digits 16 bytes at a time (theme [2](#theme-2 "theme 2")), Boost.JSON validated the number-heavy files up to 1.5× as fast on that server.

The four probes are broken inputs that tell full validation from less ([Appendix E](#e-comparison-with-other-libraries) lists them). As a further check, every *validate* way also ran the 318 files of [JSONTestSuite](https://github.com/nst/JSONTestSuite). [Appendix E](#e-comparison-with-other-libraries) lists the exceptions, one of them ours. The suite also found that Glaze's generic reader accepts garbage after the value by default, so the figures use its strict option.

We did not measure memory use, a CPU with AVX-512, MSVC, writing from structs, or streaming input.

## What didn't work

The pull requests record the ideas that measured worse, which is as useful as the ones that made it:

| idea                                                          | result                                                                                                                                                              |
| ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| make every walk iterative                                     | up to 20% slower on ordinary documents                                                                                                                              |
| move the key out of the lexer's reused buffer                 | 11.9% slower (later a win, see theme [4](#theme-4 "theme 4"))                                                                                                       |
| inline `scan_literal()`                                       | Clang's dispatch grew from 233 to 278 instructions and got slower                                                                                                   |
| short-string table for strings up to 64 bytes                 | lost against 32                                                                                                                                                     |
| leave the serializer's buffers uninitialized                  | timings moved 18% apart in opposite directions on two similar workloads, so dropped; done later, when instruction counts showed 170 instructions saved per `dump()` |
| move the throws of the JSON Pointer lookups out of line too   | no measurable gain, dropped; they stay inline                                                                                                                       |
| `json_document`: an "all ASCII" flag per string               | `dump()` with `ensure_ascii` faster, but parsing 1–13% slower                                                                                                       |
| `json_document`: convert floats while parsing                 | `canada.json` parse 36–90% slower                                                                                                                                   |
| `json_document`: note a large object inline in the parse loop | `canada.json` 37% slower                                                                                                                                            |
| `json_document`: vector-scan every string in `set()`          | 14–16% slower on 16-byte strings                                                                                                                                    |

Ideas that were measured and dropped. [Appendix H](#h-pull-requests-by-theme) links the pull requests that tried them.

## The price

None of this is free at compile time. `json.hpp` grew from 25,526 to 50,212 lines (`json_view.hpp` is a separate header of 12,638 lines that you only pay for if you include it). To see what that means for a program, we compiled two small ones with both versions:

- `count_numbers` reads `twitter.json` and adds up all of its numbers, like the *sum* use case in [How it compares](#six-use-cases);
- `server_config` reads a configuration file into a struct with `to_json()` and `from_json()`, changes it, and writes it back with `dump(2)`.

Each is one translation unit. We timed it with the 3.12.0 and the 3.13.0 header, and then with 3.13.0 as a precompiled header and as a C++20 module, in a debug build (`-O0`) and an optimized one (`-O2`):

How much longer or shorter each program takes to compile than with 3.12.0, less is better: Apple clang 21 and GCC 16.2, CPU time of the compiler, mean of two medians of 5 interleaved runs, C++20, Apple M1 Max. The one-off cost of building the precompiled header or the module is not included. Hover over a bar for the time in milliseconds; [Appendix G](#g-how-we-measured) has all times, the programs, and the commands.

3.13.0 takes 36–72% longer to compile these programs. A good part of that is reading the header, and a precompiled header or a module does that once instead of in every translation unit:

- **In debug builds,** which are what you wait for while you edit, a precompiled 3.13.0 compiles faster than 3.12.0 with Apple clang, and within 8–11% of it with GCC.
- **In optimized builds,** less of the increase goes away, because the optimizer still works through all the code a program instantiates. A precompiled header or a module wins back 40–91% of it.
- **The one-off cost** is 0.9 s (Apple clang) or 2.3 s (GCC) to build the precompiled header, and 1.4 s or 2.4 s to build the module, once per set of compiler flags. A precompiled header pays for itself after two to four translation units, a module after three to six.
- **Modules have caveats.** Apple clang needs `-fcxx-modules`, [module support](https://json.nlohmann.me/features/modules/index.md) still depends heavily on the compiler version, and macros don't cross a module boundary: with `import nlohmann.json;`, the `NLOHMANN_DEFINE_TYPE_*` macros aren't available, which is why `server_config` writes `to_json()` and `from_json()` by hand.

The [compile-time page](https://json.nlohmann.me/integration/compile_times/index.md) measures these and the other options, such as including `<nlohmann/json_fwd.hpp>` in headers that only name `json`, and [`JSON_NO_AUTOMATIC_UDLS`](https://json.nlohmann.me/api/macros/json_no_automatic_udls/index.md). We did not measure binary size or peak memory.

## Summing up

Hardly any of the techniques in this post are new. What we think made the difference is their combination, under the conditions of a header-only C++11 library whose API and output had to stay the same.

## Thanks

Most of what is in this post was invented by other people.

**Code we adapted.** The library contains code adapted from these four projects. We use it under the MIT License, and the source files that contain it carry the authors' copyright lines and say what was taken; the [README](https://github.com/nlohmann/json#license) lists them too.

- [fast_float](https://github.com/fastfloat/fast_float) (Apache-2.0, MIT, or BSL-1.0) by Daniel Lemire and contributors: the Eisel-Lemire algorithm, its table of powers of five, its digit comparison for long numbers, and its parsing of eight digits at a time (N. Mushtak and D. Lemire, ["Fast number parsing without fallback"](https://arxiv.org/abs/2212.06644), 2023). W. D. Clinger for the [fast path](https://doi.org/10.1145/93542.93557), M. Eisel for the algorithm.
- [Żmij](https://github.com/vitaut/zmij) (MIT) by Victor Zverovich, with the digit conversion of Xiang JunBo, the NEON sequence and compressed powers of ten of Dougall Johnson, and the SSE support of Tobias Schlüter: ported to C++11.
- [simdjson](https://github.com/simdjson/simdjson) (Apache-2.0 or MIT) by Daniel Lemire, Geoff Langdale, John Keiser, and contributors: the "lookup4" UTF-8 check and its tables (J. Keiser and D. Lemire, ["Validating UTF-8 In Less Than One Instruction Per Byte"](https://arxiv.org/abs/2010.03090), 2021), in `json.hpp`'s lexer and in `json_view.hpp`.
- [yyjson](https://github.com/ibireme/yyjson) (MIT) by YaoYuan: table-driven `\u` decoding and the unrolled checks at fixed offsets in `json_view.hpp`'s parser.

**Ideas we took.** From these we took the idea, not their code, in the order they appear above:

- [serde_json](https://github.com/serde-rs/json) (MIT or Apache-2.0): deriving positions from the offset only on error.
- Sean Eron Anderson's [Bit Twiddling Hacks](https://graphics.stanford.edu/~seander/bithacks.html) (snippets in the public domain): the zero-byte test behind every word-at-a-time scan.
- [Glaze](https://github.com/stephenberry/glaze) (MIT): skipping indentation in 8-byte steps (`skip_matching_ws`).
- [SQLite](https://sqlite.org) (public domain): writing short strings with a table loop, as its `jsonAppendString()` does.
- [orjson](https://github.com/ijl/orjson) (Apache-2.0 or MIT; its escape table MPL-2.0) and [sonic-rs](https://github.com/cloudwego/sonic-rs) (Apache-2.0), from which orjson adapted it: escape sequences as fixed-size table rows (`QUOTE_TAB`).
- [simdjson](https://github.com/simdjson/simdjson)'s tape and [yyjson](https://github.com/ibireme/yyjson)'s 16-byte immutable document: a flat index in document order instead of a tree.
- [Boost.JSON](https://github.com/boostorg/json) (BSL-1.0): switching to a hash table for large objects.
- [RapidJSON](https://github.com/Tencent/rapidjson) (MIT): recursion as the default, iterative parsing as an option.

I thank the people who sent or shaped pull requests:

- [@gregmarr](https://github.com/gregmarr) reviewed most of them and suggested the sized-sentinel fast path, the peek design for exact stream positions, one SIMD switch for the whole library, and the vector check of `json_view`'s strings on edit;
- [@veselink1](https://github.com/veselink1) and [@michaelsam94](https://github.com/michaelsam94) wrote the allocator and exception-safety fixes for the destructor that 3.13.0 [took over](https://github.com/nlohmann/json/pull/5762); the non-recursive destructor itself goes back to [a pull request](https://github.com/nlohmann/json/pull/1436) by [@nickaein](https://github.com/nickaein) in 2019;
- [@commit-msuyog](https://github.com/commit-msuyog) gave the 128-bit multiplication behind Eisel-Lemire MSVC intrinsics;
- [@ayush-singh-0601](https://github.com/ayush-singh-0601) started the fix for deep values in the binary writers;
- [@avionicharshit-byte](https://github.com/avionicharshit-byte) made `diff()` linear for shrinking arrays;
- [@mvanslobbe](https://github.com/mvanslobbe) sped up the parser's separator check;
- [@alexprabhat99](https://github.com/alexprabhat99) removed the temporary values behind CBOR and MessagePack object keys;
- [@Krishna221308](https://github.com/Krishna221308) simplified the mask of the word-at-a-time string scans;
- [@chaosreload](https://github.com/chaosreload) added an ASCII skip to the UTF-8 checks of strings;
- [@santhiprakash](https://github.com/santhiprakash) made reading large `ordered_json` objects from binary formats linear;
- [@yss25](https://github.com/yss25) reused string storage in `json_view::get_to`, unescaped JSON Pointer tokens in place, and sped up `count()`, `back()` and unordered maps of views;
- [@jarchit27](https://github.com/jarchit27) made the editor's `set` and `erase` reuse the object hash index.

`twitter.json`, `citm_catalog.json` and `canada.json` come from Milo Yip's [nativejson-benchmark](https://github.com/miloyip/nativejson-benchmark) (MIT).

## Appendix

### A. Test files

| file                | size   | what it is                                                                      | what makes it hard                                                                                                               |
| ------------------- | ------ | ------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `twitter.json`      | 632 KB | 100 tweets from Twitter's search API, with their users                          | strings: 58% of the bytes are keys and strings, 15% of the bytes are non-ASCII (almost all of it Japanese text), and 13,345 keys |
| `citm_catalog.json` | 1.7 MB | a concert hall's catalog of events, performances and seat categories, in French | structure: 21,388 small objects and arrays, 14,392 integers, keys that average 8 bytes, and 71% whitespace from indentation      |
| `canada.json`       | 2.3 MB | the outline of Canada in GeoJSON                                                | numbers: 111,080 floating-point coordinates, most with 16 or 17 significant digits, in 56,045 arrays, and almost no whitespace   |
| `jeopardy.json`     | 56 MB  | 216,930 Jeopardy! questions as one array of objects                             | size: 1.5 million short strings in objects of 7 members; far larger than the CPU caches                                          |

The test files. The first three are from Milo Yip's [nativejson-benchmark](https://github.com/miloyip/nativejson-benchmark). The counts are of the parsed values; the share of whitespace, string, and non-ASCII bytes is of the file as distributed. Several changes target the indentation of `citm_catalog.json`: in the timeline benchmark, a minified copy of it parses 1.9× as fast as with 3.12.0, against 3.4× for the file as distributed.

### B. 3.12.0 against 3.13.0

The rows of the first chart:

| workload                                                   | 3.12.0   | 3.13.0   | speedup | Intel |
| ---------------------------------------------------------- | -------- | -------- | ------- | ----- |
| `json::parse()` of `twitter.json`                          | 3.23 ms  | 0.865 ms | 3.7×    | 2.9×  |
| `json::parse()` of `citm_catalog.json`                     | 7.33 ms  | 1.42 ms  | 5.2×    | 4.2×  |
| `json::parse()` of `canada.json`                           | 15.1 ms  | 3.74 ms  | 4.0×    | 7.2×  |
| `json::parse()` of `canada.json`, indented by 4 spaces     | 34.0 ms  | 4.55 ms  | 7.5×    | 8.7×  |
| `ordered_json::parse()` of `citm_catalog.json`             | 11.0 ms  | 1.31 ms  | 8.4×    | 8.3×  |
| `json::parse()` of `twitter.json` from an `std::ifstream`  | 3.39 ms  | 1.39 ms  | 2.4×    | 2.3×  |
| `json::parse()` of `citm_catalog.json` from a `FILE*`      | 34.8 ms  | 2.36 ms  | 14.8×   | 16.2× |
| `json::accept()` of `citm_catalog.json`                    | 6.44 ms  | 0.473 ms | 13.6×   | 14.5× |
| `dump()` of `twitter.json`                                 | 1.41 ms  | 0.200 ms | 7.0×    | 6.5×  |
| `dump()` of `canada.json`                                  | 6.78 ms  | 2.24 ms  | 3.0×    | 3.6×  |
| `dump(4)` of `citm_catalog.json`                           | 1.94 ms  | 0.403 ms | 4.8×    | 4.3×  |
| `to_cbor()` of `twitter.json`                              | 0.639 ms | 0.144 ms | 4.4×    | 6.7×  |
| `from_cbor()` of `twitter.json` from memory                | 3.07 ms  | 0.870 ms | 3.5×    | 3.1×  |
| `from_cbor()` of `twitter.json` from a `FILE*`             | 9.98 ms  | 1.09 ms  | 9.1×    | 8.4×  |
| `diff()` of `canada.json` with every eighth scalar changed | 38.6 ms  | 3.74 ms  | 10.3×   | 11.0× |
| iterating over every value of `canada.json`                | 0.877 ms | 0.448 ms | 1.96×   | 1.81× |
| copying `citm_catalog.json` and destroying the copy        | 1.63 ms  | 1.47 ms  | 1.11×   | 1.07× |
| `==` of `citm_catalog.json` and a copy                     | 0.261 ms | 0.258 ms | 1.01×   | 0.98× |

Time per call with 3.12.0 and 3.13.0, Google Benchmark suite on an Apple M1 Max, median of 12 runs; the speedup is the old time divided by the new one. The Intel column is the speedup on the Intel MacBook Pro of [Appendix G](#g-how-we-measured). The parse rows do not include destroying the result (the suite pauses the timer for that).

All 184 benchmarks of the suite

| benchmark                                       | 3.12.0  | 3.13.0  | speedup | Intel  |
| ----------------------------------------------- | ------- | ------- | ------- | ------ |
| `Accept/canada`                                 | 12.8 ms | 1.29 ms | 9.90×   | 28.0×  |
| `Accept/citm_catalog`                           | 6.44 ms | 473 µs  | 13.6×   | 14.5×  |
| `Accept/floats`                                 | 114 ms  | 17.2 ms | 6.63×   | 15.9×  |
| `Accept/jeopardy`                               | 219 ms  | 28.1 ms | 7.79×   | 11.5×  |
| `Accept/signed_ints`                            | 116 ms  | 23.2 ms | 4.98×   | 6.33×  |
| `Accept/small_signed_ints`                      | 56.7 ms | 13.4 ms | 4.24×   | 5.87×  |
| `Accept/twitter`                                | 2.49 ms | 232 µs  | 10.7×   | 13.9×  |
| `Accept/unsigned_ints`                          | 115 ms  | 23.1 ms | 4.97×   | 6.67×  |
| `BinaryToCbor/1024`                             | 313 ns  | 107 ns  | 2.92×   | 3.77×  |
| `BinaryToCbor/128`                              | 256 ns  | 116 ns  | 2.20×   | 2.28×  |
| `BinaryToCbor/16384`                            | 979 ns  | 417 ns  | 2.35×   | 3.53×  |
| `BinaryToCbor/16`                               | 248 ns  | 49.7 ns | 4.98×   | 6.32×  |
| `BinaryToCbor/2048`                             | 342 ns  | 126 ns  | 2.71×   | 3.69×  |
| `BinaryToCbor/256`                              | 279 ns  | 91.3 ns | 3.06×   | 3.28×  |
| `BinaryToCbor/32768`                            | 1.60 µs | 857 ns  | 1.87×   | 2.16×  |
| `BinaryToCbor/32`                               | 251 ns  | 50.7 ns | 4.96×   | 6.11×  |
| `BinaryToCbor/4096`                             | 407 ns  | 172 ns  | 2.37×   | 3.55×  |
| `BinaryToCbor/512`                              | 309 ns  | 101 ns  | 3.05×   | 2.97×  |
| `BinaryToCbor/64`                               | 255 ns  | 84.7 ns | 3.01×   | 3.77×  |
| `BinaryToCbor/8192`                             | 531 ns  | 251 ns  | 2.11×   | 3.38×  |
| `BinaryToCbor/8`                                | 245 ns  | 49.5 ns | 4.96×   | 6.11×  |
| `Copy/canada`                                   | 3.69 ms | 2.91 ms | 1.27×   | 1.16×  |
| `Copy/citm_catalog`                             | 1.63 ms | 1.47 ms | 1.11×   | 1.07×  |
| `Copy/twitter`                                  | 811 µs  | 735 µs  | 1.10×   | 1.08×  |
| `CopyAssign/canada`                             | 3.73 ms | 2.96 ms | 1.26×   | 1.17×  |
| `CopyAssign/citm_catalog`                       | 1.66 ms | 1.52 ms | 1.10×   | 1.11×  |
| `CopyAssign/twitter`                            | 816 µs  | 758 µs  | 1.08×   | 1.07×  |
| `CopyOnly/canada`                               | 1.54 ms | 1.54 ms | 1.00×   | 0.975× |
| `CopyOnly/citm_catalog`                         | 752 µs  | 795 µs  | 0.946×  | 0.942× |
| `CopyOnly/twitter`                              | 406 µs  | 406 µs  | 1.00×   | 1.01×  |
| `CopyRing/canada`                               | 3.73 ms | 2.95 ms | 1.26×   | 1.18×  |
| `CopyRing/citm_catalog`                         | 1.72 ms | 1.58 ms | 1.09×   | 1.15×  |
| `CopyRing/twitter`                              | 870 µs  | 800 µs  | 1.09×   | 1.09×  |
| `DestroyOnly/canada`                            | 2.15 ms | 1.39 ms | 1.55×   | 1.35×  |
| `DestroyOnly/citm_catalog`                      | 889 µs  | 685 µs  | 1.30×   | 1.18×  |
| `DestroyOnly/twitter`                           | 403 µs  | 327 µs  | 1.23×   | 1.14×  |
| `Diff/canada`                                   | 38.6 ms | 3.74 ms | 10.3×   | 11.0×  |
| `Diff/citm_catalog`                             | 6.85 ms | 1.10 ms | 6.24×   | 7.97×  |
| `Diff/twitter`                                  | 4.91 ms | 646 µs  | 7.60×   | 8.98×  |
| `Dump/canada / -`                               | 6.78 ms | 2.24 ms | 3.03×   | 3.63×  |
| `Dump/canada / 4`                               | 9.00 ms | 2.99 ms | 3.02×   | 3.07×  |
| `Dump/citm_catalog / -`                         | 1.39 ms | 281 µs  | 4.95×   | 4.28×  |
| `Dump/citm_catalog / 4`                         | 1.94 ms | 403 µs  | 4.81×   | 4.31×  |
| `Dump/floats / -`                               | 63.9 ms | 23.6 ms | 2.71×   | 2.73×  |
| `Dump/floats / 4`                               | 72.3 ms | 24.5 ms | 2.94×   | 2.89×  |
| `Dump/jeopardy / -`                             | 203 ms  | 30.1 ms | 6.74×   | 4.80×  |
| `Dump/jeopardy / 4`                             | 221 ms  | 33.7 ms | 6.56×   | 3.34×  |
| `Dump/signed_ints / -`                          | 23.9 ms | 10.5 ms | 2.27×   | 1.69×  |
| `Dump/signed_ints / 4`                          | 32.4 ms | 11.0 ms | 2.93×   | 2.31×  |
| `Dump/small_signed_ints / -`                    | 18.0 ms | 7.93 ms | 2.27×   | 1.82×  |
| `Dump/small_signed_ints / 4`                    | 25.3 ms | 8.53 ms | 2.97×   | 2.47×  |
| `Dump/twitter / -`                              | 1.41 ms | 200 µs  | 7.04×   | 6.47×  |
| `Dump/twitter / 4`                              | 1.60 ms | 229 µs  | 6.97×   | 6.16×  |
| `Dump/unsigned_ints / -`                        | 23.8 ms | 7.81 ms | 3.05×   | 1.88×  |
| `Dump/unsigned_ints / 4`                        | 32.0 ms | 8.28 ms | 3.87×   | 2.59×  |
| `Equal/canada`                                  | 458 µs  | 340 µs  | 1.35×   | 1.10×  |
| `Equal/citm_catalog`                            | 261 µs  | 258 µs  | 1.01×   | 0.984× |
| `Equal/twitter`                                 | 138 µs  | 129 µs  | 1.07×   | 1.10×  |
| `Flatten/canada`                                | 28.7 ms | 11.2 ms | 2.57×   | 2.64×  |
| `Flatten/citm_catalog`                          | 6.46 ms | 3.02 ms | 2.14×   | 2.49×  |
| `Flatten/twitter`                               | 3.52 ms | 2.05 ms | 1.72×   | 2.20×  |
| `FlattenOrdered/citm_catalog`                   | 255 ms  | 1.40 ms | 183×    | 209×   |
| `FlattenOrdered/twitter`                        | 49.9 ms | 877 µs  | 56.9×   | 55.5×  |
| `FromBinaryBuffer/bjdata / canada`              | 8.13 ms | 4.25 ms | 1.92×   | 2.01×  |
| `FromBinaryBuffer/bjdata / twitter`             | 3.14 ms | 885 µs  | 3.55×   | 3.04×  |
| `FromBinaryBuffer/bjdata_optimized / canada`    | 8.58 ms | 2.44 ms | 3.52×   | 3.53×  |
| `FromBinaryBuffer/bjdata_optimized / twitter`   | 3.15 ms | 879 µs  | 3.59×   | 3.13×  |
| `FromBinaryBuffer/bson / canada`                | 9.32 ms | 4.58 ms | 2.04×   | 2.13×  |
| `FromBinaryBuffer/bson / citm_catalog`          | 3.89 ms | 1.70 ms | 2.29×   | 2.68×  |
| `FromBinaryBuffer/bson / twitter`               | 3.11 ms | 935 µs  | 3.33×   | 3.16×  |
| `FromBinaryBuffer/cbor / canada`                | 8.31 ms | 2.11 ms | 3.93×   | 3.84×  |
| `FromBinaryBuffer/cbor / citm_catalog`          | 3.70 ms | 1.32 ms | 2.81×   | 3.00×  |
| `FromBinaryBuffer/cbor / floats`                | 29.2 ms | 5.41 ms | 5.40×   | 3.85×  |
| `FromBinaryBuffer/cbor / jeopardy`              | 360 ms  | 99.3 ms | 3.62×   | 3.70×  |
| `FromBinaryBuffer/cbor / signed_ints`           | 36.0 ms | 9.74 ms | 3.70×   | 2.52×  |
| `FromBinaryBuffer/cbor / twitter`               | 3.07 ms | 870 µs  | 3.52×   | 3.07×  |
| `FromBinaryBuffer/msgpack / canada`             | 8.28 ms | 2.10 ms | 3.95×   | 3.90×  |
| `FromBinaryBuffer/msgpack / citm_catalog`       | 3.70 ms | 1.29 ms | 2.87×   | 3.06×  |
| `FromBinaryBuffer/msgpack / jeopardy`           | 357 ms  | 95.0 ms | 3.75×   | 3.84×  |
| `FromBinaryBuffer/msgpack / twitter`            | 3.06 ms | 846 µs  | 3.61×   | 3.20×  |
| `FromBinaryBuffer/ubjson / canada`              | 8.15 ms | 4.24 ms | 1.92×   | 2.08×  |
| `FromBinaryBuffer/ubjson / citm_catalog`        | 3.82 ms | 1.64 ms | 2.32×   | 2.52×  |
| `FromBinaryBuffer/ubjson / jeopardy`            | 367 ms  | 100 ms  | 3.66×   | 3.65×  |
| `FromBinaryBuffer/ubjson / twitter`             | 3.15 ms | 881 µs  | 3.57×   | 3.04×  |
| `FromBinaryBuffer/ubjson_optimized / canada`    | 8.44 ms | 2.40 ms | 3.52×   | 3.54×  |
| `FromBinaryBuffer/ubjson_optimized / twitter`   | 3.15 ms | 868 µs  | 3.63×   | 3.11×  |
| `FromBinaryFile/bjdata / twitter`               | 10.5 ms | 1.49 ms | 7.05×   | 7.28×  |
| `FromBinaryFile/bson / twitter`                 | 10.2 ms | 1.26 ms | 8.09×   | 8.09×  |
| `FromBinaryFile/cbor / canada`                  | 14.4 ms | 2.47 ms | 5.84×   | 5.72×  |
| `FromBinaryFile/cbor / twitter`                 | 9.98 ms | 1.09 ms | 9.12×   | 8.43×  |
| `FromBinaryFile/ubjson / canada`                | 13.7 ms | 6.46 ms | 2.11×   | 2.50×  |
| `FromBinaryFile/ubjson / twitter`               | 10.5 ms | 1.49 ms | 7.03×   | 7.25×  |
| `FromBinaryShape/containers / bjdata`           | 14.4 ms | 7.05 ms | 2.04×   | 2.00×  |
| `FromBinaryShape/containers / bson`             | 17.2 ms | 7.83 ms | 2.20×   | 2.13×  |
| `FromBinaryShape/containers / cbor`             | 13.8 ms | 4.01 ms | 3.45×   | 3.42×  |
| `FromBinaryShape/containers / msgpack`          | 13.8 ms | 3.93 ms | 3.52×   | 3.45×  |
| `FromBinaryShape/containers / ubjson_optimized` | 14.9 ms | 4.53 ms | 3.29×   | 3.19×  |
| `FromBinaryShape/containers / ubjson`           | 14.4 ms | 7.15 ms | 2.01×   | 2.00×  |
| `FromBinaryShape/nested / bjdata`               | 95.5 µs | 38.3 µs | 2.50×   | 2.56×  |
| `FromBinaryShape/nested / bson`                 | 102 µs  | 43.3 µs | 2.35×   | 2.49×  |
| `FromBinaryShape/nested / cbor`                 | 93.8 µs | 35.4 µs | 2.65×   | 2.59×  |
| `FromBinaryShape/nested / msgpack`              | 91.3 µs | 35.2 µs | 2.60×   | 2.60×  |
| `FromBinaryShape/nested / ubjson`               | 95.3 µs | 38.2 µs | 2.49×   | 2.56×  |
| `FromBinaryShape/scalars / bjdata`              | 24.8 ms | 11.5 ms | 2.16×   | 2.18×  |
| `FromBinaryShape/scalars / cbor`                | 25.7 ms | 5.60 ms | 4.58×   | 3.84×  |
| `FromBinaryShape/scalars / msgpack`             | 24.5 ms | 5.43 ms | 4.52×   | 3.72×  |
| `FromBinaryShape/scalars / ubjson`              | 24.8 ms | 11.5 ms | 2.15×   | 1.97×  |
| `FromBinaryShape/singles / msgpack`             | 9.86 ms | 3.94 ms | 2.51×   | 2.69×  |
| `FromBinaryShape/singles / cbor`                | 9.81 ms | 3.96 ms | 2.48×   | 2.64×  |
| `FromCborChunkedString/10000 chunks`            | 90.8 µs | 61.5 µs | 1.48×   | 1.60×  |
| `FromMsgpack/canada`                            | 14.3 ms | 2.38 ms | 6.03×   | 5.73×  |
| `FromMsgpack/citm_catalog`                      | 9.02 ms | 1.66 ms | 5.44×   | 5.74×  |
| `FromMsgpack/floats`                            | 59.7 ms | 28.5 ms | 2.10×   | 2.84×  |
| `FromMsgpack/jeopardy`                          | 1.14 s  | 115 ms  | 9.93×   | 10.2×  |
| `FromMsgpack/signed_ints`                       | 63.5 ms | 32.8 ms | 1.94×   | 2.51×  |
| `FromMsgpack/small_signed_ints`                 | 63.2 ms | 33.7 ms | 1.88×   | 2.44×  |
| `FromMsgpack/twitter`                           | 9.92 ms | 1.00 ms | 9.88×   | 8.68×  |
| `FromMsgpack/unsigned_ints`                     | 56.5 ms | 27.9 ms | 2.02×   | 2.86×  |
| `GetArray<std::array<int, 1000>>`               | 2.24 µs | 646 ns  | 3.47×   | 3.95×  |
| `GetArray<std::deque<int>>`                     | 8.21 µs | 1.17 µs | 7.05×   | 3.25×  |
| `GetArray<std::set<int>>`                       | 59.3 µs | 41.9 µs | 1.42×   | 1.33×  |
| `GetArray<std::vector<int>>`                    | 6.70 µs | 672 ns  | 9.98×   | 5.11×  |
| `GetMap/citm_catalog`                           | 3.41 ms | 2.43 ms | 1.40×   | 1.42×  |
| `GetVectorDouble/floats`                        | 6.73 ms | 651 µs  | 10.3×   | 3.07×  |
| `GetVectorInt/signed_ints`                      | 8.03 ms | 3.47 ms | 2.31×   | 2.11×  |
| `Iterate/canada`                                | 877 µs  | 448 µs  | 1.96×   | 1.81×  |
| `Iterate/citm_catalog`                          | 300 µs  | 156 µs  | 1.92×   | 1.64×  |
| `Iterate/twitter`                               | 89.1 µs | 56.9 µs | 1.57×   | 1.34×  |
| `JsonPointerAt/citm_catalog`                    | 1.85 ms | 1.14 ms | 1.63×   | 1.48×  |
| `JsonPointerAt/twitter`                         | 795 µs  | 585 µs  | 1.36×   | 1.06×  |
| `JsonPointerContains/citm_catalog`              | 2.73 ms | 1.25 ms | 2.18×   | 2.43×  |
| `JsonPointerContains/twitter`                   | 1.32 ms | 610 µs  | 2.17×   | 1.96×  |
| `JsonPointerParse/citm_catalog`                 | 5.77 ms | 2.20 ms | 2.62×   | 3.70×  |
| `JsonPointerParse/twitter`                      | 2.49 ms | 1.00 ms | 2.48×   | 3.21×  |
| `JsonPointerToString/citm_catalog`              | 6.61 ms | 1.91 ms | 3.46×   | 4.58×  |
| `JsonPointerToString/twitter`                   | 2.15 ms | 817 µs  | 2.63×   | 2.74×  |
| `ParseFILE/canada`                              | 52.9 ms | 5.97 ms | 8.86×   | 11.7×  |
| `ParseFILE/citm_catalog`                        | 34.8 ms | 2.36 ms | 14.8×   | 16.2×  |
| `ParseFILE/twitter`                             | 13.7 ms | 1.36 ms | 10.1×   | 10.2×  |
| `ParseFile/canada`                              | 17.4 ms | 6.16 ms | 2.83×   | 4.83×  |
| `ParseFile/citm_catalog`                        | 7.91 ms | 2.57 ms | 3.08×   | 3.00×  |
| `ParseFile/floats`                              | 130 ms  | 49.4 ms | 2.62×   | 5.79×  |
| `ParseFile/jeopardy`                            | 328 ms  | 158 ms  | 2.08×   | 2.24×  |
| `ParseFile/signed_ints`                         | 128 ms  | 47.0 ms | 2.71×   | 3.51×  |
| `ParseFile/small_signed_ints`                   | 64.1 ms | 33.1 ms | 1.94×   | 2.63×  |
| `ParseFile/twitter`                             | 3.39 ms | 1.39 ms | 2.44×   | 2.34×  |
| `ParseFile/unsigned_ints`                       | 124 ms  | 46.6 ms | 2.65×   | 3.52×  |
| `ParseIndented/canada / 4`                      | 34.0 ms | 4.55 ms | 7.46×   | 8.68×  |
| `ParseIndented/citm_catalog / 4`                | 7.24 ms | 1.42 ms | 5.10×   | 4.17×  |
| `ParseIndented/jeopardy / 4`                    | 337 ms  | 111 ms  | 3.05×   | 2.91×  |
| `ParseIndented/twitter / 4`                     | 3.62 ms | 919 µs  | 3.94×   | 2.83×  |
| `ParseStreamValues/ndjson`                      | 7.12 ms | 3.72 ms | 1.91×   | 2.06×  |
| `ParseStreamValues/numbers`                     | 1.90 ms | 387 µs  | 4.89×   | 6.16×  |
| `ParseString/canada`                            | 15.1 ms | 3.74 ms | 4.05×   | 7.16×  |
| `ParseString/citm_catalog`                      | 7.33 ms | 1.42 ms | 5.16×   | 4.22×  |
| `ParseString/floats`                            | 120 ms  | 24.7 ms | 4.84×   | 9.77×  |
| `ParseString/jeopardy`                          | 306 ms  | 107 ms  | 2.87×   | 2.87×  |
| `ParseString/signed_ints`                       | 121 ms  | 28.9 ms | 4.17×   | 4.23×  |
| `ParseString/small_signed_ints`                 | 60.8 ms | 17.8 ms | 3.41×   | 3.66×  |
| `ParseString/twitter`                           | 3.23 ms | 865 µs  | 3.74×   | 2.92×  |
| `ParseString/unsigned_ints`                     | 120 ms  | 28.5 ms | 4.20×   | 4.91×  |
| `ParseStringOrdered/canada`                     | 15.2 ms | 3.79 ms | 4.01×   | 7.11×  |
| `ParseStringOrdered/citm_catalog`               | 11.0 ms | 1.31 ms | 8.40×   | 8.33×  |
| `ParseStringOrdered/jeopardy`                   | 365 ms  | 94.7 ms | 3.86×   | 4.06×  |
| `ParseStringOrdered/twitter`                    | 4.40 ms | 737 µs  | 5.97×   | 7.05×  |
| `Patch/canada`                                  | 10.1 ms | 3.41 ms | 2.96×   | 2.47×  |
| `Patch/citm_catalog`                            | 2.55 ms | 1.63 ms | 1.57×   | 1.41×  |
| `Patch/twitter`                                 | 1.49 ms | 872 µs  | 1.71×   | 1.48×  |
| `SaxParse/canada`                               | 12.9 ms | 2.54 ms | 5.06×   | 11.8×  |
| `SaxParse/citm_catalog`                         | 6.45 ms | 665 µs  | 9.70×   | 9.14×  |
| `SaxParse/twitter`                              | 2.50 ms | 337 µs  | 7.40×   | 8.14×  |
| `ToCbor/canada`                                 | 1.38 ms | 550 µs  | 2.52×   | 2.28×  |
| `ToCbor/citm_catalog`                           | 1.03 ms | 257 µs  | 4.00×   | 5.72×  |
| `ToCbor/floats`                                 | 8.98 ms | 1.84 ms | 4.87×   | 2.60×  |
| `ToCbor/jeopardy`                               | 71.7 ms | 21.0 ms | 3.41×   | 3.17×  |
| `ToCbor/signed_ints`                            | 11.5 ms | 2.74 ms | 4.18×   | 2.27×  |
| `ToCbor/small_signed_ints`                      | 10.3 ms | 2.38 ms | 4.33×   | 3.08×  |
| `ToCbor/twitter`                                | 639 µs  | 144 µs  | 4.44×   | 6.68×  |
| `ToCbor/unsigned_ints`                          | 8.07 ms | 2.75 ms | 2.94×   | 1.79×  |
| `ToJsonStrings/copy`                            | 5.90 ms | 5.59 ms | 1.05×   | 1.05×  |
| `ToJsonStrings/move`                            | 5.90 ms | 3.05 ms | 1.93×   | 1.79×  |
| `Unflatten/canada`                              | 41.2 ms | 10.9 ms | 3.79×   | 4.35×  |
| `Unflatten/citm_catalog`                        | 9.81 ms | 3.59 ms | 2.73×   | 3.27×  |
| `Unflatten/twitter`                             | 4.64 ms | 2.24 ms | 2.08×   | 2.37×  |

### C. The timeline

The other four workloads we followed:

- `accept()` of `twitter.json`: the lexer alone, since `accept()` only validates and builds nothing;
- `parse()` of `twitter.json` from an `std::ifstream`: reading from a stream instead of a string;
- `dump()` of `canada.json`: writing floating-point numbers;
- `to_cbor()` of `twitter.json`: writing a binary format.

Speedup over 3.12.0 after each commit that changed the headers, for the four workloads not shown in the timeline section. More is better; the badges are theme numbers.

The parse panels include destroying the result: the benchmark returns `json::parse(text).size()`, so the changes to the destructor ([#5762](https://github.com/nlohmann/json/pull/5762), [#5835](https://github.com/nlohmann/json/pull/5835)) show up there too, as steps of up to 6% in either direction. When `accept()` of `twitter.json` got 2.5% slower over the 20 commits before [#6031](https://github.com/nlohmann/json/pull/6031), we timed the two ends against each other in one binary with six code layouts: they were equal within 0.2%.

| workload                                  | theme | pull request                                                                                             | change                                                                                           | step |
| ----------------------------------------- | ----- | -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ---- |
| `parse()` `citm_catalog.json`             | 4     | [#5234](https://github.com/nlohmann/json/pull/5234)                                                      | the token buffer is filled only for error messages                                               | −35% |
|                                           | 1     | [#5283](https://github.com/nlohmann/json/pull/5283)                                                      | fast paths for contiguous input                                                                  | −19% |
|                                           | 4     | [#5592](https://github.com/nlohmann/json/pull/5592)                                                      | check for the expected `:` or `,` before the lexer's token switch                                | −7%  |
|                                           | 4     | [#5809](https://github.com/nlohmann/json/pull/5809)                                                      | positions derived only on error                                                                  | −12% |
|                                           | 2     | [#5810](https://github.com/nlohmann/json/pull/5810)                                                      | indentation skipped eight bytes at a time                                                        | −12% |
|                                           | 4     | [#5882](https://github.com/nlohmann/json/pull/5882)                                                      | arrays allocated once, at their final size                                                       | −6%  |
|                                           | 1     | [#6031](https://github.com/nlohmann/json/pull/6031)                                                      | one loop for parser and lexer on contiguous input                                                | −11% |
| `parse()` `canada.json`                   | 4     | [#5234](https://github.com/nlohmann/json/pull/5234)                                                      | the token buffer is filled only for error messages                                               | −10% |
|                                           | 1     | [#5283](https://github.com/nlohmann/json/pull/5283)                                                      | fast paths for contiguous input                                                                  | −24% |
|                                           | 3     | [#5617](https://github.com/nlohmann/json/pull/5617)                                                      | Eisel-Lemire instead of `strtod`                                                                 | −9%  |
|                                           | 3     | [#5738](https://github.com/nlohmann/json/pull/5738)                                                      | own float parser, string scan, `\u` table                                                        | −14% |
|                                           | 3     | [#5851](https://github.com/nlohmann/json/pull/5851)                                                      | digits accumulated while validating, eight at a time                                             | −12% |
|                                           | 4     | [#5882](https://github.com/nlohmann/json/pull/5882)                                                      | arrays allocated once, at their final size                                                       | −15% |
|                                           | 1     | [#6031](https://github.com/nlohmann/json/pull/6031)                                                      | one loop for parser and lexer on contiguous input                                                | −15% |
| `accept()` `twitter.json`                 | 4     | [#5234](https://github.com/nlohmann/json/pull/5234)                                                      | the token buffer is filled only for error messages                                               | −18% |
|                                           | 1     | [#5283](https://github.com/nlohmann/json/pull/5283)                                                      | fast paths for contiguous input                                                                  | −53% |
|                                           | 4     | [#5592](https://github.com/nlohmann/json/pull/5592)                                                      | check for the expected `:` or `,` before the lexer's token switch                                | −11% |
|                                           | 4     | [#5809](https://github.com/nlohmann/json/pull/5809)                                                      | positions derived only on error                                                                  | −23% |
|                                           | 2     | [#5810](https://github.com/nlohmann/json/pull/5810)                                                      | indentation skipped eight bytes at a time                                                        | −9%  |
|                                           | 2     | [#5853](https://github.com/nlohmann/json/pull/5853)                                                      | strings scanned 16 bytes at a time with SSE2 or NEON                                             | −11% |
|                                           | 1     | [#6031](https://github.com/nlohmann/json/pull/6031)                                                      | one loop for parser and lexer on contiguous input                                                | −52% |
| `parse()` `twitter.json`, `std::ifstream` | 1     | [#5828](https://github.com/nlohmann/json/pull/5828)                                                      | scanning the stream's get area in bulk                                                           | −48% |
|                                           | 1     | [#5884](https://github.com/nlohmann/json/pull/5884)                                                      | inline get-area path, binary reads                                                               | −5%  |
| `dump()` `twitter.json`                   | 6     | [#5285](https://github.com/nlohmann/json/pull/5285)                                                      | a write buffer and bulk copies of strings                                                        | −70% |
|                                           | 2     | [#5738](https://github.com/nlohmann/json/pull/5738)                                                      | own float parser, string scan, `\u` table                                                        | −19% |
|                                           | 2     | [#5878](https://github.com/nlohmann/json/pull/5878)                                                      | short strings checked with a table                                                               | −6%  |
|                                           | 2     | [#5883](https://github.com/nlohmann/json/pull/5883)                                                      | strings of 16–32 bytes as two overlapping vectors                                                | −34% |
| `dump()` `canada.json`                    | 6     | [#5285](https://github.com/nlohmann/json/pull/5285)                                                      | a write buffer and bulk copies of strings                                                        | −8%  |
|                                           | 3     | [#5634](https://github.com/nlohmann/json/pull/5634)                                                      | Żmij instead of Grisu2                                                                           | −65% |
| `from_cbor()` `twitter.json`              | 1     | [#5233](https://github.com/nlohmann/json/pull/5233)                                                      | binary strings read in bulk                                                                      | −32% |
|                                           | 4     | [#5501](https://github.com/nlohmann/json/pull/5501)                                                      | the result moved instead of copied                                                               | −33% |
|                                           | U     | [#5185](https://github.com/nlohmann/json/pull/5185), [#5531](https://github.com/nlohmann/json/pull/5531) | UTF-8 validation of every text string                                                            | +37% |
|                                           | U     | [#5746](https://github.com/nlohmann/json/pull/5746)                                                      | the validation made an option ([#5741](https://github.com/nlohmann/json/pull/5741))              | −27% |
|                                           | 4     | [#6028](https://github.com/nlohmann/json/pull/6028)                                                      | binary strings appended without filling them with zeros first                                    | −6%  |
| `to_cbor()` `twitter.json`                | 4     | [#5328](https://github.com/nlohmann/json/pull/5328)                                                      | no temporary `basic_json` per object key (by [@alexprabhat99](https://github.com/alexprabhat99)) | −55% |
|                                           | 6     | [#5824](https://github.com/nlohmann/json/pull/5824)                                                      | a cursor instead of `vector::insert()`                                                           | −38% |
|                                           | 6     | [#5885](https://github.com/nlohmann/json/pull/5885)                                                      | runs of numbers encoded in a loop                                                                | −32% |

The labeled steps of the timeline: the change in time at the first commit of each pull request, against the commit before it. [#5592](https://github.com/nlohmann/json/pull/5592) is by [@mvanslobbe](https://github.com/mvanslobbe).

### D. Algorithmic fixes

| operation                                                                                                                             | 3.12.0   | 3.13.0    | speedup     | cause                                                                  | PR                                                                                                       |
| ------------------------------------------------------------------------------------------------------------------------------------- | -------- | --------- | ----------- | ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `diff()` of an array of 64,000 numbers against an empty array                                                                         | 4,166 ms | 11.1 ms   | 376×        | each `remove` was inserted at the front of the patch                   | [#5461](https://github.com/nlohmann/json/pull/5461)                                                      |
| `diff()` of an array of 20,000 objects against every second one of them                                                               | 132 ms   | 7.17 ms   | 18×         | the same                                                               | [#5461](https://github.com/nlohmann/json/pull/5461)                                                      |
| `parse()` with a callback that rejects half of 32,000 objects                                                                         | 830 ms   | 7.95 ms   | 104×        | each rejected value was searched for from the start of its parent      | [#5457](https://github.com/nlohmann/json/pull/5457)                                                      |
| `<` on two equal values nested 24 levels deep (C++11 to C++17)                                                                        | 54.5 ms  | 0.004 ms  | exponential | `std::vector`'s `<` asks `a < b` and `b < a`, and both recurse         | [#5390](https://github.com/nlohmann/json/pull/5390)                                                      |
| `<` on `citm_catalog.json` and a copy, 10× (C++11 to C++17)                                                                           | 268 ms   | 3.91 ms   | 69×         | the same                                                               | [#5390](https://github.com/nlohmann/json/pull/5390)                                                      |
| `flatten()` of `citm_catalog.json` as `ordered_json`                                                                                  | 257 ms   | 1.60 ms   | 161×        | every new key was looked up linearly                                   | [#5834](https://github.com/nlohmann/json/pull/5834)                                                      |
| `to_bson()` of a value nested 200 levels deep, 100×                                                                                   | 19.9 ms  | 0.399 ms  | 50×         | each document's size was computed by walking everything below it again | [#5553](https://github.com/nlohmann/json/pull/5553), [#5979](https://github.com/nlohmann/json/pull/5979) |
| 100,000 × `push_back()` on an `ordered_json` with [`JSON_DIAGNOSTICS`](https://json.nlohmann.me/api/macros/json_diagnostics/index.md) | 1,525 ms | 0.938 ms  | 1,625×      | every insert re-pointed the parent pointers of all elements            | [#5832](https://github.com/nlohmann/json/pull/5832)                                                      |
| 10,000 × `at(i)` on an `ordered_json` array with `JSON_DIAGNOSTICS`                                                                   | 30.7 ms  | 0.0097 ms | 3,163×      | the same                                                               | [#5832](https://github.com/nlohmann/json/pull/5832)                                                      |

Operations that were quadratic or worse in 3.12.0, timed with both versions (C++17, `-O3`, median of 9 interleaved runs).

### E. Comparison with other libraries

**Method.** The programs are in [`tests/benchmarks/json_view/others`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/json_view/others), whose README lists every variant, the pinned versions and checksums of every library, and the build commands. The libraries: [yyjson](https://github.com/ibireme/yyjson) 0.13.0, [simdjson](https://github.com/simdjson/simdjson) 5.1.1, [sonic-cpp](https://github.com/bytedance/sonic-cpp) 1.0.2, [RapidJSON](https://github.com/Tencent/rapidjson) (master, 24b5e7a, as its last release is from 2016), [Glaze](https://github.com/stephenberry/glaze) 9.1.0, [Boost.JSON](https://github.com/boostorg/json) 1.92, and in Rust [sonic-rs](https://github.com/cloudwego/sonic-rs) 0.5.10, [simd-json](https://github.com/simd-lite/simd-json) 0.19.0 and [serde_json](https://github.com/serde-rs/json) 1.0.154. C++23 with `-O3`; on the Mac Apple clang 21 (the compiler of the current Xcode), on x86-64 GCC 16.2, GCC 13.4 and Clang 23 with `-march=haswell` on Ubuntu 26.04, pinned to one core; Rust 1.100 on the Mac and 1.99 with `-C target-cpu=haswell` on x86-64. Every variant runs in every round, in a different order each round (a shuffle with a fixed seed), each timed call after an untimed one; the time is the best of 2 × 30 rounds on the Mac (1 × 30 for the Rust programs) and 2 × 30 on x86-64 (6 rounds per run for `jeopardy.json`). Boost.JSON uses a monotonic resource and precise number parsing, RapidJSON `kParseFullPrecisionFlag` (except in *validate*, which reads no number), serde_json `float_roundtrip`: every number a library converts has to be exact. That rule, like the others here, is our choice. Between two runs, a C++ library's time relative to `json_document`'s moved by 0.3% at the median and 1.8% at the 95th percentile on the Mac, and by 0.3–0.4% and 2.8–4.0% on x86-64. The x86-64 server is a whole machine rented by the hour (EC2 `c7i.metal-24xl`), so anyone can rerun the comparison on the same hardware.

**Validation levels.** A way validates fully if it rejects all four broken inputs (cut short by one byte, a stray comma, an invalid UTF-8 byte in a string, garbage after the value); "U" accepts the invalid UTF-8 byte; "P" accepts one of the other three. The probes separate the ways that check everything from those that check less; JSONTestSuite is the conformance check. sonic-cpp 1.0.2 does not check UTF-8. RapidJSON does only with `kParseValidateEncodingFlag`, and serde_json reading into `IgnoredAny` or structs from bytes doesn't check the strings it skips, unless the input is checked with `std::str::from_utf8` first; both are shown both ways. simdjson's On-Demand API, Glaze's `lazy_json`, `simdjson::minify()` and Glaze's `minify_json()` don't validate what they skip, Glaze's structs only with `validate_skipped`, and Glaze's generic reader rejects garbage after the value only with `validate_trailing_whitespace` (its strict variants also set `escape_control_characters`, without which it writes control characters unescaped).

**Conformance.** Every *validate* way ran the 318 files of [JSONTestSuite](https://github.com/nst/JSONTestSuite), on the Mac and on x86-64 (GCC 16.2), with 3.13.0. No way rejected a file that must be accepted. Of those that must be rejected, a few got through: `123` followed by a NUL byte in nlohmann/json and RapidJSON (nlohmann/json treats NUL as the end of the input; [`JSON_STRICT_NUL_HANDLING`](https://json.nlohmann.me/api/macros/json_strict_nul_handling/index.md) changes that for `json` and `json_document`), an incomplete UTF-8 byte-order mark in RapidJSON, an invalid `\u` escape in sonic-rs's `IgnoredAny`, and, in 17 files, garbage after the value in Glaze's generic reader without `validate_trailing_whitespace`. sonic-rs, and RapidJSON's SAX reader with GCC 16.2 on x86-64, crash with a stack overflow on the two files nested 100,000 levels deep (arrays, and arrays and objects in turn). The x86-64 server has AVX-512, which simdjson uses through its runtime dispatch even though everything is compiled with `-march=haswell`; the Mac has no AVX-512. yyjson and simdjson are compiled as separate files without link-time optimization, while the header-only libraries inline into the benchmark. Built with link-time optimization, and simdjson as C++23 like the rest, they moved by less than 3% against `json_document` on average (Apple clang and GCC 16, measured on the Mac and on the earlier virtual server).

**Choices.** A library's time is its fastest fully validating way per file; "(U …)", "(P …)" and "(N …)" give a faster way that checks or does less. A cell of the figures is the geometric mean of a library's four times, divided by the smallest such mean in its column. Variants that keep a parser or document across calls are measured but not chosen, and so are in-place ways with the copy made before the timer starts; with every library reused, the first place in each column stays the same. Variants that leave numbers unconverted while reading are chosen where they pass the checks (yyjson's and RapidJSON's raw numbers, Boost.JSON's `number_precision::none`). Variants that write each number by copying its text instead of formatting it (`json_document` with `number_format::source`, yyjson's and RapidJSON's raw numbers) count as doing less, "N": their output keeps the source's spelling of each number. They matter most for `canada.json`. Glaze's `generic` with `double` numbers fails the checks wherever it has to write the 64-bit ids of `twitter.json`. The struct variants of nlohmann/json, Glaze, simdjson, and serde read into the same types; Boost.JSON's `parse_into` has no type that skips a value, so it holds a little more.

The use cases on the x86-64 server with Clang 23. Less is better; hover over or tap a cell for the times and the way.

The use cases on the x86-64 server with GCC 13.4. Less is better; hover over or tap a cell for the times and the way.

Times in µs on the Apple M1 Max

**validate**

| library                           | variant                                                                                                                                                                                     | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`    | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ------------------ | ------------------- |
| **nlohmann/json `json_document`** | accept                                                                                                                                                                                      | 172            | 318                 | 882             | 21,057             | 0.9                 |
| nlohmann/json `json`              | accept                                                                                                                                                                                      | 235            | 460                 | 1,262           | 27,188             | 1.0                 |
| yyjson                            | insitu (copy), read                                                                                                                                                                         | 184            | 486                 | 1,511           | 31,241             | 0.9                 |
| simdjson                          | DOM                                                                                                                                                                                         | 215            | 469                 | 1,919           | 28,942             | 1.1                 |
| sonic-rs (Rust)                   | Value                                                                                                                                                                                       | 331            | 694                 | 1,972           | 31,600             | 1.4                 |
| Glaze                             | validate_json                                                                                                                                                                               | 337            | 870                 | 1,327           | 45,868             | 1.4                 |
| simd-json (Rust)                  | tape (copy)                                                                                                                                                                                 | 295            | 710                 | 2,325           | 38,896             | 1.7                 |
| sonic-cpp                         | Document [U]                                                                                                                                                                                | – (U 387)      | – (U 1,001)         | – (U 2,626)     | – (U 41,613)       | – (U 1.6)           |
| serde_json (Rust)                 | IgnoredAny [U], from_utf8 + IgnoredAny                                                                                                                                                      | 462 (U 355)    | 1,125 (U 1,067)     | 1,552 (U 1,479) | 47,509 (U 45,753)  | 2.1 (U 1.7)         |
| Boost.JSON                        | SAX, SAX (numbers: none)                                                                                                                                                                    | 545            | 1,005               | 1,476           | 54,907             | 2.3                 |
| RapidJSON                         | SAX (default precision), SAX (string stream), SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy) (no encoding check) [U] | 1,323 (U 701)  | 1,413 (U 1,039)     | 2,007           | 135,847 (U 64,883) | 6.1 (U 2.7)         |

**sum**

| library                           | variant                                                                                                      | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json`    | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------ | -------------- | ------------------- | ------------- | ------------------ | ------------------- |
| **nlohmann/json `json_document`** | parse                                                                                                        | 223            | 493                 | 1,847         | 29,284             | 1.2                 |
| yyjson                            | insitu (copy), read                                                                                          | 234            | 580                 | 1,877         | 38,159             | 1.1                 |
| simdjson                          | DOM, On-Demand                                                                                               | 251            | 578                 | 2,415         | 35,238             | 1.3                 |
| nlohmann/json `json`              | sax                                                                                                          | 304            | 602                 | 2,365         | 44,747             | 1.6                 |
| sonic-rs (Rust)                   | visitor                                                                                                      | 372            | 794                 | 2,751         | 42,122             | 1.7                 |
| simd-json (Rust)                  | visitor (copy)                                                                                               | 360            | 876                 | 2,770         | 48,207             | 2.1                 |
| sonic-cpp                         | Document [U]                                                                                                 | – (U 435)      | – (U 1,104)         | – (U 3,016)   | – (U 48,800)       | – (U 1.9)           |
| Boost.JSON                        | SAX                                                                                                          | 548            | 1,023               | 3,105         | 55,450             | 2.3                 |
| serde_json (Rust)                 | visitor                                                                                                      | 680            | 1,269               | 4,868         | 68,714             | 2.6                 |
| Glaze                             | generic (double, strict), lazy_json [P]                                                                      | 994            | 2,103               | 6,373         | 100,106            | 4.9 (P 3.4)         |
| RapidJSON                         | SAX, SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) (no encoding check) [U] | 1,343 (U 747)  | 1,480 (U 1,176)     | 6,558         | 136,110 (U 71,342) | 6.2 (U 2.9)         |

**select**

| library                           | variant                                                                                                                          | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`    | one status (2.5 KB) |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ------------------ | ------------------- |
| **nlohmann/json `json_document`** | parse                                                                                                                            | 183            | 369                 | 954             | 24,767             | 1.0                 |
| yyjson                            | insitu (copy), read (raw numbers)                                                                                                | 193            | 488                 | 1,512           | 32,734             | 1.1                 |
| simdjson                          | DOM, On-Demand (key selectors) [P], On-Demand [P]                                                                                | 197 (P 132)    | 455 (P 360)         | 1,886 (P 565)   | 30,761 (P 19,656)  | 1.2 (P 0.8)         |
| Glaze                             | structs (validate_skipped), structs [P]                                                                                          | 315 (P 243)    | 864 (P 258)         | 1,304 (P 311)   | 46,874 (P 36,868)  | 1.4 (P 1.2)         |
| sonic-rs (Rust)                   | Value                                                                                                                            | 339            | 706                 | 1,970           | 41,209             | 1.7                 |
| sonic-cpp                         | Document [U]                                                                                                                     | – (U 392)      | – (U 1,007)         | – (U 2,610)     | – (U 46,240)       | – (U 1.7)           |
| simd-json (Rust)                  | structs (copy)                                                                                                                   | 371            | 927                 | 2,697           | 57,872             | 2.1                 |
| serde_json (Rust)                 | from_utf8 + structs, structs [U]                                                                                                 | 488 (U 420)    | 1,146 (U 1,105)     | 1,554 (U 1,482) | 63,806             | 2.3 (U 2.0)         |
| Boost.JSON                        | parse, parse_into structs                                                                                                        | 628            | 1,228               | 3,701           | 67,820             | 2.7                 |
| nlohmann/json `json`              | parse, structs (from_json)                                                                                                       | 1,220          | 2,186               | 5,058           | 167,393            | 6.5                 |
| RapidJSON                         | Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,338 (U 702)  | 1,590 (U 1,163)     | 6,847           | 145,730 (U 67,785) | 6.6 (U 2.7)         |

**edit**

| library                           | variant                                                                                                                                    | `twitter.json`  | `citm_catalog.json` | `canada.json`   | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------- | ------------------- | --------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | editable, editable (source numbers) [N]                                                                                                    | 289             | 559                 | 2,751 (N 1,458) | 57,782              | 1.9                 |
| yyjson                            | insitu (copy) + mut copy                                                                                                                   | 442             | 919                 | 3,697           | 84,704              | 2.5                 |
| sonic-cpp                         | Document [U]                                                                                                                               | – (U 493)       | – (U 1,238)         | – (U 5,638)     | – (U 63,424)        | – (U 2.6)           |
| sonic-rs (Rust)                   | Value                                                                                                                                      | 644             | 1,278               | 4,483           | 144,174             | 3.9                 |
| simd-json (Rust)                  | borrowed (copy), owned (copy)                                                                                                              | 957             | 2,138               | 7,802           | 110,563             | 5.5                 |
| nlohmann/json `json`              | ordered_json, parse                                                                                                                        | 1,049           | 2,011               | 7,230           | 159,190             | 5.8                 |
| Boost.JSON                        | parse                                                                                                                                      | 1,384           | 2,031               | 6,633           | 158,522             | 6.6                 |
| Glaze                             | generic (strict), generic [P]                                                                                                              | 1,567           | 3,308               | 11,120          | 179,741             | 8.4                 |
| RapidJSON                         | Document, Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,950 (U 1,376) | 2,417 (U 1,989)     | 13,753          | 224,154 (U 148,747) | 10.5 (U 6.6)        |
| serde_json (Rust)                 | Value                                                                                                                                      | 2,051           | 3,368               | 9,773           | 274,716             | 9.6                 |

**minify**

| library                           | variant                                                                                                                                                                       | `twitter.json`  | `citm_catalog.json` | `canada.json`       | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | ------------------- | ------------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N]                                                                                                                               | 264 (N 253)     | 492                 | 2,574 (N 1,317)     | 37,755              | 1.5 (N 1.4)         |
| yyjson                            | insitu (copy) + write, read (raw numbers) + write [N], read + write                                                                                                           | 296             | 652                 | 3,223 (N 2,518)     | 50,923              | 1.6                 |
| simdjson                          | DOM + to_string, minify [P]                                                                                                                                                   | 431 (P 62.6)    | 882 (P 171)         | 5,126 (P 227)       | 61,068 (P 5,755)    | 2.4 (P 0.3)         |
| sonic-cpp                         | Document + Serialize [U]                                                                                                                                                      | – (U 500)       | – (U 1,234)         | – (U 5,637)         | – (U 60,934)        | – (U 2.5)           |
| sonic-rs (Rust)                   | Value                                                                                                                                                                         | 555             | 1,152               | 4,460               | 66,079              | 3.0                 |
| simd-json (Rust)                  | borrowed (copy)                                                                                                                                                               | 976             | 2,123               | 7,795               | 109,062             | 5.6                 |
| Boost.JSON                        | parse + serialize                                                                                                                                                             | 1,412           | 2,022               | 6,629               | 154,606             | 6.8                 |
| nlohmann/json `json`              | parse + dump                                                                                                                                                                  | 1,461           | 2,421               | 7,249               | 184,056             | 7.7                 |
| RapidJSON                         | Document + Writer, SAX to Writer, SAX to Writer (raw numbers) (no encoding check) [U N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,508 (U 1,057) | 1,843 (U 1,518)     | 14,338 (U N 10,866) | 173,800 (U 124,050) | 8.1 (U 5.1)         |
| Glaze                             | generic (strict), minify_json [P]                                                                                                                                             | 1,541 (P 286)   | 3,276 (P 740)       | 11,114 (P 1,705)    | 170,224 (P 39,894)  | 8.1 (P 1.4)         |
| serde_json (Rust)                 | Value                                                                                                                                                                         | 2,042           | 3,304               | 9,772               | 234,722             | 9.6                 |

**write**

| library                           | variant                         | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
| --------------------------------- | ------------------------------- | -------------- | ------------------- | ------------- | --------------- | ------------------- |
| **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 77.5           | 130 (N 124)         | 1,648 (N 371) | 14,768          | 0.5                 |
| yyjson                            | write                           | 103            | 167                 | 1,748         | 19,999          | 0.7                 |
| sonic-cpp                         | Serialize                       | 107            | 225                 | 3,104         | 19,753          | 0.8                 |
| nlohmann/json `json`              | dump                            | 207            | 276                 | 2,201         | 30,522          | 1.1                 |
| Glaze                             | generic                         | 214            | 468                 | 1,730         | 33,750          | 1.3                 |
| simdjson                          | to_string                       | 198            | 387                 | 3,277         | 32,090          | 1.3                 |
| sonic-rs (Rust)                   | Value                           | 220            | 459                 | 2,445         | 34,876          | 1.5                 |
| simd-json (Rust)                  | borrowed                        | 368            | 492                 | 2,759         | 48,934          | 1.8                 |
| serde_json (Rust)                 | Value                           | 334            | 483                 | 2,266         | 52,392          | 2.1                 |
| Boost.JSON                        | serialize                       | 507            | 506                 | 2,929         | 63,157          | 2.9                 |
| RapidJSON                         | Writer                          | 604            | 822                 | 7,004         | 81,714          | 3.9                 |

Times in µs on x86-64 with GCC 16.2

**validate**

| library                           | variant                                                                                                                                                                  | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`   | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------- | ------------------- | --------------- | ----------------- | ------------------- |
| **nlohmann/json `json_document`** | accept                                                                                                                                                                   | 163            | 312                 | 663             | 22,947            | 0.8                 |
| nlohmann/json `json`              | accept                                                                                                                                                                   | 220            | 497                 | 1,270           | 24,370            | 0.8                 |
| simdjson                          | DOM                                                                                                                                                                      | 123            | 318                 | 1,623           | 47,971            | 0.7                 |
| sonic-rs (Rust)                   | IgnoredAny, Value                                                                                                                                                        | 285            | 593                 | 1,263           | 34,643            | 1.2                 |
| yyjson                            | insitu (copy), read, read (raw numbers)                                                                                                                                  | 201            | 571                 | 1,474           | 65,726            | 0.7                 |
| sonic-cpp                         | Document [U]                                                                                                                                                             | – (U 250)      | – (U 608)           | – (U 1,905)     | – (U 49,259)      | – (U 0.9)           |
| Boost.JSON                        | SAX, SAX (numbers: none)                                                                                                                                                 | 453            | 673                 | 1,102           | 40,826            | 1.6                 |
| Glaze                             | validate_json                                                                                                                                                            | 364            | 813                 | 1,374           | 45,568            | 1.4                 |
| serde_json (Rust)                 | IgnoredAny [U], from_utf8 + IgnoredAny                                                                                                                                   | 390 (U 263)    | 986 (U 839)         | 1,560 (U 1,434) | 33,730 (U 31,073) | 1.4 (U 1.1)         |
| simd-json (Rust)                  | tape (copy)                                                                                                                                                              | 336            | 911                 | 2,688           | 107,850           | 1.7                 |
| RapidJSON                         | SAX (default precision) (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], SAX (string stream, default precision), insitu (copy) | 733 (U 538)    | 834 (U 670)         | 2,115           | 73,987 (U 62,416) | 2.6 (U 1.8)         |

**sum**

| library                           | variant                                                                                                      | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json`   | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------ | -------------- | ------------------- | ------------- | ----------------- | ------------------- |
| simdjson                          | On-Demand                                                                                                    | 159            | 409                 | 1,846         | 40,771            | 0.9                 |
| **nlohmann/json `json_document`** | parse                                                                                                        | 212            | 532                 | 1,880         | 34,645            | 1.2                 |
| nlohmann/json `json`              | sax                                                                                                          | 269            | 595                 | 2,165         | 38,198            | 1.2                 |
| sonic-rs (Rust)                   | visitor                                                                                                      | 303            | 621                 | 2,675         | 32,295            | 1.3                 |
| yyjson                            | insitu (copy), read                                                                                          | 242            | 678                 | 2,269         | 71,667            | 1.0                 |
| sonic-cpp                         | Document [U]                                                                                                 | – (U 288)      | – (U 742)           | – (U 2,259)   | – (U 57,667)      | – (U 1.2)           |
| Boost.JSON                        | SAX                                                                                                          | 454            | 683                 | 2,992         | 40,898            | 1.6                 |
| simd-json (Rust)                  | visitor (copy)                                                                                               | 397            | 1,027               | 3,164         | 117,681           | 2.1                 |
| serde_json (Rust)                 | visitor                                                                                                      | 776            | 1,232               | 4,779         | 70,724            | 2.5                 |
| RapidJSON                         | SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 763 (U 534)    | 868 (U 751)         | 6,142         | 77,754 (U 67,048) | 2.9 (U 2.0)         |
| Glaze                             | generic (double) [P], generic (double, strict), lazy_json [P]                                                | 1,333          | 2,220               | 5,293         | 131,617           | 4.8 (P 3.5)         |

**select**

| library                           | variant                                                                                                                                                                                                                                    | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`   | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------- | ------------------- | --------------- | ----------------- | ------------------- |
| **nlohmann/json `json_document`** | parse, structs (from_json)                                                                                                                                                                                                                 | 174            | 395                 | 689             | 36,502            | 1.0                 |
| simdjson                          | DOM, On-Demand (key selectors) [P], On-Demand [P]                                                                                                                                                                                          | 130 (P 72.2)   | 325 (P 229)         | 1,624 (P 280)   | 56,438 (P 19,577) | 0.9 (P 0.5)         |
| sonic-rs (Rust)                   | Value, structs                                                                                                                                                                                                                             | 295            | 614                 | 1,263           | 40,564            | 1.2                 |
| yyjson                            | insitu (copy), read (raw numbers)                                                                                                                                                                                                          | 202            | 574                 | 1,487           | 71,477            | 0.8                 |
| sonic-cpp                         | Document [U]                                                                                                                                                                                                                               | – (U 254)      | – (U 616)           | – (U 1,899)     | – (U 57,676)      | – (U 1.0)           |
| Glaze                             | structs (validate_skipped), structs [P]                                                                                                                                                                                                    | 328 (P 207)    | 845 (P 214)         | 1,372 (P 263)   | 46,615 (P 34,360) | 1.2 (P 0.9)         |
| serde_json (Rust)                 | from_utf8 + structs, structs [U]                                                                                                                                                                                                           | 433 (U 368)    | 1,058 (U 918)       | 1,562 (U 1,444) | 53,949            | 1.7                 |
| Boost.JSON                        | parse, parse_into structs                                                                                                                                                                                                                  | 508            | 725                 | 3,375           | 53,834            | 2.1                 |
| simd-json (Rust)                  | structs (copy)                                                                                                                                                                                                                             | 400            | 1,119               | 3,106           | 132,452           | 2.1                 |
| RapidJSON                         | Document (no encoding check) [U], Document (raw numbers), Document (raw numbers) (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 733 (U 647)    | 989 (U 953)         | 5,198           | 86,590 (U 83,219) | 2.9 (U 2.1)         |
| nlohmann/json `json`              | parse, structs (from_json)                                                                                                                                                                                                                 | 1,726          | 2,654               | 4,948           | 234,195           | 8.2                 |

**edit**

| library                           | variant                                                                                                                                                            | `twitter.json`  | `citm_catalog.json` | `canada.json`   | `jeopardy.json` | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------- | ------------------- | --------------- | --------------- | ------------------- |
| **nlohmann/json `json_document`** | editable, editable (source numbers) [N]                                                                                                                            | 284             | 602                 | 2,915 (N 1,200) | 92,746          | 1.8                 |
| sonic-cpp                         | Document [U]                                                                                                                                                       | – (U 363)       | – (U 915)           | – (U 5,185)     | – (U 97,416)    | – (U 1.7)           |
| yyjson                            | insitu (copy) + mut copy, mut copy                                                                                                                                 | 475             | 1,045               | 4,382           | 170,392         | 2.1                 |
| sonic-rs (Rust)                   | Value                                                                                                                                                              | 686             | 1,401               | 4,697           | 245,456         | 4.2                 |
| Boost.JSON                        | parse                                                                                                                                                              | 966             | 1,251               | 6,572           | 184,560         | 4.2                 |
| RapidJSON                         | Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,292 (U 1,118) | 1,565               | 13,244          | 175,163         | 5.0 (U 4.2)         |
| simd-json (Rust)                  | borrowed (copy), owned (copy)                                                                                                                                      | 1,220           | 2,646               | 9,021           | 223,389         | 5.7                 |
| nlohmann/json `json`              | ordered_json                                                                                                                                                       | 1,311           | 2,480               | 7,062           | 350,036         | 5.8                 |
| Glaze                             | generic (strict), generic [P]                                                                                                                                      | 2,019           | 3,572               | 11,990          | 351,612         | 8.6                 |
| serde_json (Rust)                 | Value                                                                                                                                                              | 2,456           | 3,588               | 10,300          | 390,884         | 9.6                 |

**minify**

| library                           | variant                                                                                                                                                      | `twitter.json` | `citm_catalog.json` | `canada.json`    | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------- | ------------------- | ---------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N]                                                                                                              | 254            | 548                 | 2,761 (N 1,267)  | 64,556              | 1.5                 |
| yyjson                            | insitu (copy) + write, read (raw numbers) + write [N], read + write                                                                                          | 350            | 781                 | 3,886 (N 2,002)  | 107,934             | 1.6                 |
| sonic-cpp                         | Document + Serialize [U]                                                                                                                                     | – (U 377)      | – (U 916)           | – (U 5,234)      | – (U 86,261)        | – (U 1.7)           |
| simdjson                          | DOM + to_string, minify [P]                                                                                                                                  | 317 (P 28.4)   | 654 (P 73.8)        | 5,275 (P 142)    | 139,391 (P 18,488)  | 1.8 (P 0.1)         |
| sonic-rs (Rust)                   | Value                                                                                                                                                        | 522            | 1,175               | 4,640            | 113,458             | 2.9                 |
| Boost.JSON                        | parse + serialize                                                                                                                                            | 979            | 1,232               | 6,566            | 166,601             | 4.3                 |
| RapidJSON                         | SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,023 (U 815)  | 1,175 (U 1,109)     | 12,689 (N 5,981) | 143,316 (U 131,232) | 4.3 (U 3.5)         |
| simd-json (Rust)                  | borrowed (copy)                                                                                                                                              | 1,217          | 2,595               | 9,020            | 215,386             | 5.7                 |
| nlohmann/json `json`              | parse + dump                                                                                                                                                 | 2,059          | 2,976               | 7,193            | 272,648             | 9.7                 |
| Glaze                             | generic (strict), minify_json [P]                                                                                                                            | 1,964 (P 265)  | 3,506 (P 754)       | 11,979 (P 1,645) | 258,721 (P 52,236)  | 8.3 (P 1.3)         |
| serde_json (Rust)                 | Value                                                                                                                                                        | 2,427          | 3,664               | 10,128           | 272,783             | 9.6                 |

**write**

| library                           | variant                         | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
| --------------------------------- | ------------------------------- | -------------- | ------------------- | ------------- | --------------- | ------------------- |
| **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 80.8           | 154                 | 2,056 (N 562) | 33,315          | 0.5                 |
| yyjson                            | write                           | 131            | 199                 | 2,022         | 39,589          | 0.8                 |
| sonic-cpp                         | Serialize                       | 124            | 290                 | 3,267         | 31,746          | 0.7                 |
| simdjson                          | to_string                       | 171            | 322                 | 3,715         | 82,494          | 0.9                 |
| nlohmann/json `json`              | dump                            | 277            | 358                 | 2,240         | 73,159          | 1.0                 |
| sonic-rs (Rust)                   | Value                           | 228            | 526                 | 2,460         | 51,314          | 1.3                 |
| Boost.JSON                        | serialize                       | 242            | 416                 | 3,182         | 71,435          | 1.3                 |
| Glaze                             | generic, generic (strict)       | 265            | 428                 | 2,403         | 72,007          | 1.4                 |
| simd-json (Rust)                  | borrowed                        | 393            | 523                 | 3,159         | 59,009          | 1.5                 |
| serde_json (Rust)                 | Value                           | 408            | 610                 | 2,435         | 73,915          | 2.1                 |
| RapidJSON                         | Writer                          | 439            | 479                 | 6,593         | 85,816          | 2.5                 |

Times in µs on x86-64 with GCC 13.4

**validate**

| library                           | variant                                                                                                                                                                                        | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`   | one status (2.5 KB) |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ----------------- | ------------------- |
| **nlohmann/json `json_document`** | accept                                                                                                                                                                                         | 164            | 320                 | 701             | 22,729            | 0.8                 |
| nlohmann/json `json`              | accept                                                                                                                                                                                         | 205            | 421                 | 1,350           | 23,900            | 0.8                 |
| simdjson                          | DOM                                                                                                                                                                                            | 130            | 336                 | 1,617           | 48,471            | 0.8                 |
| sonic-rs (Rust)                   | IgnoredAny, Value                                                                                                                                                                              | 285            | 593                 | 1,263           | 34,643            | 1.2                 |
| yyjson                            | insitu (copy), read, read (raw numbers)                                                                                                                                                        | 212            | 554                 | 1,471           | 67,859            | 0.9                 |
| sonic-cpp                         | Document [U]                                                                                                                                                                                   | – (U 259)      | – (U 639)           | – (U 1,974)     | – (U 50,667)      | – (U 1.0)           |
| Boost.JSON                        | SAX, SAX (numbers: none)                                                                                                                                                                       | 470            | 679                 | 1,114           | 42,093            | 1.7                 |
| Glaze                             | validate_json                                                                                                                                                                                  | 362            | 946                 | 1,226           | 47,242            | 1.4                 |
| serde_json (Rust)                 | IgnoredAny [U], from_utf8 + IgnoredAny                                                                                                                                                         | 390 (U 263)    | 986 (U 839)         | 1,560 (U 1,434) | 33,730 (U 31,073) | 1.4 (U 1.1)         |
| simd-json (Rust)                  | tape (copy)                                                                                                                                                                                    | 336            | 911                 | 2,688           | 107,850           | 1.7                 |
| RapidJSON                         | SAX (default precision), SAX (default precision) (no encoding check) [U], SAX (string stream, default precision) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 731 (U 616)    | 972 (U 805)         | 2,322           | 83,445 (U 79,113) | 2.5 (U 2.1)         |

**sum**

| library                           | variant                                                                                                                                             | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`   | one status (2.5 KB) |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ----------------- | ------------------- |
| simdjson                          | On-Demand                                                                                                                                           | 164            | 374                 | 1,678           | 40,872            | 0.9                 |
| **nlohmann/json `json_document`** | parse                                                                                                                                               | 215            | 526                 | 1,940           | 34,668            | 1.2                 |
| nlohmann/json `json`              | sax                                                                                                                                                 | 237            | 546                 | 2,142           | 34,221            | 1.2                 |
| sonic-rs (Rust)                   | visitor                                                                                                                                             | 303            | 621                 | 2,675           | 32,295            | 1.3                 |
| sonic-cpp                         | Document [U]                                                                                                                                        | – (U 293)      | – (U 760)           | – (U 2,373)     | – (U 58,809)      | – (U 1.1)           |
| yyjson                            | insitu (copy), read                                                                                                                                 | 249            | 662                 | 2,428           | 74,248            | 1.1                 |
| Boost.JSON                        | SAX                                                                                                                                                 | 472            | 687                 | 3,029           | 42,686            | 1.7                 |
| simd-json (Rust)                  | visitor (copy)                                                                                                                                      | 397            | 1,027               | 3,164           | 117,681           | 2.1                 |
| serde_json (Rust)                 | visitor                                                                                                                                             | 776            | 1,232               | 4,779           | 70,724            | 2.5                 |
| RapidJSON                         | SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 769 (U 614)    | 1,085 (U 840)       | 6,914           | 89,579 (U 83,507) | 2.7 (U 2.3)         |
| Glaze                             | generic (double) [P], generic (double, strict), lazy_json [P]                                                                                       | 1,344          | 2,415               | 5,798 (P 5,498) | 141,616           | 4.8 (P 3.6)         |

**select**

| library                           | variant                                                                                                                      | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`   | one status (2.5 KB) |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ----------------- | ------------------- |
| **nlohmann/json `json_document`** | parse                                                                                                                        | 175            | 413                 | 728             | 36,435            | 1.0                 |
| simdjson                          | DOM, On-Demand [P]                                                                                                           | 140 (P 73.6)   | 343 (P 229)         | 1,618 (P 283)   | 56,522 (P 19,712) | 0.9 (P 0.5)         |
| sonic-rs (Rust)                   | Value, structs                                                                                                               | 295            | 614                 | 1,263           | 40,564            | 1.2                 |
| yyjson                            | insitu (copy), read (raw numbers)                                                                                            | 210            | 557                 | 1,469           | 73,810            | 1.0                 |
| Glaze                             | structs (validate_skipped), structs [P]                                                                                      | 306 (P 207)    | 839 (P 224)         | 1,255 (P 263)   | 47,341 (P 34,701) | 1.2 (P 0.9)         |
| sonic-cpp                         | Document [U]                                                                                                                 | – (U 256)      | – (U 639)           | – (U 1,982)     | – (U 59,094)      | – (U 1.0)           |
| serde_json (Rust)                 | from_utf8 + structs, structs [U]                                                                                             | 433 (U 368)    | 1,058 (U 918)       | 1,562 (U 1,444) | 53,949            | 1.7                 |
| Boost.JSON                        | parse, parse_into structs                                                                                                    | 501            | 740                 | 3,520           | 55,075            | 2.3                 |
| simd-json (Rust)                  | structs (copy)                                                                                                               | 400            | 1,119               | 3,106           | 132,452           | 2.1                 |
| RapidJSON                         | Document (raw numbers), Document (raw numbers) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 731 (U 682)    | 981                 | 5,811 (U 5,386) | 90,534 (U 86,922) | 2.6 (U 2.2)         |
| nlohmann/json `json`              | parse, structs (from_json)                                                                                                   | 1,739          | 2,709               | 5,237           | 236,774           | 8.4                 |

**edit**

| library                           | variant                                                                                                                                                            | `twitter.json`  | `citm_catalog.json` | `canada.json`   | `jeopardy.json` | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------- | ------------------- | --------------- | --------------- | ------------------- |
| **nlohmann/json `json_document`** | editable, editable (source numbers) [N]                                                                                                                            | 284             | 614                 | 3,027 (N 1,356) | 92,146          | 1.8                 |
| sonic-cpp                         | Document [U]                                                                                                                                                       | – (U 386)       | – (U 959)           | – (U 5,427)     | – (U 100,152)   | – (U 1.8)           |
| yyjson                            | insitu (copy) + mut copy, mut copy                                                                                                                                 | 500             | 1,035               | 4,704           | 171,425         | 2.3                 |
| sonic-rs (Rust)                   | Value                                                                                                                                                              | 686             | 1,401               | 4,697           | 245,456         | 4.2                 |
| Boost.JSON                        | parse                                                                                                                                                              | 1,033           | 1,416               | 6,833           | 192,402         | 4.7                 |
| RapidJSON                         | Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,237 (U 1,112) | 1,497               | 13,755          | 177,104         | 4.7 (U 4.3)         |
| simd-json (Rust)                  | borrowed (copy), owned (copy)                                                                                                                                      | 1,220           | 2,646               | 9,021           | 223,389         | 5.7                 |
| nlohmann/json `json`              | ordered_json, parse                                                                                                                                                | 1,362           | 2,495               | 7,565           | 352,976         | 6.2                 |
| Glaze                             | generic (strict), generic [P]                                                                                                                                      | 2,004           | 3,548               | 12,692          | 354,108         | 8.4                 |
| serde_json (Rust)                 | Value                                                                                                                                                              | 2,456           | 3,588               | 10,300          | 390,884         | 9.6                 |

**minify**

| library                           | variant                                                                                                                                                                     | `twitter.json` | `citm_catalog.json` | `canada.json`    | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | ---------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N]                                                                                                                             | 256            | 563                 | 2,856 (N 1,246)  | 63,980              | 1.5                 |
| yyjson                            | insitu (copy) + write, read (raw numbers) + write [N], read + write                                                                                                         | 340            | 727                 | 4,210 (N 1,933)  | 108,976             | 1.7                 |
| simdjson                          | DOM + to_string, minify [P]                                                                                                                                                 | 320 (P 28.7)   | 672 (P 73.7)        | 4,878 (P 142)    | 138,735 (P 18,326)  | 1.8 (P 0.1)         |
| sonic-cpp                         | Document + Serialize [U]                                                                                                                                                    | – (U 391)      | – (U 962)           | – (U 5,459)      | – (U 88,669)        | – (U 1.8)           |
| sonic-rs (Rust)                   | Value                                                                                                                                                                       | 522            | 1,175               | 4,640            | 113,458             | 2.9                 |
| Boost.JSON                        | parse + serialize                                                                                                                                                           | 1,042          | 1,406               | 6,832            | 175,142             | 4.9                 |
| simd-json (Rust)                  | borrowed (copy)                                                                                                                                                             | 1,217          | 2,595               | 9,020            | 215,386             | 5.7                 |
| RapidJSON                         | SAX to Writer, SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,330 (U 931)  | 1,459 (U 1,203)     | 13,221 (N 6,153) | 206,105 (U 152,201) | 7.2 (U 4.2)         |
| nlohmann/json `json`              | parse + dump                                                                                                                                                                | 2,056          | 3,061               | 7,531            | 274,445             | 9.9                 |
| Glaze                             | generic (strict), minify_json [P]                                                                                                                                           | 1,950 (P 284)  | 3,490 (P 830)       | 12,645 (P 1,503) | 261,812 (P 53,674)  | 7.9 (P 1.3)         |
| serde_json (Rust)                 | Value                                                                                                                                                                       | 2,427          | 3,664               | 10,128           | 272,783             | 9.6                 |

**write**

| library                           | variant                         | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
| --------------------------------- | ------------------------------- | -------------- | ------------------- | ------------- | --------------- | ------------------- |
| **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 79.9           | 152                 | 2,121 (N 508) | 32,964          | 0.5                 |
| yyjson                            | write                           | 111            | 169                 | 2,181         | 38,928          | 0.7                 |
| sonic-cpp                         | Serialize                       | 129            | 300                 | 3,431         | 32,664          | 0.7                 |
| simdjson                          | to_string                       | 169            | 324                 | 3,324         | 81,153          | 0.9                 |
| Glaze                             | generic                         | 197            | 394                 | 2,355         | 73,061          | 0.9                 |
| nlohmann/json `json`              | dump                            | 267            | 366                 | 2,324         | 72,647          | 1.0                 |
| sonic-rs (Rust)                   | Value                           | 228            | 526                 | 2,460         | 51,314          | 1.3                 |
| Boost.JSON                        | serialize                       | 269            | 542                 | 3,296         | 73,614          | 1.5                 |
| simd-json (Rust)                  | borrowed                        | 393            | 523                 | 3,159         | 59,009          | 1.5                 |
| serde_json (Rust)                 | Value                           | 408            | 610                 | 2,435         | 73,915          | 2.1                 |
| RapidJSON                         | Writer                          | 369            | 490                 | 6,612         | 79,360          | 2.2                 |

Times in µs on x86-64 with Clang 23

**validate**

| library                           | variant                                                                                                                                                                                                                 | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`    | one status (2.5 KB) |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ------------------ | ------------------- |
| **nlohmann/json `json_document`** | accept                                                                                                                                                                                                                  | 157            | 302                 | 701             | 22,783             | 0.8                 |
| nlohmann/json `json`              | accept                                                                                                                                                                                                                  | 213            | 478                 | 1,175           | 24,995             | 0.9                 |
| simdjson                          | DOM                                                                                                                                                                                                                     | 127            | 344                 | 1,708           | 49,372             | 0.8                 |
| sonic-rs (Rust)                   | IgnoredAny, Value                                                                                                                                                                                                       | 285            | 593                 | 1,263           | 34,643             | 1.2                 |
| yyjson                            | insitu (copy), read, read (raw numbers)                                                                                                                                                                                 | 204            | 532                 | 1,450           | 69,607             | 0.9                 |
| sonic-cpp                         | Document [U]                                                                                                                                                                                                            | – (U 243)      | – (U 570)           | – (U 1,772)     | – (U 51,127)       | – (U 1.0)           |
| Boost.JSON                        | SAX, SAX (numbers: none)                                                                                                                                                                                                | 395            | 672                 | 1,145           | 40,192             | 1.3                 |
| Glaze                             | validate_json                                                                                                                                                                                                           | 334            | 748                 | 1,109           | 44,701             | 1.4                 |
| serde_json (Rust)                 | IgnoredAny [U], from_utf8 + IgnoredAny                                                                                                                                                                                  | 390 (U 263)    | 986 (U 839)         | 1,560 (U 1,434) | 33,730 (U 31,073)  | 1.4 (U 1.1)         |
| simd-json (Rust)                  | tape (copy)                                                                                                                                                                                                             | 336            | 911                 | 2,688           | 107,850            | 1.7                 |
| RapidJSON                         | SAX, SAX (default precision), SAX (default precision) (no encoding check) [U], SAX (raw numbers), SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy) | 976 (U 578)    | 895 (U 689)         | 2,088           | 124,651 (U 92,751) | 4.3 (U 2.3)         |

**sum**

| library                           | variant                                                                                                           | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | ------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | parse                                                                                                             | 206            | 493                 | 1,912         | 34,409              | 1.1                 |
| nlohmann/json `json`              | sax                                                                                                               | 248            | 608                 | 2,133         | 34,726              | 1.2                 |
| simdjson                          | DOM                                                                                                               | 174            | 485                 | 2,186         | 58,821              | 1.1                 |
| sonic-rs (Rust)                   | visitor                                                                                                           | 303            | 621                 | 2,675         | 32,295              | 1.3                 |
| sonic-cpp                         | Document [U]                                                                                                      | – (U 277)      | – (U 689)           | – (U 2,183)   | – (U 59,542)        | – (U 1.3)           |
| yyjson                            | insitu (copy), read                                                                                               | 244            | 654                 | 2,177         | 76,046              | 1.2                 |
| Boost.JSON                        | SAX                                                                                                               | 392            | 674                 | 3,408         | 39,724              | 1.3                 |
| simd-json (Rust)                  | visitor (copy)                                                                                                    | 397            | 1,027               | 3,164         | 117,681             | 2.1                 |
| serde_json (Rust)                 | visitor                                                                                                           | 776            | 1,232               | 4,779         | 70,724              | 2.5                 |
| RapidJSON                         | SAX, SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 969 (U 634)    | 1,038 (U 774)       | 6,609         | 131,699 (U 95,769)  | 4.7 (U 2.5)         |
| Glaze                             | generic (double) [P], generic (double, strict), lazy_json [P]                                                     | 1,373          | 2,410               | 6,021         | 141,329 (P 122,351) | 5.1 (P 3.2)         |

**select**

| library                           | variant                                                                                                                                                                  | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------- | ------------------- | --------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | parse, structs (from_json)                                                                                                                                               | 169            | 385                 | 725             | 35,844              | 1.0                 |
| simdjson                          | DOM, On-Demand (key selectors) [P], On-Demand [P]                                                                                                                        | 139 (P 69.9)   | 350 (P 219)         | 1,708 (P 266)   | 57,216 (P 19,582)   | 0.9 (P 0.5)         |
| sonic-rs (Rust)                   | Value, structs                                                                                                                                                           | 295            | 614                 | 1,263           | 40,564              | 1.2                 |
| yyjson                            | insitu (copy), read (raw numbers)                                                                                                                                        | 201            | 538                 | 1,456           | 75,679              | 1.0                 |
| Glaze                             | structs (validate_skipped), structs [P]                                                                                                                                  | 303 (P 201)    | 774 (P 229)         | 1,103 (P 277)   | 47,164 (P 35,721)   | 1.2 (P 0.9)         |
| sonic-cpp                         | Document [U]                                                                                                                                                             | – (U 242)      | – (U 573)           | – (U 1,767)     | – (U 59,643)        | – (U 1.0)           |
| serde_json (Rust)                 | from_utf8 + structs, structs [U]                                                                                                                                         | 433 (U 368)    | 1,058 (U 918)       | 1,562 (U 1,444) | 53,949              | 1.7                 |
| Boost.JSON                        | parse, parse_into structs                                                                                                                                                | 425            | 712                 | 3,830           | 53,572              | 1.8                 |
| simd-json (Rust)                  | structs (copy)                                                                                                                                                           | 400            | 1,119               | 3,106           | 132,452             | 2.1                 |
| RapidJSON                         | Document, Document (no encoding check) [U], Document (raw numbers), Document (raw numbers) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,068 (U 700)  | 1,162 (U 906)       | 5,227           | 152,944 (U 112,638) | 4.4 (U 2.8)         |
| nlohmann/json `json`              | parse, structs (from_json)                                                                                                                                               | 1,844          | 2,801               | 5,193           | 254,236             | 9.3                 |

**edit**

| library                           | variant                                                                                                                                                                      | `twitter.json` | `citm_catalog.json` | `canada.json`   | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | --------------- | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | editable, editable (source numbers) [N]                                                                                                                                      | 277            | 612                 | 2,986 (N 1,383) | 92,460              | 1.8 (N 1.7)         |
| sonic-cpp                         | Document [U]                                                                                                                                                                 | – (U 351)      | – (U 862)           | – (U 5,344)     | – (U 96,906)        | – (U 1.7)           |
| yyjson                            | insitu (copy) + mut copy, mut copy                                                                                                                                           | 487            | 1,025               | 4,287           | 176,764             | 2.4                 |
| sonic-rs (Rust)                   | Value                                                                                                                                                                        | 686            | 1,401               | 4,697           | 245,456             | 4.2                 |
| Boost.JSON                        | parse                                                                                                                                                                        | 966            | 1,294               | 7,021           | 192,844             | 4.4                 |
| simd-json (Rust)                  | borrowed (copy), owned (copy)                                                                                                                                                | 1,220          | 2,646               | 9,021           | 223,389             | 5.7                 |
| RapidJSON                         | Document, Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,346 (U 988)  | 1,614 (U 1,387)     | 13,312          | 229,832 (U 191,375) | 6.7 (U 4.6)         |
| nlohmann/json `json`              | ordered_json, parse                                                                                                                                                          | 1,340          | 2,650               | 8,525           | 361,528             | 6.0                 |
| serde_json (Rust)                 | Value                                                                                                                                                                        | 2,456          | 3,588               | 10,300          | 390,884             | 9.6                 |
| Glaze                             | generic (strict), generic [P]                                                                                                                                                | 2,237          | 4,175               | 15,227          | 377,345             | 9.9                 |

**minify**

| library                           | variant                                                                                                                                                                                           | `twitter.json` | `citm_catalog.json` | `canada.json`      | `jeopardy.json`     | one status (2.5 KB) |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- | ------------------- | ------------------ | ------------------- | ------------------- |
| **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N]                                                                                                                                                   | 253            | 538                 | 2,712 (N 1,341)    | 63,269              | 1.4                 |
| yyjson                            | insitu (copy) + write, read (raw numbers) + write [N], read + write                                                                                                                               | 366            | 741                 | 3,743 (N 2,011)    | 113,613             | 1.9                 |
| sonic-cpp                         | Document + Serialize [U]                                                                                                                                                                          | – (U 366)      | – (U 847)           | – (U 5,393)        | – (U 86,943)        | – (U 1.7)           |
| simdjson                          | DOM + to_string, minify [P]                                                                                                                                                                       | 338 (P 25.7)   | 713 (P 67.8)        | 4,914 (P 142)      | 140,885 (P 18,500)  | 2.0 (P 0.1)         |
| sonic-rs (Rust)                   | Value                                                                                                                                                                                             | 522            | 1,175               | 4,640              | 113,458             | 2.9                 |
| Boost.JSON                        | parse + serialize                                                                                                                                                                                 | 976            | 1,282               | 7,021              | 175,054             | 4.5                 |
| simd-json (Rust)                  | borrowed (copy)                                                                                                                                                                                   | 1,217          | 2,595               | 9,020              | 215,386             | 5.7                 |
| RapidJSON                         | SAX to Writer, SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) (no encoding check) [U N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,193 (U 846)  | 1,382 (U 1,093)     | 13,210 (U N 6,204) | 218,863 (U 155,663) | 7.3 (U 5.0)         |
| nlohmann/json `json`              | parse + dump                                                                                                                                                                                      | 2,142          | 3,126               | 8,542              | 278,882             | 10.9                |
| serde_json (Rust)                 | Value                                                                                                                                                                                             | 2,427          | 3,664               | 10,128             | 272,783             | 9.6                 |
| Glaze                             | generic (strict), minify_json [P]                                                                                                                                                                 | 2,176 (P 235)  | 4,122 (P 670)       | 15,184 (P 1,517)   | 281,151 (P 49,393)  | 9.6 (P 1.1)         |

**write**

| library                           | variant                         | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
| --------------------------------- | ------------------------------- | -------------- | ------------------- | ------------- | --------------- | ------------------- |
| **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 76.9           | 165 (N 158)         | 1,980 (N 608) | 32,650          | 0.5                 |
| sonic-cpp                         | Serialize                       | 116            | 266                 | 3,561         | 30,544          | 0.6                 |
| yyjson                            | write                           | 146            | 207                 | 2,057         | 41,747          | 0.9                 |
| simdjson                          | to_string                       | 186            | 356                 | 3,280         | 82,628          | 1.1                 |
| Glaze                             | generic, generic (strict)       | 215            | 401                 | 3,061         | 75,920          | 1.0                 |
| sonic-rs (Rust)                   | Value                           | 228            | 526                 | 2,460         | 51,314          | 1.3                 |
| nlohmann/json `json`              | dump                            | 287            | 378                 | 3,250         | 74,772          | 1.1                 |
| Boost.JSON                        | serialize                       | 271            | 453                 | 3,167         | 74,904          | 1.5                 |
| simd-json (Rust)                  | borrowed                        | 393            | 523                 | 3,159         | 59,009          | 1.5                 |
| RapidJSON                         | Writer                          | 324            | 440                 | 6,458         | 72,962          | 1.7                 |
| serde_json (Rust)                 | Value                           | 408            | 610                 | 2,435         | 73,915          | 2.1                 |

### F. Behavior changes

Visible changes that came with the speed:

- **Float output** ([#5634](https://github.com/nlohmann/json/pull/5634)). Żmij writes the shortest decimal that reads back as the same `double`, and the closest one if there are several. Of one million random `double` bit patterns, 1,425 (0.14%) are now written differently: 810 with fewer digits (`5.3165205877497296e+16` becomes `5.31652058774973e+16`), 615 with the same number of digits but the closer ones. They all read back as the same `double`, and none of one million short decimals changes. In `canada.json`, 69 of the 111,126 numbers come out differently.
- **Error positions** ([#5283](https://github.com/nlohmann/json/pull/5283)). The column reported after a number at the end of a line is now correct; the fast paths otherwise report the same byte, line, and column as the byte path, checked on 481,000 documents.
- **SAX float text** ([#5852](https://github.com/nlohmann/json/pull/5852)). The built-in handlers behind `parse()` and `accept()` get an empty string as the text of a float token. A user-written SAX handler still gets the token's text.
- **`FILE*` locking** ([#5828](https://github.com/nlohmann/json/pull/5828)). The lock is taken once and held for the whole parse instead of once per byte. The documentation mentions it, and an opt-out macro restores the old behavior.

### G. How we measured

**What is compared.** "3.12.0" is the released single header and "3.13.0" the released one. Both are compiled from the *same* benchmark source, the Google Benchmark suite in [`tests/benchmarks`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks), with the BON8 benchmarks removed because 3.12.0 has no BON8.

|             |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| machine     | Apple M1 Max laptop on AC power, macOS 27.0.1                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| compiler    | Apple clang 21, libc++                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| flags       | `-O3 -flto -DNDEBUG`, the compiler's default standard, C++14                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| suite       | 3 rounds × 4 repetitions per version, random interleaving, each round of a version started only when the load average was below 5 and repeated when it rose above 8 while running (macOS's indexing kept the load up; two rounds were repeated, and the kept ones peaked at 4.5–6.8); every round was within 0.8% of its version's median; the median of all 12                                                                                                                                                                                                                                                                                                                                                                                          |
| noise       | the coefficient of variation was 3% or less for 177 of the 184 rows with 3.12.0 and 173 with 3.13.0, and at most 4.9% and 6.1%                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| inputs      | the files of [Appendix A](#a-test-files), and number-heavy files                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Intel check | the suite again on a MacBook Pro (15-inch, 2016) with an Intel Core i7-6920HQ (Skylake, 4 cores), macOS 12.0.1, Apple clang 13, the same flags with C++11; 4 rounds × 4 repetitions per version, started below a load of 3, repeated above 4; the first round of each version dropped (3.13.0's was 4.0% slower than the others); the coefficient of variation was 3% or less for 171 rows with 3.12.0 and 168 of 184 with 3.13.0, so single rows are less reliable than on the M1 Max; geometric mean 3.35×, and three rows below 1× in every round: `==` of `citm_catalog.json` and a copy (0.98×) and copying `citm_catalog.json` (0.94×) or `canada.json` (0.97×) without destroying the copy; copying `twitter.json` that way is within noise of 1× |

Setup of the Google Benchmark comparison of 3.12.0 and 3.13.0.

**The other measurements.** The timeline is [`tests/benchmarks/history`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/history): one program, compiled against `single_include` of 3.12.0 and of each of the 423 commits on `develop` up to 3.13.0 that changed `json.hpp` or `json_view.hpp` since (C++17, `-O3`, no LTO), 4 rounds in random order, median of the rounds (the mean of the two middle ones). Two commits that don't compile on their own are left out. The commits up to October 27 were run on October 27, those up to November 2 on November 3, those up to November 7 on November 7, those up to November 23 on November 23, and the later ones on December 17, each time together with 12–14 of the earlier commits as a check: per workload, their median moved by 1.5% or less (3% for `json_view`'s parse of `canada.json`, which only three of them have). The algorithmic fixes come from small extra programs (C++17, `-O3`, median of 9 interleaved runs). The comparison with other libraries is described in [Appendix E](#e-comparison-with-other-libraries).

**Compile times.** The two programs of [The price](#the-price), each compiled as one translation unit with `-std=c++20` (modules need it) and `-O0` or `-O2`, with Apple clang 21 and Homebrew GCC 16.2 on the M1 Max. The time is the CPU time (user plus system) of the compiler process, the mean of the medians of two runs of 5 rounds each. In each round, the 8 builds of the precompiled headers and modules ran first and the 32 compilations of the programs after them, each group in a random order. The slowest of the 10 rounds was within 19% of the fastest for every program and every build of the precompiled header or the module. Every variant was also linked and run once, with the same output from all of them.

| build             | program         | 3.12.0 | 3.13.0 | 3.13.0, PCH | 3.13.0, module |
| ----------------- | --------------- | ------ | ------ | ----------- | -------------- |
| Apple clang `-O0` | `count_numbers` | 826    | 1,154  | 603         | 784            |
|                   | `server_config` | 941    | 1,276  | 740         | 948            |
| Apple clang `-O2` | `count_numbers` | 1,236  | 1,853  | 1,289       | 1,454          |
|                   | `server_config` | 1,516  | 2,184  | 1,690       | 1,920          |
| GCC 16 `-O0`      | `count_numbers` | 1,278  | 2,200  | 1,386       | 1,402          |
|                   | `server_config` | 1,655  | 2,518  | 1,832       | 1,878          |
| GCC 16 `-O2`      | `count_numbers` | 2,108  | 3,419  | 2,654       | 2,620          |
|                   | `server_config` | 2,775  | 4,302  | 3,583       | 3,677          |

Compile time in milliseconds of the two programs in [The price](#the-price) (CPU time of the compiler, mean of the medians of two runs of 5 rounds). Building the precompiled header took 876 and 882 ms with Apple clang (`-O0`, `-O2`) and 2,296 and 2,312 ms with GCC; building the module took 1,434 and 1,447 ms or 2,378 and 2,406 ms.

The programs and the build commands

```
// Reads a JSON file and adds up all of its numbers (the "sum" use case of the benchmark).
#include <cstddef>
#include <fstream>
#include <iostream>
#ifdef USE_MODULE
import nlohmann.json;
#else
#include <nlohmann/json.hpp>
#endif

using nlohmann::json;

static double sum_numbers(const json& j)
{
    switch (j.type())
    {
        case json::value_t::array:
        case json::value_t::object:
        {
            double sum = 0;
            for (const auto& element : j)
            {
                sum += sum_numbers(element);
            }
            return sum;
        }
        case json::value_t::number_integer:
        case json::value_t::number_unsigned:
        case json::value_t::number_float:
            return j.get<double>();
        default:
            return 0;
    }
}

int main(int argc, char* argv[])
{
    if (argc != 2)
    {
        return 1;
    }
    std::ifstream in(argv[1]);
    const json j = json::parse(in);
    std::cout << sum_numbers(j) << '\n';
}
```

`count_numbers.cpp`.

```
// Reads a configuration file into a struct, changes it, and writes it back indented.
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#ifdef USE_MODULE
import nlohmann.json;
#else
#include <nlohmann/json.hpp>
#endif

using nlohmann::json;

struct server_config
{
    std::string host;
    int port = 0;
    double timeout = 0;
    std::vector<std::string> tags;
};

void to_json(json& j, const server_config& c)
{
    j = json{{"host", c.host}, {"port", c.port}, {"timeout", c.timeout}, {"tags", c.tags}};
}

void from_json(const json& j, server_config& c)
{
    j.at("host").get_to(c.host);
    j.at("port").get_to(c.port);
    j.at("timeout").get_to(c.timeout);
    j.at("tags").get_to(c.tags);
}

int main(int argc, char* argv[])
{
    if (argc != 3)
    {
        return 1;
    }
    std::ifstream in(argv[1]);
    auto config = json::parse(in).get<server_config>();
    config.port += 1;
    config.tags.push_back("updated");
    std::ofstream(argv[2]) << json(config).dump(2) << '\n';
}
```

`server_config.cpp`.

```
# Apple clang: the precompiled header (pch.hpp contains only #include <nlohmann/json.hpp>) ...
clang++ -std=c++20 -O2 -I single_include -x c++-header pch.hpp -o pch.hpp.pch
clang++ -std=c++20 -O2 -I single_include -include-pch pch.hpp.pch -c count_numbers.cpp
# ... and the module
clang++ -std=c++20 -O2 -fcxx-modules -I single_include -c -x c++-module src/modules/json.cppm \
    -fmodule-output=nlohmann.json.pcm -o json_mod.o
clang++ -std=c++20 -O2 -fcxx-modules -fmodule-file=nlohmann.json=nlohmann.json.pcm -DUSE_MODULE \
    -c count_numbers.cpp

# GCC 16 (Homebrew on macOS, add --sysroot=$(xcrun --show-sdk-path))
g++-16 -std=c++20 -O2 -I single_include -x c++-header pch.hpp -o pch.hpp.gch
g++-16 -std=c++20 -O2 -I single_include -include pch.hpp -Winvalid-pch -c count_numbers.cpp
g++-16 -std=c++20 -O2 -fmodules -I single_include -c src/modules/json.cppm -o json_mod.o
g++-16 -std=c++20 -O2 -fmodules -DUSE_MODULE -c count_numbers.cpp
```

The commands for one program at `-O2`; the module variants are linked with `json_mod.o`.

**What we did not measure.** The timeline and the algorithmic fixes ran on one Apple silicon laptop with Clang, the suite also on an Intel laptop with Clang. The comparison with other libraries also ran on an x86-64 server with GCC 16.2, GCC 13, and Clang 23, and on the Mac with GCC 16.2 and Clang 23 as a check. That server is a bare-metal Amazon EC2 `c7i.metal-24xl` (Intel Xeon Platinum 8488C, Sapphire Rapids, with AVX-512) with nothing else running on it. An earlier run of the comparison on a virtual server with 8 cores that present themselves as Haswell, without AVX-512, put `json_document` first in the same columns except *sum* with Clang 23, where `json`'s SAX handler was 5% ahead, and simdjson validated the four files in about 2× `json_document`'s time instead of 1.4–1.5×; its run-to-run noise was 9–12%. The theme sections quote x86-64 numbers where a pull request measured them, mostly with GCC 13 and Clang 18. Expect smaller gains for some workloads on x86-64 with glibc: its `FILE*` locking is cheaper to begin with, so taking it once per parse gains less, its allocator behaves differently, and fresh output memory costs more page faults. We did not measure on Windows, and we did not measure binary size or memory use.

### H. Pull requests by theme

- [1](#theme-1 "theme 1") **Specialize for each input source:** contiguous input [#5283](https://github.com/nlohmann/json/pull/5283); streams and `FILE*` [#5828](https://github.com/nlohmann/json/pull/5828), [#5884](https://github.com/nlohmann/json/pull/5884); the buffer of a `FILE` [#6030](https://github.com/nlohmann/json/pull/6030); iterator pairs [#6029](https://github.com/nlohmann/json/pull/6029); one loop for parser and lexer [#6031](https://github.com/nlohmann/json/pull/6031); binary strings in bulk [#5233](https://github.com/nlohmann/json/pull/5233); sized sentinels [#5268](https://github.com/nlohmann/json/pull/5268); `json_document` reading files and streams in one block [#6164](https://github.com/nlohmann/json/pull/6164).
- [2](#theme-2 "theme 2") **Work on words, not bytes:** word-at-a-time strings, UTF-8 runs, and digits [#5283](https://github.com/nlohmann/json/pull/5283), [#5738](https://github.com/nlohmann/json/pull/5738), [#5851](https://github.com/nlohmann/json/pull/5851); indentation [#5810](https://github.com/nlohmann/json/pull/5810); `dump()` runs [#5285](https://github.com/nlohmann/json/pull/5285); SSE2 and NEON [#5853](https://github.com/nlohmann/json/pull/5853), [#5628](https://github.com/nlohmann/json/pull/5628); `json_document` with `ensure_ascii` [#5879](https://github.com/nlohmann/json/pull/5879); short strings [#5878](https://github.com/nlohmann/json/pull/5878), [#5883](https://github.com/nlohmann/json/pull/5883); escape table [#5822](https://github.com/nlohmann/json/pull/5822); loop shape [#5490](https://github.com/nlohmann/json/pull/5490); fraction digits [#5971](https://github.com/nlohmann/json/pull/5971); BSON keys [#5968](https://github.com/nlohmann/json/pull/5968); UTF-8 checks of binary strings [#5982](https://github.com/nlohmann/json/pull/5982); one SIMD macro set [#5921](https://github.com/nlohmann/json/pull/5921); fewer operations per word and vector [#6033](https://github.com/nlohmann/json/pull/6033), [#6099](https://github.com/nlohmann/json/pull/6099); UTF-8 checks with a shift-based DFA, with AVX2, and with an ASCII skip [#6180](https://github.com/nlohmann/json/pull/6180), [#6165](https://github.com/nlohmann/json/pull/6165), [#6163](https://github.com/nlohmann/json/pull/6163); digits and indentation in `json_view` [#6208](https://github.com/nlohmann/json/pull/6208), [#6211](https://github.com/nlohmann/json/pull/6211); escapes [#6227](https://github.com/nlohmann/json/pull/6227).
- [3](#theme-3 "theme 3") **Own the number conversions:** Eisel-Lemire [#5617](https://github.com/nlohmann/json/pull/5617); long numbers [#5738](https://github.com/nlohmann/json/pull/5738); one pass over the digits [#5851](https://github.com/nlohmann/json/pull/5851); Żmij [#5634](https://github.com/nlohmann/json/pull/5634); long integers in `dump()` [#5964](https://github.com/nlohmann/json/pull/5964); MSVC intrinsics for the 128-bit multiplication [#5782](https://github.com/nlohmann/json/pull/5782); Żmij for `float` [#6166](https://github.com/nlohmann/json/pull/6166).
- [4](#theme-4 "theme 4") **Don't do unnecessary work:** float token text [#5852](https://github.com/nlohmann/json/pull/5852); token buffer [#5234](https://github.com/nlohmann/json/pull/5234), [#5828](https://github.com/nlohmann/json/pull/5828); positions on error [#5809](https://github.com/nlohmann/json/pull/5809); binary readers' copy [#5501](https://github.com/nlohmann/json/pull/5501); `ordered_json` growth [#5609](https://github.com/nlohmann/json/pull/5609); arrays at their final size [#5882](https://github.com/nlohmann/json/pull/5882); moving keys [#5458](https://github.com/nlohmann/json/pull/5458), [#5855](https://github.com/nlohmann/json/pull/5855); separator check [#5592](https://github.com/nlohmann/json/pull/5592); CBOR keys [#5328](https://github.com/nlohmann/json/pull/5328); `accept()` without copies [#5978](https://github.com/nlohmann/json/pull/5978); runs of scalars in binary arrays [#5975](https://github.com/nlohmann/json/pull/5975), [#5980](https://github.com/nlohmann/json/pull/5980), [#5981](https://github.com/nlohmann/json/pull/5981), [#6008](https://github.com/nlohmann/json/pull/6008); BJData marker list [#5555](https://github.com/nlohmann/json/pull/5555); `from_json()` into containers [#5833](https://github.com/nlohmann/json/pull/5833); binary strings without a zero fill [#6028](https://github.com/nlohmann/json/pull/6028); `dump()`'s output reserved in big steps [#6175](https://github.com/nlohmann/json/pull/6175); `ordered_json` members collected on the stack [#6174](https://github.com/nlohmann/json/pull/6174); strings without escapes constructed in place [#6206](https://github.com/nlohmann/json/pull/6206); string storage and JSON Pointer tokens reused [#6183](https://github.com/nlohmann/json/pull/6183), [#6184](https://github.com/nlohmann/json/pull/6184); map buckets reserved [#6217](https://github.com/nlohmann/json/pull/6217).
- [5](#theme-5 "theme 5") **Read the assembly:** stack canary [#5854](https://github.com/nlohmann/json/pull/5854); exceptions and inlining [#5838](https://github.com/nlohmann/json/pull/5838), [#5840](https://github.com/nlohmann/json/pull/5840), [#5839](https://github.com/nlohmann/json/pull/5839), [#5836](https://github.com/nlohmann/json/pull/5836); aliasing [#5633](https://github.com/nlohmann/json/pull/5633); forced inlining [#5878](https://github.com/nlohmann/json/pull/5878); branch-free selections [#5908](https://github.com/nlohmann/json/pull/5908); code size [#5902](https://github.com/nlohmann/json/pull/5902); the order of the iterator's type tests [#6039](https://github.com/nlohmann/json/pull/6039); forced inlining only when optimizing [#6117](https://github.com/nlohmann/json/pull/6117); no `rep movsq` for short strings with GCC [#6167](https://github.com/nlohmann/json/pull/6167).
- [6](#theme-6 "theme 6") **Write through a cursor:** write buffer [#5285](https://github.com/nlohmann/json/pull/5285); adapter on the stack [#5449](https://github.com/nlohmann/json/pull/5449); binary sinks [#5286](https://github.com/nlohmann/json/pull/5286); cursor and runs of numbers [#5824](https://github.com/nlohmann/json/pull/5824), [#5885](https://github.com/nlohmann/json/pull/5885); `to_bson()` in one pass [#5979](https://github.com/nlohmann/json/pull/5979); a window instead of zeroing the whole capacity [#6020](https://github.com/nlohmann/json/pull/6020).
- [7](#theme-7 "theme 7") **Fix the algorithm first:** `diff()` [#5461](https://github.com/nlohmann/json/pull/5461); parse callbacks [#5457](https://github.com/nlohmann/json/pull/5457); `operator<` [#5390](https://github.com/nlohmann/json/pull/5390); `flatten()` [#5834](https://github.com/nlohmann/json/pull/5834); `unflatten()` [#5793](https://github.com/nlohmann/json/pull/5793); JSON Pointer and Patch [#5861](https://github.com/nlohmann/json/pull/5861), [#5886](https://github.com/nlohmann/json/pull/5886); `to_bson()` [#5553](https://github.com/nlohmann/json/pull/5553); `JSON_DIAGNOSTICS` [#5832](https://github.com/nlohmann/json/pull/5832); bounded recursion [#5285](https://github.com/nlohmann/json/pull/5285), [#5389](https://github.com/nlohmann/json/pull/5389), [#5547](https://github.com/nlohmann/json/pull/5547), [#6081](https://github.com/nlohmann/json/pull/6081); destructor [#5762](https://github.com/nlohmann/json/pull/5762), [#5835](https://github.com/nlohmann/json/pull/5835); long keys and paths [#6076](https://github.com/nlohmann/json/pull/6076), [#6077](https://github.com/nlohmann/json/pull/6077); large `ordered_json` objects from binary formats [#6148](https://github.com/nlohmann/json/pull/6148); `count()` and `back()` of views [#6221](https://github.com/nlohmann/json/pull/6221), [#6219](https://github.com/nlohmann/json/pull/6219).
- [8](#theme-8 "theme 8") **Build a different data structure:** `json_document` [#5620](https://github.com/nlohmann/json/pull/5620), [#5627](https://github.com/nlohmann/json/pull/5627), [#5628](https://github.com/nlohmann/json/pull/5628), [#5622](https://github.com/nlohmann/json/pull/5622), [#5908](https://github.com/nlohmann/json/pull/5908), [#5879](https://github.com/nlohmann/json/pull/5879); `accept()` without an index [#5970](https://github.com/nlohmann/json/pull/5970); reading and indexing [#5888](https://github.com/nlohmann/json/pull/5888), [#5915](https://github.com/nlohmann/json/pull/5915), [#5889](https://github.com/nlohmann/json/pull/5889), [#5890](https://github.com/nlohmann/json/pull/5890); editing [#5630](https://github.com/nlohmann/json/pull/5630), [#5919](https://github.com/nlohmann/json/pull/5919), [#5926](https://github.com/nlohmann/json/pull/5926), [#6226](https://github.com/nlohmann/json/pull/6226); transparent huge pages on Linux [#6160](https://github.com/nlohmann/json/pull/6160); an arena that isn't zeroed first [#6207](https://github.com/nlohmann/json/pull/6207); no room check per comma [#6210](https://github.com/nlohmann/json/pull/6210); values materialized without a SAX replay [#6209](https://github.com/nlohmann/json/pull/6209).
- **Validation:** guard pages [#5826](https://github.com/nlohmann/json/pull/5826); differential fuzzing [#5827](https://github.com/nlohmann/json/pull/5827); float checks [#5617](https://github.com/nlohmann/json/pull/5617), [#5908](https://github.com/nlohmann/json/pull/5908); mutation checks [#5878](https://github.com/nlohmann/json/pull/5878).
- **The UTF-8 check that came and went:** [#5185](https://github.com/nlohmann/json/pull/5185), [#5531](https://github.com/nlohmann/json/pull/5531), [#5741](https://github.com/nlohmann/json/pull/5741), [#5746](https://github.com/nlohmann/json/pull/5746).

### I. Details of the themes

**Eisel-Lemire (theme [3](#theme-3 "theme 3")).** [fast_float](https://github.com/fastfloat/fast_float)'s `compute_float`, which 3.13.0 adapts, works with integers only. The value is `w · 10^q = w · 5^q · 2^q`, so it normalizes `w` to 64 significant bits, multiplies it with a 128-bit approximation of `5^q` from a table of 651 entries, and takes the 53 bits of the mantissa plus one rounding bit from the top of the product. The binary exponent comes from a fixed-point `log2(10)`. If the nine bits below the rounding bit are all ones, the truncated part of the table entry could still carry into the result; then a second multiplication with the next 64 bits of `5^q` decides, which happens for about one input in 512. Mushtak and Lemire showed in 2023 that for up to 19 digits these 128 bits always suffice, so the algorithm needs no fallback. Exact ties between two `double`s, the only place where rounding half to even matters, can only occur for small exponents, and are handled there. (Clinger's fast path, by contrast, uses the floating-point unit and assumes the default rounding mode.)

Numbers with more than 19 digits are rare in JSON. For them, Eisel-Lemire runs on the first 19 digits, `w`, and on `w + 1`: the true value lies between the two, so if both give the same `double`, that is the answer. Only if they differ does fast_float's digit comparison build the exact midpoint between the two candidates as a big integer and compare all digits with it.

**Żmij's digits (theme [3](#theme-3 "theme 3")).** Żmij's digit conversion, by Xiang JunBo, is the same divide-by-multiplying idea as the parser's, run backwards on all lanes of a word at once:

```
// 12345678 -> the bytes 1, 2, 3, 4, 5, 6, 7, 8 (one digit per byte)
std::uint64_t eight_digit_bytes(std::uint64_t abcdefgh) noexcept
{
    // x / d as (x * (2^k / d + 1)) >> k
    const std::uint64_t abcd = (abcdefgh * (((1ull << 40) / 10000) + 1)) >> 40;
    const std::uint64_t abcd_efgh = abcdefgh + ((1ull << 32) - 10000) * abcd;
    const std::uint64_t ab_ef = ((abcd_efgh * (((1ull << 19) / 100) + 1)) >> 19) & 0x7F0000007Full;
    const std::uint64_t ab_cd_ef_gh = abcd_efgh + ((1ull << 16) - 100) * ab_ef;
    const std::uint64_t a_c_e_g =
        ((ab_cd_ef_gh * (((1ull << 10) / 10) + 1)) >> 10) & 0x000F000F000F000Full;
    return ab_cd_ef_gh + ((1ull << 8) - 10) * a_c_e_g;
}
```

Żmij's conversion of an eight-digit number to one digit per byte, in three steps of divide-by-multiplying.

`(x · ⌈2^k / d⌉) >> k` is `x / d` for the range that occurs, and `x + (2^w − d) · (x / d)` rewrites `x` as `(x / d) · 2^w + x mod d`: the quotient moves up into the next lane. Three steps split 8 digits into 4 + 4, 2 + 2 + 2 + 2, and single digits. A zero digit becomes a zero byte, so leading and trailing zeros are counted with a count of leading or trailing zero bits instead of divisions.

**The destructor's walk (theme [7](#theme-7 "theme 7")).** While the destructor's walk empties a container, the slot of that container's last child holds the link back to the container's parent:

```
// descend into the last child of cur, reversing the link
basic_json& slot = last_child(cur);
take(tmp, slot);    // the child's contents
take(slot, prev);   // its slot now remembers cur's parent
take(prev, cur);    // cur becomes the parent
take(cur, tmp);     // the child becomes cur
// on the way up: read the parent back out of prev's last slot, pop that slot, free cur
```

One step down in the destructor's walk: the emptied slot remembers the way back.

`take()` moves the 16 bytes of type and value and leaves a null behind. The way back needs no memory: the slot that holds the link is the one being emptied, it stays the last child until the walk comes back up, and only then, after the link is taken out, is it removed. A child is removed only when it is a scalar or an empty container, so each removal destroys one level at most.

### J. Validation

A faster path is only useful if it gives the same result as the slow one, including the same error at the same byte. These are the checks behind the themes:

- **Error positions** (theme [1](#theme-1 "theme 1")). The contiguous fast paths defer to the byte path on anything malformed. On 481,000 documents, 298,333 of them with errors, the contiguous and the byte path reported the same exception, message, byte, line and column, except for the one deliberate correction listed in [Appendix F](#f-behavior-changes).
- **Stream windows** (theme [1](#theme-1 "theme 1")). A test `streambuf` hands out get areas of 1–4,096 bytes, so that every token crosses a window edge at every offset, and the result is compared with a `streambuf` without a get area, which takes the old path. The `FILE` window is checked the same way, with `FILE` buffers of 1 to 70 bytes, unbuffered files, and characters pushed back with `ungetc()` before the parse, on macOS and glibc.
- **The fused parser** (theme [1](#theme-1 "theme 1")). `contiguous_parser` is compared with the byte path on corner cases of literals, numbers, escapes, surrogates and UTF-8, on 1,500 generated documents, every truncation of the short ones and random mutations, and on nesting across the 64-level words of its stack: the same values with the same number types and float bits, the same exception messages, the same `accept()` verdicts and the same `sax_parse()` events, also for handlers that stop early (242,118 assertions). A fuzzer that compares the `sax_parse()` events of both paths ran 9 million inputs without a finding.
- **Differential fuzzing of the input kinds.** Every fuzz input is also parsed from an `std::istringstream`, from `std::list` iterators (the byte path) and from a `FILE*`, and the value, the exception id, the message, and the byte offset must be identical ([#5827](https://github.com/nlohmann/json/pull/5827)).
- **Guard pages.** The input is copied so that its last byte is the last readable byte of a page, and the next page is unmapped. AddressSanitizer misses an over-read into the slack of the same heap allocation, and fuzzers rarely end an input exactly at a page boundary; this test crashes on any over-read by one byte ([#5826](https://github.com/nlohmann/json/pull/5826)).
- **Number conversion** (theme [3](#theme-3 "theme 3")). 6.5 million float tokens were compared with `strtod`, among them 60,000 exact halfway cases, and 900,000 hard cases from other test suites: all bit-identical. `json_document`'s batched float output is byte-identical to the general writer for 10⁹ generated tokens.
- **Unchanged output.** For this post, we checked that 3.13.0 writes the same bytes as 3.12.0 in all five binary formats for 39 test files, and the same JSON text for `twitter.json` and `citm_catalog.json`. The changes of float output are listed in [Appendix F](#f-behavior-changes).
- **`json_document` against `json`.** A fuzzer parses every input with both and requires the same verdict, the same value and the same error message, from a borrowed string and from an exact-size buffer without a closing NUL ([`fuzzer-parse_json_view.cpp`](https://github.com/nlohmann/json/blob/develop/tests/src/fuzzer-parse_json_view.cpp)).
- **Comparison** (theme [7](#theme-7 "theme 7")). The single-pass `operator<` was compared with the old code on 68,121 pairs of values.
- **Mutation checks.** Break a fast path on purpose (skip one byte too many, mark `"` as copyable) and make sure the tests notice. Marking the quote as copyable in the short-string table fails 4,551 assertions.
- **The comparison with other libraries.** Before anything is timed, every way's result is checked: the same values, the same string bytes, the same sum of all numbers (to the last bit where they are added in the same order), and an output that reads back as the expected document. The expected values come from nlohmann/json; the Rust programs compute their own with serde_json, and the two agree ([Appendix E](#e-comparison-with-other-libraries)).
