# How nlohmann/json 3.13.0 got 3× faster

<p class="nj-byline"><a href="https://github.com/nlohmann">Niels Lohmann</a> · <time datetime="2026-10-28">October 28,
2026</time></p>

<!-- Before publishing: set the date to the release date, and measure every number of this post again with the v3.13.0
     tag (Appendix G describes the setup; tests/benchmarks/json_view/others/README.md has the commands of the
     comparison), including the line counts in "The price". The numbers below are from develop 322063822f, measured
     11-23: the suite on the M1 Max and on the Intel MacBook Pro, the timeline (the 28 commits after 11-07, with twelve
     earlier ones as a check; the older points are from 10-27, 11-03 and 11-07), the compile times (5 rounds), Appendix
     D (9 runs; the probe programs were written again from the descriptions in the table, so their inputs differ in
     detail from the earlier ones), the stream gap, the allocator check, and the comparison: on the Mac with Apple clang
     (2 runs), GCC 16 and Clang 23 (1 run each) and Rust (1 run), on x86-64 with GCC 16.2, GCC 13.4, Clang 23 and Rust
     (2 runs each, on an EC2 c7i.metal-24xl, 11-25; ~/perf-work/aws has the scripts), the held-out files and
     JSONTestSuite on both. Not measured again: the check with link-time optimization in "Conformance" (Appendix E,
     11-03) and the numbers the theme sections quote from pull requests. -->

Since 2016, the [README](https://github.com/nlohmann/json#readme) of this library has said this about speed:

> There are certainly faster JSON libraries out there. However, if your goal is to speed up your development by adding
> JSON support with a single header, then this library is the way to go.

That sentence is still true, but the gap is a lot smaller now. Swap the 3.12.0 header for the 3.13.0 one, recompile, and
the 184 benchmarks of the library's own suite run 3.3× as fast on an Apple M1 Max (geometric mean; 3.3× on an Intel
MacBook Pro from 2016). Not a line of your code changes. Parsing typical documents got 3.5–5.0× as fast, and writing
them 2.9–6.6×. The new version also adds [`json_document`](../../features/json_view/index.md), a second way to hold a parsed
document, which competes with the fastest C++ and Rust JSON libraries; [How it compares](#how-it-compares) has the
numbers, including where it loses. The price is compile time: two small example programs take 41–64% longer to compile.
A precompiled header or a C++20 module wins back most or all of that in debug builds, and 42–93% of it in
optimized builds ([The price](#the-price)).

This post is about *how*. Hardly any of the techniques are new: we borrowed them from
[simdjson](https://github.com/simdjson/simdjson), [yyjson](https://github.com/ibireme/yyjson),
[fast_float](https://github.com/fastfloat/fast_float), [Żmij](https://github.com/vitaut/zmij),
[serde_json](https://github.com/serde-rs/json), [Glaze](https://github.com/stephenberry/glaze),
[SQLite](https://sqlite.org), [Boost.JSON](https://github.com/boostorg/json), [gnulib](https://www.gnu.org/software/gnulib/),
or a textbook, and we name the source at
each step. What is worth writing about is the *combination*, and the conditions it had to work under. It is a
header-only C++11 library whose 3.x API has been stable for almost nine years, and whose value type is a template over
its string, number, object, array, and allocator types. Input comes from strings, streams, `FILE*`, iterator pairs, wide
strings, and user-defined adapters. Output had to stay the same byte for byte, and error messages had to keep pointing
at the same byte. The few deliberate changes of output are listed in [Appendix F](#f-behavior-changes).

Every number comes from a benchmark we ran for this post or from the pull request that made the change. The
[appendix](#appendix) describes the test files and the setup, has the full tables behind every chart, and lists the pull
requests behind each theme.

Fast paths are where bugs hide: they run only for some inputs, so a mistake in one can go unnoticed until the right
input comes along. So every fast path was tested against the slow path it replaces, on millions of generated and fuzzed
inputs. Both had to return the same value, or fail with the same error message at the same byte. [Appendix
J](#j-validation) lists the checks.

## The short version

The test files are the three of Milo Yip's [nativejson-benchmark](https://github.com/miloyip/nativejson-benchmark) that
JSON libraries have been measured with for a decade, `twitter.json` (strings, much of it Japanese), `citm_catalog.json`
(many small objects, indented) and `canada.json` (floating-point numbers), plus the 56 MB `jeopardy.json`. [Appendix
A](#a-test-files) says what makes each of them hard.

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog" viewBox="0 0 560 604" role="img" aria-labelledby="nj-blog-overview nj-blog-overview-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-overview">Speedup of 3.13.0 over 3.12.0 per workload, Apple M1 Max, Apple clang</title>
<desc id="nj-blog-overview-d">Horizontal bars of the speedup, more is better. twitter.json 3.5x; citm_catalog.json 5.0x; canada.json 4.0x; canada.json, indented 7.4x; citm, ordered_json 8.1x; twitter, std::ifstream 2.5x; citm, FILE* 15x; citm, accept() 13x; dump() twitter 6.6x; dump() canada 2.9x; dump(4) citm 4.6x; to_cbor() twitter 4.5x; twitter, memory 3.5x; twitter, FILE* 9.3x; diff() canada 10x; iterate canada 2.0x; copy + destroy citm 1.10x; == citm 1.01x.</desc>
<text class="nj-charts-panel" x="8" y="20">Parsing</text>
<text class="nj-charts-panel" x="8" y="244">Writing</text>
<text class="nj-charts-panel" x="8" y="372">Reading C&#8203;BOR</text>
<text class="nj-charts-panel" x="8" y="452">Values</text>
<line class="nj-charts-grid" x1="210.625" y1="8" x2="210.625" y2="560"/>
<text class="nj-charts-tick" x="210.625" y="576">1&#215;</text>
<line class="nj-charts-grid" x1="231.25" y1="8" x2="231.25" y2="560"/>
<text class="nj-charts-tick" x="231.25" y="576">2&#215;</text>
<line class="nj-charts-grid" x1="251.875" y1="8" x2="251.875" y2="560"/>
<text class="nj-charts-tick" x="251.875" y="576">3&#215;</text>
<line class="nj-charts-grid" x1="272.5" y1="8" x2="272.5" y2="560"/>
<text class="nj-charts-tick" x="272.5" y="576">4&#215;</text>
<line class="nj-charts-grid" x1="293.125" y1="8" x2="293.125" y2="560"/>
<text class="nj-charts-tick" x="293.125" y="576">5&#215;</text>
<line class="nj-charts-grid" x1="313.75" y1="8" x2="313.75" y2="560"/>
<text class="nj-charts-tick" x="313.75" y="576">6&#215;</text>
<line class="nj-charts-grid" x1="334.375" y1="8" x2="334.375" y2="560"/>
<text class="nj-charts-tick" x="334.375" y="576">7&#215;</text>
<line class="nj-charts-grid" x1="355" y1="8" x2="355" y2="560"/>
<text class="nj-charts-tick" x="355" y="576">8&#215;</text>
<line class="nj-charts-grid" x1="375.625" y1="8" x2="375.625" y2="560"/>
<text class="nj-charts-tick" x="375.625" y="576">9&#215;</text>
<line class="nj-charts-grid" x1="396.25" y1="8" x2="396.25" y2="560"/>
<text class="nj-charts-tick" x="396.25" y="576">10&#215;</text>
<line class="nj-charts-grid" x1="416.875" y1="8" x2="416.875" y2="560"/>
<text class="nj-charts-tick" x="416.875" y="576">11&#215;</text>
<line class="nj-charts-grid" x1="437.5" y1="8" x2="437.5" y2="560"/>
<text class="nj-charts-tick" x="437.5" y="576">12&#215;</text>
<line class="nj-charts-grid" x1="458.125" y1="8" x2="458.125" y2="560"/>
<text class="nj-charts-tick" x="458.125" y="576">13&#215;</text>
<line class="nj-charts-grid" x1="478.75" y1="8" x2="478.75" y2="560"/>
<text class="nj-charts-tick" x="478.75" y="576">14&#215;</text>
<line class="nj-charts-grid" x1="499.375" y1="8" x2="499.375" y2="560"/>
<text class="nj-charts-tick" x="499.375" y="576">15&#215;</text>
<line class="nj-charts-grid" x1="520" y1="8" x2="520" y2="560"/>
<text class="nj-charts-tick" x="520" y="576">16&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="42" text-anchor="end">twitter.json</text>
<path class="nj-charts-c1" d="M190 30 H258.806 Q262.806 30 262.806 34 V41 Q262.806 45 258.806 45 H190 Z"><title>twitter.json: 3.5&#215;</title></path>
<text class="nj-charts-val" x="267.806" y="42">3.5&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="66" text-anchor="end">citm_catalog.json</text>
<path class="nj-charts-c1" d="M190 54 H290.156 Q294.156 54 294.156 58 V65 Q294.156 69 290.156 69 H190 Z"><title>citm_catalog.json: 5.0&#215;</title></path>
<text class="nj-charts-val" x="299.156" y="66">5.0&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="90" text-anchor="end">canada.json</text>
<path class="nj-charts-c1" d="M190 78 H269.531 Q273.531 78 273.531 82 V89 Q273.531 93 269.531 93 H190 Z"><title>canada.json: 4.0&#215;</title></path>
<text class="nj-charts-val" x="278.531" y="90">4.0&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="114" text-anchor="end">canada.json, indented</text>
<path class="nj-charts-c1" d="M190 102 H338.625 Q342.625 102 342.625 106 V113 Q342.625 117 338.625 117 H190 Z"><title>canada.json, indented: 7.4&#215;</title></path>
<text class="nj-charts-val" x="347.625" y="114">7.4&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="138" text-anchor="end">citm, ordered_json</text>
<path class="nj-charts-c1" d="M190 126 H353.269 Q357.269 126 357.269 130 V137 Q357.269 141 353.269 141 H190 Z"><title>citm, ordered_json: 8.1&#215;</title></path>
<text class="nj-charts-val" x="362.269" y="138">8.1&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="162" text-anchor="end">twitter, std::ifstream</text>
<path class="nj-charts-c1" d="M190 150 H236.944 Q240.944 150 240.944 154 V161 Q240.944 165 236.944 165 H190 Z"><title>twitter, std::ifstream: 2.5&#215;</title></path>
<text class="nj-charts-val" x="245.944" y="162">2.5&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="186" text-anchor="end">citm, FILE*</text>
<path class="nj-charts-c1" d="M190 174 H492.694 Q496.694 174 496.694 178 V185 Q496.694 189 492.694 189 H190 Z"><title>citm, FILE*: 15&#215;</title></path>
<text class="nj-charts-val" x="501.694" y="186">15&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="210" text-anchor="end">citm, accept()</text>
<path class="nj-charts-c1" d="M190 198 H463.613 Q467.613 198 467.613 202 V209 Q467.613 213 463.613 213 H190 Z"><title>citm, accept(): 13&#215;</title></path>
<text class="nj-charts-val" x="472.613" y="210">13&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="266" text-anchor="end">dump() twitter</text>
<path class="nj-charts-c1" d="M190 254 H321.712 Q325.712 254 325.712 258 V265 Q325.712 269 321.712 269 H190 Z"><title>dump() twitter: 6.6&#215;</title></path>
<text class="nj-charts-val" x="330.712" y="266">6.6&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="290" text-anchor="end">dump() canada</text>
<path class="nj-charts-c1" d="M190 278 H246.019 Q250.019 278 250.019 282 V289 Q250.019 293 246.019 293 H190 Z"><title>dump() canada: 2.9&#215;</title></path>
<text class="nj-charts-val" x="255.019" y="290">2.9&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="314" text-anchor="end">dump(4) citm</text>
<path class="nj-charts-c1" d="M190 302 H281.7 Q285.7 302 285.7 306 V313 Q285.7 317 281.7 317 H190 Z"><title>dump(4) citm: 4.6&#215;</title></path>
<text class="nj-charts-val" x="290.7" y="314">4.6&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="338" text-anchor="end">to_cbor() twitter</text>
<path class="nj-charts-c1" d="M190 326 H279.637 Q283.637 326 283.637 330 V337 Q283.637 341 279.637 341 H190 Z"><title>to_cbor() twitter: 4.5&#215;</title></path>
<text class="nj-charts-val" x="288.637" y="338">4.5&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="394" text-anchor="end">twitter, memory</text>
<path class="nj-charts-c1" d="M190 382 H258.6 Q262.6 382 262.6 386 V393 Q262.6 397 258.6 397 H190 Z"><title>twitter, memory: 3.5&#215;</title></path>
<text class="nj-charts-val" x="267.6" y="394">3.5&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="418" text-anchor="end">twitter, FILE*</text>
<path class="nj-charts-c1" d="M190 406 H378.019 Q382.019 406 382.019 410 V417 Q382.019 421 378.019 421 H190 Z"><title>twitter, FILE*: 9.3&#215;</title></path>
<text class="nj-charts-val" x="387.019" y="418">9.3&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="474" text-anchor="end">diff() canada</text>
<path class="nj-charts-c1" d="M190 462 H396.581 Q400.581 462 400.581 466 V473 Q400.581 477 396.581 477 H190 Z"><title>diff() canada: 10&#215;</title></path>
<text class="nj-charts-val" x="405.581" y="474">10&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="498" text-anchor="end">iterate canada</text>
<path class="nj-charts-c1" d="M190 486 H228.075 Q232.075 486 232.075 490 V497 Q232.075 501 228.075 501 H190 Z"><title>iterate canada: 2.0&#215;</title></path>
<text class="nj-charts-val" x="237.075" y="498">2.0&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="522" text-anchor="end">copy + destroy citm</text>
<path class="nj-charts-c1" d="M190 510 H208.688 Q212.688 510 212.688 514 V521 Q212.688 525 208.688 525 H190 Z"><title>copy + destroy citm: 1.10&#215;</title></path>
<text class="nj-charts-val" x="217.688" y="522">1.10&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="546" text-anchor="end">== citm</text>
<path class="nj-charts-c1" d="M190 534 H206.831 Q210.831 534 210.831 538 V545 Q210.831 549 206.831 549 H190 Z"><title>== citm: 1.01&#215;</title></path>
<text class="nj-charts-val" x="215.831" y="546">1.01&#215;</text>
<line class="nj-charts-ref" x1="210.625" y1="8" x2="210.625" y2="560"/>
<line class="nj-charts-zero" x1="190" y1="8" x2="190" y2="560"/>
<text class="nj-charts-tick" x="355" y="594">speedup over 3.12.0 (3.12.0 = 1&#215;), more is better</text>
</svg>

</div>

<p class="nj-caption" markdown>Speedup of 3.13.0 over 3.12.0 for a selection of workloads: the old time divided by the
new one, Google Benchmark suite on an Apple M1 Max, median of 12 runs. More is better; the vertical line at 1× is
3.12.0. The times are in [Appendix B](#b-3120-against-3130).</p>

The rows above are chosen to show the range. All 184 benchmarks of the suite:

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog" viewBox="0 0 560 250" role="img" aria-labelledby="nj-blog-dist nj-blog-dist-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-dist">Speedup of 3.13.0 over 3.12.0 for all 184 benchmarks of the suite</title>
<desc id="nj-blog-dist-d">Bars counting the benchmarks per speedup range: below 1x: 2; 1 to 1.5x: 20; 1.5 to 2x: 17; 2 to 3x: 56; 3 to 5x: 49; 5 to 10x: 31; 10x or more: 9. Median 3.0x, geometric mean 3.3x.</desc>
<line class="nj-charts-grid" x1="52" y1="196" x2="548" y2="196"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="200">0</text>
<line class="nj-charts-grid" x1="52" y1="136" x2="548" y2="136"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="140">20</text>
<line class="nj-charts-grid" x1="52" y1="76" x2="548" y2="76"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="80">40</text>
<line class="nj-charts-grid" x1="52" y1="16" x2="548" y2="16"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="20">60</text>
<rect class="nj-charts-c2" x="60.0" y="190.0" width="54.9" height="6.0" rx="3"><title>below 1&#215;: 2</title></rect>
<text class="nj-charts-val" x="87.4" y="185.0" text-anchor="middle">2</text>
<text class="nj-charts-tick" x="87.4" y="212.0">below 1&#215;</text>
<rect class="nj-charts-c1" x="130.9" y="136.0" width="54.9" height="60.0" rx="3"><title>1 to 1.5&#215;: 20</title></rect>
<text class="nj-charts-val" x="158.3" y="131.0" text-anchor="middle">20</text>
<text class="nj-charts-tick" x="158.3" y="212.0">1 to 1.5&#215;</text>
<rect class="nj-charts-c1" x="201.7" y="145.0" width="54.9" height="51.0" rx="3"><title>1.5 to 2&#215;: 17</title></rect>
<text class="nj-charts-val" x="229.1" y="140.0" text-anchor="middle">17</text>
<text class="nj-charts-tick" x="229.1" y="212.0">1.5 to 2&#215;</text>
<rect class="nj-charts-c1" x="272.6" y="28.0" width="54.9" height="168.0" rx="3"><title>2 to 3&#215;: 56</title></rect>
<text class="nj-charts-val" x="300.0" y="23.0" text-anchor="middle">56</text>
<text class="nj-charts-tick" x="300.0" y="212.0">2 to 3&#215;</text>
<rect class="nj-charts-c1" x="343.4" y="49.0" width="54.9" height="147.0" rx="3"><title>3 to 5&#215;: 49</title></rect>
<text class="nj-charts-val" x="370.9" y="44.0" text-anchor="middle">49</text>
<text class="nj-charts-tick" x="370.9" y="212.0">3 to 5&#215;</text>
<rect class="nj-charts-c1" x="414.3" y="103.0" width="54.9" height="93.0" rx="3"><title>5 to 10&#215;: 31</title></rect>
<text class="nj-charts-val" x="441.7" y="98.0" text-anchor="middle">31</text>
<text class="nj-charts-tick" x="441.7" y="212.0">5 to 10&#215;</text>
<rect class="nj-charts-c1" x="485.1" y="169.0" width="54.9" height="27.0" rx="3"><title>10&#215; or more: 9</title></rect>
<text class="nj-charts-val" x="512.6" y="164.0" text-anchor="middle">9</text>
<text class="nj-charts-tick" x="512.6" y="212.0">10&#215; or more</text>
<line class="nj-charts-axis" x1="52" y1="196" x2="548" y2="196"/>
<text class="nj-charts-tick" x="300" y="240">speedup over 3.12.0, more is better</text>
<text class="nj-charts-tick" transform="rotate(-90)" x="-106" y="14">number of benchmarks</text>
</svg>

</div>

<p class="nj-caption" markdown>How many of the suite's 184 benchmarks got how much faster. The two below 1× copy
`citm_catalog.json` and `twitter.json` without destroying the copy (0.94× and 0.97×). Every row is in [Appendix
B](#b-3120-against-3130).</p>

The median benchmark got 3.0× as fast. On an Intel MacBook Pro (Skylake), the median is 3.1×, but parsing
floating-point numbers gained more (`canada.json` 7.1× instead of 4.0×) and writing integers less (`dump()` 1.5–2.2×
instead of 2.2–3.8×); [Appendix B](#b-3120-against-3130) has both columns. Copying and comparing values gained the
least, and the largest gains come from fixing algorithms rather than tuning them (theme
<a class="nj-theme" href="#theme-7" title="theme 7">7</a>).

Eight themes did most of the work:

<div class="nj-theme-list" markdown>

- <a class="nj-theme" href="#theme-1" title="theme 1">1</a> [Specialize for each input source](#theme-1): a dedicated
  reader for each of strings, streams, and `FILE*`, instead of one character at a time for all of them.
- <a class="nj-theme" href="#theme-2" title="theme 2">2</a> [Work on words, not bytes](#theme-2): 8 bytes per step with
  plain integer arithmetic, 16 with SSE2 and NEON.
- <a class="nj-theme" href="#theme-3" title="theme 3">3</a> [Own the number conversions](#theme-3): no `strtod`, no
  locale.
- <a class="nj-theme" href="#theme-4" title="theme 4">4</a> [Don't do unnecessary work](#theme-4): positions, copies,
  and conversions that only matter on an error or for a rare caller.
- <a class="nj-theme" href="#theme-5" title="theme 5">5</a> [Read the assembly](#theme-5): stack canaries, missed
  inlining, aliasing, and branches the compiler chose.
- <a class="nj-theme" href="#theme-6" title="theme 6">6</a> [Write through a cursor](#theme-6): no virtual call per
  character, no allocation per call, no branch per integer.
- <a class="nj-theme" href="#theme-7" title="theme 7">7</a> [Fix the algorithm first](#theme-7): seven operations were
  quadratic or worse.
- <a class="nj-theme" href="#theme-8" title="theme 8">8</a> [Build a different data structure](#theme-8) when the tree
  is the cost.

</div>

## Where the time went: a timeline

The suite compares two points. To see which change did what, we compiled one small benchmark against the header of each
of the 386 commits on `develop` that changed `json.hpp` or `json_view.hpp` from 3.12.0 to 3.13.0, and ran all of them
interleaved. Four of the eight workloads we followed:

- `parse()` of `citm_catalog.json`: the lexer's structure and whitespace handling, and building many small objects;
- `parse()` of `canada.json`: converting text to floating-point numbers;
- `dump()` of `twitter.json`: writing strings;
- `from_cbor()` of `twitter.json`: reading a binary format.

Each panel shows the speedup over 3.12.0 after each commit, on a logarithmic scale. The badges above the steps name the
theme below that explains them. Moving code around changes a build's speed by a few percent on its own, so only the
larger steps mean something.

<div class="nj-charts-grid-wrap" markdown>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-parse_citm nj-blog-tl-parse_citm-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-parse_citm">parse() citm_catalog.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-parse_citm-d">parse() citm_catalog.json: speedup over 3.12.0 at each of 387 commits, ending at 3.8x. Labeled steps, by theme: 4, 1, 4, 4, 2, 4, 1.</desc>
<text class="nj-charts-panel" x="8" y="18">parse() citm_catalog.json</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="160.667" x2="330" y2="160.667"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="164.667">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="113.333" x2="330" y2="113.333"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="117.333">4&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">8&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.2 45.5,208.2 45.5,207.8 46.2,207.8 46.2,207.5 47.0,207.5 47.0,206.5 47.7,206.5 47.7,208.3 48.4,208.3 48.4,207.3 49.2,207.3 49.2,206.8 49.9,206.8 49.9,207.8 50.7,207.8 50.7,206.8 51.4,206.8 51.4,207.3 52.2,207.3 52.2,207.6 52.9,207.6 52.9,207.8 53.6,207.8 53.6,207.0 54.4,207.0 54.4,207.3 55.1,207.3 55.1,207.2 55.9,207.2 55.9,207.4 56.6,207.4 56.6,207.5 57.3,207.5 57.3,207.4 58.1,207.4 58.1,206.6 58.8,206.6 58.8,207.6 59.6,207.6 59.6,207.6 60.3,207.6 60.3,207.2 61.0,207.2 61.0,207.0 61.8,207.0 61.8,207.6 62.5,207.6 62.5,206.7 63.3,206.7 63.3,207.4 64.0,207.4 64.0,206.8 64.7,206.8 64.7,207.3 65.5,207.3 65.5,207.7 66.2,207.7 66.2,207.9 67.0,207.9 67.0,207.2 67.7,207.2 67.7,206.4 68.5,206.4 68.5,207.6 69.2,207.6 69.2,206.4 69.9,206.4 69.9,208.0 70.7,208.0 70.7,207.4 71.4,207.4 71.4,206.5 72.2,206.5 72.2,207.5 72.9,207.5 72.9,207.2 73.6,207.2 73.6,206.9 74.4,206.9 74.4,207.6 75.1,207.6 75.1,207.6 75.9,207.6 75.9,207.0 76.6,207.0 76.6,206.9 77.3,206.9 77.3,208.0 78.1,208.0 78.1,207.6 78.8,207.6 78.8,206.6 79.6,206.6 79.6,206.8 80.3,206.8 80.3,207.3 81.0,207.3 81.0,206.9 81.8,206.9 81.8,207.6 82.5,207.6 82.5,207.1 83.3,207.1 83.3,207.6 84.0,207.6 84.0,207.9 84.8,207.9 84.8,178.2 85.5,178.2 85.5,177.5 86.2,177.5 86.2,177.7 87.0,177.7 87.0,177.6 87.7,177.6 87.7,177.7 88.5,177.7 88.5,177.1 89.2,177.1 89.2,176.8 89.9,176.8 89.9,177.7 90.7,177.7 90.7,177.6 91.4,177.6 91.4,176.8 92.2,176.8 92.2,177.8 92.9,177.8 92.9,177.0 93.6,177.0 93.6,176.8 94.4,176.8 94.4,178.0 95.1,178.0 95.1,178.1 95.9,178.1 95.9,177.6 96.6,177.6 96.6,177.6 97.3,177.6 97.3,177.4 98.1,177.4 98.1,177.6 98.8,177.6 98.8,177.8 99.6,177.8 99.6,177.5 100.3,177.5 100.3,177.9 101.1,177.9 101.1,177.7 101.8,177.7 101.8,175.9 102.5,175.9 102.5,177.5 103.3,177.5 103.3,177.6 104.0,177.6 104.0,177.6 104.8,177.6 104.8,176.9 105.5,176.9 105.5,177.5 106.2,177.5 106.2,177.4 107.0,177.4 107.0,177.4 107.7,177.4 107.7,176.9 108.5,176.9 108.5,177.9 109.2,177.9 109.2,177.3 109.9,177.3 109.9,176.6 110.7,176.6 110.7,177.4 111.4,177.4 111.4,177.5 112.2,177.5 112.2,177.5 112.9,177.5 112.9,177.4 113.6,177.4 113.6,177.0 114.4,177.0 114.4,177.7 115.1,177.7 115.1,176.2 115.9,176.2 115.9,176.9 116.6,176.9 116.6,177.5 117.4,177.5 117.4,177.8 118.1,177.8 118.1,177.8 118.8,177.8 118.8,177.9 119.6,177.9 119.6,177.3 120.3,177.3 120.3,177.5 121.1,177.5 121.1,177.4 121.8,177.4 121.8,177.1 122.5,177.1 122.5,162.5 123.3,162.5 123.3,162.2 124.0,162.2 124.0,161.8 124.8,161.8 124.8,162.2 125.5,162.2 125.5,161.2 126.2,161.2 126.2,160.7 127.0,160.7 127.0,159.4 127.7,159.4 127.7,160.3 128.5,160.3 128.5,160.4 129.2,160.4 129.2,160.6 129.9,160.6 129.9,159.5 130.7,159.5 130.7,160.4 131.4,160.4 131.4,159.6 132.2,159.6 132.2,160.0 132.9,160.0 132.9,159.9 133.7,159.9 133.7,160.2 134.4,160.2 134.4,159.6 135.1,159.6 135.1,160.8 135.9,160.8 135.9,160.1 136.6,160.1 136.6,159.1 137.4,159.1 137.4,159.7 138.1,159.7 138.1,159.9 138.8,159.9 138.8,160.5 139.6,160.5 139.6,160.2 140.3,160.2 140.3,159.9 141.1,159.9 141.1,160.5 141.8,160.5 141.8,160.5 142.5,160.5 142.5,160.6 143.3,160.6 143.3,159.7 144.0,159.7 144.0,159.5 144.8,159.5 144.8,160.0 145.5,160.0 145.5,160.2 146.2,160.2 146.2,160.0 147.0,160.0 147.0,160.6 147.7,160.6 147.7,159.9 148.5,159.9 148.5,160.2 149.2,160.2 149.2,160.1 150.0,160.1 150.0,160.8 150.7,160.8 150.7,159.2 151.4,159.2 151.4,159.6 152.2,159.6 152.2,159.2 152.9,159.2 152.9,160.0 153.7,160.0 153.7,159.4 154.4,159.4 154.4,159.6 155.1,159.6 155.1,159.5 155.9,159.5 155.9,160.1 156.6,160.1 156.6,159.0 157.4,159.0 157.4,159.4 158.1,159.4 158.1,160.2 158.8,160.2 158.8,161.4 159.6,161.4 159.6,161.7 160.3,161.7 160.3,161.6 161.1,161.6 161.1,160.3 161.8,160.3 161.8,161.1 162.5,161.1 162.5,161.2 163.3,161.2 163.3,161.7 164.0,161.7 164.0,161.2 164.8,161.2 164.8,160.4 165.5,160.4 165.5,161.6 166.3,161.6 166.3,160.6 167.0,160.6 167.0,161.4 167.7,161.4 167.7,161.3 168.5,161.3 168.5,161.3 169.2,161.3 169.2,161.7 170.0,161.7 170.0,161.2 170.7,161.2 170.7,160.1 171.4,160.1 171.4,160.9 172.2,160.9 172.2,161.5 172.9,161.5 172.9,160.6 173.7,160.6 173.7,161.9 174.4,161.9 174.4,161.4 175.1,161.4 175.1,160.1 175.9,160.1 175.9,160.6 176.6,160.6 176.6,162.0 177.4,162.0 177.4,161.5 178.1,161.5 178.1,162.0 178.8,162.0 178.8,161.3 179.6,161.3 179.6,162.3 180.3,162.3 180.3,162.1 181.1,162.1 181.1,160.8 181.8,160.8 181.8,161.5 182.6,161.5 182.6,161.4 183.3,161.4 183.3,162.2 184.0,162.2 184.0,161.4 184.8,161.4 184.8,161.4 185.5,161.4 185.5,161.8 186.3,161.8 186.3,160.7 187.0,160.7 187.0,160.5 187.7,160.5 187.7,160.5 188.5,160.5 188.5,159.3 189.2,159.3 189.2,159.4 190.0,159.4 190.0,160.4 190.7,160.4 190.7,160.1 191.4,160.1 191.4,160.4 192.2,160.4 192.2,160.4 192.9,160.4 192.9,160.8 193.7,160.8 193.7,159.8 194.4,159.8 194.4,159.4 195.2,159.4 195.2,160.5 195.9,160.5 195.9,160.1 196.6,160.1 196.6,160.7 197.4,160.7 197.4,160.6 198.1,160.6 198.1,159.5 198.9,159.5 198.9,161.1 199.6,161.1 199.6,161.3 200.3,161.3 200.3,161.0 201.1,161.0 201.1,160.8 201.8,160.8 201.8,159.6 202.6,159.6 202.6,161.0 203.3,161.0 203.3,160.6 204.0,160.6 204.0,160.6 204.8,160.6 204.8,161.4 205.5,161.4 205.5,159.8 206.3,159.8 206.3,160.2 207.0,160.2 207.0,155.4 207.7,155.4 207.7,156.1 208.5,156.1 208.5,155.2 209.2,155.2 209.2,156.3 210.0,156.3 210.0,156.1 210.7,156.1 210.7,155.8 211.5,155.8 211.5,156.5 212.2,156.5 212.2,155.8 212.9,155.8 212.9,155.9 213.7,155.9 213.7,155.7 214.4,155.7 214.4,155.0 215.2,155.0 215.2,156.1 215.9,156.1 215.9,156.5 216.6,156.5 216.6,156.3 217.4,156.3 217.4,155.6 218.1,155.6 218.1,154.9 218.9,154.9 218.9,155.8 219.6,155.8 219.6,155.5 220.3,155.5 220.3,155.0 221.1,155.0 221.1,155.2 221.8,155.2 221.8,155.4 222.6,155.4 222.6,155.4 223.3,155.4 223.3,155.6 224.0,155.6 224.0,156.0 224.8,156.0 224.8,155.7 225.5,155.7 225.5,147.1 226.3,147.1 226.3,138.2 227.0,138.2 227.0,138.0 227.8,138.0 227.8,137.7 228.5,137.7 228.5,137.6 229.2,137.6 229.2,137.8 230.0,137.8 230.0,137.7 230.7,137.7 230.7,137.2 231.5,137.2 231.5,137.3 232.2,137.3 232.2,137.5 232.9,137.5 232.9,137.1 233.7,137.1 233.7,135.2 234.4,135.2 234.4,135.1 235.2,135.1 235.2,132.3 235.9,132.3 235.9,133.6 236.6,133.6 236.6,133.4 237.4,133.4 237.4,133.9 238.1,133.9 238.1,133.2 238.9,133.2 238.9,132.9 239.6,132.9 239.6,131.7 240.3,131.7 240.3,132.8 241.1,132.8 241.1,133.0 241.8,133.0 241.8,132.8 242.6,132.8 242.6,132.8 243.3,132.8 243.3,132.6 244.1,132.6 244.1,133.3 244.8,133.3 244.8,131.7 245.5,131.7 245.5,132.3 246.3,132.3 246.3,132.7 247.0,132.7 247.0,133.3 247.8,133.3 247.8,131.5 248.5,131.5 248.5,132.3 249.2,132.3 249.2,133.4 250.0,133.4 250.0,132.1 250.7,132.1 250.7,132.8 251.5,132.8 251.5,131.2 252.2,131.2 252.2,130.8 252.9,130.8 252.9,130.8 253.7,130.8 253.7,129.9 254.4,129.9 254.4,130.1 255.2,130.1 255.2,131.1 255.9,131.1 255.9,129.7 256.6,129.7 256.6,129.2 257.4,129.2 257.4,129.7 258.1,129.7 258.1,129.8 258.9,129.8 258.9,128.6 259.6,128.6 259.6,130.0 260.4,130.0 260.4,130.0 261.1,130.0 261.1,129.4 261.8,129.4 261.8,129.3 262.6,129.3 262.6,130.1 263.3,130.1 263.3,129.6 264.1,129.6 264.1,125.7 264.8,125.7 264.8,125.7 265.5,125.7 265.5,125.7 266.3,125.7 266.3,126.1 267.0,126.1 267.0,126.1 267.8,126.1 267.8,125.2 268.5,125.2 268.5,125.8 269.2,125.8 269.2,126.1 270.0,126.1 270.0,125.7 270.7,125.7 270.7,125.7 271.5,125.7 271.5,125.7 272.2,125.7 272.2,124.7 272.9,124.7 272.9,126.1 273.7,126.1 273.7,126.2 274.4,126.2 274.4,125.8 275.2,125.8 275.2,126.2 275.9,126.2 275.9,125.9 276.7,125.9 276.7,125.8 277.4,125.8 277.4,125.8 278.1,125.8 278.1,125.7 278.9,125.7 278.9,126.6 279.6,126.6 279.6,125.5 280.4,125.5 280.4,126.4 281.1,126.4 281.1,126.1 281.8,126.1 281.8,126.7 282.6,126.7 282.6,125.8 283.3,125.8 283.3,125.9 284.1,125.9 284.1,125.5 284.8,125.5 284.8,126.4 285.5,126.4 285.5,126.9 286.3,126.9 286.3,126.0 287.0,126.0 287.0,125.8 287.8,125.8 287.8,126.2 288.5,126.2 288.5,126.3 289.2,126.3 289.2,125.9 290.0,125.9 290.0,125.4 290.7,125.4 290.7,127.1 291.5,127.1 291.5,126.0 292.2,126.0 292.2,126.4 293.0,126.4 293.0,125.6 293.7,125.6 293.7,125.7 294.4,125.7 294.4,125.5 295.2,125.5 295.2,125.5 295.9,125.5 295.9,125.4 296.7,125.4 296.7,126.1 297.4,126.1 297.4,125.4 298.1,125.4 298.1,125.9 298.9,125.9 298.9,125.5 299.6,125.5 299.6,125.9 300.4,125.9 300.4,125.0 301.1,125.0 301.1,124.6 301.8,124.6 301.8,125.0 302.6,125.0 302.6,124.9 303.3,124.9 303.3,125.0 304.1,125.0 304.1,125.1 304.8,125.1 304.8,125.5 305.5,125.5 305.5,125.1 306.3,125.1 306.3,125.6 307.0,125.6 307.0,125.5 307.8,125.5 307.8,124.9 308.5,124.9 308.5,124.8 309.3,124.8 309.3,125.0 310.0,125.0 310.0,125.0 310.7,125.0 310.7,116.7 311.5,116.7 311.5,116.3 312.2,116.3 312.2,116.8 313.0,116.8 313.0,116.7 313.7,116.7 313.7,116.7 314.4,116.7 314.4,116.7 315.2,116.7 315.2,116.5 315.9,116.5 315.9,116.8 316.7,116.8 316.7,116.8 317.4,116.8 317.4,116.5 318.1,116.5 318.1,116.5 318.9,116.5 318.9,116.6 319.6,116.6 319.6,116.4 320.4,116.4 320.4,116.5 321.1,116.5 321.1,116.2 321.8,116.2 321.8,116.4 322.6,116.4 322.6,117.3 323.3,117.3 323.3,116.8 324.1,116.8 324.1,116.8 324.8,116.8 324.8,116.7 325.6,116.7 325.6,116.7 326.3,116.7 326.3,116.9 327.0,116.9 327.0,116.5 327.8,116.5 327.8,117.0 328.5,117.0 328.5,116.8 329.3,116.8 329.3,116.6 330.0,116.6 330.0,116.7"/>
<circle class="nj-charts-json-dot" cx="84.8" cy="178.2" r="3.5"><title>#5234: 1.55&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="84.8" y1="54.0" x2="84.8" y2="173.2"/>
<circle class="nj-theme-dot" cx="84.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="84.8" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="122.5" cy="162.5" r="3.5"><title>#5283: 1.95&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="122.5" y1="54.0" x2="122.5" y2="157.5"/>
<circle class="nj-theme-dot" cx="122.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="122.5" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="207.0" cy="155.4" r="3.5"><title>#5592: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="207.0" y1="54.0" x2="207.0" y2="150.4"/>
<circle class="nj-theme-dot" cx="207.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="207.0" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="225.5" cy="147.1" r="3.5"><title>#5809: 2.4&#215;</title></circle>
<circle class="nj-charts-json-dot" cx="226.3" cy="138.2" r="3.5"><title>#5810: 2.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="226.3" y1="36.0" x2="226.3" y2="133.2"/>
<circle class="nj-theme-dot" cx="217.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="217.3" y="32.0" text-anchor="middle">4</text>
<circle class="nj-theme-dot" cx="235.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="235.3" y="32.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="264.1" cy="125.7" r="3.5"><title>#5882: 3.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="264.1" y1="54.0" x2="264.1" y2="120.7"/>
<circle class="nj-theme-dot" cx="264.1" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="264.1" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="310.7" cy="116.7" r="3.5"><title>#6031: 3.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="310.7" y1="54.0" x2="310.7" y2="111.7"/>
<circle class="nj-theme-dot" cx="310.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="310.7" y="50.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-parse_canada nj-blog-tl-parse_canada-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-parse_canada">parse() canada.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-parse_canada-d">parse() canada.json: speedup over 3.12.0 at each of 387 commits, ending at 3.3x. Labeled steps, by theme: 4, 1, 3, 3, 3, 4, 1.</desc>
<text class="nj-charts-panel" x="8" y="18">parse() canada.json</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="160.667" x2="330" y2="160.667"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="164.667">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="113.333" x2="330" y2="113.333"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="117.333">4&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">8&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.1 45.5,208.1 45.5,208.1 46.2,208.1 46.2,207.8 47.0,207.8 47.0,207.5 47.7,207.5 47.7,208.0 48.4,208.0 48.4,208.1 49.2,208.1 49.2,207.8 49.9,207.8 49.9,208.3 50.7,208.3 50.7,207.5 51.4,207.5 51.4,208.0 52.2,208.0 52.2,208.8 52.9,208.8 52.9,208.3 53.6,208.3 53.6,208.1 54.4,208.1 54.4,207.8 55.1,207.8 55.1,209.2 55.9,209.2 55.9,208.4 56.6,208.4 56.6,208.1 57.3,208.1 57.3,208.1 58.1,208.1 58.1,207.3 58.8,207.3 58.8,207.8 59.6,207.8 59.6,207.7 60.3,207.7 60.3,208.1 61.0,208.1 61.0,208.3 61.8,208.3 61.8,207.8 62.5,207.8 62.5,207.6 63.3,207.6 63.3,208.2 64.0,208.2 64.0,207.5 64.7,207.5 64.7,207.8 65.5,207.8 65.5,207.9 66.2,207.9 66.2,207.9 67.0,207.9 67.0,207.6 67.7,207.6 67.7,207.7 68.5,207.7 68.5,208.0 69.2,208.0 69.2,208.1 69.9,208.1 69.9,207.9 70.7,207.9 70.7,207.9 71.4,207.9 71.4,207.4 72.2,207.4 72.2,207.7 72.9,207.7 72.9,207.9 73.6,207.9 73.6,207.5 74.4,207.5 74.4,207.8 75.1,207.8 75.1,208.4 75.9,208.4 75.9,207.0 76.6,207.0 76.6,208.0 77.3,208.0 77.3,208.5 78.1,208.5 78.1,208.0 78.8,208.0 78.8,207.8 79.6,207.8 79.6,208.3 80.3,208.3 80.3,208.0 81.0,208.0 81.0,207.7 81.8,207.7 81.8,207.9 82.5,207.9 82.5,207.6 83.3,207.6 83.3,207.7 84.0,207.7 84.0,208.3 84.8,208.3 84.8,201.0 85.5,201.0 85.5,201.3 86.2,201.3 86.2,200.6 87.0,200.6 87.0,200.7 87.7,200.7 87.7,201.2 88.5,201.2 88.5,200.0 89.2,200.0 89.2,200.8 89.9,200.8 89.9,201.4 90.7,201.4 90.7,200.9 91.4,200.9 91.4,200.6 92.2,200.6 92.2,201.0 92.9,201.0 92.9,200.8 93.6,200.8 93.6,201.1 94.4,201.1 94.4,201.1 95.1,201.1 95.1,201.1 95.9,201.1 95.9,200.6 96.6,200.6 96.6,201.3 97.3,201.3 97.3,201.3 98.1,201.3 98.1,201.0 98.8,201.0 98.8,201.0 99.6,201.0 99.6,201.0 100.3,201.0 100.3,201.4 101.1,201.4 101.1,201.3 101.8,201.3 101.8,199.5 102.5,199.5 102.5,200.4 103.3,200.4 103.3,201.2 104.0,201.2 104.0,200.7 104.8,200.7 104.8,200.2 105.5,200.2 105.5,200.5 106.2,200.5 106.2,200.4 107.0,200.4 107.0,200.4 107.7,200.4 107.7,201.1 108.5,201.1 108.5,201.0 109.2,201.0 109.2,201.4 109.9,201.4 109.9,199.9 110.7,199.9 110.7,201.0 111.4,201.0 111.4,201.1 112.2,201.1 112.2,200.5 112.9,200.5 112.9,200.7 113.6,200.7 113.6,201.3 114.4,201.3 114.4,200.6 115.1,200.6 115.1,200.8 115.9,200.8 115.9,200.4 116.6,200.4 116.6,200.7 117.4,200.7 117.4,200.8 118.1,200.8 118.1,201.0 118.8,201.0 118.8,201.2 119.6,201.2 119.6,200.8 120.3,200.8 120.3,201.1 121.1,201.1 121.1,200.9 121.8,200.9 121.8,200.7 122.5,200.7 122.5,181.8 123.3,181.8 123.3,182.4 124.0,182.4 124.0,182.8 124.8,182.8 124.8,181.9 125.5,181.9 125.5,181.6 126.2,181.6 126.2,182.6 127.0,182.6 127.0,181.8 127.7,181.8 127.7,181.5 128.5,181.5 128.5,182.5 129.2,182.5 129.2,183.2 129.9,183.2 129.9,181.4 130.7,181.4 130.7,182.8 131.4,182.8 131.4,182.1 132.2,182.1 132.2,182.7 132.9,182.7 132.9,181.6 133.7,181.6 133.7,182.5 134.4,182.5 134.4,182.7 135.1,182.7 135.1,182.5 135.9,182.5 135.9,182.1 136.6,182.1 136.6,180.8 137.4,180.8 137.4,182.5 138.1,182.5 138.1,181.7 138.8,181.7 138.8,182.9 139.6,182.9 139.6,182.5 140.3,182.5 140.3,181.8 141.1,181.8 141.1,182.2 141.8,182.2 141.8,184.2 142.5,184.2 142.5,183.5 143.3,183.5 143.3,182.1 144.0,182.1 144.0,181.2 144.8,181.2 144.8,182.2 145.5,182.2 145.5,182.1 146.2,182.1 146.2,181.7 147.0,181.7 147.0,181.8 147.7,181.8 147.7,181.7 148.5,181.7 148.5,182.0 149.2,182.0 149.2,181.7 150.0,181.7 150.0,183.2 150.7,183.2 150.7,182.6 151.4,182.6 151.4,181.4 152.2,181.4 152.2,181.9 152.9,181.9 152.9,181.7 153.7,181.7 153.7,181.6 154.4,181.6 154.4,182.6 155.1,182.6 155.1,182.1 155.9,182.1 155.9,181.7 156.6,181.7 156.6,181.7 157.4,181.7 157.4,182.2 158.1,182.2 158.1,182.0 158.8,182.0 158.8,182.8 159.6,182.8 159.6,188.0 160.3,188.0 160.3,187.6 161.1,187.6 161.1,181.2 161.8,181.2 161.8,181.7 162.5,181.7 162.5,181.8 163.3,181.8 163.3,181.6 164.0,181.6 164.0,181.9 164.8,181.9 164.8,181.3 165.5,181.3 165.5,181.5 166.3,181.5 166.3,181.1 167.0,181.1 167.0,181.0 167.7,181.0 167.7,181.4 168.5,181.4 168.5,181.5 169.2,181.5 169.2,181.4 170.0,181.4 170.0,181.4 170.7,181.4 170.7,181.0 171.4,181.0 171.4,180.4 172.2,180.4 172.2,182.1 172.9,182.1 172.9,181.7 173.7,181.7 173.7,181.6 174.4,181.6 174.4,181.4 175.1,181.4 175.1,180.9 175.9,180.9 175.9,181.3 176.6,181.3 176.6,181.5 177.4,181.5 177.4,181.7 178.1,181.7 178.1,182.0 178.8,182.0 178.8,180.4 179.6,180.4 179.6,182.3 180.3,182.3 180.3,182.2 181.1,182.2 181.1,180.9 181.8,180.9 181.8,181.6 182.6,181.6 182.6,180.8 183.3,180.8 183.3,182.2 184.0,182.2 184.0,181.9 184.8,181.9 184.8,180.9 185.5,180.9 185.5,181.6 186.3,181.6 186.3,181.6 187.0,181.6 187.0,180.6 187.7,180.6 187.7,181.8 188.5,181.8 188.5,179.8 189.2,179.8 189.2,180.7 190.0,180.7 190.0,180.4 190.7,180.4 190.7,181.0 191.4,181.0 191.4,181.1 192.2,181.1 192.2,180.8 192.9,180.8 192.9,180.9 193.7,180.9 193.7,180.4 194.4,180.4 194.4,180.1 195.2,180.1 195.2,181.6 195.9,181.6 195.9,180.8 196.6,180.8 196.6,180.5 197.4,180.5 197.4,180.3 198.1,180.3 198.1,180.0 198.9,180.0 198.9,180.9 199.6,180.9 199.6,180.8 200.3,180.8 200.3,180.9 201.1,180.9 201.1,181.5 201.8,181.5 201.8,180.3 202.6,180.3 202.6,181.2 203.3,181.2 203.3,180.6 204.0,180.6 204.0,181.3 204.8,181.3 204.8,181.3 205.5,181.3 205.5,180.7 206.3,180.7 206.3,176.3 207.0,176.3 207.0,172.5 207.7,172.5 207.7,173.1 208.5,173.1 208.5,172.6 209.2,172.6 209.2,173.2 210.0,173.2 210.0,173.5 210.7,173.5 210.7,173.2 211.5,173.2 211.5,173.3 212.2,173.3 212.2,173.3 212.9,173.3 212.9,173.4 213.7,173.4 213.7,173.1 214.4,173.1 214.4,172.6 215.2,172.6 215.2,172.8 215.9,172.8 215.9,173.6 216.6,173.6 216.6,172.7 217.4,172.7 217.4,172.6 218.1,172.6 218.1,172.0 218.9,172.0 218.9,172.6 219.6,172.6 219.6,172.5 220.3,172.5 220.3,173.3 221.1,173.3 221.1,172.7 221.8,172.7 221.8,173.6 222.6,173.6 222.6,172.5 223.3,172.5 223.3,172.1 224.0,172.1 224.0,173.1 224.8,173.1 224.8,173.2 225.5,173.2 225.5,171.4 226.3,171.4 226.3,172.5 227.0,172.5 227.0,172.5 227.8,172.5 227.8,162.6 228.5,162.6 228.5,162.1 229.2,162.1 229.2,162.8 230.0,162.8 230.0,162.5 230.7,162.5 230.7,163.0 231.5,163.0 231.5,162.7 232.2,162.7 232.2,162.6 232.9,162.6 232.9,162.8 233.7,162.8 233.7,159.8 234.4,159.8 234.4,160.2 235.2,160.2 235.2,161.6 235.9,161.6 235.9,161.3 236.6,161.3 236.6,161.8 237.4,161.8 237.4,160.8 238.1,160.8 238.1,161.0 238.9,161.0 238.9,160.7 239.6,160.7 239.6,159.7 240.3,159.7 240.3,160.3 241.1,160.3 241.1,161.3 241.8,161.3 241.8,161.0 242.6,161.0 242.6,160.8 243.3,160.8 243.3,159.6 244.1,159.6 244.1,160.7 244.8,160.7 244.8,159.5 245.5,159.5 245.5,160.6 246.3,160.6 246.3,159.7 247.0,159.7 247.0,160.8 247.8,160.8 247.8,159.9 248.5,159.9 248.5,161.4 249.2,161.4 249.2,161.0 250.0,161.0 250.0,162.1 250.7,162.1 250.7,162.7 251.5,162.7 251.5,154.3 252.2,154.3 252.2,150.2 252.9,150.2 252.9,150.4 253.7,150.4 253.7,149.9 254.4,149.9 254.4,150.7 255.2,150.7 255.2,149.4 255.9,149.4 255.9,149.0 256.6,149.0 256.6,150.4 257.4,150.4 257.4,148.9 258.1,148.9 258.1,149.2 258.9,149.2 258.9,149.3 259.6,149.3 259.6,149.9 260.4,149.9 260.4,148.7 261.1,148.7 261.1,148.9 261.8,148.9 261.8,149.5 262.6,149.5 262.6,149.6 263.3,149.6 263.3,148.8 264.1,148.8 264.1,137.5 264.8,137.5 264.8,137.6 265.5,137.6 265.5,137.4 266.3,137.4 266.3,137.6 267.0,137.6 267.0,137.3 267.8,137.3 267.8,136.9 268.5,136.9 268.5,137.3 269.2,137.3 269.2,137.6 270.0,137.6 270.0,137.3 270.7,137.3 270.7,137.3 271.5,137.3 271.5,137.2 272.2,137.2 272.2,136.4 272.9,136.4 272.9,137.8 273.7,137.8 273.7,137.5 274.4,137.5 274.4,137.3 275.2,137.3 275.2,137.4 275.9,137.4 275.9,137.4 276.7,137.4 276.7,137.5 277.4,137.5 277.4,137.9 278.1,137.9 278.1,137.3 278.9,137.3 278.9,140.3 279.6,140.3 279.6,137.2 280.4,137.2 280.4,138.2 281.1,138.2 281.1,138.1 281.8,138.1 281.8,137.7 282.6,137.7 282.6,137.0 283.3,137.0 283.3,137.6 284.1,137.6 284.1,137.3 284.8,137.3 284.8,138.1 285.5,138.1 285.5,138.5 286.3,138.5 286.3,137.2 287.0,137.2 287.0,137.3 287.8,137.3 287.8,137.7 288.5,137.7 288.5,138.5 289.2,138.5 289.2,137.5 290.0,137.5 290.0,136.4 290.7,136.4 290.7,137.7 291.5,137.7 291.5,137.4 292.2,137.4 292.2,136.9 293.0,136.9 293.0,136.4 293.7,136.4 293.7,136.4 294.4,136.4 294.4,136.5 295.2,136.5 295.2,136.7 295.9,136.7 295.9,136.9 296.7,136.9 296.7,137.0 297.4,137.0 297.4,136.9 298.1,136.9 298.1,137.1 298.9,137.1 298.9,138.6 299.6,138.6 299.6,138.8 300.4,138.8 300.4,138.1 301.1,138.1 301.1,138.0 301.8,138.0 301.8,138.3 302.6,138.3 302.6,137.8 303.3,137.8 303.3,137.6 304.1,137.6 304.1,138.0 304.8,138.0 304.8,137.9 305.5,137.9 305.5,138.2 306.3,138.2 306.3,137.8 307.0,137.8 307.0,138.4 307.8,138.4 307.8,137.9 308.5,137.9 308.5,137.8 309.3,137.8 309.3,138.3 310.0,138.3 310.0,138.3 310.7,138.3 310.7,127.0 311.5,127.0 311.5,126.7 312.2,126.7 312.2,126.8 313.0,126.8 313.0,126.9 313.7,126.9 313.7,126.6 314.4,126.6 314.4,126.9 315.2,126.9 315.2,126.8 315.9,126.8 315.9,126.8 316.7,126.8 316.7,126.7 317.4,126.7 317.4,127.1 318.1,127.1 318.1,126.9 318.9,126.9 318.9,126.7 319.6,126.7 319.6,126.3 320.4,126.3 320.4,126.7 321.1,126.7 321.1,126.6 321.8,126.6 321.8,126.6 322.6,126.6 322.6,128.0 323.3,128.0 323.3,126.9 324.1,126.9 324.1,127.0 324.8,127.0 324.8,126.6 325.6,126.6 325.6,127.0 326.3,127.0 326.3,126.4 327.0,126.4 327.0,126.9 327.8,126.9 327.8,127.7 328.5,127.7 328.5,126.9 329.3,126.9 329.3,126.9 330.0,126.9 330.0,127.0"/>
<circle class="nj-charts-json-dot" cx="84.8" cy="201.0" r="3.5"><title>#5234: 1.11&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="84.8" y1="54.0" x2="84.8" y2="196.0"/>
<circle class="nj-theme-dot" cx="84.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="84.8" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="122.5" cy="181.8" r="3.5"><title>#5283: 1.47&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="122.5" y1="54.0" x2="122.5" y2="176.8"/>
<circle class="nj-theme-dot" cx="122.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="122.5" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="161.1" cy="181.2" r="3.5"><title>#5617: 1.48&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="161.1" y1="54.0" x2="161.1" y2="176.2"/>
<circle class="nj-theme-dot" cx="161.1" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="161.1" y="50.0" text-anchor="middle">3</text>
<circle class="nj-charts-json-dot" cx="227.8" cy="162.6" r="3.5"><title>#5738: 1.95&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="227.8" y1="54.0" x2="227.8" y2="157.6"/>
<circle class="nj-theme-dot" cx="227.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="227.8" y="50.0" text-anchor="middle">3</text>
<circle class="nj-charts-json-dot" cx="251.5" cy="154.3" r="3.5"><title>#5851: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="251.5" y1="54.0" x2="251.5" y2="149.3"/>
<circle class="nj-theme-dot" cx="251.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="251.5" y="50.0" text-anchor="middle">3</text>
<circle class="nj-charts-json-dot" cx="264.1" cy="137.5" r="3.5"><title>#5882: 2.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="264.1" y1="36.0" x2="264.1" y2="132.5"/>
<circle class="nj-theme-dot" cx="264.1" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="264.1" y="32.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="310.7" cy="127.0" r="3.5"><title>#6031: 3.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="310.7" y1="54.0" x2="310.7" y2="122.0"/>
<circle class="nj-theme-dot" cx="310.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="310.7" y="50.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-dump_twitter nj-blog-tl-dump_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-dump_twitter">dump() twitter.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-dump_twitter-d">dump() twitter.json: speedup over 3.12.0 at each of 387 commits, ending at 6.8x. Labeled steps, by theme: 6, 2, 2, 2.</desc>
<text class="nj-charts-panel" x="8" y="18">dump() twitter.json</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="172.5" x2="330" y2="172.5"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="176.5">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="137" x2="330" y2="137"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="141">4&#215;</text>
<line class="nj-charts-grid" x1="44" y1="101.5" x2="330" y2="101.5"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="105.5">8&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">16&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.0 45.5,208.0 45.5,207.2 46.2,207.2 46.2,207.9 47.0,207.9 47.0,206.8 47.7,206.8 47.7,208.0 48.4,208.0 48.4,207.4 49.2,207.4 49.2,207.3 49.9,207.3 49.9,208.0 50.7,208.0 50.7,206.8 51.4,206.8 51.4,207.2 52.2,207.2 52.2,208.0 52.9,208.0 52.9,207.2 53.6,207.2 53.6,207.5 54.4,207.5 54.4,206.8 55.1,206.8 55.1,206.9 55.9,206.9 55.9,207.5 56.6,207.5 56.6,207.3 57.3,207.3 57.3,207.8 58.1,207.8 58.1,206.8 58.8,206.8 58.8,207.8 59.6,207.8 59.6,207.4 60.3,207.4 60.3,208.0 61.0,208.0 61.0,207.4 61.8,207.4 61.8,207.3 62.5,207.3 62.5,206.9 63.3,206.9 63.3,207.3 64.0,207.3 64.0,207.4 64.7,207.4 64.7,207.6 65.5,207.6 65.5,207.5 66.2,207.5 66.2,207.6 67.0,207.6 67.0,207.4 67.7,207.4 67.7,207.2 68.5,207.2 68.5,207.1 69.2,207.1 69.2,207.3 69.9,207.3 69.9,207.7 70.7,207.7 70.7,207.8 71.4,207.8 71.4,206.9 72.2,206.9 72.2,207.6 72.9,207.6 72.9,207.0 73.6,207.0 73.6,207.0 74.4,207.0 74.4,207.3 75.1,207.3 75.1,207.6 75.9,207.6 75.9,206.8 76.6,206.8 76.6,207.7 77.3,207.7 77.3,207.4 78.1,207.4 78.1,207.5 78.8,207.5 78.8,207.1 79.6,207.1 79.6,207.3 80.3,207.3 80.3,207.5 81.0,207.5 81.0,207.3 81.8,207.3 81.8,207.3 82.5,207.3 82.5,206.9 83.3,206.9 83.3,207.4 84.0,207.4 84.0,207.9 84.8,207.9 84.8,207.3 85.5,207.3 85.5,206.8 86.2,206.8 86.2,207.6 87.0,207.6 87.0,207.7 87.7,207.7 87.7,208.6 88.5,208.6 88.5,208.5 89.2,208.5 89.2,208.6 89.9,208.6 89.9,209.2 90.7,209.2 90.7,208.5 91.4,208.5 91.4,208.2 92.2,208.2 92.2,209.3 92.9,209.3 92.9,208.4 93.6,208.4 93.6,208.4 94.4,208.4 94.4,209.0 95.1,209.0 95.1,209.0 95.9,209.0 95.9,208.7 96.6,208.7 96.6,208.9 97.3,208.9 97.3,208.7 98.1,208.7 98.1,209.0 98.8,209.0 98.8,208.8 99.6,208.8 99.6,208.7 100.3,208.7 100.3,209.3 101.1,209.3 101.1,208.6 101.8,208.6 101.8,208.5 102.5,208.5 102.5,208.4 103.3,208.4 103.3,208.0 104.0,208.0 104.0,208.9 104.8,208.9 104.8,208.6 105.5,208.6 105.5,208.9 106.2,208.9 106.2,208.1 107.0,208.1 107.0,208.0 107.7,208.0 107.7,208.6 108.5,208.6 108.5,208.5 109.2,208.5 109.2,209.1 109.9,209.1 109.9,208.0 110.7,208.0 110.7,209.1 111.4,209.1 111.4,208.9 112.2,208.9 112.2,208.5 112.9,208.5 112.9,209.1 113.6,209.1 113.6,209.0 114.4,209.0 114.4,208.8 115.1,208.8 115.1,208.6 115.9,208.6 115.9,208.6 116.6,208.6 116.6,208.2 117.4,208.2 117.4,209.0 118.1,209.0 118.1,209.2 118.8,209.2 118.8,209.1 119.6,209.1 119.6,209.2 120.3,209.2 120.3,209.2 121.1,209.2 121.1,208.5 121.8,208.5 121.8,208.7 122.5,208.7 122.5,209.5 123.3,209.5 123.3,208.4 124.0,208.4 124.0,147.4 124.8,147.4 124.8,148.3 125.5,148.3 125.5,148.4 126.2,148.4 126.2,147.5 127.0,147.5 127.0,147.5 127.7,147.5 127.7,147.7 128.5,147.7 128.5,148.2 129.2,148.2 129.2,148.2 129.9,148.2 129.9,147.3 130.7,147.3 130.7,148.1 131.4,148.1 131.4,147.2 132.2,147.2 132.2,147.5 132.9,147.5 132.9,147.3 133.7,147.3 133.7,148.4 134.4,148.4 134.4,147.4 135.1,147.4 135.1,148.3 135.9,148.3 135.9,148.5 136.6,148.5 136.6,147.7 137.4,147.7 137.4,147.8 138.1,147.8 138.1,148.0 138.8,148.0 138.8,148.5 139.6,148.5 139.6,148.0 140.3,148.0 140.3,148.1 141.1,148.1 141.1,148.2 141.8,148.2 141.8,148.3 142.5,148.3 142.5,149.0 143.3,149.0 143.3,148.7 144.0,148.7 144.0,148.2 144.8,148.2 144.8,148.1 145.5,148.1 145.5,148.9 146.2,148.9 146.2,147.7 147.0,147.7 147.0,149.2 147.7,149.2 147.7,149.1 148.5,149.1 148.5,148.8 149.2,148.8 149.2,148.1 150.0,148.1 150.0,148.7 150.7,148.7 150.7,147.7 151.4,147.7 151.4,147.9 152.2,147.9 152.2,147.7 152.9,147.7 152.9,148.3 153.7,148.3 153.7,148.0 154.4,148.0 154.4,148.2 155.1,148.2 155.1,148.4 155.9,148.4 155.9,148.3 156.6,148.3 156.6,148.1 157.4,148.1 157.4,149.0 158.1,149.0 158.1,147.8 158.8,147.8 158.8,148.8 159.6,148.8 159.6,148.3 160.3,148.3 160.3,148.0 161.1,148.0 161.1,147.8 161.8,147.8 161.8,148.0 162.5,148.0 162.5,147.7 163.3,147.7 163.3,148.2 164.0,148.2 164.0,147.1 164.8,147.1 164.8,147.9 165.5,147.9 165.5,147.9 166.3,147.9 166.3,147.9 167.0,147.9 167.0,147.7 167.7,147.7 167.7,148.0 168.5,148.0 168.5,147.4 169.2,147.4 169.2,147.5 170.0,147.5 170.0,147.5 170.7,147.5 170.7,147.0 171.4,147.0 171.4,147.0 172.2,147.0 172.2,148.2 172.9,148.2 172.9,147.7 173.7,147.7 173.7,148.0 174.4,148.0 174.4,148.2 175.1,148.2 175.1,147.7 175.9,147.7 175.9,147.8 176.6,147.8 176.6,148.2 177.4,148.2 177.4,148.3 178.1,148.3 178.1,148.5 178.8,148.5 178.8,148.1 179.6,148.1 179.6,147.9 180.3,147.9 180.3,148.2 181.1,148.2 181.1,147.5 181.8,147.5 181.8,148.1 182.6,148.1 182.6,147.6 183.3,147.6 183.3,148.4 184.0,148.4 184.0,148.2 184.8,148.2 184.8,148.3 185.5,148.3 185.5,148.7 186.3,148.7 186.3,149.4 187.0,149.4 187.0,148.7 187.7,148.7 187.7,149.5 188.5,149.5 188.5,148.2 189.2,148.2 189.2,148.5 190.0,148.5 190.0,149.1 190.7,149.1 190.7,148.8 191.4,148.8 191.4,149.2 192.2,149.2 192.2,149.3 192.9,149.3 192.9,149.1 193.7,149.1 193.7,148.6 194.4,148.6 194.4,148.9 195.2,148.9 195.2,148.5 195.9,148.5 195.9,148.9 196.6,148.9 196.6,149.0 197.4,149.0 197.4,149.0 198.1,149.0 198.1,148.5 198.9,148.5 198.9,149.1 199.6,149.1 199.6,149.2 200.3,149.2 200.3,148.3 201.1,148.3 201.1,149.4 201.8,149.4 201.8,148.3 202.6,148.3 202.6,149.1 203.3,149.1 203.3,149.0 204.0,149.0 204.0,148.7 204.8,148.7 204.8,149.1 205.5,149.1 205.5,149.0 206.3,149.0 206.3,149.7 207.0,149.7 207.0,148.6 207.7,148.6 207.7,148.4 208.5,148.4 208.5,147.9 209.2,147.9 209.2,148.7 210.0,148.7 210.0,149.0 210.7,149.0 210.7,148.5 211.5,148.5 211.5,149.2 212.2,149.2 212.2,149.0 212.9,149.0 212.9,148.9 213.7,148.9 213.7,148.6 214.4,148.6 214.4,148.6 215.2,148.6 215.2,149.1 215.9,149.1 215.9,149.7 216.6,149.7 216.6,149.4 217.4,149.4 217.4,149.0 218.1,149.0 218.1,149.5 218.9,149.5 218.9,149.5 219.6,149.5 219.6,149.5 220.3,149.5 220.3,149.5 221.1,149.5 221.1,149.1 221.8,149.1 221.8,148.8 222.6,148.8 222.6,149.4 223.3,149.4 223.3,148.5 224.0,148.5 224.0,149.4 224.8,149.4 224.8,149.4 225.5,149.4 225.5,149.2 226.3,149.2 226.3,150.2 227.0,150.2 227.0,149.9 227.8,149.9 227.8,139.0 228.5,139.0 228.5,137.5 229.2,137.5 229.2,137.6 230.0,137.6 230.0,137.9 230.7,137.9 230.7,137.8 231.5,137.8 231.5,138.0 232.2,138.0 232.2,138.0 232.9,138.0 232.9,137.9 233.7,137.9 233.7,137.8 234.4,137.8 234.4,137.6 235.2,137.6 235.2,137.9 235.9,137.9 235.9,137.3 236.6,137.3 236.6,137.8 237.4,137.8 237.4,137.8 238.1,137.8 238.1,138.0 238.9,138.0 238.9,137.0 239.6,137.0 239.6,135.9 240.3,135.9 240.3,136.8 241.1,136.8 241.1,136.8 241.8,136.8 241.8,137.3 242.6,137.3 242.6,137.3 243.3,137.3 243.3,137.5 244.1,137.5 244.1,137.3 244.8,137.3 244.8,136.1 245.5,136.1 245.5,136.9 246.3,136.9 246.3,136.6 247.0,136.6 247.0,136.1 247.8,136.1 247.8,136.2 248.5,136.2 248.5,136.9 249.2,136.9 249.2,136.8 250.0,136.8 250.0,137.1 250.7,137.1 250.7,137.0 251.5,137.0 251.5,136.9 252.2,136.9 252.2,137.2 252.9,137.2 252.9,134.2 253.7,134.2 253.7,135.2 254.4,135.2 254.4,134.0 255.2,134.0 255.2,131.0 255.9,131.0 255.9,129.9 256.6,129.9 256.6,130.2 257.4,130.2 257.4,130.2 258.1,130.2 258.1,130.3 258.9,130.3 258.9,130.8 259.6,130.8 259.6,130.5 260.4,130.5 260.4,109.6 261.1,109.6 261.1,109.5 261.8,109.5 261.8,109.8 262.6,109.8 262.6,109.8 263.3,109.8 263.3,109.3 264.1,109.3 264.1,109.2 264.8,109.2 264.8,109.6 265.5,109.6 265.5,110.0 266.3,110.0 266.3,110.2 267.0,110.2 267.0,110.6 267.8,110.6 267.8,109.6 268.5,109.6 268.5,110.2 269.2,110.2 269.2,109.7 270.0,109.7 270.0,109.5 270.7,109.5 270.7,110.4 271.5,110.4 271.5,110.1 272.2,110.1 272.2,109.6 272.9,109.6 272.9,110.4 273.7,110.4 273.7,110.5 274.4,110.5 274.4,110.2 275.2,110.2 275.2,110.2 275.9,110.2 275.9,110.5 276.7,110.5 276.7,110.4 277.4,110.4 277.4,110.8 278.1,110.8 278.1,110.4 278.9,110.4 278.9,110.1 279.6,110.1 279.6,109.9 280.4,109.9 280.4,110.1 281.1,110.1 281.1,110.8 281.8,110.8 281.8,109.9 282.6,109.9 282.6,110.0 283.3,110.0 283.3,109.3 284.1,109.3 284.1,109.3 284.8,109.3 284.8,111.0 285.5,111.0 285.5,110.3 286.3,110.3 286.3,109.7 287.0,109.7 287.0,109.4 287.8,109.4 287.8,109.7 288.5,109.7 288.5,109.6 289.2,109.6 289.2,109.9 290.0,109.9 290.0,109.4 290.7,109.4 290.7,109.7 291.5,109.7 291.5,109.3 292.2,109.3 292.2,109.4 293.0,109.4 293.0,109.3 293.7,109.3 293.7,109.3 294.4,109.3 294.4,109.2 295.2,109.2 295.2,109.5 295.9,109.5 295.9,109.7 296.7,109.7 296.7,110.2 297.4,110.2 297.4,109.9 298.1,109.9 298.1,110.4 298.9,110.4 298.9,109.7 299.6,109.7 299.6,109.7 300.4,109.7 300.4,109.0 301.1,109.0 301.1,109.1 301.8,109.1 301.8,110.0 302.6,110.0 302.6,109.6 303.3,109.6 303.3,109.4 304.1,109.4 304.1,109.5 304.8,109.5 304.8,110.2 305.5,110.2 305.5,109.4 306.3,109.4 306.3,109.7 307.0,109.7 307.0,110.2 307.8,110.2 307.8,109.6 308.5,109.6 308.5,108.8 309.3,108.8 309.3,110.3 310.0,110.3 310.0,109.4 310.7,109.4 310.7,109.7 311.5,109.7 311.5,109.2 312.2,109.2 312.2,109.5 313.0,109.5 313.0,109.5 313.7,109.5 313.7,109.3 314.4,109.3 314.4,109.6 315.2,109.6 315.2,109.6 315.9,109.6 315.9,109.6 316.7,109.6 316.7,109.3 317.4,109.3 317.4,109.2 318.1,109.2 318.1,109.5 318.9,109.5 318.9,109.5 319.6,109.5 319.6,109.4 320.4,109.4 320.4,109.7 321.1,109.7 321.1,109.3 321.8,109.3 321.8,109.4 322.6,109.4 322.6,109.2 323.3,109.2 323.3,109.9 324.1,109.9 324.1,109.4 324.8,109.4 324.8,110.3 325.6,110.3 325.6,110.2 326.3,110.2 326.3,110.2 327.0,110.2 327.0,110.5 327.8,110.5 327.8,110.1 328.5,110.1 328.5,110.4 329.3,110.4 329.3,110.4 330.0,110.4 330.0,109.5"/>
<circle class="nj-charts-json-dot" cx="124.0" cy="147.4" r="3.5"><title>#5285: 3.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="124.0" y1="54.0" x2="124.0" y2="142.4"/>
<circle class="nj-theme-dot" cx="124.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="124.0" y="50.0" text-anchor="middle">6</text>
<circle class="nj-charts-json-dot" cx="227.8" cy="139.0" r="3.5"><title>#5738: 3.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="227.8" y1="54.0" x2="227.8" y2="134.0"/>
<circle class="nj-theme-dot" cx="227.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="227.8" y="50.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="255.2" cy="131.0" r="3.5"><title>#5878: 4.5&#215;</title></circle>
<circle class="nj-charts-json-dot" cx="260.4" cy="109.6" r="3.5"><title>#5883: 6.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="260.4" y1="54.0" x2="260.4" y2="104.6"/>
<circle class="nj-theme-dot" cx="260.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="260.4" y="50.0" text-anchor="middle">2</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-from_cbor_twitter nj-blog-tl-from_cbor_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-from_cbor_twitter">from_cbor() twitter: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-from_cbor_twitter-d">from_cbor() twitter: speedup over 3.12.0 at each of 387 commits, ending at 2.8x. Labeled steps, by theme: 1, 4, U, U, 4.</desc>
<text class="nj-charts-panel" x="8" y="18">from_cbor() twitter</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="137" x2="330" y2="137"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="141">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">4&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,209.1 45.5,209.1 45.5,208.2 46.2,208.2 46.2,208.6 47.0,208.6 47.0,208.0 47.7,208.0 47.7,208.4 48.4,208.4 48.4,208.6 49.2,208.6 49.2,208.3 49.9,208.3 49.9,209.1 50.7,209.1 50.7,207.8 51.4,207.8 51.4,208.5 52.2,208.5 52.2,208.6 52.9,208.6 52.9,208.6 53.6,208.6 53.6,207.7 54.4,207.7 54.4,207.1 55.1,207.1 55.1,207.3 55.9,207.3 55.9,206.9 56.6,206.9 56.6,207.1 57.3,207.1 57.3,207.0 58.1,207.0 58.1,207.1 58.8,207.1 58.8,207.1 59.6,207.1 59.6,207.5 60.3,207.5 60.3,207.5 61.0,207.5 61.0,206.9 61.8,206.9 61.8,207.0 62.5,207.0 62.5,206.2 63.3,206.2 63.3,207.1 64.0,207.1 64.0,208.5 64.7,208.5 64.7,208.0 65.5,208.0 65.5,207.8 66.2,207.8 66.2,208.5 67.0,208.5 67.0,207.8 67.7,207.8 67.7,207.0 68.5,207.0 68.5,208.1 69.2,208.1 69.2,208.2 69.9,208.2 69.9,208.6 70.7,208.6 70.7,208.1 71.4,208.1 71.4,207.2 72.2,207.2 72.2,208.3 72.9,208.3 72.9,207.4 73.6,207.4 73.6,207.9 74.4,207.9 74.4,207.7 75.1,207.7 75.1,208.6 75.9,208.6 75.9,207.3 76.6,207.3 76.6,207.9 77.3,207.9 77.3,208.4 78.1,208.4 78.1,208.5 78.8,208.5 78.8,208.0 79.6,208.0 79.6,207.1 80.3,207.1 80.3,208.1 81.0,208.1 81.0,208.1 81.8,208.1 81.8,207.8 82.5,207.8 82.5,207.9 83.3,207.9 83.3,207.9 84.0,207.9 84.0,208.7 84.8,208.7 84.8,208.1 85.5,208.1 85.5,168.9 86.2,168.9 86.2,170.3 87.0,170.3 87.0,169.9 87.7,169.9 87.7,169.0 88.5,169.0 88.5,169.6 89.2,169.6 89.2,169.1 89.9,169.1 89.9,170.1 90.7,170.1 90.7,168.8 91.4,168.8 91.4,167.9 92.2,167.9 92.2,170.4 92.9,170.4 92.9,169.5 93.6,169.5 93.6,169.7 94.4,169.7 94.4,172.9 95.1,172.9 95.1,170.5 95.9,170.5 95.9,170.4 96.6,170.4 96.6,170.1 97.3,170.1 97.3,170.2 98.1,170.2 98.1,170.7 98.8,170.7 98.8,170.5 99.6,170.5 99.6,170.4 100.3,170.4 100.3,171.1 101.1,171.1 101.1,170.2 101.8,170.2 101.8,168.6 102.5,168.6 102.5,168.9 103.3,168.9 103.3,168.8 104.0,168.8 104.0,170.5 104.8,170.5 104.8,169.2 105.5,169.2 105.5,169.8 106.2,169.8 106.2,168.2 107.0,168.2 107.0,168.3 107.7,168.3 107.7,169.9 108.5,169.9 108.5,170.3 109.2,170.3 109.2,170.5 109.9,170.5 109.9,169.2 110.7,169.2 110.7,170.5 111.4,170.5 111.4,170.1 112.2,170.1 112.2,170.0 112.9,170.0 112.9,170.0 113.6,170.0 113.6,169.7 114.4,169.7 114.4,169.9 115.1,169.9 115.1,169.2 115.9,169.2 115.9,169.6 116.6,169.6 116.6,170.0 117.4,170.0 117.4,170.0 118.1,170.0 118.1,170.5 118.8,170.5 118.8,170.8 119.6,170.8 119.6,170.5 120.3,170.5 120.3,170.8 121.1,170.8 121.1,169.2 121.8,169.2 121.8,128.6 122.5,128.6 122.5,121.0 123.3,121.0 123.3,120.5 124.0,120.5 124.0,120.8 124.8,120.8 124.8,120.9 125.5,120.9 125.5,120.2 126.2,120.2 126.2,116.5 127.0,116.5 127.0,117.5 127.7,117.5 127.7,117.4 128.5,117.4 128.5,118.0 129.2,118.0 129.2,118.3 129.9,118.3 129.9,118.0 130.7,118.0 130.7,120.1 131.4,120.1 131.4,118.9 132.2,118.9 132.2,119.6 132.9,119.6 132.9,119.0 133.7,119.0 133.7,120.9 134.4,120.9 134.4,118.6 135.1,118.6 135.1,121.1 135.9,121.1 135.9,120.1 136.6,120.1 136.6,118.4 137.4,118.4 137.4,119.3 138.1,119.3 138.1,119.0 138.8,119.0 138.8,120.2 139.6,120.2 139.6,119.0 140.3,119.0 140.3,119.4 141.1,119.4 141.1,119.8 141.8,119.8 141.8,120.4 142.5,120.4 142.5,120.6 143.3,120.6 143.3,119.6 144.0,119.6 144.0,118.8 144.8,118.8 144.8,118.4 145.5,118.4 145.5,120.2 146.2,120.2 146.2,119.3 147.0,119.3 147.0,119.9 147.7,119.9 147.7,119.6 148.5,119.6 148.5,119.7 149.2,119.7 149.2,119.2 150.0,119.2 150.0,119.5 150.7,119.5 150.7,118.0 151.4,118.0 151.4,150.3 152.2,150.3 152.2,150.5 152.9,150.5 152.9,150.6 153.7,150.6 153.7,151.3 154.4,151.3 154.4,151.4 155.1,151.4 155.1,150.7 155.9,150.7 155.9,152.1 156.6,152.1 156.6,151.8 157.4,151.8 157.4,152.4 158.1,152.4 158.1,150.6 158.8,150.6 158.8,152.8 159.6,152.8 159.6,154.2 160.3,154.2 160.3,152.8 161.1,152.8 161.1,152.9 161.8,152.9 161.8,153.6 162.5,153.6 162.5,151.7 163.3,151.7 163.3,153.8 164.0,153.8 164.0,151.6 164.8,151.6 164.8,152.6 165.5,152.6 165.5,153.5 166.3,153.5 166.3,151.8 167.0,151.8 167.0,152.7 167.7,152.7 167.7,153.6 168.5,153.6 168.5,152.7 169.2,152.7 169.2,152.5 170.0,152.5 170.0,152.7 170.7,152.7 170.7,151.6 171.4,151.6 171.4,153.2 172.2,153.2 172.2,154.6 172.9,154.6 172.9,152.1 173.7,152.1 173.7,152.9 174.4,152.9 174.4,153.9 175.1,153.9 175.1,153.0 175.9,153.0 175.9,152.6 176.6,152.6 176.6,154.0 177.4,154.0 177.4,154.0 178.1,154.0 178.1,154.3 178.8,154.3 178.8,152.5 179.6,152.5 179.6,154.4 180.3,154.4 180.3,154.2 181.1,154.2 181.1,151.8 181.8,151.8 181.8,154.0 182.6,154.0 182.6,153.0 183.3,153.0 183.3,152.2 184.0,152.2 184.0,153.7 184.8,153.7 184.8,153.8 185.5,153.8 185.5,153.9 186.3,153.9 186.3,155.5 187.0,155.5 187.0,153.4 187.7,153.4 187.7,155.4 188.5,155.4 188.5,152.8 189.2,152.8 189.2,154.0 190.0,154.0 190.0,152.3 190.7,152.3 190.7,153.2 191.4,153.2 191.4,153.5 192.2,153.5 192.2,153.6 192.9,153.6 192.9,154.6 193.7,154.6 193.7,152.7 194.4,152.7 194.4,155.4 195.2,155.4 195.2,152.5 195.9,152.5 195.9,153.3 196.6,153.3 196.6,153.3 197.4,153.3 197.4,154.5 198.1,154.5 198.1,152.6 198.9,152.6 198.9,153.0 199.6,153.0 199.6,154.3 200.3,154.3 200.3,122.0 201.1,122.0 201.1,123.3 201.8,123.3 201.8,121.4 202.6,121.4 202.6,122.4 203.3,122.4 203.3,122.6 204.0,122.6 204.0,122.9 204.8,122.9 204.8,123.5 205.5,123.5 205.5,123.0 206.3,123.0 206.3,123.1 207.0,123.1 207.0,123.2 207.7,123.2 207.7,123.3 208.5,123.3 208.5,122.2 209.2,122.2 209.2,123.7 210.0,123.7 210.0,124.3 210.7,124.3 210.7,123.7 211.5,123.7 211.5,123.8 212.2,123.8 212.2,123.1 212.9,123.1 212.9,123.6 213.7,123.6 213.7,123.9 214.4,123.9 214.4,122.7 215.2,122.7 215.2,123.3 215.9,123.3 215.9,123.8 216.6,123.8 216.6,123.0 217.4,123.0 217.4,123.2 218.1,123.2 218.1,122.2 218.9,122.2 218.9,122.9 219.6,122.9 219.6,122.0 220.3,122.0 220.3,121.4 221.1,121.4 221.1,122.1 221.8,122.1 221.8,122.7 222.6,122.7 222.6,122.3 223.3,122.3 223.3,122.5 224.0,122.5 224.0,123.5 224.8,123.5 224.8,124.3 225.5,124.3 225.5,123.8 226.3,123.8 226.3,123.6 227.0,123.6 227.0,123.5 227.8,123.5 227.8,123.2 228.5,123.2 228.5,123.1 229.2,123.1 229.2,122.8 230.0,122.8 230.0,123.9 230.7,123.9 230.7,124.1 231.5,124.1 231.5,124.3 232.2,124.3 232.2,123.9 232.9,123.9 232.9,123.1 233.7,123.1 233.7,121.3 234.4,121.3 234.4,122.2 235.2,122.2 235.2,114.0 235.9,114.0 235.9,112.4 236.6,112.4 236.6,113.8 237.4,113.8 237.4,113.2 238.1,113.2 238.1,113.7 238.9,113.7 238.9,113.4 239.6,113.4 239.6,111.3 240.3,111.3 240.3,111.3 241.1,111.3 241.1,113.3 241.8,113.3 241.8,113.6 242.6,113.6 242.6,112.9 243.3,112.9 243.3,112.5 244.1,112.5 244.1,112.4 244.8,112.4 244.8,113.3 245.5,113.3 245.5,112.7 246.3,112.7 246.3,112.9 247.0,112.9 247.0,112.1 247.8,112.1 247.8,112.5 248.5,112.5 248.5,113.2 249.2,113.2 249.2,113.3 250.0,113.3 250.0,112.4 250.7,112.4 250.7,113.0 251.5,113.0 251.5,112.9 252.2,112.9 252.2,112.6 252.9,112.6 252.9,113.5 253.7,113.5 253.7,113.3 254.4,113.3 254.4,109.2 255.2,109.2 255.2,109.0 255.9,109.0 255.9,109.1 256.6,109.1 256.6,108.5 257.4,108.5 257.4,107.5 258.1,107.5 258.1,108.0 258.9,108.0 258.9,109.2 259.6,109.2 259.6,109.2 260.4,109.2 260.4,109.1 261.1,109.1 261.1,109.5 261.8,109.5 261.8,109.1 262.6,109.1 262.6,109.2 263.3,109.2 263.3,108.5 264.1,108.5 264.1,109.0 264.8,109.0 264.8,109.2 265.5,109.2 265.5,108.7 266.3,108.7 266.3,108.7 267.0,108.7 267.0,109.2 267.8,109.2 267.8,106.9 268.5,106.9 268.5,108.5 269.2,108.5 269.2,109.2 270.0,109.2 270.0,109.1 270.7,109.1 270.7,109.6 271.5,109.6 271.5,109.0 272.2,109.0 272.2,108.3 272.9,108.3 272.9,109.3 273.7,109.3 273.7,109.7 274.4,109.7 274.4,108.4 275.2,108.4 275.2,109.0 275.9,109.0 275.9,109.4 276.7,109.4 276.7,109.8 277.4,109.8 277.4,108.8 278.1,108.8 278.1,108.8 278.9,108.8 278.9,111.4 279.6,111.4 279.6,109.4 280.4,109.4 280.4,109.6 281.1,109.6 281.1,110.5 281.8,110.5 281.8,109.6 282.6,109.6 282.6,109.5 283.3,109.5 283.3,110.1 284.1,110.1 284.1,109.1 284.8,109.1 284.8,111.2 285.5,111.2 285.5,110.0 286.3,110.0 286.3,109.4 287.0,109.4 287.0,109.8 287.8,109.8 287.8,109.5 288.5,109.5 288.5,110.3 289.2,110.3 289.2,109.5 290.0,109.5 290.0,109.3 290.7,109.3 290.7,111.2 291.5,111.2 291.5,108.6 292.2,108.6 292.2,109.8 293.0,109.8 293.0,108.4 293.7,108.4 293.7,108.2 294.4,108.2 294.4,107.7 295.2,107.7 295.2,108.7 295.9,108.7 295.9,108.6 296.7,108.6 296.7,109.9 297.4,109.9 297.4,108.8 298.1,108.8 298.1,110.2 298.9,110.2 298.9,109.3 299.6,109.3 299.6,109.3 300.4,109.3 300.4,107.7 301.1,107.7 301.1,108.1 301.8,108.1 301.8,110.8 302.6,110.8 302.6,108.2 303.3,108.2 303.3,109.9 304.1,109.9 304.1,109.0 304.8,109.0 304.8,108.0 305.5,108.0 305.5,109.3 306.3,109.3 306.3,108.9 307.0,108.9 307.0,108.9 307.8,108.9 307.8,107.7 308.5,107.7 308.5,101.8 309.3,101.8 309.3,102.8 310.0,102.8 310.0,101.4 310.7,101.4 310.7,101.6 311.5,101.6 311.5,102.1 312.2,102.1 312.2,101.8 313.0,101.8 313.0,102.0 313.7,102.0 313.7,101.9 314.4,101.9 314.4,101.8 315.2,101.8 315.2,101.4 315.9,101.4 315.9,100.8 316.7,100.8 316.7,101.3 317.4,101.3 317.4,101.5 318.1,101.5 318.1,101.1 318.9,101.1 318.9,101.1 319.6,101.1 319.6,101.1 320.4,101.1 320.4,101.7 321.1,101.7 321.1,101.2 321.8,101.2 321.8,101.8 322.6,101.8 322.6,101.5 323.3,101.5 323.3,101.4 324.1,101.4 324.1,101.3 324.8,101.3 324.8,101.4 325.6,101.4 325.6,101.7 326.3,101.7 326.3,101.7 327.0,101.7 327.0,101.0 327.8,101.0 327.8,101.4 328.5,101.4 328.5,101.5 329.3,101.5 329.3,101.1 330.0,101.1 330.0,101.8"/>
<circle class="nj-charts-json-dot" cx="85.5" cy="168.9" r="3.5"><title>#5233: 1.47&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="85.5" y1="54.0" x2="85.5" y2="163.9"/>
<circle class="nj-theme-dot" cx="85.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="85.5" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="121.8" cy="128.6" r="3.5"><title>#5501: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="121.8" y1="54.0" x2="121.8" y2="123.6"/>
<circle class="nj-theme-dot" cx="121.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="121.8" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="151.4" cy="150.3" r="3.5"><title>#5185: 1.76&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="151.4" y1="54.0" x2="151.4" y2="145.3"/>
<circle class="nj-theme-dot nj-theme-dot--other" cx="151.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="151.4" y="50.0" text-anchor="middle">U</text>
<circle class="nj-charts-json-dot" cx="200.3" cy="122.0" r="3.5"><title>#5746: 2.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="200.3" y1="54.0" x2="200.3" y2="117.0"/>
<circle class="nj-theme-dot nj-theme-dot--other" cx="200.3" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="200.3" y="50.0" text-anchor="middle">U</text>
<circle class="nj-charts-json-dot" cx="308.5" cy="101.8" r="3.5"><title>#6028: 2.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="308.5" y1="54.0" x2="308.5" y2="96.8"/>
<circle class="nj-theme-dot" cx="308.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="308.5" y="50.0" text-anchor="middle">4</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
</div>

<p class="nj-caption" markdown>Speedup over 3.12.0 after each of the 386 commits that changed the headers, from 3.12.0
(left) to 3.13.0 (right). More is better; each point is the median of 4 runs of one build, taken in
random order (with 4 runs, the mean of the two middle ones). The badges are theme numbers; "U" is a UTF-8 check that
came and went. The other four workloads, and every labeled step with its pull request and size, are in [Appendix
C](#c-the-timeline).</p>

A few things stand out. A percentage for a step is relative to the time just before that step, not to the time of
3.12.0:

- **There is no single big step.** Parsing `citm_catalog.json` got faster in about six visible steps. The largest
  removed a buffer that only error messages read, which alone saved 35% of the time. The next ones added the fast paths
  for contiguous input, derived positions only on error, and skipped indentation eight bytes at a time; most other
  changes moved it by a few percent.
- **Writing had a few large steps.** `dump()` of `twitter.json` lost 70% of its time in one change (a write buffer and
  bulk string copies), and `dump()` of `canada.json` 65% in another (Żmij).
- **Regressions happen in between.** A UTF-8 check of every text string in the binary readers, byte by byte, made
  `from_cbor()` of `twitter.json` 37% slower for 66 commits, until the readers were made lenient again by default, as in
  3.12.0, with the check as an option. That decision was about the format specifications, which don't require a decoder
  to check, not about speed. The cost went with it. It never shipped in a release.
- **The input decides how big a step is.** Removing the error-message buffer measured 8% on the benchmark of its pull
  request; on the indented `citm_catalog.json` it saved 35%, because every space of the indentation went through that
  buffer.

## <span class="nj-theme">1</span> Specialize for each input source { #theme-1 }

This is the function the 3.12.0 lexer called for **every** byte of input:

```cpp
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

<p class="nj-code-caption" markdown>The 3.12.0 lexer's `get()`, called for every byte of input.</p>

Two counters in memory, a branch for a pending `unget()`, a call into the input adapter, a `push_back()` into a buffer
that only an error message reads, and a branch for line breaks. The counters are members of the lexer, so the compiler
has to load, add, and store them for every byte. A string or a number then copied each byte a second time into their
token buffer. That is a clean design: one interface works for a `std::string`, an `std::istream`, a `FILE*`, a pair of
iterators over a `std::list<char>`, or a user's own adapter. But it makes every input pay for the most limited one.

3.13.0 has a dedicated reader for each kind of input and picks it at compile time:

```mermaid
flowchart LR
    src[/"input"/] --> q{{"what is it?"}}
    q -->|"std::string, std::vector,<br>their iterators, pointers,<br>contiguous ranges"| c["contiguous:<br>scan the whole buffer"]
    q -->|"std::istream"| w["window:<br>scan the streambuf's get area"]
    q -->|"FILE*"| f["window:<br>scan the FILE's buffer"]
    q -->|"other iterators,<br>user adapters"| b["byte at a time"]
```

<p class="nj-caption" markdown>The four kinds of input the lexer distinguishes in 3.13.0. Everything on the fast paths
falls back to the byte path on anything unusual, so the result and the error messages stay the same. The `FILE*`
window needs glibc or Apple's C library; elsewhere, a `FILE*` is read one character at a time with one lock per
parse.</p>

### Detecting the input in C++11

An input adapter can declare what it supports as static members (`supports_seek`, `supports_bulk_scan`, and a few more).
The lexer detects them with the detection idiom, so a user's adapter that declares nothing keeps the byte path:

```cpp
template<typename A> using detect_supports_seek = decltype(A::supports_seek);
template<typename A>
constexpr bool input_adapter_supports_seek(std::true_type) { return A::supports_seek; }
template<typename A>
constexpr bool input_adapter_supports_seek(std::false_type) { return false; }

static constexpr bool seekable = input_adapter_supports_seek<InputAdapterType>(
    is_detected<detect_supports_seek, InputAdapterType> {});
static constexpr bool lazy_position = seekable;
```

<p class="nj-code-caption" markdown>Detecting a static member of the input adapter with the detection idiom: an adapter
that doesn't declare `supports_seek` is not seekable.</p>

Without `if constexpr`, the flags select overloads by tag dispatch, `f(std::integral_constant<bool, lazy_position>{})`,
which also keeps MSVC from warning about constant conditions. `get()` still looks like the old one, but its position and
token bookkeeping are now calls. For an adapter that can seek, their `std::true_type` overloads are empty and cost
nothing, because the position and the text of a token are derived only when an error message needs them (theme
<a class="nj-theme" href="#theme-4" title="theme 4">4</a>). For a `std::string`, what remains is the branch on
`next_unget` and the adapter's bounds check and pointer increment. For the most common calls, not even that remains:
they don't use the lexer at all ([One loop instead of two](#one-loop-instead-of-two)).

### Contiguous input

Containers with `data()` and `size()` over single-byte elements now become a pointer range in every C++ standard, not
only with C++20's contiguous iterators. `data()` and `size()` alone would be duck typing, so the trait also requires the
container's `value_type` to be the element type behind `data()`. A type whose `size()` counts something else keeps the
iterator path: slower, but correct. On a pointer range, the strings, the numbers and the indentation after a line break
are scanned in bulk (themes <a class="nj-theme" href="#theme-2" title="theme 2">2</a> and
<a class="nj-theme" href="#theme-3" title="theme 3">3</a>). Every fast path defers to the byte path on anything
malformed, so error messages and byte positions stay the same, with one deliberate correction (the column after a number
at the end of a line). [Appendix J](#j-validation) describes how that was checked.

A pair of iterators is harder. Before C++20, `s.begin()` and `s.end()` of a `std::string` can't be told from the
iterators of any other random-access container, so `json::parse(s.begin(), s.end())` was read one character at a time,
while `json::parse(s)` got all the bulk scans. The library now matches the iterator types of `std::string` and of a
`std::vector` of one-byte integers exactly, and turns the pair into the pointer range it covers. That made
`parse(s.begin(), s.end())` 1.7–2.0× as fast on the M1, and `accept()` 2.7–3.1×.

### One loop instead of two

Even on a pointer range, the parser and the lexer still talked through an interface: the parser asks for a token, the
lexer finds it and hands it over, and the parser dispatches on its type. The lexer's state, the current character, a
pending `unget()`, and where the token starts, lives in members, so it goes through memory on every token. After all of
the above, `json::accept()` of `twitter.json` still took 2.8× as long as `json_document::accept()` (theme
<a class="nj-theme" href="#theme-8" title="theme 8">8</a>), which reads the same bytes.

[yyjson](https://github.com/ibireme/yyjson)'s reader shows the alternative: one function that holds the input in a
local pointer and in which the grammar, the whitespace and the tokens are one loop. After a `:`, it tests for the
characters that can start a value right there, instead of returning a token type and dispatching on it. 3.13.0 adds
such a parser for input in one block of memory, `contiguous_parser`. Its stack of open arrays and objects is a 64-bit
word with one bit per level, so the kind of the enclosing container is a shift away and stays in a register; every 64
levels, the word is pushed to a vector. It doesn't build values itself: it drives the library's own SAX handlers, so
`parse()` builds the same `json` with the same code as before. It is used by `parse()` without a callback, by
`accept()`, and by `sax_parse()` with the user's own handler, each with the default options; everything else keeps the
old parser.

The hard part was the errors. A second parser would have to produce the same exception, message and position for
every malformed input, a large surface for small differences. So it doesn't report errors at all. It stops at the
token the old parser would reject, before it reports that token to the handler, and the old parser runs again on the
same input to report the error. `parse()` gives it a handler that only reports, and `sax_parse()` one that forwards
only `parse_error()` to the user's handler, so that no event arrives twice. An error at the end of a large input costs
`parse()` about 1.2× as much as before; valid input costs nothing extra.

On the M1, `accept()` got 1.6–2.0× as fast, `sax_parse()` 1.4–1.5×, and `parse()` 10–16% faster, about the same with
GCC and Clang on x86-64. In `accept()`, which needs no values, the parser also skips the digits of a number without
computing its value, except for the rare float whose exponent may reach the largest `double`: another 16% on
`canada.json`. The cost is about 1,000 lines of header, and a translation unit that parses a string and dumps it
compiles 3% slower at `-O0` and 9% at `-O2`.

### Streams

An `std::istream` already has a buffer: the get area of its `streambuf`, `gptr()` to `egptr()`. The lexer now scans that
window in bulk and keeps the current token as a pointer into it. Those are protected members of `std::streambuf`, and
reaching them takes neither a cast nor a derived object:

```cpp
struct streambuf_access : std::streambuf
{
    static const char* get_ptr(std::streambuf* s) { return (s->*(&streambuf_access::gptr))(); }
    static const char* get_end(std::streambuf* s) { return (s->*(&streambuf_access::egptr))(); }
    static void bump(std::streambuf* s, int n)    { (s->*(&streambuf_access::gbump))(n); }
};
```

<p class="nj-code-caption" markdown>Reaching the protected get area of any `std::streambuf` through pointers to members,
without a cast.</p>

A derived class may name a protected member of its base in a pointer to member, as long as it qualifies the name with
its own class. The resulting pointer has the type `char* (std::streambuf::*)() const`, and access is checked when the
name is used, not when the pointer is called, so it works on any `std::streambuf*`. The common alternative,
`static_cast<streambuf_access*>(sb)->gptr()`, is undefined behavior, because the object is not a `streambuf_access`.

Before the stream refills its get area, the adapter appends the part of the current token that is in it to a carry
buffer; only an error message ever reads the token text back. Nothing is read ahead: the adapter advances `gptr()` by
exactly what the lexer consumes, so the stream is left where it was before. On an M1 Max, parsing from an
`std::ifstream` took 1.8–2.5× as long as reading the file into a string and parsing that, in the pull request's
measurement before the change, and 9–16% longer after it. Since then, parsing a string got faster still, because the
fused parser of [One loop instead of two](#one-loop-instead-of-two) needs input in one block of memory, so a stream now
takes 22–37% longer than the string again (the file read with one `read()`, parsing `twitter.json`,
`citm_catalog.json`, and `canada.json`).

### `FILE*`

`std::fgetc` locks the `FILE` on every call. 3.13.0 locks it once per parse (`flockfile`, then `getc_unlocked`;
`_lock_file` and `_fgetc_nolock` with the Microsoft runtime). `flockfile` is recursive, so the binary readers' `fread()`
and a SAX handler's own `ftell()` keep working. Whereas parsing `citm_catalog.json` from a `FILE*` got 4.4× as fast on
macOS in the pull request's measurement, with glibc it got only 1.1–1.3× as fast, because glibc's per-call locking is
already cheap.

That still left a call per character, while a stream had its get area scanned in bulk. But a `FILE` has a buffer too,
and `getc_unlocked()` is a macro that reads it: glibc's compares `_IO_read_ptr` with `_IO_read_end`, Apple's counts
down `_r` and advances `_p`. The adapter now reads those same fields and offers the lexer the rest of the buffer as a
window, as for a stream. It consumes exactly the characters `getc_unlocked()` would have returned, so the file is
left where it was before, and when the C library is about to refill the buffer, the part of the current token in it is
kept for error messages. The idea is gnulib's
[`freadptr()`](https://github.com/coreutils/gnulib/blob/master/lib/freadptr.c), which knows these fields for many C
libraries. Parsing from a `FILE*` got another 2.0–2.6× faster on the M1 and 1.7–2.2× with glibc on x86-64, and
`accept()` 2.9–4.4×; it is now about as fast as parsing from an `std::ifstream`. uClibc
defines `__GLIBC__` but has other fields, so it is excluded, and other C libraries keep reading one character at a
time.

Two details: MemorySanitizer builds keep `fgetc`, because glibc's inline `getc_unlocked` reads a buffer that
uninstrumented glibc filled. And a SAX handler that waits for another thread using the same `FILE` now deadlocks, as the
documentation says. Both paths can be switched off, with
[`JSON_DISABLE_STREAM_BULK_SCAN`](../../api/macros/json_disable_stream_bulk_scan.md) and
[`JSON_DISABLE_UNLOCKED_FILE_IO`](../../api/macros/json_disable_unlocked_file_io.md); the second turns the `FILE`
window off as well, as it needs the lock for the whole parse.

## <span class="nj-theme">2</span> Work on words, not bytes { #theme-2 }

The core of a JSON lexer is "copy bytes until something interesting happens". Theme 1 gave it ranges of bytes. This
theme reads them a word at a time.

### Eight bytes in a word

In a string, the interesting bytes are the closing quote, a backslash, a control character, and anything above 0x7F
(UTF-8). This test checks eight bytes at once with ordinary 64-bit arithmetic:

```cpp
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

<p class="nj-code-caption" markdown>The eight-byte test of the string scanner, in portable C++11.</p>

XOR with the quote turns every quote byte into zero, and `(x - 0x01…01) & ~x & 0x80…80` sets the high bit of the bytes
that were zero: the "determine if a word has a zero byte" trick from Sean Eron Anderson's [Bit Twiddling
Hacks](https://graphics.stanford.edu/~seander/bithacks.html#ZeroInWord). The subtraction's borrow runs only upwards, so
it can flag a byte *after* a real hit, but never one before it: the lowest flag is always right, and the number of
trailing zero bits divided by eight is the index of the first special byte.

The code above is the readable form, and it does more work than it needs to. The `& ~x` of the zero-byte test only
keeps bytes from 0x80 out of the result, and `has_non_ascii` flags exactly those bytes anyway. So all three `& ~x`
terms can go, and the whole test becomes one expression:

```cpp
return ((q - ones) | (b - ones) | (v - 0x2020202020202020ull) | v) & high;
```

<p class="nj-code-caption" markdown>The same test without the redundant `& ~x` terms.</p>

Clang finds this reduction on its own; GCC doesn't, and emitted 24 instructions per word instead of 16. With GCC on
x86-64, writing it out made validating `twitter.json` and `citm_catalog.json` 5–7% faster and `dump()` 2–3%. The
masks of both forms are the same for every pair of adjacent byte values and for 1.3 billion random words.

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--swar" viewBox="0 0 640 312" role="img" aria-labelledby="nj-blog-swar nj-blog-swar-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-swar">Finding the end of a run of ordinary string characters eight bytes at a time</title>
<desc id="nj-blog-swar-d">The eight bytes w, i, t, t, e, r, quote and comma are loaded as one word. The test sets the high bit only in byte 6, the quote. Counting trailing zero bits gives 55, divided by eight gives 6: bytes 0 to 5 are copied at once, then the quote ends the string.</desc>
<text class="fg-h" x="40" y="20">eight input bytes, loaded as one 64-bit word (byte 0 is the lowest)</text>
<rect class="fg-cell" x="40" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="72" y="60" text-anchor="middle">w</text>
<text class="nj-charts-tick" x="72" y="92">0x77</text>
<text class="nj-charts-tick" x="72" y="108">byte 0</text>
<rect class="fg-cell" x="110" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="142" y="60" text-anchor="middle">i</text>
<text class="nj-charts-tick" x="142" y="92">0x69</text>
<text class="nj-charts-tick" x="142" y="108">byte 1</text>
<rect class="fg-cell" x="180" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="212" y="60" text-anchor="middle">t</text>
<text class="nj-charts-tick" x="212" y="92">0x74</text>
<text class="nj-charts-tick" x="212" y="108">byte 2</text>
<rect class="fg-cell" x="250" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="282" y="60" text-anchor="middle">t</text>
<text class="nj-charts-tick" x="282" y="92">0x74</text>
<text class="nj-charts-tick" x="282" y="108">byte 3</text>
<rect class="fg-cell" x="320" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="352" y="60" text-anchor="middle">e</text>
<text class="nj-charts-tick" x="352" y="92">0x65</text>
<text class="nj-charts-tick" x="352" y="108">byte 4</text>
<rect class="fg-cell" x="390" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="422" y="60" text-anchor="middle">r</text>
<text class="nj-charts-tick" x="422" y="92">0x72</text>
<text class="nj-charts-tick" x="422" y="108">byte 5</text>
<rect class="fg-cell" x="460" y="34" width="64" height="40" rx="4"/>
<rect class="nj-charts-c2" fill-opacity=".25" x="460" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="492" y="60" text-anchor="middle">&quot;</text>
<text class="nj-charts-tick" x="492" y="92">0x22</text>
<text class="nj-charts-tick" x="492" y="108">byte 6</text>
<rect class="fg-cell" x="530" y="34" width="64" height="40" rx="4"/>
<text class="fg-code" x="562" y="60" text-anchor="middle">,</text>
<text class="nj-charts-tick" x="562" y="92">0x2C</text>
<text class="nj-charts-tick" x="562" y="108">byte 7</text>
<text class="fg-h" x="40" y="132">swar_string_special(): the high bit of each byte that needs handling</text>
<rect class="fg-cell" x="40" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="72" y="169" text-anchor="middle">0x00</text>
<rect class="fg-cell" x="110" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="142" y="169" text-anchor="middle">0x00</text>
<rect class="fg-cell" x="180" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="212" y="169" text-anchor="middle">0x00</text>
<rect class="fg-cell" x="250" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="282" y="169" text-anchor="middle">0x00</text>
<rect class="fg-cell" x="320" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="352" y="169" text-anchor="middle">0x00</text>
<rect class="fg-cell" x="390" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="422" y="169" text-anchor="middle">0x00</text>
<rect class="fg-cell" x="460" y="146" width="64" height="34" rx="4"/>
<rect class="nj-charts-c2" fill-opacity=".25" x="460" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="492" y="169" text-anchor="middle">0x80</text>
<rect class="fg-cell" x="530" y="146" width="64" height="34" rx="4"/>
<text class="fg-code" x="562" y="169" text-anchor="middle">0x00</text>
<text class="fg-code" x="40" y="216">count_trailing_zeros(0x0080000000000000) = 55</text>
<text class="fg-code" x="40" y="242">55 / 8 = 6: copy bytes 0 to 5 in one go, then handle the quote</text>
<text class="fg-note fg-note--l" x="40" y="272">No branch per byte: a few subtractions, ANDs and ORs per word,</text>
<text class="fg-note fg-note--l" x="40" y="290">then one count of trailing zeros.</text>
</svg>

</div>

<p class="nj-caption" markdown>`swar_string_special()` on the last eight bytes of `"twitter",`: one word in, one flag
out, and the count of trailing zero bits says how many bytes can be copied before the quote.</p>

Two details make this portable C++11. The word is loaded with `std::memcpy`, which compilers turn into one load and
which, unlike a `reinterpret_cast`, doesn't break the aliasing rules. And the load always produces the bytes in
little-endian order, so the first byte of the text is the lowest byte of the word everywhere; a big-endian target
assembles the word from bytes, which compilers fold into a load and a byte swap. Every loop checks that eight bytes
remain before it loads, and finishes the remaining one to seven bytes one at a time, so nothing is read past the
input.

The same kind of word test now runs in several places:

- **Strings in the lexer,** including runs of well-formed multi-byte UTF-8, which are validated one sequence after the
  other without going back to the byte loop.
- **Numbers,** eight digits per step (theme <a class="nj-theme" href="#theme-3" title="theme 3">3</a>).
- **Indentation.** After a newline, `word ^ 0x2020…20` is zero for eight spaces; the first non-zero byte ends the
  indentation, and its trailing-zero count says how many spaces of the last word to skip as well. The idea is from
  [Glaze](https://github.com/stephenberry/glaze)'s `skip_matching_ws`, which compares with the previous line's
  indentation; comparing with spaces needs no state and works for any indentation width. A version that skipped only
  whole words validated 5–12% slower and gave nothing on two-space indentation, where the runs are often shorter than a
  word. With four-space indentation, validating `citm_catalog.json` got 22–30% faster.
- **[`dump()`](../../api/basic_json/dump.md),** for runs of characters that need no escaping, with and without
  [`ensure_ascii`](../../api/basic_json/dump.md#parameters).
- **The binary formats,** for the zero byte that ends a BSON key, and for the UTF-8 check of strings with
  `error_handler_t::strict`. On the M1, reading `canada.json` from BSON got 14% faster, and writing `twitter.json` as
  UTF-8-checked CBOR 14%.

### 16 bytes with SSE2 and NEON

Where a vector unit is part of the baseline instruction set (SSE2 on x86-64, NEON on 64-bit Arm), the string paths take
16 bytes per step. Three details are worth repeating. A signed comparison `byte < 0x20` catches control characters
*and* every byte from 0x80, because those are negative as `int8_t`. Flipping bit 1 first folds the quote into that
comparison too: `c ^ 2` maps 0x00–0x1F onto themselves and the quote (0x22) onto 0x20, keeps the bytes from 0x80
negative, and maps every other ASCII byte to 33 or more. So `(int8_t)(c ^ 2) < 33` finds three of the four classes of
bytes, and only the backslash needs a comparison of its own (Daniel Lemire, ["Detect control characters, quotes and
backslashes efficiently using
SWAR"](https://lemire.me/blog/2025/04/13/detect-control-characters-quotes-and-backslashes-efficiently-using-swar/),
2025; ruby/json uses the same trick in its SIMD scan). Neither GCC nor Clang finds this one on its own. And NEON has no
equivalent of x86's `pmovmskb`, which turns a vector of comparison results into a bit mask. The usual replacement, by
[Danila
Kutenin](https://developer.arm.com/community/arm-community-blogs/b/servers-and-cloud-computing-blog/posts/porting-x86-vector-bitmask-optimizations-to-arm-neon),
shifts each 16-bit lane right by four and narrows it to eight bits, which leaves four bits per input byte in a 64-bit
integer:

```cpp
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

<p class="nj-code-caption" markdown>The NEON string scan: two comparisons for four classes of bytes, and a narrowing
shift in place of `pmovmskb`.</p>

On `twitter.json`, the vector scan made `json::parse()` 5% faster with Clang and 9% with GCC on an M1 Max; on long
strings, 19–24%. It did not win from the first byte. On the M1, starting with NEON made short strings 3–4% slower and
the rest of the lexer bigger. So ARM runs four 8-byte words first and keeps the vector loop out of line, while x86-64
runs one word first. Inlining the vector code into the lexer cost 5% of validating `jeopardy.json` on the M1, although
no string of that file is long enough to reach it: the scan function, which runs once per token, saved more registers
and needed a stack slot.

[`json_document`](../../features/json_view/index.md), the new document type of `json_view.hpp`, also skips the digits after a
decimal point 16 bytes at a time with SSE2: a compare and a bit mask instead of a branch per digit, about 33% of the
instructions for a 12-digit fraction. Parsing `canada.json` got 22% faster on x86-64, a file of 10,000 floats 28–32%.

One row got slower: with GCC 16, `citm_catalog.json` took 8% longer with the same number of instructions, because more
of its hot jumps now crossed a 32-byte boundary. The microcode fix for Intel's JCC erratum makes that slow on the
virtual server we checked it on. Assembling with `-Wa,-mbranches-within-32B-boundaries` shrinks the loss to about 4%,
but a header-only library can't choose the assembler flags of the programs that include it, so we left the code as it
is, and all numbers in this post are measured without that flag.

### Validating UTF-8 16 bytes at a time

Validating UTF-8 16 bytes at a time uses [simdjson](https://github.com/simdjson/simdjson)'s "lookup4" algorithm ([Keiser
and Lemire, 2021](https://arxiv.org/abs/2010.03090)): three 16-entry tables, indexed by nibbles of a byte and of the
byte before it, each give the set of errors that nibble allows, and a pair of bytes is invalid if all three sets share
an error. It needs `pshufb`, which is SSSE3 and not part of baseline x86-64. The function is compiled with
`__attribute__((target("ssse3")))`, out of line, and called only if `cpuid` says so. The result of that query is cached
in a constant-initialized `static std::atomic<int>`, so that neither a guarded local static nor a global constructor is
needed; threads that ask at the same time all store the same answer. On an error, the code backs up to the start of the
sequence and lets the byte path produce the error message. [`JSON_NO_SIMD`](../../api/macros/json_no_simd.md) turns all
vector code off.

### Short strings

Short strings are a different problem. Most keys and many values are short: `citm_catalog.json` averages 8 bytes per
string and `jeopardy.json` 14. For them, setting up a scan costs more than the scan. The first step took the idea of
[SQLite](https://sqlite.org/src/file/src/json.c)'s `jsonAppendString()`: check each byte of a string of up to 32 bytes
against a 256-entry table of bytes that can be written unchanged, and copy the string in one go if they all pass. 32
bytes was the best threshold on the M1; 16 gained less, and 64 lost again. The second step replaced the table, where
SSE2 or NEON is available, with overlapping loads, the trick that `memcpy` implementations such as glibc's use for short
copies:

```cpp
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

<p class="nj-code-caption" markdown>Writing a string of 16–32 bytes with two overlapping loads and stores (NEON).</p>

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--swar" viewBox="0 0 640 294" role="img" aria-labelledby="nj-blog-overlap nj-blog-overlap-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-overlap">Writing an 18-byte string with two overlapping 16-byte loads and stores</title>
<desc id="nj-blog-overlap-d">The 18 bytes of profile_link_color. Load a covers bytes 0 to 15, load b covers bytes 2 to 17, so bytes 2 to 15 are in both. Neither contains a byte that needs escaping, so a is stored at the destination and b 2 bytes later; the second store writes bytes 2 to 15 again with the same values. This works for any length from 16 to 32 bytes without a loop.</desc>
<text class="fg-h" x="40" y="20">a string of n = 18 bytes: too long for one 16-byte vector, too short for a loop</text>
<rect class="fg-cell" x="40" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="53.5" y="58" text-anchor="middle">p</text>
<rect class="fg-cell" x="71" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="84.5" y="58" text-anchor="middle">r</text>
<rect class="fg-cell" x="102" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="102" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="115.5" y="58" text-anchor="middle">o</text>
<rect class="fg-cell" x="133" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="133" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="146.5" y="58" text-anchor="middle">f</text>
<rect class="fg-cell" x="164" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="164" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="177.5" y="58" text-anchor="middle">i</text>
<rect class="fg-cell" x="195" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="195" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="208.5" y="58" text-anchor="middle">l</text>
<rect class="fg-cell" x="226" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="226" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="239.5" y="58" text-anchor="middle">e</text>
<rect class="fg-cell" x="257" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="257" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="270.5" y="58" text-anchor="middle">&#95;</text>
<rect class="fg-cell" x="288" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="288" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="301.5" y="58" text-anchor="middle">l</text>
<rect class="fg-cell" x="319" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="319" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="332.5" y="58" text-anchor="middle">i</text>
<rect class="fg-cell" x="350" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="350" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="363.5" y="58" text-anchor="middle">n</text>
<rect class="fg-cell" x="381" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="381" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="394.5" y="58" text-anchor="middle">k</text>
<rect class="fg-cell" x="412" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="412" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="425.5" y="58" text-anchor="middle">&#95;</text>
<rect class="fg-cell" x="443" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="443" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="456.5" y="58" text-anchor="middle">c</text>
<rect class="fg-cell" x="474" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="474" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="487.5" y="58" text-anchor="middle">o</text>
<rect class="fg-cell" x="505" y="34" width="27" height="36" rx="4"/>
<rect class="nj-charts-c3" fill-opacity=".3" x="505" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="518.5" y="58" text-anchor="middle">l</text>
<rect class="fg-cell" x="536" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="549.5" y="58" text-anchor="middle">o</text>
<rect class="fg-cell" x="567" y="34" width="27" height="36" rx="4"/>
<text class="fg-code" x="580.5" y="58" text-anchor="middle">r</text>
<text class="nj-charts-tick" x="53.5" y="86">0</text>
<text class="nj-charts-tick" x="115.5" y="86">2</text>
<text class="nj-charts-tick" x="518.5" y="86">15</text>
<text class="nj-charts-tick" x="580.5" y="86">17</text>
<rect class="nj-charts-c1" fill-opacity=".22" x="40" y="100" width="492" height="22" rx="4"/>
<rect class="nj-charts-c1" x="40" y="100" width="4" height="22" rx="2"/>
<rect class="nj-charts-c1" x="528" y="100" width="4" height="22" rx="2"/>
<text class="fg-code" x="286" y="116" text-anchor="middle" style="font-size:14px">a = load 16 bytes at p</text>
<rect class="nj-charts-c2" fill-opacity=".22" x="102" y="130" width="492" height="22" rx="4"/>
<rect class="nj-charts-c2" x="102" y="130" width="4" height="22" rx="2"/>
<rect class="nj-charts-c2" x="590" y="130" width="4" height="22" rx="2"/>
<text class="fg-code" x="348" y="146" text-anchor="middle" style="font-size:14px">b = load 16 bytes at p + n &#8722; 16</text>
<text class="fg-note fg-note--l" x="40" y="182">Both loads lie inside the string, and together they cover all of it; bytes 2 to 15 are in both.</text>
<text class="fg-note fg-note--l" x="40" y="204">Test a and b for a quote, a backslash, a control character or 0x7F: none, so write</text>
<text class="fg-code" x="40" y="234">store a at d, store b at d + n &#8722; 16</text>
<text class="fg-note fg-note--l" x="40" y="262">The second store writes bytes 2 to 15 again, with the same values. For any n from 16 to 32:</text>
<text class="fg-note fg-note--l" x="40" y="280">two loads, one test, two stores, no loop and no branch on the length.</text>
</svg>

</div>

<p class="nj-caption" markdown>The code above on `profile_link_color`, a key of `twitter.json`.</p>

On `twitter.json`, this cut the instructions of `dump()` by 21%. Shorter strings use the same trick with two overlapping
8-, 4-, or 2-byte loads, so no `memcpy` with a length known only at run time is left.

### Escapes from a table

When the scanner stops at a quote, a backslash, or a control character, the writer copies its escape sequence from a
table of 8-byte rows, padded with zeros, with the length in the last byte:

```cpp
{{'\\', 'u', '0', '0', '0', '0', 0, 6}},   // 0x00
{{'\\', 'n', 0, 0, 0, 0, 0, 2}},           // 0x0A
{{'\\', '"', 0, 0, 0, 0, 0, 2}},           // 0x22

std::memcpy(write_buffer.data() + write_buffer_pos, escape.data(), 8);   // always 8 bytes
write_buffer_pos += escape[7];                                         // keep only the real length
```

<p class="nj-code-caption" markdown>Three rows of the escape table, and how a row is written: always 8 bytes, then the
real length.</p>

One 8-byte store and one add, with no branch on the length; the padding lies behind the write position and is
overwritten by the next write. The writer makes sure that 8 bytes are free before it copies. The idea is from
[orjson](https://github.com/ijl/orjson)'s `QUOTE_TAB`, which orjson took from
[sonic-rs](https://github.com/cloudwego/sonic-rs). Although dumping 100,000 log lines full of `\n`, `\t`, and quotes got
23% faster on an M1 Max, most of that came from writing straight into the write buffer instead of an intermediate one.
The table alone gained 2–7%.

## <span class="nj-theme">3</span> Own the number conversions { #theme-3 }

3.12.0 converted every floating-point number with `strtod` and every integer with `strtoull` or `strtoll`, after copying
the token into a buffer. `strtod` is correct, but general: it consults the locale for the decimal point, sets `errno`,
and handles any length of input. `std::from_chars` would avoid the locale, but it doesn't exist before C++17, and libc++
has its floating-point overloads without defining `__cpp_lib_to_chars`, so macOS builds could not detect it.

`canada.json`, a GeoJSON file of 111,126 numbers, shows what that costs. 108,528 of its numbers have 16 or 17
significant digits, like `-65.613616999999977`. The classic shortcut is Clinger's fast path ([Clinger,
1990](https://doi.org/10.1145/93542.93557)): write the number as its digits `w` times a power of ten, convert `w` to a
`double`, and multiply or divide it by that power of ten. If both are exact as `double`, that is, `w` is at most 2⁵³
(9,007,199,254,740,992) and the power at most 10²², the operation rounds only once, and the result is the correctly
rounded `double`. For most of `canada.json`'s numbers, `w` doesn't fit into 53 bits.

3.13.0 converts `float` and `double` numbers itself, without the C library and without the locale:

```mermaid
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

<p class="nj-caption" markdown>How 3.13.0 converts a decimal token to a `double`. Of `canada.json`'s 111,080
floating-point numbers, 9,742 take Clinger's fast path and 101,338 Eisel-Lemire; none has more than 19 digits.</p>

### Eight digits at a time

On contiguous input and stream windows, the lexer accumulates the value while it validates the token, so the digits are
read once. The core is [fast_float](https://github.com/fastfloat/fast_float)'s eight-digit conversion: three
multiplications instead of eight.

```cpp
// v: eight ASCII digits, the first digit in the lowest byte
std::uint32_t parse_eight_digits(std::uint64_t v) noexcept
{
    v = ((v & 0x0F0F0F0F0F0F0F0Fu) * 2561u) >> 8u;            // 2561 = 10 * 2^8 + 1
    v = ((v & 0x00FF00FF00FF00FFu) * 6553601u) >> 16u;        // 6553601 = 100 * 2^16 + 1
    v = ((v & 0x0000FFFF0000FFFFu) * 42949672960001u) >> 32u; // 10000 * 2^32 + 1
    return static_cast<std::uint32_t>(v);
}
```

<p class="nj-code-caption" markdown>fast_float's conversion of eight ASCII digits to their value, with three
multiplications.</p>

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--swar" viewBox="0 0 600 430" role="img" aria-labelledby="nj-blog-digits nj-blog-digits-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-digits">Converting eight A&#8203;SCII digits to their value with three multiplications</title>
<desc id="nj-blog-digits-d">The text 12345678 as one word. Masking gives the digit values 1 to 8, one per byte. Multiplying by 10 times 2 to the 8 plus 1 and shifting gives 12, 34, 56 and 78 in 16-bit lanes; multiplying by 100 times 2 to the 16 plus 1 gives 1234 and 5678 in 32-bit lanes; multiplying by 10000 times 2 to the 32 plus 1 gives 12345678.</desc>
<text class="fg-h" x="40" y="20">eight A&#8203;SCII digits in one 64-bit word (byte 0 is the lowest)</text>
<rect class="fg-cell" x="40" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="69" y="53" text-anchor="middle">1</text>
<text class="nj-charts-tick" x="69" y="80">0x31</text>
<rect class="fg-cell" x="104" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="133" y="53" text-anchor="middle">2</text>
<text class="nj-charts-tick" x="133" y="80">0x32</text>
<rect class="fg-cell" x="168" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="197" y="53" text-anchor="middle">3</text>
<text class="nj-charts-tick" x="197" y="80">0x33</text>
<rect class="fg-cell" x="232" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="261" y="53" text-anchor="middle">4</text>
<text class="nj-charts-tick" x="261" y="80">0x34</text>
<rect class="fg-cell" x="296" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="325" y="53" text-anchor="middle">5</text>
<text class="nj-charts-tick" x="325" y="80">0x35</text>
<rect class="fg-cell" x="360" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="389" y="53" text-anchor="middle">6</text>
<text class="nj-charts-tick" x="389" y="80">0x36</text>
<rect class="fg-cell" x="424" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="453" y="53" text-anchor="middle">7</text>
<text class="nj-charts-tick" x="453" y="80">0x37</text>
<rect class="fg-cell" x="488" y="30" width="58" height="34" rx="4"/>
<text class="fg-code" x="517" y="53" text-anchor="middle">8</text>
<text class="nj-charts-tick" x="517" y="80">0x38</text>
<text class="fg-h" x="40" y="112">&amp; 0x0F0F0F0F0F0F0F0F: one digit value per byte</text>
<rect class="fg-cell" x="40" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="69" y="145" text-anchor="middle">1</text>
<rect class="fg-cell" x="104" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="133" y="145" text-anchor="middle">2</text>
<rect class="fg-cell" x="168" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="197" y="145" text-anchor="middle">3</text>
<rect class="fg-cell" x="232" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="261" y="145" text-anchor="middle">4</text>
<rect class="fg-cell" x="296" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="325" y="145" text-anchor="middle">5</text>
<rect class="fg-cell" x="360" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="389" y="145" text-anchor="middle">6</text>
<rect class="fg-cell" x="424" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="453" y="145" text-anchor="middle">7</text>
<rect class="fg-cell" x="488" y="122" width="58" height="34" rx="4"/>
<text class="fg-code" x="517" y="145" text-anchor="middle">8</text>
<text class="fg-h" x="40" y="186">× (10 · 2⁸ + 1) &gt;&gt; 8, every second byte kept: two digits per 16 bits</text>
<rect class="fg-cell" x="40" y="196" width="122" height="34" rx="4"/>
<text class="fg-code" x="101" y="219" text-anchor="middle">12</text>
<rect class="fg-cell" x="168" y="196" width="122" height="34" rx="4"/>
<text class="fg-code" x="229" y="219" text-anchor="middle">34</text>
<rect class="fg-cell" x="296" y="196" width="122" height="34" rx="4"/>
<text class="fg-code" x="357" y="219" text-anchor="middle">56</text>
<rect class="fg-cell" x="424" y="196" width="122" height="34" rx="4"/>
<text class="fg-code" x="485" y="219" text-anchor="middle">78</text>
<text class="fg-h" x="40" y="260">× (100 · 2¹⁶ + 1) &gt;&gt; 16, every second lane kept: four digits per 32 bits</text>
<rect class="fg-cell" x="40" y="270" width="250" height="34" rx="4"/>
<text class="fg-code" x="165" y="293" text-anchor="middle">1234</text>
<rect class="fg-cell" x="296" y="270" width="250" height="34" rx="4"/>
<text class="fg-code" x="421" y="293" text-anchor="middle">5678</text>
<text class="fg-h" x="40" y="334">× (10000 · 2³² + 1) &gt;&gt; 32: the value</text>
<rect class="fg-cell" x="40" y="344" width="506" height="34" rx="4"/>
<rect class="nj-charts-c1" fill-opacity=".25" x="40" y="344" width="506" height="34" rx="4"/>
<text class="fg-code" x="293" y="367" text-anchor="middle">12345678</text>
<text class="fg-note fg-note--l" x="40" y="400">Each step combines neighboring lanes, in all lanes of the word at once:</text>
<text class="fg-note fg-note--l" x="40" y="418">three multiplications instead of eight, and no branch.</text>
</svg>

</div>

<p class="nj-caption" markdown>`parse_eight_digits()` on `"12345678"`: multiplying by `10·2⁸ + 1` adds ten times each
byte to the byte above it, and the shift and the next mask keep every second lane.</p>

Checking that all eight bytes are digits takes one more expression. A digit is a byte from 0x30 to 0x39. In hexadecimal,
its upper half is 3 and its lower half is at most 9. Adding 6 tests the lower half: 0x39 + 6 = 0x3F still has the upper
half 3, but 0x3A + 6 = 0x40 carries into it. So a byte is a digit exactly if its upper half is 3 both before and after
adding 6, and with masks, that is one comparison for all eight bytes. An integer of up to 18 digits always fits into an
`int64_t`, and 19 digits into a `uint64_t`, so they need no overflow check.

### Clinger's fast path

Clinger's fast path is guarded by more than the two conditions above:

```cpp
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

<p class="nj-code-caption" markdown>Clinger's fast path: one correctly rounded multiplication or division, only without
x87 extended precision.</p>

With x87 arithmetic (`FLT_EVAL_METHOD != 0`), the intermediate result has extended precision and is rounded twice, so
those targets skip the fast path and take the integer-only route below.

### Eisel-Lemire

[Eisel-Lemire](https://arxiv.org/abs/2101.11408), adapted from fast_float's `compute_float`, handles everything else
with integers only: it multiplies the digits with a 128-bit approximation of `5^q` from a table and takes the mantissa
from the top of the product. For up to 19 digits, that always suffices ([Mushtak and Lemire,
2023](https://arxiv.org/abs/2212.06644)). Longer numbers, rare in JSON, are bracketed by their first 19 digits and that
plus one; only if the two round differently are all digits compared with the exact midpoint. [Appendix
I](#i-details-of-the-themes) has the details. Because it is integer arithmetic, the result no longer depends on the C
locale. (JSON always uses `.`, but `strtod` expects the locale's decimal separator, so 3.12.0 replaced the `.` before
calling it, which [failed for separators longer than one byte][5660].) [Appendix J](#j-validation) describes how the
conversion was checked against `strtod`.

### Writing: Żmij

For output, 3.12.0 used [Grisu2](https://doi.org/10.1145/1806596.1806623), which is fast but sometimes writes a 17th
digit where 16 suffice. 3.13.0 ports [Żmij](https://github.com/vitaut/zmij) by Victor Zverovich to C++11. It writes the
shortest decimal that reads back as the same `double`, and the closest one if there are several. Its digit conversion,
by Xiang JunBo, is the parser's divide-by-multiplying idea run backwards on all lanes of a word at once ([Appendix
I](#i-details-of-the-themes) shows it), and with SSE2 or NEON, Żmij's vector code (the NEON version by Dougall Johnson,
the SSE version by Tobias Schlüter) converts all 16 digits in one vector register.

One stall turned up on the way. To make room for the decimal point, the code first wrote all 16 digits, as two 8-byte
stores, and then moved the digits after the point one byte to the right: it loaded them and stored them one byte
further. That load came right after the two stores and read part of each. A CPU can hand a load the data of one store
that hasn't reached the cache yet, but it can't combine two, so the load had to wait until both stores were written. The
commit measured that wait as about 25% of the time to write a `double`. The vector version avoids memory: it keeps the
digits in a register, moves the ones after the point up by one byte there, puts `'.'` into the gap, and stores all 16
bytes once.

In the pull request's measurement, `dump()` of `canada.json` got about 3× as fast, on an M1 Max as well as on an x86-64
server with GCC and Clang. The changed output is listed in [Appendix F](#f-behavior-changes): 0.14% of random `double`s
are written differently, all of them with the same or fewer digits, and all of them read back as the same value.

## <span class="nj-theme">4</span> Don't do unnecessary work { #theme-4 }

A lot of what the 3.12.0 parser did was correct, cheap per call, and read by nobody in the common case.

### The token buffer

The old `get()` of theme <a class="nj-theme" href="#theme-1" title="theme 1">1</a> pushed every character into
`token_string`, a buffer that only the "last read" part of an error message uses. For seekable input, the lexer now
remembers the offset where the token started and copies the text from the input if an error happens. This is the 35%
step of the timeline: in the indented `citm_catalog.json`, every space of the indentation went through the buffer. For
streams, the carry buffer of theme <a class="nj-theme" href="#theme-1" title="theme 1">1</a> does the same job; the
per-character copy had been about 20% of what was left of a stream parse.

[`accept()`](../../api/basic_json/accept.md) went one step further: it doesn't copy strings and keys at all. The lexer
and the parser take a template parameter that drops values, so `accept()` gets its own instantiation without the copies.
That made validating `twitter.json` 11–13% faster on x86-64, and 19 files of simdjson's examples 12% by geometric mean.

### Positions only on error

For input that can be seeked, the lexer no longer counts lines and columns. The byte offset is the distance from the
start, and lines and columns are recomputed only when an error message needs them:

```cpp
std::size_t count_consumed_lines(std::size_t last_index, std::size_t& line_start) const
{
    const auto to = std::next(begin, last_index);
    using reverse_it = std::reverse_iterator<IteratorType>;
    const auto last_newline = std::find(reverse_it(to), reverse_it(begin), '\n');
    line_start = std::distance(begin, last_newline.base());   // column: offset - line_start
    return std::count(begin, last_newline.base(), '\n');      // line: newlines before it
}
```

<p class="nj-code-caption" markdown>Line and column of an error, computed from the byte offset only when an error
message needs them.</p>

That is linear in the input, but only an error pays for it. It is what [serde_json's slice
reader](https://github.com/serde-rs/json/blob/master/src/read.rs) does (`position_of_index()` with `memrchr` and a
newline count). A pending `unget()` is a flag, and the offset subtracts one for it, so `unget()` does no position work
at all. Measuring the two parts of the old `get()` separately on an M1 showed that the newline branch cost more than the
counters: removing only the branch saved 16% of validating an indented `twitter.json`, removing only the increments 4%.
Parsing `citm_catalog.json` got 12% faster.

### The text of float tokens

The lexer copied every float token into a buffer so that a SAX handler's `number_float(val, s)` could see the original
text: an out-of-line `std::string::append` per float, about 10% of parsing `canada.json`. The handlers behind
[`parse()`](../../api/basic_json/parse.md) and [`accept()`](../../api/basic_json/accept.md) never look at it. The parser
now recognizes them by their exact type:

```cpp
template<typename SAX> struct sax_ignores_number_text : std::false_type {};
template<typename B, typename IA, bool Collect, typename L>
struct sax_ignores_number_text<json_sax_dom_parser<B, IA, Collect, L>> : std::true_type {};
template<typename B>
struct sax_ignores_number_text<json_sax_acceptor<B>> : std::true_type {};
// json_sax_dom_callback_parser likewise

// at the call site
sax->number_float(res, number_float_text(sax));   // an empty string for the handlers above
```

<p class="nj-code-caption" markdown>Recognizing the library's own SAX handlers, which never read the text of a float
token.</p>

A class derived from `json_sax_dom_parser` does not match the specialization, so it keeps getting the exact text. For
every other handler, the lexer only records a pointer to the token and its length, and copies on the first
`get_string()`. That is safe for contiguous input, which has to outlive the parse anyway; in a stream's window, the next
refill could overwrite the text, so there the copy is made at once. The first version put the "is there pending text?"
check into the `get_string()` that keys and strings use too, and lost 2–3% on string-heavy input. Keys and strings now
call a separate function without the check. Parsing `canada.json` got 9–11% faster.

### A copy that should have been a move

[`from_cbor()`](../../api/basic_json/from_cbor.md) and the other binary readers ended like this:

```cpp
return res ? result : basic_json(value_t::discarded);   // 3.12.0
```

<p class="nj-code-caption" markdown>The end of the 3.12.0 binary readers: the conditional operator copies `result`.</p>

`result` is a local, but the conditional operator's operand is an lvalue expression, and the implicit move on `return`
applies only to a returned name. So every successfully parsed value was deep-copied once and then destroyed. 3.13.0
assigns `discarded` to `result` on failure and returns `result` by name. Decoding a 2 MB CBOR document went from 26.99
ms to 14.65 ms. The copy was also a stack-overflow risk: the copy constructor recursed once per level, for a value the
reader had already accepted.

### `ordered_json` growth

[`ordered_json`](../../api/ordered_json.md) stores its members in a `std::vector<std::pair<const std::string, json>>`.
Because the key is `const`, the pair's "move" constructor copies the key and can throw. When `std::vector` grows, it
uses `std::move_if_noexcept` to keep the strong exception guarantee, so for this element type it copies every element,
including the whole subtree behind every value. The library now grows the storage itself, in two phases:

```cpp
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

<p class="nj-code-caption" markdown>How `ordered_map` grows its storage in two phases, without copying the values.</p>

The new element is constructed before any value is moved, so `j.emplace("new", std::move(j["old"]))` still works, and
the strong guarantee holds without a `try`, which matters because the library also builds with `-fno-exceptions`.
Parsing `twitter.json` into `ordered_json` needs 33% of the allocations and, in the pull request's measurement, about
50% of the time. Unfortunately, compilers with the EDG front end (Intel's icpc, NVIDIA's nvc++) consider that pair's
move constructor `noexcept`. There, the vector already "moves", the new path is not taken, and a key copy that throws
during growth calls `std::terminate`.

### Containers built one element at a time

The DOM parser used to `push_back` every element into its array, and insert every member into its object as soon as it
was parsed. Now all open arrays share one stack of elements; when an array of up to 16 elements ends, it is constructed
at its exact size from a range of move iterators, one allocation. `ordered_json` objects collect up to 32 members the
same way, with a linear duplicate-key check over that short slice, and larger objects get a side table of hashes for
that check from 64 members on. An `ordered_json` object with very many members went from 43 million instructions to 1.9
million, and `ordered_json` now parses 7–13% *faster* than `json` in our suite (and as fast on `canada.json`), since
`json`'s `std::map` still allocates a node per member. The binary readers know their sizes up front and use a separate
handler without the stack; sharing it had made them 5–12% slower with GCC.

The binary readers also stopped taking every element through their general dispatch. When an array opens, the CBOR and
MessagePack readers read the numbers, booleans, and nulls that follow in one loop, and the UBJSON and BJData readers do
the same for arrays with a type marker. Reading an array of a million integers from CBOR or MessagePack got 42–47%
faster, and `canada.json` 10%. Arrays of one element skip the loop: in 1,000 arrays nested in each other, each entered
it only to find another array, which cost 6–8%. Now the loop costs nested arrays nothing measurable, and costs 100,000
arrays `[1,2]` at most 1.5%.

### Smaller ones

The parser checks for the expected `:` or `,` before it falls into the lexer's general token switch (−7% on
`citm_catalog.json`, a contribution by [@mvanslobbe](https://github.com/mvanslobbe)), and
[`to_cbor()`](../../api/basic_json/to_cbor.md) no longer creates a temporary `basic_json` for every object key it writes
(−55% on `twitter.json`, by [@alexprabhat99](https://github.com/alexprabhat99)). And the binary readers wrote every
byte of a string twice: they grew the string with `resize()`, which fills it with zeros, and then copied the bytes over
the zeros. The zero fill alone was 5% of the instructions of `from_cbor()`. A string that the input holds in one block
is now appended from it directly, after its claimed length has been checked against the input, so a huge claimed
length still allocates nothing. Reading `twitter.json` and `citm_catalog.json` from CBOR and MessagePack got 5–9%
faster on the M1, 3–9% on x86-64.

!!! note "The same idea, measured twice"

    The SAX interface hands the lexer's buffer to the handler as `string_t&` and allows it to be moved from; the lexer
    starts each token with an empty buffer anyway. In September, moving string values instead of copying them saved
    2–3%. We measured moving keys too, and dropped it. The buffer is sized for the longest token so far, and keys are
    short while values are long. So moving a key hands a large buffer to a short string, and the next value has to grow
    a new one: 11.9% slower on 40,000 short strings. In October, with much of the lexer around it rewritten, moving keys
    was measured again: `parse()` of `twitter.json` got 3.3% faster with Clang and 5.0% with GCC, so keys are moved now
    too. An idea that lost once is worth measuring again when the code around it changes.

## <span class="nj-theme">5</span> Read the assembly { #theme-5 }

A good part of 3.13.0 came from reading what the compiler made of the hot loops, with Clang's `-Rpass-missed=inline`,
profiles, and instruction counts. None of the following shows up in the source as a problem.

### A stack canary on every token

The function that dispatches on the first byte of a token built the expected text of `true`, `false`, and `null` in
local arrays:

```cpp
case 't':   // 3.12.0
{
    std::array<char_type, 4> true_literal = {{'t', 'r', 'u', 'e'}};
    return scan_literal(true_literal.data(), true_literal.size(), token_type::literal_true);
}
```

<p class="nj-code-caption" markdown>The 3.12.0 lexer's dispatch for `true`: a local array, and with it a stack canary.</p>

With `-fstack-protector-strong`, which Ubuntu's GCC enables by default and many distributions use for their packages,
*any* local array gives a function a stack canary: the prologue loads a secret (on x86-64 Linux from thread-local
storage) and stores it next to the locals, and every return compares it. Even worse, that happens on every call, also
for the `[`, `,` and `"` tokens that never touch the array. The canary's load alone was 11% of the function's samples.
(Plain `-fstack-protector` only protects character arrays of at least 8 bytes, so it didn't trigger here.) Now the
literal is a string literal whose length is a template parameter, compared on contiguous input with one `memcmp` of
constant size, and the dispatch has no canary and no array on the stack:

```cpp
case 't': return scan_literal("rue", token_type::literal_true);

template<std::size_t N>
JSON_HEDLEY_NEVER_INLINE token_type scan_literal(const char (&rest)[N], token_type return_type);
```

<p class="nj-code-caption" markdown>The 3.13.0 dispatch: a string literal whose length is a template parameter.</p>

`scan_literal()` is deliberately out of line: inlined, it made Clang's dispatch grow from 233 to 278 instructions, and
slower. Together with the next change, validating `canada.json` got 10.5% faster with GCC on x86-64. The same change
replaced the parser's `std::vector<bool>` nesting stack, whose `push_back` GCC called out of line, with
`std::vector<std::uint8_t>`; a bit vector saves memory that a stack of nesting levels doesn't need.

### Exceptions that block inlining

A function that can throw builds the message, allocates the exception, and needs a landing pad for every temporary, even
if the throw never happens:

```cpp
if (JSON_HEDLEY_LIKELY(ptr != nullptr)) { return *ptr; }   // 3.12.0, get_ref()
JSON_THROW(type_error::create(303, detail::concat(
    "incompatible ReferenceType for get_ref, actual type is ", obj.type_name()), &obj));
```

<p class="nj-code-caption" markdown>The throw in 3.12.0's `get_ref()`: building the message makes the function too big
to inline.</p>

That made [`get_ref()`](../../api/basic_json/get_ref.md), [`operator[]`](../../api/basic_json/operator%5B%5D.md),
[`at()`](../../api/basic_json/at.md) and the iterator operators too big to inline, and gave callers large frames (192
bytes for `get_ref()` with GCC). 3.13.0 moves construction and `throw` into helpers marked `[[noreturn]]` and never
inlined, so the hot function keeps a test and a call:

```cpp
if (JSON_HEDLEY_LIKELY(ptr != nullptr)) { return *ptr; }
throw_incompatible_reference_type(obj);   // JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
```

<p class="nj-code-caption" markdown>The same function in 3.13.0: a test and a call of a helper that is never inlined.</p>

That fixed 27 throw sites. Iterator arithmetic got 6× as fast with Clang, and `std::sort` over a `json` array of 10,000
integers in user code 6–9% faster.

The value's own lifecycle had the same problem: the destructor, the copy constructor, and
[`operator==`](../../api/basic_json/operator_eq.md) contained the code for every type, so they were too big to inline
even for a number. Clang reported about 380 call sites where they were not inlined. Now the destructor and the copy
constructor start with an inline test whether the value owns memory, which Clang compiles to one bit test
(`1 << type & 0x10E`), `operator==` with one for two scalars of the same type, and the rest is out of line. `j == 5`
went from 3.55 ns to 0.65 ns with Clang. It is not free: a test file of `extern "C"` wrappers around the library's
functions, which we compile to check what gets inlined, grew by 13% at `-O2`, and with GCC, `operator==` on large
documents got about 7% slower.

### Aliasing

C++ allows a `char` to access any object, so a store through a `char` pointer may change any object whose address the
compiler can't rule out. In a writer that keeps its write position `pos` in a member, `buffer[pos++] = c` therefore
costs more than it looks: the compiler can't prove that the store of `c` didn't overwrite `pos` itself, so it writes
`pos` to memory before every character and loads it again after. A local variable whose address never escapes can't be
reached by any store, and stays in a register:

```cpp
std::size_t pos = write_buffer_pos;   // a local: no char store can reach it
// ... write_buffer[pos++] = digit; ...
write_buffer_pos = pos;               // published once at the end
```

<p class="nj-code-caption" markdown>Keeping the write position in a local, so that the compiler can keep it in a
register.</p>

On a 4 MiB binary value, [`dump()`](../../api/basic_json/dump.md) went from 18.0 ms to 7.4 ms with this change alone.
`json_document`'s writer and the binary writers keep their cursors in locals for the same reason, and publish them
before any call that could see them.

### Loop shape beats branch count

A change that removed one branch per whitespace byte made scanning long runs of indentation 1.75–3.2× *slower* with
Clang and GCC. It had rewritten `do { get(); } while (is_whitespace());` into
`get(); while (is_whitespace()) { get_ignoring_pending_unget(); }`, and the assembly showed why it lost: neither
compiler kept the input's read and end pointers in registers any more, and both reloaded them from memory on every
character. Restoring the do-while shape, `get(); if (is_whitespace()) { do { ... } while (is_whitespace()); }`, fixed
it. We don't know why the while loop lost the registers, only that the do-while shape gets them back.

### Inlining that disappears

Inlining is a budget per function. Once the string writer had grown, GCC 13 and 16 stopped inlining two tiny, unchanged
helpers into the pretty-printing loop, and indented output got up to 13% slower. They are now forced inline. A change in
one place silently made an unrelated loop slower; only a benchmark of indented output noticed.

Forcing has a cost of its own. At `-O0`, every forced copy of a helper gets its own stack slots, and the recursive frame
of `dump()` grew from 480 bytes in 3.12.0 to 2,304 bytes with Clang. The serializer's helpers are now forced inline only
in optimized builds ([#6117][6117]); at `-O2`, the machine code is byte for byte the same as before.

### Branches the compiler chose

[`json_document`](../../api/json_document.md) writes most floats of `canada.json` by deciding, from where the `double`
lies relative to its source text, which of two or three candidate digit strings to write. The conditions of those
selections depend on the digits, so they are as good as random:

```cpp
const bool up = from > 37 * one;
const bool shorter = biased_distance(from - (up ? 10 * one : 0)) < radius;
const std::uint64_t a = w - r10 + (up ? 10u : 0u);
return shorter ? a : b;
```

<p class="nj-code-caption" markdown>Selecting a candidate digit string: GCC 13 compiled the conditional operators as
jumps.</p>

Clang compiled the `?:` as conditional moves; GCC 13 compiled them as jumps. With nothing to tell it that the conditions
are unpredictable, a branch that skips some work looks cheaper than computing both sides.
[Callgrind](https://valgrind.org/docs/manual/cl-manual.html)'s branch simulation counted 220,000 mispredictions per dump
of `canada.json` with GCC, against 97,000 with Clang. Written as masks, which have no branch form to reconstruct, the
selections stay branch-free with GCC and Clang:

```cpp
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

<p class="nj-code-caption" markdown>The same selections written as masks, which stay branch-free with GCC and Clang.</p>

With GCC on x86-64, the mispredictions went down to 98,000, and the dump of `canada.json` got about 15% faster with 5%
*more* instructions. With Clang, the time stayed the same. We found this one while writing this post.

### Code size as a cost

[`get<std::array<int, 1000>>()`](../../api/basic_json/get.md) used a pack expansion, `{{ j.at(Idx).get<T>()... }}`. A
pack expansion is unrolled before the optimizer decides anything, so once `at()` had become small enough to inline,
Clang emitted one function of about 28,000 instructions (with 3.12.0, about 8,000): a thousand inlined copies of the
bounds and type checks. Its time moved from 657 to 957 ns just by aligning the code differently. A loop needs 49
instructions.

!!! note "Instruction counts, not only time"

    On the x86-64 machine we used for checking, moving code by a few bytes changed the time of unrelated benchmarks by
    up to ±5%. Many decisions were therefore made on instruction counts (callgrind on Linux, `/usr/bin/time -l` on
    macOS), checked against timings of builds with all functions and loops aligned to 64 bytes, and timed interleaved in
    one binary with several code layouts. The target, applied strictly in the later changes, was: at least 3% faster,
    and no benchmark more than 1% slower. Some changes accepted a small loss elsewhere and say so, such as the 7% on
    GCC's `operator==` above. The branch example shows the limit of that rule: it is faster with more instructions.

## <span class="nj-theme">6</span> Write through a cursor { #theme-6 }

In 3.12.0, every [`dump()`](../../api/basic_json/dump.md) created its output adapter with `std::make_shared`, built a
512-character indentation string, and the serializer wrote every structural character through a virtual call:

```cpp
o->write_characters("{\n", 2);
o->write_characters(indent_string.c_str(), new_indent);
o->write_character('\"');
```

<p class="nj-code-caption" markdown>How the 3.12.0 serializer wrote an object's opening brace and the start of a key:
three virtual calls.</p>

The writing side changed in five steps, one per subsection below:

```mermaid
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

<p class="nj-caption" markdown>The text serializer's output path before and after the first two steps.</p>

### A buffer in the serializer

All writes go into a 1 KiB buffer that is flushed in bulk, so the virtual call happens once per KiB, and neighboring
writes can be merged. Runs longer than the buffer are written straight through, so they are not copied twice.

```cpp
void put_char(char c)
{
    if (JSON_HEDLEY_UNLIKELY(write_buffer_pos == write_buffer.size())) { flush(); }   // virtual
    write_buffer[write_buffer_pos++] = c;
}
```

<p class="nj-code-caption" markdown>Writing one character: the virtual call happens only when the buffer is full.</p>

### No allocation per call

The adapter lives on the stack, and there is no indentation string any more: `dump(4)` writes the spaces straight into
the buffer. A compact `dump()` of a small object went from 4 heap allocations to 1 with libstdc++ (3 to 1 with libc++):
the returned string, and none if it fits into the string's small buffer.

### A concrete sink for the binary writers

The overloads of [`to_cbor()`](../../api/basic_json/to_cbor.md) and friends that return a `std::vector` use a writer
that is a template over the sink type, with no virtual call. Byte order is now swapped with `__builtin_bswap*` (or
`_byteswap_*` with MSVC) instead of `std::reverse` on a byte array: compilers can recognize the reversal as a byte swap
in a small function, but in the CBOR number path, Clang emitted no `bswap` at all. Writing into a vector also allows
[`to_bson()`](../../api/basic_json/to_bson.md) to make one pass instead of two, because a vector can be written to at
any position: BSON puts the size of every document in front of it, so the writer used to walk the value once for the
sizes and once to write. It now writes a placeholder and fills in the size when the document is complete, 12–20% faster
on the M1. Streams and other output adapters, which can only append, still take two passes.

### A cursor instead of `vector::insert()`

After the previous step, writing an array of integers as CBOR was still no faster than in 3.12.0, and slower with GCC.
The profile said why: each number's one to eight bytes were appended with `vector::insert()`, which both standard
libraries implement as an out-of-line insert-anywhere routine; it took 30% of the time, more than encoding the numbers.
The sink now keeps a cursor and a limit pointer, reserves space for a whole run of numbers at once, and writes through
the cursor:

```cpp
CharType* const start = oa.reserve(max_run * integer_encoding_space);   // one check per run
CharType* out = start;
for (n = 0; n < max_run && it != end && it->is_number_integer(); ++n, ++it)
{
    out += encode_integer(out, *it);
}
oa.commit(out - start);
```

<p class="nj-code-caption" markdown>Encoding a run of integers through a cursor, with one capacity check for the whole
run.</p>

The cursor needs the vector to be as long as the space it writes into, so the sink grew it with `resize()` to its whole
new capacity. That zeroes the new bytes, so every doubling zeroed megabytes of fresh memory at once: it faulted in all
the pages and pushed them out of the cache before the writer got there. The writers had gained much less on x86-64 than
on the M1 (writing an array of numbers as CBOR got 2.4× as fast on a Skylake laptop and 4.8× on the M1 Max), and this
was part of the reason: page faults, zeroing and copies on reallocation of a 9–80 MB output were 30–76% of the 3.13.0
time on x86-64. The sink still reserves the same capacity, but now resizes the vector only to 64 KiB ahead of the
cursor, a window that is still in the cache when the writer's stores arrive. On x86-64, writing large arrays of numbers
got 9–26% faster; on the M1, 1–2.5%.

### Integers without branches

The last step also took the branches out of encoding an integer. After the bounds checks, mispredicted branches
accounted for about 40% of the remaining time: the type, the sign, and the 1-, 2-, 4-, or 8-byte size class of each
integer in a stream are hard to predict. The encoder reads signed and unsigned integers through one masked path, looks
the size class up from the number of leading zero bits, and stores the head as one byte plus one 8-byte word, of which
the caller keeps only as many bytes as the class needs:

```cpp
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

<p class="nj-code-caption" markdown>Encoding the head of a CBOR integer without a branch: the size class from a table,
the tail as one 8-byte store.</p>

The table is a table because Clang vectorized the equivalent comparisons into slower code, and the unconditional 8-byte
store is why `reserve()` asks for 9 bytes per integer. Writing an array of small signed integers as CBOR, which had not
gotten faster before, is now 4.2× as fast as with 3.12.0 with Clang on an M1 Max, and was 2.8× as fast with GCC 13 on
x86-64 when the change was made. One more lesson from these changes: the loop over an array is a separate function that
is never inlined. Inlined into the function that writes any value, its register needs made every call of that function
save more registers, once per nested value, which cost `citm_catalog.json` 13%.

## <span class="nj-theme">7</span> Fix the algorithm first { #theme-7 }

None of the micro-optimizations above matter much next to an algorithm that is quadratic. Seven operations were
quadratic or worse in 3.12.0. They are fixes of cases most programs never hit, not tuning, so they are not part of the
3.3× above (except `flatten()`, which the suite happens to measure); [Appendix D](#d-algorithmic-fixes) has the numbers:

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog" viewBox="0 0 600 380" role="img" aria-labelledby="nj-blog-cliffs nj-blog-cliffs-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-cliffs">Operations that grew quadratically or worse: time with 3.12.0 and 3.13.0, log scale</title>
<desc id="nj-blog-cliffs-d">Dot plot on a logarithmic time axis, less is better; an arrow leads from each 3.12.0 time to the 3.13.0 time. diff() 64k numbers vs []: 4131 ms to 11.2 ms; diff() 20k objects vs half: 134 ms to 7.16 ms; parse() callback, 32k objects: 826 ms to 7.67 ms; operator&lt; nested 24 deep: 53.8 ms to 0.004 ms; operator&lt; citm, 10x: 270 ms to 3.78 ms; flatten() citm, ordered_json: 261 ms to 1.59 ms; to_bson() 200 deep, 100x: 19.6 ms to 0.392 ms; push_back() 100k, diagnostics: 1515 ms to 0.936 ms; at(i) 10k, diagnostics: 30.4 ms to 0.0095 ms.</desc>
<line class="nj-charts-grid" x1="250" y1="30" x2="250" y2="336"/>
<text class="nj-charts-tick" x="250" y="352">1 µs</text>
<line class="nj-charts-grid" x1="297.857" y1="30" x2="297.857" y2="336"/>
<text class="nj-charts-tick" x="297.857" y="352">10 µs</text>
<line class="nj-charts-grid" x1="345.714" y1="30" x2="345.714" y2="336"/>
<text class="nj-charts-tick" x="345.714" y="352">0.1 ms</text>
<line class="nj-charts-grid" x1="393.571" y1="30" x2="393.571" y2="336"/>
<text class="nj-charts-tick" x="393.571" y="352">1 ms</text>
<line class="nj-charts-grid" x1="441.429" y1="30" x2="441.429" y2="336"/>
<text class="nj-charts-tick" x="441.429" y="352">10 ms</text>
<line class="nj-charts-grid" x1="489.286" y1="30" x2="489.286" y2="336"/>
<text class="nj-charts-tick" x="489.286" y="352">0.1 s</text>
<line class="nj-charts-grid" x1="537.143" y1="30" x2="537.143" y2="336"/>
<text class="nj-charts-tick" x="537.143" y="352">1 s</text>
<line class="nj-charts-grid" x1="585" y1="30" x2="585" y2="336"/>
<text class="nj-charts-tick" x="585" y="352">10 s</text>
<text class="nj-charts-tick" x="417.5" y="370">runtime (log scale), less is better</text>
<defs><marker id="nj-blog-cliffs-head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path class="nj-charts-head" d="M0 0 L10 5 L0 10 z"/></marker></defs>
<circle class="nj-charts-ojson-dot" cx="250" cy="14" r="5"/><text class="nj-charts-leg" x="260" y="18.5">3.12.0</text>
<circle class="nj-charts-json-dot" cx="330" cy="14" r="5"/><text class="nj-charts-leg" x="340" y="18.5">3.13.0</text>
<text class="nj-charts-rowlabel" x="240" y="52" text-anchor="end">diff() 64k numbers vs []</text>
<line class="nj-charts-axis" x1="560.625" y1="48" x2="450.784" y2="48" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="566.625" cy="48" r="5"><title>diff() 64k numbers vs [], 3.12.0: 4131 ms</title></circle>
<circle class="nj-charts-json-dot" cx="443.784" cy="48" r="5"><title>diff() 64k numbers vs [], 3.13.0: 11.2 ms</title></circle>
<text class="nj-charts-factor" x="505.205" y="41">369&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="86" text-anchor="end">diff() 20k objects vs half</text>
<line class="nj-charts-axis" x1="489.369" y1="82" x2="441.485" y2="82" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="495.369" cy="82" r="5"><title>diff() 20k objects vs half, 3.12.0: 134 ms</title></circle>
<circle class="nj-charts-json-dot" cx="434.485" cy="82" r="5"><title>diff() 20k objects vs half, 3.13.0: 7.16 ms</title></circle>
<text class="nj-charts-factor" x="464.927" y="75">19&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="120" text-anchor="end">parse() callback, 32k objects</text>
<line class="nj-charts-axis" x1="527.17" y1="116" x2="442.915" y2="116" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="533.17" cy="116" r="5"><title>parse() callback, 32k objects, 3.12.0: 826 ms</title></circle>
<circle class="nj-charts-json-dot" cx="435.915" cy="116" r="5"><title>parse() callback, 32k objects, 3.13.0: 7.67 ms</title></circle>
<text class="nj-charts-factor" x="484.542" y="109">108&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="154" text-anchor="end">operator&lt; nested 24 deep</text>
<line class="nj-charts-axis" x1="470.402" y1="150" x2="285.813" y2="150" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="476.402" cy="150" r="5"><title>operator&lt; nested 24 deep, 3.12.0: 53.8 ms</title></circle>
<circle class="nj-charts-json-dot" cx="278.813" cy="150" r="5"><title>operator&lt; nested 24 deep, 3.13.0: 0.004 ms</title></circle>
<text class="nj-charts-factor" x="377.607" y="143">13450&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="188" text-anchor="end">operator&lt; citm, 10x</text>
<line class="nj-charts-axis" x1="503.93" y1="184" x2="428.209" y2="184" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="509.93" cy="184" r="5"><title>operator&lt; citm, 10x, 3.12.0: 270 ms</title></circle>
<circle class="nj-charts-json-dot" cx="421.209" cy="184" r="5"><title>operator&lt; citm, 10x, 3.13.0: 3.78 ms</title></circle>
<text class="nj-charts-factor" x="465.569" y="177">71&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="222" text-anchor="end">flatten() citm, ordered_json</text>
<line class="nj-charts-axis" x1="503.225" y1="218" x2="410.21" y2="218" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="509.225" cy="218" r="5"><title>flatten() citm, ordered_json, 3.12.0: 261 ms</title></circle>
<circle class="nj-charts-json-dot" cx="403.21" cy="218" r="5"><title>flatten() citm, ordered_json, 3.13.0: 1.59 ms</title></circle>
<text class="nj-charts-factor" x="456.217" y="211">164&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="256" text-anchor="end">to_bson() 200 deep, 100x</text>
<line class="nj-charts-axis" x1="449.415" y1="252" x2="381.107" y2="252" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="455.415" cy="252" r="5"><title>to_bson() 200 deep, 100x, 3.12.0: 19.6 ms</title></circle>
<circle class="nj-charts-json-dot" cx="374.107" cy="252" r="5"><title>to_bson() 200 deep, 100x, 3.13.0: 0.392 ms</title></circle>
<text class="nj-charts-factor" x="414.761" y="245">50&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="290" text-anchor="end">push_back() 100k, diagnostics</text>
<line class="nj-charts-axis" x1="539.777" y1="286" x2="399.197" y2="286" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="545.777" cy="286" r="5"><title>push_back() 100k, diagnostics, 3.12.0: 1515 ms</title></circle>
<circle class="nj-charts-json-dot" cx="392.197" cy="286" r="5"><title>push_back() 100k, diagnostics, 3.13.0: 0.936 ms</title></circle>
<text class="nj-charts-factor" x="468.987" y="279">1619&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="324" text-anchor="end">at(i) 10k, diagnostics</text>
<line class="nj-charts-axis" x1="458.538" y1="320" x2="303.791" y2="320" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="464.538" cy="320" r="5"><title>at(i) 10k, diagnostics, 3.12.0: 30.4 ms</title></circle>
<circle class="nj-charts-json-dot" cx="296.791" cy="320" r="5"><title>at(i) 10k, diagnostics, 3.13.0: 0.0095 ms</title></circle>
<text class="nj-charts-factor" x="380.664" y="313">3200&#215;</text>
</svg>

</div>

<p class="nj-caption" markdown>Operations that were quadratic or worse in 3.12.0, on a logarithmic scale; each arrow
leads from the time with 3.12.0 to the time with 3.13.0. Less is better.</p>

### Comparing in one pass

The most instructive one is [`operator<`](../../api/basic_json/operator_lt.md). Before C++20, `json`'s `operator<` on
two arrays or objects called the `operator<` of `std::vector` or `std::map`, which is `std::lexicographical_compare`.
For every pair of elements it asks `a < b` and, if that is false, `b < a`. When the elements are themselves containers,
both questions recurse into the whole subtree, and when they are equal, both have to go all the way down. So each level
of nesting doubles the work: two equal values nested 20 levels deep took 5.7 ms, 30 levels 3.8 seconds, and 40 levels
would take about an hour. That matters to anyone who keeps `json` values in a `std::set`, uses them as `std::map` keys,
or sorts them. Since C++20, `operator<` is derived from [`operator<=>`](../../api/basic_json/operator_spaceship.md),
which asks once and was never affected.

3.13.0 compares in one pass over an explicit stack of iterator pairs and gets "less", "equal", "greater" or "unordered"
for each pair at once, so the ordering question is asked once per element. We found two subtleties by comparing 68,121
results with the old code, not by reading it. `std::lexicographical_compare` steps over a pair it cannot order (a NaN)
and goes on, while the three-way version stops there, so the pass has a flag for which behavior the caller needs. And
object keys must be compared with `operator==` when testing equality, not with the object's comparator: for
`ordered_json`, that comparator is `std::equal_to`, and using it as "less" reports every equal key as smaller. The
single pass has a price: ordering flat arrays of numbers got 27% slower, while flat objects got 34% faster, in the pull
request's measurement.

### Bounded recursion

The other side of this theme is depth. A value nested 100,000 levels deep used to crash `dump()`, the copy constructor,
`std::hash`, [`flatten()`](../../api/basic_json/flatten.md) and the BSON and UBJSON writers with a stack overflow, and
in optimized builds `operator==`, [`diff()`](../../api/basic_json/diff.md) and the other binary writers at 300,000
levels; servers that copy JSON from clients hit that. Other libraries limit the depth of what they parse
([Boost.JSON](https://github.com/boostorg/json) at 32, [serde_json](https://github.com/serde-rs/json) at 128,
[simdjson](https://github.com/simdjson/simdjson) at 1024) or parse and write iteratively
([yyjson](https://github.com/ibireme/yyjson)), and [RapidJSON](https://github.com/Tencent/rapidjson) parses recursively
unless asked otherwise. We tried making every walk iterative, but that made `dump()`, copying and merging up to 20%
slower on ordinary documents. So 3.13.0 bounds the recursion instead:

```cpp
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

<p class="nj-code-caption" markdown>Bounded recursion: recursive down to 128 levels, iterative below.</p>

The first 128 levels run the old recursive code, and only below that does an explicit stack, or the walk below, take
over. A document nested less deeply pays one comparison per container. Testing for equality walks `std::vector` and
`std::map` itself and passes the depth as an argument. Copying can't do that cheaply: the containers' copy constructors
call ours for every element, and a copy that inserts element by element so that it can pass the depth measured 4–16%
slower, because `std::map`'s own copy clones its tree without comparing a single key. So copying counts the levels in a
`thread_local` counter instead, about ten nanoseconds per copy of a small object. Three more operations use the same
counter: converting a value from another `basic_json` specialization, the ordering comparisons (`<`, `<=>` and the
operators derived from them), and equality for custom container types, whose own `operator==` calls ours.

128 is only the default. 128 recursive levels of `dump()` need about 290 KiB of stack in a debug build with Clang, more
than a thread with a small stack has (musl gives a thread 128 KiB), so
[`JSON_RECURSION_DEPTH_LIMIT`](../../api/macros/json_recursion_depth_limit.md) sets the limit from 0 to 254
([#6081][6081]). With 0, every walk uses its explicit stack from the first level and needs 16 KiB of stack or less; in
the pull request's measurement, ordinary documents then took 1.1–2.4× as long, while a limit of 16 already cost nothing
measurable.

### Destroying without a stack

The destructor's walk for deep values uses pointer reversal, the idea behind the [Schorr-Waite graph marking
algorithm](https://doi.org/10.1145/363534.363554): while it empties a container, the slot of that container's last child
holds the link back to the container's parent, so the way back needs no memory ([Appendix I](#i-details-of-the-themes)
shows the loop). The walk allocates nothing and calls nothing that can throw, which fixed two older bugs: the previous
destructor flattened children into a `std::vector`, which ignored the allocator type and could let `std::bad_alloc`
escape from a `noexcept` destructor. A test checks with a counting allocator that destroying any value allocates
nothing. Against 3.12.0, destroying a parsed document is 1.23–1.55× as fast in our suite, and destroying an array of one
million small objects 1.39×.

### Two cliffs of our own

New algorithms bring their own worst cases. [#5886][5886] sped up `unflatten()` by keeping the prefixes that become
arrays in a hash set of key slices, and `patch()` by resuming each operation from the path it shares with the previous
one. Both lookups compared whole prefixes, which made them quadratic in the length of a single key or path, where 3.12.0
was linear: on `develop`, an `unflatten()` of one key of 100,000 `/0` tokens took 2.4 seconds, and two `test` operations
whose paths of 200,000 tokens share the first 100,000 took 1.2 seconds. [#6076][6076] and [#6077][6077] made both linear
again before the release. The patch is now 4.4× as fast as with 3.12.0 (2.4 against 10.6 ms); `unflatten()` of the long
key still takes 1.7× as long (12.2 against 7.3 ms), the price of the tree of long prefixes that lets the result ignore
the key order.

## <span class="nj-theme">8</span> Build a different data structure { #theme-8 }

After all of the above, [`json::parse()`](../../api/basic_json/parse.md) is still bound by what it builds: one heap
allocation per string, array and object, and a `std::map` node per member, all of which have to be freed again. Many
programs only parse a document, read some fields and throw it away, or change a few values and write it back. For them,
3.13.0 adds [`json_document`](../../features/json_view/index.md) and `json_view` in a new header, `<nlohmann/json_view.hpp>`.
The two figures below show what each parser makes of this 54-byte text:

```json
{"port": 6379, "price": 19.90, "tags": ["eu", "a\"b"]}
```

<p class="nj-code-caption" markdown>The example text of the next two figures.</p>

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-jsonview " viewBox="0 0 840 222" role="img" aria-labelledby="fig-jvlt-title fig-jvlt-title-d" xmlns="http://www.w3.org/2000/svg">
<title id="fig-jvlt-title">A J&#8203;SON text parsed by basic_json::parse()</title>
<desc id="fig-jvlt-title-d">The text {&quot;port&quot;: 6379, &quot;price&quot;: 19.90, &quot;tags&quot;: [&quot;eu&quot;, &quot;a\&quot;b&quot;]} parsed by basic_json::parse(): the root json value points to a std::map whose three nodes are separate heap allocations; the price is stored as the double 19.9; the tags array is a std::vector of two json values, each pointing to its own std::string.</desc>
<defs>
<marker id="jvlt-line" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-line nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-str" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-str nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-key" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-key nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-num" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-num nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-dec" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-dec nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-own" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-own nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-struct" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-struct nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvlt-bad" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-bad nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
</defs>
<text class="nj-jsonview-h" x="16" y="26" xml:space="preserve">basic_json::parse(): a tree, every array, object, and string in its own heap allocation</text>
<rect class="nj-jsonview-box" x="16" y="98" width="60" height="34" rx="5"/>
<text class="nj-jsonview-mono" x="46" y="120" text-anchor="middle" xml:space="preserve">json</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M76 115 L106 115" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="108" y="98" width="84" height="34" rx="5"/>
<text class="nj-jsonview-mono" x="150" y="120" text-anchor="middle" xml:space="preserve">std::map</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M192 115 L226 67" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="228" y="50" width="180" height="34" rx="5"/>
<text class="nj-jsonview-mono nj-jsonview-c-key" x="240" y="72" xml:space="preserve">&quot;port&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-c-num" x="396" y="72" text-anchor="end" xml:space="preserve">6379</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M192 115 L226 115" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="228" y="98" width="180" height="34" rx="5"/>
<text class="nj-jsonview-mono nj-jsonview-c-key" x="240" y="120" xml:space="preserve">&quot;price&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-c-num" x="396" y="120" text-anchor="end" xml:space="preserve">19.9</text>
<text class="nj-jsonview-note" x="418" y="120" xml:space="preserve">double: 19.90 is gone</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M192 115 L226 163" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="228" y="146" width="180" height="34" rx="5"/>
<text class="nj-jsonview-mono nj-jsonview-c-key" x="240" y="168" xml:space="preserve">&quot;tags&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-c-line" x="396" y="168" text-anchor="end" xml:space="preserve">•</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M408 163 L442 163" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="444" y="146" width="104" height="34" rx="5"/>
<text class="nj-jsonview-mono" x="496" y="168" text-anchor="middle" xml:space="preserve">std::vector</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M548 163 L576 163" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="578" y="146" width="92" height="34" rx="5"/>
<path class="nj-jsonview-sep" d="M624 146 V180"/>
<text class="nj-jsonview-mono" x="601" y="168" text-anchor="middle" xml:space="preserve">json</text>
<text class="nj-jsonview-mono" x="647" y="168" text-anchor="middle" xml:space="preserve">json</text>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M601 146 C601 130 641 130 706 130" marker-end="url(#jvlt-line)"/>
<path class="nj-jsonview-arr nj-jsonview-c-line" d="M647 180 C647 196 687 196 706 196" marker-end="url(#jvlt-line)"/>
<rect class="nj-jsonview-heap" x="708" y="113" width="126" height="34" rx="5"/>
<text class="nj-jsonview-mono nj-jsonview-sm nj-jsonview-c-str" x="771" y="135" text-anchor="middle" xml:space="preserve">std::string eu</text>
<rect class="nj-jsonview-heap" x="708" y="179" width="126" height="34" rx="5"/>
<text class="nj-jsonview-mono nj-jsonview-sm nj-jsonview-c-str" x="771" y="201" text-anchor="middle" xml:space="preserve">std::string a&quot;b</text>
<rect class="nj-jsonview-heap" x="16" y="186" width="18" height="14" rx="3"/>
<text class="nj-jsonview-note" x="42" y="198" xml:space="preserve">a separate heap allocation</text>
</svg>

</div>

<p class="nj-caption" markdown>What `json::parse()` builds: a tree in which every object, array, and string is a
separate heap allocation (dashed). The float is converted to the nearest `double` while parsing, so the original text
`19.90` is gone: the stored value is 19.899999999999998578…, which `dump()` writes as `19.9`, the shortest text that
reads back as the same `double`.</p>

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-jsonview " viewBox="0 0 840 456" role="img" aria-labelledby="fig-jvli-title fig-jvli-title-d" xmlns="http://www.w3.org/2000/svg">
<title id="fig-jvli-title">The same J&#8203;SON text parsed by json_document::parse()</title>
<desc id="fig-jvli-title-d">The same text parsed by json_document::parse(): it keeps the 54 bytes of source text and builds a flat index of nine 16-byte nodes in document order: object, key port, unsigned integer 6379 (the converted value is in the node), key price, float, key tags, array, string eu, and an escaped string. Keys, the float, and the plain string point back into the source text; the escaped string points into the document&#x27;s buffer of decoded strings. A json_view is two pointers: one to the document and one to a node, here the array.</desc>
<defs>
<marker id="jvli-line" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-line nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-str" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-str nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-key" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-key nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-num" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-num nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-dec" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-dec nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-own" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-own nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-struct" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-struct nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
<marker id="jvli-bad" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path class="nj-jsonview-c-bad nj-jsonview-head" d="M0 1 L10 5 L0 9 z"/></marker>
</defs>
<g transform="translate(0 -236)">
<text class="nj-jsonview-h" x="16" y="262" xml:space="preserve">json_document::parse(): the source text stays where it is; one flat index of 16-byte nodes</text>
<text class="nj-jsonview-note" x="16" y="290" xml:space="preserve">source text, 54 bytes (borrowed, or owned by the document)</text>
<rect class="nj-jsonview-ribbon" x="42" y="300" width="756" height="26" rx="4"/>
<rect class="nj-jsonview-span nj-jsonview-c-key" x="71" y="302" width="54" height="22" rx="3"/>
<rect class="nj-jsonview-span nj-jsonview-c-num" x="169" y="302" width="54" height="22" rx="3"/>
<rect class="nj-jsonview-span nj-jsonview-c-key" x="267" y="302" width="68" height="22" rx="3"/>
<rect class="nj-jsonview-span nj-jsonview-c-num" x="379" y="302" width="68" height="22" rx="3"/>
<rect class="nj-jsonview-span nj-jsonview-c-key" x="491" y="302" width="54" height="22" rx="3"/>
<rect class="nj-jsonview-span nj-jsonview-c-str" x="617" y="302" width="26" height="22" rx="3"/>
<rect class="nj-jsonview-span nj-jsonview-c-dec" x="701" y="302" width="54" height="22" rx="3"/>
<text class="nj-jsonview-mono nj-jsonview-byte" x="49" y="317.5" text-anchor="middle" xml:space="preserve">{</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="63" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="77" y="317.5" text-anchor="middle" xml:space="preserve">p</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="91" y="317.5" text-anchor="middle" xml:space="preserve">o</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="105" y="317.5" text-anchor="middle" xml:space="preserve">r</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="119" y="317.5" text-anchor="middle" xml:space="preserve">t</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="133" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="147" y="317.5" text-anchor="middle" xml:space="preserve">:</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="175" y="317.5" text-anchor="middle" xml:space="preserve">6</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="189" y="317.5" text-anchor="middle" xml:space="preserve">3</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="203" y="317.5" text-anchor="middle" xml:space="preserve">7</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="217" y="317.5" text-anchor="middle" xml:space="preserve">9</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="231" y="317.5" text-anchor="middle" xml:space="preserve">,</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="259" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="273" y="317.5" text-anchor="middle" xml:space="preserve">p</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="287" y="317.5" text-anchor="middle" xml:space="preserve">r</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="301" y="317.5" text-anchor="middle" xml:space="preserve">i</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="315" y="317.5" text-anchor="middle" xml:space="preserve">c</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="329" y="317.5" text-anchor="middle" xml:space="preserve">e</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="343" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="357" y="317.5" text-anchor="middle" xml:space="preserve">:</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="385" y="317.5" text-anchor="middle" xml:space="preserve">1</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="399" y="317.5" text-anchor="middle" xml:space="preserve">9</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="413" y="317.5" text-anchor="middle" xml:space="preserve">.</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="427" y="317.5" text-anchor="middle" xml:space="preserve">9</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="441" y="317.5" text-anchor="middle" xml:space="preserve">0</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="455" y="317.5" text-anchor="middle" xml:space="preserve">,</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="483" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="497" y="317.5" text-anchor="middle" xml:space="preserve">t</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="511" y="317.5" text-anchor="middle" xml:space="preserve">a</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="525" y="317.5" text-anchor="middle" xml:space="preserve">g</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="539" y="317.5" text-anchor="middle" xml:space="preserve">s</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="553" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="567" y="317.5" text-anchor="middle" xml:space="preserve">:</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="595" y="317.5" text-anchor="middle" xml:space="preserve">[</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="609" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="623" y="317.5" text-anchor="middle" xml:space="preserve">e</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="637" y="317.5" text-anchor="middle" xml:space="preserve">u</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="651" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="665" y="317.5" text-anchor="middle" xml:space="preserve">,</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="693" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="707" y="317.5" text-anchor="middle" xml:space="preserve">a</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="721" y="317.5" text-anchor="middle" xml:space="preserve">\</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="735" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="749" y="317.5" text-anchor="middle" xml:space="preserve">b</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="763" y="317.5" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="777" y="317.5" text-anchor="middle" xml:space="preserve">]</text>
<text class="nj-jsonview-mono nj-jsonview-byte" x="791" y="317.5" text-anchor="middle" xml:space="preserve">}</text>
<text class="nj-jsonview-tiny" x="49" y="340" text-anchor="middle" xml:space="preserve">0</text>
<text class="nj-jsonview-tiny" x="189" y="340" text-anchor="middle" xml:space="preserve">10</text>
<text class="nj-jsonview-tiny" x="329" y="340" text-anchor="middle" xml:space="preserve">20</text>
<text class="nj-jsonview-tiny" x="469" y="340" text-anchor="middle" xml:space="preserve">30</text>
<text class="nj-jsonview-tiny" x="609" y="340" text-anchor="middle" xml:space="preserve">40</text>
<text class="nj-jsonview-tiny" x="749" y="340" text-anchor="middle" xml:space="preserve">50</text>
<rect class="nj-jsonview-frame" x="16" y="366" width="808" height="254" rx="10"/>
<text class="nj-jsonview-note nj-jsonview-strong" x="30" y="602" xml:space="preserve">json_document: owns the node index and the buffer of decoded strings</text>
<text class="nj-jsonview-note" x="30" y="500" xml:space="preserve">node index: 9 nodes × 16 bytes = 144 bytes, in document order</text>
<rect class="nj-jsonview-node nj-jsonview-c-struct" x="36" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="42" y="420" xml:space="preserve">0</text>
<text class="nj-jsonview-kind nj-jsonview-c-struct" x="78" y="434" text-anchor="middle" xml:space="preserve">object</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="78" y="451" text-anchor="middle" xml:space="preserve">len 3</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="78" y="465" text-anchor="middle" xml:space="preserve">next 9</text>
<rect class="nj-jsonview-node nj-jsonview-c-key" x="124" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="130" y="420" xml:space="preserve">1</text>
<text class="nj-jsonview-kind nj-jsonview-c-key" x="166" y="434" text-anchor="middle" xml:space="preserve">key</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="166" y="451" text-anchor="middle" xml:space="preserve">off 2</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="166" y="465" text-anchor="middle" xml:space="preserve">len 4</text>
<path class="nj-jsonview-arr nj-jsonview-c-key" d="M166 406 C166 367 98 367 98 328" marker-end="url(#jvli-key)"/>
<rect class="nj-jsonview-node nj-jsonview-c-num" x="212" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="218" y="420" xml:space="preserve">2</text>
<text class="nj-jsonview-kind nj-jsonview-c-num" x="254" y="434" text-anchor="middle" xml:space="preserve">uint</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="254" y="451" text-anchor="middle" xml:space="preserve">6379</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="254" y="465" text-anchor="middle" xml:space="preserve">(converted)</text>
<rect class="nj-jsonview-node nj-jsonview-c-key" x="300" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="306" y="420" xml:space="preserve">3</text>
<text class="nj-jsonview-kind nj-jsonview-c-key" x="342" y="434" text-anchor="middle" xml:space="preserve">key</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="342" y="451" text-anchor="middle" xml:space="preserve">off 16</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="342" y="465" text-anchor="middle" xml:space="preserve">len 5</text>
<path class="nj-jsonview-arr nj-jsonview-c-key" d="M342 406 C342 367 301 367 301 328" marker-end="url(#jvli-key)"/>
<rect class="nj-jsonview-node nj-jsonview-c-num" x="388" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="394" y="420" xml:space="preserve">4</text>
<text class="nj-jsonview-kind nj-jsonview-c-num" x="430" y="434" text-anchor="middle" xml:space="preserve">float</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="430" y="451" text-anchor="middle" xml:space="preserve">off 24</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="430" y="465" text-anchor="middle" xml:space="preserve">len 5</text>
<path class="nj-jsonview-arr nj-jsonview-c-num" d="M430 406 C430 367 413 367 413 328" marker-end="url(#jvli-num)"/>
<rect class="nj-jsonview-node nj-jsonview-c-key" x="476" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="482" y="420" xml:space="preserve">5</text>
<text class="nj-jsonview-kind nj-jsonview-c-key" x="518" y="434" text-anchor="middle" xml:space="preserve">key</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="518" y="451" text-anchor="middle" xml:space="preserve">off 32</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="518" y="465" text-anchor="middle" xml:space="preserve">len 4</text>
<path class="nj-jsonview-arr nj-jsonview-c-key" d="M518 406 C518 367 518 367 518 328" marker-end="url(#jvli-key)"/>
<rect class="nj-jsonview-node nj-jsonview-c-struct" x="564" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="570" y="420" xml:space="preserve">6</text>
<text class="nj-jsonview-kind nj-jsonview-c-struct" x="606" y="434" text-anchor="middle" xml:space="preserve">array</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="606" y="451" text-anchor="middle" xml:space="preserve">len 2</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="606" y="465" text-anchor="middle" xml:space="preserve">next 3</text>
<rect class="nj-jsonview-node nj-jsonview-c-str" x="652" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="658" y="420" xml:space="preserve">7</text>
<text class="nj-jsonview-kind nj-jsonview-c-str" x="694" y="434" text-anchor="middle" xml:space="preserve">string</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="694" y="451" text-anchor="middle" xml:space="preserve">off 41</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="694" y="465" text-anchor="middle" xml:space="preserve">len 2</text>
<path class="nj-jsonview-arr nj-jsonview-c-str" d="M694 406 C694 367 630 367 630 328" marker-end="url(#jvli-str)"/>
<rect class="nj-jsonview-node nj-jsonview-c-dec" x="740" y="406" width="84" height="68" rx="5"/>
<text class="nj-jsonview-tiny" x="746" y="420" xml:space="preserve">8</text>
<text class="nj-jsonview-kind nj-jsonview-c-dec" x="782" y="434" text-anchor="middle" xml:space="preserve">string</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="782" y="451" text-anchor="middle" xml:space="preserve">escaped</text>
<text class="nj-jsonview-mono nj-jsonview-xs" x="782" y="465" text-anchor="middle" xml:space="preserve">len 3</text>
<text class="nj-jsonview-note" x="773" y="568" text-anchor="middle" xml:space="preserve">decoded strings</text>
<rect class="nj-jsonview-node nj-jsonview-c-dec" x="740" y="518" width="66" height="30" rx="4"/>
<text class="nj-jsonview-mono" x="751" y="538" text-anchor="middle" xml:space="preserve">a</text>
<text class="nj-jsonview-mono" x="773" y="538" text-anchor="middle" xml:space="preserve">&quot;</text>
<text class="nj-jsonview-mono" x="795" y="538" text-anchor="middle" xml:space="preserve">b</text>
<path class="nj-jsonview-arr nj-jsonview-c-dec" d="M782 474 C782 496 773 496 773 518" marker-end="url(#jvli-dec)"/>
<text class="nj-jsonview-mono nj-jsonview-sm" x="470" y="670" text-anchor="end" xml:space="preserve">json_view v = doc.root()[&quot;tags&quot;]</text>
<rect class="nj-jsonview-node nj-jsonview-c-struct" x="480" y="648" width="140" height="34" rx="6"/>
<path class="nj-jsonview-sep" d="M550 648 V682"/>
<text class="nj-jsonview-mono" x="515" y="670" text-anchor="middle" xml:space="preserve">doc*</text>
<text class="nj-jsonview-mono" x="585" y="670" text-anchor="middle" xml:space="preserve">node*</text>
<path class="nj-jsonview-arr nj-jsonview-c-struct" d="M515 648 L515 622" marker-end="url(#jvli-struct)"/>
<path class="nj-jsonview-arr nj-jsonview-c-struct" d="M585 648 C585 561 606 561 606 474" marker-end="url(#jvli-struct)"/>
<text class="nj-jsonview-note" x="30" y="524" xml:space="preserve">integers are converted while parsing and kept in their node;</text>
<text class="nj-jsonview-note" x="30" y="542" xml:space="preserve">floats and strings point back into the text</text>
</g>
</svg>

</div>

<p class="nj-caption" markdown>What `json_document::parse()` builds from the same text: one flat index of nine 16-byte
nodes in document order, which point back into the source text, plus a buffer for the one string with an escape. A
`json_view` is two pointers, here to the array.</p>

### One flat index

The design is not ours either. [simdjson's tape](https://github.com/simdjson/simdjson/blob/master/doc/tape.md) and
[yyjson](https://github.com/ibireme/yyjson)'s immutable document are both flat arrays of fixed-size entries in document
order instead of trees of separate allocations, and yyjson's entries are 16 bytes, too. Ours:

```cpp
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

<p class="nj-code-caption" markdown>A node of `json_document`'s index: 16 bytes for every value.</p>

- **Skipping is an addition.** A container stores the size of its subtree, so the value after it is
  `n + (is_container(*n) ? n->next : 1)`, and the members of an object are a key node followed by the value's subtree.
  There are no pointers in the parsed index (edits add links, below); the parser fills in `next` when the container
  closes. `is_container()` is a single subtraction and comparison, `kind - 1u <= 1u`, which is why objects and arrays
  are numbered 1 and 2.
- **Strings stay in the input.** Only strings with escapes are decoded, into an arena. A document makes only a handful
  of allocations, no matter how many values it has. The price is that the text must outlive the document, unless the
  document owns it: [`parse_copy()`](../../api/basic_json_document/parse_copy.md) copies the text, and parsing an
  rvalue `std::string` moves it into the document. Input that can't be read as one contiguous block of bytes, such as a
  stream or a `FILE*`, is read into a buffer that the document owns, too. Offsets are 32 bits, which limits a document
  to 4 GiB.
- **Integers are converted while their digits are in the cache,** into the last 8 bytes of their node.
- **Floats stay text until you read them.** The node records the number of digits before and after the point, and
  reading converts with the same Clinger/Eisel-Lemire code as `json::parse`. We tried converting them during the parse.
  Although parsing `canada.json` and reading every number got 4–7% faster, parsing alone got 36–90% slower, so we
  dropped it. A default `dump()` writes the shortest form of a float, as `json` does;
  [`number_format::source`](../../api/basic_json_view/number_format.md) copies the source text of every number instead.
- **SIMD and tables** as in theme <a class="nj-theme" href="#theme-2" title="theme 2">2</a>, and `\u` escapes are
  decoded with a table, as in yyjson.
- **A hash index for big objects,** an idea from [Boost.JSON](https://github.com/boostorg/json). An object with 128 or
  more members gets an open-addressing table after parsing; looking up every key of a 10,000-member object went from
  59.8 ms to 0.16 ms. The hash is not seeded, so crafted keys could make building the table quadratic. Probing is
  therefore capped at 64 slots: a key that would need more drops the table, and that one object falls back to a linear
  search. Parsing can't become quadratic, and a lookup is never slower than the linear search of a small object.
- **Validating writes no index.** [`json_document::accept()`](../../api/basic_json_document/accept.md) runs a second
  instantiation of the same builder with a template parameter that turns every store off, so the checks are the same
  code, but no node is written and no escaped string is decoded. On x86-64 that made it 17–31% faster on `twitter.json`,
  `citm_catalog.json` and `canada.json`, and the 56 MB `jeopardy.json` no longer needs 52 MB of fresh memory just to be
  validated.
- **First duplicate wins.** Lookups return the first of duplicate keys, as yyjson and simdjson do, because returning the
  last one meant scanning every object to its end and made lookups in small objects 1.6–3.4× slower. `json::parse()`
  keeps the last one, so for a text with duplicate keys, the two can disagree; the documentation says so.

### It can be edited, too

A read-only index is the easy case, and a fair objection is that `json_document` is only fast because it can't change.
[`json_editable_document`](../../features/json_view/editing.md) has `set()`, `insert()`, `erase()` and
`push_back()`. An edit never writes into the source text and never moves the parsed index:

- a new scalar is written over its own node, with new string and number text in an append-only arena;
- new arrays and objects are allocated in chunks of nodes that never move;
- a container whose elements change is marked as moved and gets a separate list of its entries: links to the values,
  which stay where they are. The list doubles when it grows, so `push_back()` is amortized constant.

Views stay valid across edits, because values never move. Reading an edited container costs one flag test per container
and one test per element for a link. The link case is out of line, so that it compiles to a predicted branch rather than
a conditional select that would delay the following loads. Whereas a read-only document carries none of this, an
editable one that hasn't been edited reads within 2% of it on most rows and within 8% on the worst. And because
untouched values keep their source text, [`dump()`](../../api/basic_json_view/dump.md) with `number_format::source`
writes back a patched configuration file with its member order and the spelling of every number (`19.90`) intact, which
`json` (sorted keys) and `ordered_json` (`19.9`) can't.

The limits are documented: `set()` of a new key searches the object's members, so building a large object key by key is
quadratic, as with `ordered_json`, and an object that was edited loses its hash index and is searched linearly. [How it
compares](#how-it-compares) times the editable document against the mutable trees of other libraries.

## How it compares

"Which JSON library parses fastest?" has no answer, because "parsing" means different things in different libraries.
They hold a parsed JSON text in four different ways:

| approach | what you get | what it costs | libraries we measured |
| --- | --- | --- | --- |
| **mutable tree** | a value per JSON value, every string and number converted and owned; change anything | an allocation per container and often per string, all freed again | nlohmann/json `json`, [Boost.JSON](https://github.com/boostorg/json), [RapidJSON](https://github.com/Tencent/rapidjson), [sonic-cpp](https://github.com/bytedance/sonic-cpp), [Glaze](https://github.com/stephenberry/glaze) `generic`, [yyjson](https://github.com/ibireme/yyjson)'s mutable document; [serde_json](https://github.com/serde-rs/json), [sonic-rs](https://github.com/cloudwego/sonic-rs), [simd-json](https://github.com/simd-lite/simd-json) values |
| **flat document** | one array of small entries in document order; read in any order, many times | a few allocations; read-only, or extra bookkeeping to edit | nlohmann/json `json_document` (editable as `json_editable_document`), yyjson, [simdjson](https://github.com/simdjson/simdjson) DOM |
| **forward-only reading** | each value once, in document order: events (SAX) or a cursor | nothing is built; you can't go back | nlohmann/json [`sax_parse`](../../api/basic_json/sax_parse.md), RapidJSON `Reader`, Boost.JSON `basic_parser`, simdjson On-Demand, Glaze `lazy_json`; serde visitors in Rust |
| **into your own types** | the fields you declared, nothing else | a struct per document shape; other fields are skipped | Glaze reading into structs, serde with `derive`, nlohmann/json `from_json()` from `json` or from a view |

<p class="nj-table-caption" markdown>The kinds of representation the libraries in this comparison offer. Most libraries
offer more than one.</p>

So a comparison of parse times across the rows of this table compares different amounts of work. Instead, we compare
**use cases**: tasks a program actually has, each of which every library may solve in whatever way it does best. In
nlohmann/json, `json` is the mutable tree and `json_document` the flat document, so we show the library twice: its best
way *with* `json_document` and its best way *without* it.

### Six use cases

Each starts from the file's text in a `std::string` (or a byte slice in Rust) and ends with everything the library built
freed again:

- **validate:** is this text valid JSON? Nothing is kept, so this measures the parser alone, as in a server that checks
  a request before it passes it on.
- **sum:** visit every value in document order, convert every number, and add them up. This measures walking a whole
  document and converting all of its numbers.
- **select:** read a few fields of every record, such as the id, the user name, and the retweet count of every tweet, as
  a program does that needs only part of a response. A library that reads lazily can skip the rest.
- **edit:** change a value, remove a member, and add a member in every record, then write the result as compact JSON:
  the round trip of a program that patches a message or a configuration.
- **minify:** read the text and write it as compact JSON, without whitespace. This measures reading and writing
  together, without changes in between.
- **write:** write a document that was parsed beforehand as compact JSON; only the writing is timed.

Each use case runs on each of the four test files, and each library may solve it in every way it offers: in place, with
a SAX handler, into structs, with a parser that is reused (measured, but not chosen). Before anything is timed, every
way's result is checked: the same values, the same string bytes, the same sum of all numbers (to the last bit where they
are added in the same order), and an output that reads back as the expected document. The [README of the
programs](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/json_view/others) lists every way, the fields
and edits per file, and the checks.

### Where the input comes from

Starting from a string in memory is how most JSON benchmarks work: it measures the library, not the disk or the
operating system. It is not neutral in every detail, though:

- The string has 64 bytes of spare capacity, so simdjson, which reads up to 64 bytes past the end, can use it without a
  copy. A program would load the file into such a buffer in the first place.
- yyjson, RapidJSON, and simd-json can parse in place, which changes the buffer. So every call gets a fresh copy of the
  string, and the copy counts toward their time: about 9 µs for `twitter.json` on the Mac, and about 20 µs on x86-64,
  where fresh memory costs page faults. yyjson's normal read makes the same copy internally, which is why both ways take
  about as long. A server that validates a request and then passes it on needs the copy. A program that reads a file
  into a buffer it owns can skip it, so we also timed the in-place ways with the copy made before the timer starts. On
  the Mac, yyjson then comes 3–4% closer, and on `twitter.json` it selects 1.5% faster than `json_document` and sums as
  fast. On x86-64, it then takes 1.08–1.10× `json_document`'s time in *sum*.
- `json_document` reads the string in place and keeps pointing into it. A document that owns its text
  ([`parse_copy()`](../../api/basic_json_document/parse_copy.md)) costs one copy more: 3–5% on the Mac.
- Reading from files and streams is not part of the comparison.

```mermaid
flowchart TB
    f[/"test file"/] -->|"read once, untimed"| s["std::string with 64 spare bytes"]
    s --> timed
    subgraph timed ["timed, every call"]
        direction LR
        c["copy<br>(in-place ways)"] --> p["parse"] --> u["use case"] --> d["free<br>everything"]
    end
```

<p class="nj-caption" markdown>What one timed call of a use case contains. For *write*, the document is parsed before
the timer starts, so only the writing is timed. Every way's result is checked before anything is timed.</p>

### Checking less, on purpose

Some libraries can skip parts of the validation, and that is often why they are fast. A lazy reader such as simdjson's
On-Demand API or Glaze's `lazy_json` only looks at what you ask for; to step over the rest, it matches brackets without
looking inside, so reading a few fields of a large record costs little more than finding them. A minifier only needs to
find whitespace, not understand the values. Skipping the UTF-8 check is RapidJSON's default and sonic-cpp's too. Each is
a good choice for input that is known to be valid, for example text your own program wrote a moment ago. To tell these
ways apart, every way is also fed four broken inputs: the file cut short by one byte, a stray comma, an invalid UTF-8
byte in a string, and garbage after the value. A way that rejects all four validates fully, and each cell shows the
fastest such way. A way that checks or does less appears in the right half of the cell, with a letter that the caption
explains.

A word on who set the rules: we wrote every library's benchmark code, chose the files and the rules, and tuned 3.13.0 on
the same machines and files. No maintainer of the other libraries has reviewed their code. If you know a faster way for
any of them, please open an issue, and we will rerun the comparison. To check ourselves, we also ran files and a
conformance suite we never tuned on ([below](#files-and-checks-we-didnt-choose)).

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog nj-charts--heat" viewBox="0 0 784 510" role="img" aria-labelledby="nj-blog-uc-mac nj-blog-uc-mac-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-uc-mac">Use cases: time of each library relative to the fastest, Apple M1 Max</title>
<desc id="nj-blog-uc-mac-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.00; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.85 doing less, N); nlohmann/json json_document minify: 1.00 (0.84 doing less, N); nlohmann/json json_document write: 1.00 (0.69 doing less, N); yyjson validate: 1.42; yyjson sum: 1.15; yyjson select: 1.31; yyjson edit: 1.49; yyjson minify: 1.25 (1.18 doing less, N); yyjson write: 1.23; simdjson validate: 1.55; simdjson sum: 1.20; simdjson select: 1.35 (0.76 doing less, P); simdjson edit: n/a; simdjson minify: 1.72 (0.18 doing less, P); simdjson write: 2.36; sonic-rs (Rust) validate: 1.95; sonic-rs (Rust) sum: 1.56; sonic-rs (Rust) select: 1.87; sonic-rs (Rust) edit: 2.13; sonic-rs (Rust) minify: 1.96; sonic-rs (Rust) write: 2.41; sonic-cpp validate: no fully validating way (2.55 doing less, U); sonic-cpp sum: no fully validating way (1.86 doing less, U); sonic-cpp select: no fully validating way (2.34 doing less, U); sonic-cpp edit: no fully validating way (1.71 doing less, U); sonic-cpp minify: no fully validating way (2.03 doing less, U); sonic-cpp write: 1.60; simd-json (Rust) validate: 2.11; simd-json (Rust) sum: 1.66; simd-json (Rust) select: 2.43; simd-json (Rust) edit: 2.89; simd-json (Rust) minify: 3.44; simd-json (Rust) write: 3.13; nlohmann/json json validate: 1.40; nlohmann/json json sum: 1.35; nlohmann/json json select: 6.15; nlohmann/json json edit: 3.22; nlohmann/json json minify: 4.41; nlohmann/json json write: 2.06; Glaze validate: 2.07; Glaze sum: 3.89; Glaze select: 1.81 (0.83 doing less, P); Glaze edit: 4.45; Glaze minify: 5.22 (1.03 doing less, P); Glaze write: 2.19; Boost.J&#8203;SON validate: 2.58; Boost.J&#8203;SON sum: 2.01; Boost.J&#8203;SON select: 3.33; Boost.J&#8203;SON edit: 3.26; Boost.J&#8203;SON minify: 3.87; Boost.J&#8203;SON write: 3.68; serde_json (Rust) validate: 2.51 (2.27 doing less, U); serde_json (Rust) sum: 2.64; serde_json (Rust) select: 2.45 (2.29 doing less, U); serde_json (Rust) edit: 5.10; serde_json (Rust) minify: 5.91; serde_json (Rust) write: 2.98; RapidJSON validate: 4.77 (3.13 doing less, U); RapidJSON sum: 4.20 (2.87 doing less, U); RapidJSON select: 6.05 (3.96 doing less, U); RapidJSON edit: 4.89 (3.87 doing less, U); RapidJSON minify: 4.84 (3.60 doing less, U N); RapidJSON write: 5.86.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 168 µs&#10;citm_catalog.json: 313 µs&#10;canada.json: 865 µs&#10;jeopardy.json: 20,582 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 219 µs&#10;citm_catalog.json: 484 µs&#10;canada.json: 1,802 µs&#10;jeopardy.json: 28,838 µs">
<rect class="nj-heat-0" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 179 µs&#10;citm_catalog.json: 362 µs&#10;canada.json: 942 µs&#10;jeopardy.json: 24,436 µs">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 281 µs&#10;citm_catalog.json: 557 µs&#10;canada.json: 2,737 µs&#10;jeopardy.json: 57,427 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.85× the time of the fastest fully validating library&#10;twitter.json: 280 µs · editable (source numbers) (validates fully)&#10;citm_catalog.json: 557 µs · editable (validates fully)&#10;canada.json: 1,446 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 57,348 µs · editable (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.85</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 256 µs&#10;citm_catalog.json: 495 µs&#10;canada.json: 2,570 µs&#10;jeopardy.json: 37,436 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.84× the time of the fastest fully validating library&#10;way: parse + dump (source numbers)&#10;twitter.json: 250 µs (validates fully)&#10;citm_catalog.json: 494 µs (validates fully)&#10;canada.json: 1,341 µs (validates fully)&#10;jeopardy.json: 37,239 µs (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.84</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 75.2 µs&#10;citm_catalog.json: 136 µs&#10;canada.json: 1,626 µs&#10;jeopardy.json: 14,602 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.69× the time of the fastest fully validating library&#10;twitter.json: 72.8 µs · dump (source numbers) (validates fully)&#10;citm_catalog.json: 134 µs · dump (source numbers) (validates fully)&#10;canada.json: 398 µs · dump (source numbers) (validates fully)&#10;jeopardy.json: 14,602 µs · dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.69</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.42× the time of the fastest library (fully validating)&#10;twitter.json: 179 µs · read&#10;citm_catalog.json: 472 µs · insitu (copy)&#10;canada.json: 1,490 µs · insitu (copy)&#10;jeopardy.json: 30,452 µs · read (raw numbers)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.42</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.15× the time of the fastest library (fully validating)&#10;way: read&#10;twitter.json: 229 µs&#10;citm_catalog.json: 573 µs&#10;canada.json: 1,939 µs&#10;jeopardy.json: 37,474 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.15</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.31× the time of the fastest library (fully validating)&#10;twitter.json: 190 µs · insitu (copy)&#10;citm_catalog.json: 480 µs · read&#10;canada.json: 1,488 µs · insitu (copy)&#10;jeopardy.json: 32,288 µs · read (raw numbers)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="409" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="102" text-anchor="middle">1.31</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.49× the time of the fastest library (fully validating)&#10;way: insitu (copy) + mut copy&#10;twitter.json: 440 µs&#10;citm_catalog.json: 905 µs&#10;canada.json: 3,691 µs&#10;jeopardy.json: 83,313 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="102" text-anchor="middle">1.49</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.25× the time of the fastest library (fully validating)&#10;way: insitu (copy) + write&#10;twitter.json: 291 µs&#10;citm_catalog.json: 641 µs&#10;canada.json: 3,217 µs&#10;jeopardy.json: 50,196 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.25</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.18× the time of the fastest fully validating library&#10;twitter.json: 291 µs · insitu (copy) + write (validates fully)&#10;citm_catalog.json: 641 µs · insitu (copy) + write (validates fully)&#10;canada.json: 2,519 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 50,196 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">1.18</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.23× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 101 µs&#10;citm_catalog.json: 164 µs&#10;canada.json: 1,716 µs&#10;jeopardy.json: 19,722 µs">
<rect class="nj-heat-1" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">1.23</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.55× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 212 µs&#10;citm_catalog.json: 462 µs&#10;canada.json: 1,889 µs&#10;jeopardy.json: 28,974 µs">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">1.55</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.20× the time of the fastest library (fully validating)&#10;twitter.json: 247 µs · D&#8203;OM&#10;citm_catalog.json: 566 µs · On-Demand&#10;canada.json: 2,374 µs · On-Demand&#10;jeopardy.json: 34,863 µs · D&#8203;OM">
<rect class="nj-heat-1" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.20</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.35× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 193 µs&#10;citm_catalog.json: 448 µs&#10;canada.json: 1,888 µs&#10;jeopardy.json: 30,483 µs">
<rect class="nj-heat-1" x="409" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="138" text-anchor="middle">1.35</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.76× the time of the fastest fully validating library&#10;twitter.json: 125 µs · On-Demand structs&#10;citm_catalog.json: 352 µs · On-Demand&#10;canada.json: 568 µs · On-Demand&#10;jeopardy.json: 19,629 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="132" text-anchor="middle">0.76</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="145" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="138">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.72× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 413 µs&#10;citm_catalog.json: 830 µs&#10;canada.json: 5,072 µs&#10;jeopardy.json: 60,913 µs">
<rect class="nj-heat-2" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.72</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.18× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 61.3 µs&#10;citm_catalog.json: 168 µs&#10;canada.json: 228 µs&#10;jeopardy.json: 5,674 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">0.18</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.36× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 195 µs&#10;citm_catalog.json: 384 µs&#10;canada.json: 3,194 µs&#10;jeopardy.json: 31,714 µs">
<rect class="nj-heat-2" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">2.36</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.95× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 325 µs&#10;citm_catalog.json: 686 µs&#10;canada.json: 1,935 µs&#10;jeopardy.json: 31,234 µs">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="174" text-anchor="middle">1.95</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.56× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 372 µs&#10;citm_catalog.json: 779 µs&#10;canada.json: 2,727 µs&#10;jeopardy.json: 41,807 µs">
<rect class="nj-heat-2" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="174" text-anchor="middle">1.56</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.87× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 333 µs&#10;citm_catalog.json: 694 µs&#10;canada.json: 1,937 µs&#10;jeopardy.json: 40,455 µs">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="174" text-anchor="middle">1.87</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.13× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 636 µs&#10;citm_catalog.json: 1,263 µs&#10;canada.json: 4,393 µs&#10;jeopardy.json: 142,331 µs">
<rect class="nj-heat-2" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="174" text-anchor="middle">2.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.96× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 550 µs&#10;citm_catalog.json: 1,148 µs&#10;canada.json: 4,388 µs&#10;jeopardy.json: 65,218 µs">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="174" text-anchor="middle">1.96</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.41× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 218 µs&#10;citm_catalog.json: 459 µs&#10;canada.json: 2,432 µs&#10;jeopardy.json: 33,952 µs">
<rect class="nj-heat-2" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">2.41</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.55× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 380 µs&#10;citm_catalog.json: 982 µs&#10;canada.json: 2,580 µs&#10;jeopardy.json: 41,126 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-3" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="204" text-anchor="middle">2.55</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.86× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 428 µs&#10;citm_catalog.json: 1,085 µs&#10;canada.json: 2,959 µs&#10;jeopardy.json: 48,328 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="204" text-anchor="middle">1.86</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;2.34× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 386 µs&#10;citm_catalog.json: 989 µs&#10;canada.json: 2,574 µs&#10;jeopardy.json: 45,604 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="204" text-anchor="middle">2.34</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.71× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 489 µs&#10;citm_catalog.json: 1,219 µs&#10;canada.json: 5,641 µs&#10;jeopardy.json: 63,124 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="204" text-anchor="middle">1.71</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;2.03× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 497 µs&#10;citm_catalog.json: 1,217 µs&#10;canada.json: 5,626 µs&#10;jeopardy.json: 60,900 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="204" text-anchor="middle">2.03</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.60× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 112 µs&#10;citm_catalog.json: 236 µs&#10;canada.json: 3,046 µs&#10;jeopardy.json: 19,821 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">1.60</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;2.11× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 290 µs&#10;citm_catalog.json: 718 µs&#10;canada.json: 2,289 µs&#10;jeopardy.json: 38,707 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.11</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;1.66× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 365 µs&#10;citm_catalog.json: 868 µs&#10;canada.json: 2,729 µs&#10;jeopardy.json: 48,056 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.66</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;2.43× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 370 µs&#10;citm_catalog.json: 913 µs&#10;canada.json: 2,655 µs&#10;jeopardy.json: 57,851 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;2.89× the time of the fastest library (fully validating)&#10;twitter.json: 952 µs · borrowed (copy)&#10;citm_catalog.json: 2,112 µs · borrowed (copy)&#10;canada.json: 7,687 µs · owned (copy)&#10;jeopardy.json: 110,610 µs · borrowed (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.89</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.44× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 969 µs&#10;citm_catalog.json: 2,107 µs&#10;canada.json: 7,698 µs&#10;jeopardy.json: 108,355 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">3.44</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;3.13× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 368 µs&#10;citm_catalog.json: 490 µs&#10;canada.json: 2,744 µs&#10;jeopardy.json: 47,185 µs">
<rect class="nj-heat-3" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">3.13</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.40× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 232 µs&#10;citm_catalog.json: 459 µs&#10;canada.json: 1,239 µs&#10;jeopardy.json: 27,461 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.40</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.35× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 303 µs&#10;citm_catalog.json: 594 µs&#10;canada.json: 2,208 µs&#10;jeopardy.json: 45,434 µs">
<rect class="nj-heat-1" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.35</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;6.15× the time of the fastest library (fully validating)&#10;twitter.json: 1,217 µs · structs (from_json)&#10;citm_catalog.json: 2,108 µs · parse&#10;canada.json: 5,090 µs · parse&#10;jeopardy.json: 163,979 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">6.15</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.22× the time of the fastest library (fully validating)&#10;twitter.json: 1,120 µs · ordered_json&#10;citm_catalog.json: 2,035 µs · ordered_json&#10;canada.json: 7,331 µs · parse&#10;jeopardy.json: 158,720 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.22</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;4.41× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 1,443 µs&#10;citm_catalog.json: 2,382 µs&#10;canada.json: 7,341 µs&#10;jeopardy.json: 181,781 µs">
<rect class="nj-heat-3" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">4.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.06× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 215 µs&#10;citm_catalog.json: 287 µs&#10;canada.json: 2,242 µs&#10;jeopardy.json: 31,455 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.06</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.07× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 331 µs&#10;citm_catalog.json: 855 µs&#10;canada.json: 1,302 µs&#10;jeopardy.json: 46,377 µs">
<rect class="nj-heat-2" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">2.07</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;3.89× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 972 µs&#10;citm_catalog.json: 2,054 µs&#10;canada.json: 6,342 µs&#10;jeopardy.json: 99,827 µs">
<rect class="nj-heat-3" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">3.89</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.81× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 312 µs&#10;citm_catalog.json: 848 µs&#10;canada.json: 1,302 µs&#10;jeopardy.json: 46,251 µs">
<rect class="nj-heat-2" x="409" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="318" text-anchor="middle">1.81</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.83× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 238 µs&#10;citm_catalog.json: 253 µs&#10;canada.json: 310 µs&#10;jeopardy.json: 37,390 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="312" text-anchor="middle">0.83</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="325" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;4.45× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,529 µs&#10;citm_catalog.json: 3,236 µs&#10;canada.json: 10,925 µs&#10;jeopardy.json: 179,055 µs">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">4.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;5.22× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,510 µs&#10;citm_catalog.json: 3,204 µs&#10;canada.json: 10,919 µs&#10;jeopardy.json: 170,463 µs">
<rect class="nj-heat-4" x="593" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="318" text-anchor="middle">5.22</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;1.03× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 279 µs&#10;citm_catalog.json: 730 µs&#10;canada.json: 1,708 µs&#10;jeopardy.json: 39,468 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="312" text-anchor="middle">1.03</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="325" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;2.19× the time of the fastest library (fully validating)&#10;twitter.json: 210 µs · generic&#10;citm_catalog.json: 468 µs · generic&#10;canada.json: 1,696 µs · generic (strict)&#10;jeopardy.json: 33,414 µs · generic">
<rect class="nj-heat-2" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.19</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.58× the time of the fastest library (fully validating)&#10;way: S&#8203;AX (numbers: none)&#10;twitter.json: 530 µs&#10;citm_catalog.json: 989 µs&#10;canada.json: 1,449 µs&#10;jeopardy.json: 54,540 µs">
<rect class="nj-heat-3" x="225" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="354" text-anchor="middle">2.58</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;2.01× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 537 µs&#10;citm_catalog.json: 1,007 µs&#10;canada.json: 3,053 µs&#10;jeopardy.json: 54,616 µs">
<rect class="nj-heat-2" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">2.01</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;3.33× the time of the fastest library (fully validating)&#10;twitter.json: 620 µs · parse_into structs&#10;citm_catalog.json: 1,205 µs · parse_into structs&#10;canada.json: 3,632 µs · parse&#10;jeopardy.json: 67,371 µs · parse_into structs">
<rect class="nj-heat-3" x="409" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="354" text-anchor="middle">3.33</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;3.26× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 1,362 µs&#10;citm_catalog.json: 2,002 µs&#10;canada.json: 6,523 µs&#10;jeopardy.json: 156,766 µs">
<rect class="nj-heat-3" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">3.26</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;3.87× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 1,382 µs&#10;citm_catalog.json: 1,991 µs&#10;canada.json: 6,534 µs&#10;jeopardy.json: 152,254 µs">
<rect class="nj-heat-3" x="593" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="354" text-anchor="middle">3.87</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;3.68× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 498 µs&#10;citm_catalog.json: 502 µs&#10;canada.json: 2,871 µs&#10;jeopardy.json: 62,307 µs">
<rect class="nj-heat-3" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">3.68</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.51× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 461 µs&#10;citm_catalog.json: 1,104 µs&#10;canada.json: 1,561 µs&#10;jeopardy.json: 46,689 µs">
<rect class="nj-heat-3" x="225" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="390" text-anchor="middle">2.51</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;2.27× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 357 µs&#10;citm_catalog.json: 1,055 µs&#10;canada.json: 1,460 µs&#10;jeopardy.json: 45,135 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="384" text-anchor="middle">2.27</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.64× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 661 µs&#10;citm_catalog.json: 1,238 µs&#10;canada.json: 4,799 µs&#10;jeopardy.json: 68,254 µs">
<rect class="nj-heat-3" x="317" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="390" text-anchor="middle">2.64</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.45× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 484 µs&#10;citm_catalog.json: 1,126 µs&#10;canada.json: 1,559 µs&#10;jeopardy.json: 63,574 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">2.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;2.29× the time of the fastest fully validating library&#10;twitter.json: 412 µs · structs&#10;citm_catalog.json: 1,086 µs · structs&#10;canada.json: 1,454 µs · structs&#10;jeopardy.json: 63,574 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">2.29</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.10× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,036 µs&#10;citm_catalog.json: 3,323 µs&#10;canada.json: 9,645 µs&#10;jeopardy.json: 255,608 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.10</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.91× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,020 µs&#10;citm_catalog.json: 3,296 µs&#10;canada.json: 9,635 µs&#10;jeopardy.json: 232,185 µs">
<rect class="nj-heat-4" x="593" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="390" text-anchor="middle">5.91</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.98× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 340 µs&#10;citm_catalog.json: 497 µs&#10;canada.json: 2,257 µs&#10;jeopardy.json: 50,311 µs">
<rect class="nj-heat-3" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.98</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;4.77× the time of the fastest library (fully validating)&#10;twitter.json: 1,312 µs · insitu (copy)&#10;citm_catalog.json: 1,392 µs · S&#8203;AX (string stream, default precision)&#10;canada.json: 1,976 µs · S&#8203;AX (string stream, default precision)&#10;jeopardy.json: 134,644 µs · S&#8203;AX (string stream, default precision)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">4.77</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;3.13× the time of the fastest fully validating library&#10;twitter.json: 690 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 1,029 µs · S&#8203;AX (string stream, default precision) (no encoding check)&#10;canada.json: 1,976 µs · S&#8203;AX (string stream, default precision) (validates fully)&#10;jeopardy.json: 64,302 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">3.13</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;4.20× the time of the fastest library (fully validating)&#10;twitter.json: 1,346 µs · S&#8203;AX&#10;citm_catalog.json: 1,454 µs · S&#8203;AX (string stream)&#10;canada.json: 6,453 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 135,579 µs · S&#8203;AX (string stream)">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">4.20</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.87× the time of the fastest fully validating library&#10;twitter.json: 730 µs · S&#8203;AX (string stream) (no encoding check)&#10;citm_catalog.json: 1,132 µs · S&#8203;AX (string stream) (no encoding check)&#10;canada.json: 6,427 µs · S&#8203;AX (string stream) (no encoding check)&#10;jeopardy.json: 70,706 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.87</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;6.05× the time of the fastest library (fully validating)&#10;way: insitu (copy)&#10;twitter.json: 1,317 µs&#10;citm_catalog.json: 1,564 µs&#10;canada.json: 6,761 µs&#10;jeopardy.json: 143,406 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-4" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">6.05</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.96× the time of the fastest fully validating library&#10;twitter.json: 703 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 1,152 µs · insitu (copy) (no encoding check)&#10;canada.json: 6,761 µs · insitu (copy) (validates fully)&#10;jeopardy.json: 67,167 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.96</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;4.89× the time of the fastest library (fully validating)&#10;twitter.json: 1,928 µs · Document&#10;citm_catalog.json: 2,385 µs · Document (string stream)&#10;canada.json: 13,768 µs · Document (string stream)&#10;jeopardy.json: 222,367 µs · Document (string stream)">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">4.89</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;3.87× the time of the fastest fully validating library&#10;way: insitu (copy) (no encoding check)&#10;twitter.json: 1,358 µs&#10;citm_catalog.json: 1,993 µs&#10;canada.json: 13,737 µs&#10;jeopardy.json: 147,900 µs&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">3.87</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;4.84× the time of the fastest library (fully validating)&#10;twitter.json: 1,501 µs · S&#8203;AX to Writer&#10;citm_catalog.json: 1,784 µs · S&#8203;AX to Writer (string stream)&#10;canada.json: 14,332 µs · Document + Writer&#10;jeopardy.json: 173,504 µs · S&#8203;AX to Writer (string stream)">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">4.84</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;3.60× the time of the fastest fully validating library&#10;twitter.json: 1,045 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;citm_catalog.json: 1,474 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;canada.json: 10,853 µs · S&#8203;AX to Writer (raw numbers) (no encoding check)&#10;jeopardy.json: 122,744 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-3" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">3.60</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;5.86× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 606 µs&#10;citm_catalog.json: 838 µs&#10;canada.json: 6,906 µs&#10;jeopardy.json: 82,072 µs">
<rect class="nj-heat-4" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">5.86</text>
</g>
<text class="nj-charts-tick nj-charts-tick--l" x="8" y="472">time relative to the fastest fully validating library, less is better</text>
<g><rect class="nj-heat-0" x="8" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="46" y="496" text-anchor="middle">below 1.15</text></g>
<g><rect class="nj-heat-1" x="88" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="126" y="496" text-anchor="middle">1.15 to 1.5</text></g>
<g><rect class="nj-heat-2" x="168" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="206" y="496" text-anchor="middle">1.5 to 2.5</text></g>
<g><rect class="nj-heat-3" x="248" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="286" y="496" text-anchor="middle">2.5 to 5</text></g>
<g><rect class="nj-heat-4" x="328" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="366" y="496" text-anchor="middle">5 and more</text></g>
<rect class="nj-heat-na" x="420" y="482" width="40" height="20" rx="3"/>
<text class="nj-charts-tick" x="440" y="496">n/a</text>
<text class="nj-charts-tick nj-charts-tick--l" x="468" y="496">no A&#8203;PI for it</text>
</svg>

</div>

<p class="nj-caption" markdown>Time per library and use case on an Apple M1 Max: each library's fastest fully validating
way, as the geometric mean over `twitter.json`, `citm_catalog.json`, `canada.json` and `jeopardy.json`, so that every
file counts equally, divided by the fastest library's mean, which therefore shows 1.00. Less is better. Where a way that
checks or does less is at least 3% faster, it is shown in the right half of the cell: "U" trusts UTF-8, "P" reads
lazily, only removes whitespace or, in one Glaze cell on x86-64, doesn't check what follows the value, and "N" copies
number text instead of formatting it. "n/a" means the library has no API for the use case. Hover over or tap a cell for
the times per file and the way; the tables are in [Appendix E](#e-comparison-with-other-libraries). sonic-cpp's README
lists only x86-64 Linux; we show it on the Mac anyway.</p>

### Results on the Mac

On the Apple M1 Max, among the ways that reject all four broken inputs, `json_document` has the lowest mean on the four
files in all six use cases, and yyjson is the next library in every column; in *validate*, `json::accept()` comes in
between (1.40× against yyjson's 1.42×). That includes editing, where the editable document is
faster than yyjson's mutable document: the speed doesn't depend on being read-only.

Some caveats belong next to that:

- **The lead is not the same on every file.** On `twitter.json`, yyjson is within 5–7% in *validate*, *sum*, and
  *select*. Most of the lead comes from `citm_catalog.json`, the floats of `canada.json` (next point) and the size of
  `jeopardy.json`.
- **Floats are converted only when read.** That helps `json_document` in *validate* and *select* on `canada.json`, where
  most others convert 111,080 floats nobody looks at. Libraries that can skip the conversion use that mode there, but
  only Boost.JSON gains much: it validates `canada.json` in 48% of the time. *sum* reads every number, so it is the fair
  comparison for floats; there, `json_document` is still slightly ahead of yyjson.
- **Checking less pays in *select*.** If the input needn't be checked fully, simdjson's On-Demand API and Glaze reading
  into structs select in 0.76× and 0.83× `json_document`'s time (Glaze is faster only on `citm_catalog.json` and
  `canada.json`), and in 0.44× and 0.64–0.68× on x86-64: the right halves of the *select* column.
- **Indentation.** Two of the four files are indented, which theme
  <a class="nj-theme" href="#theme-2" title="theme 2">2</a> helps. On minified copies of `twitter.json` and
  `citm_catalog.json`, yyjson comes closer in *sum* (1.11 → 1.03) and hardly in *validate* (1.27 → 1.26), and
  `json_document` stays first.
- **Number text can be copied.** With [`number_format::source`](../../api/basic_json_view/number_format.md),
  `json_document` writes each number by copying its text instead of formatting it, and yyjson and RapidJSON can read
  numbers as text and write them back unchanged. The output keeps the source's spelling of each number, which is all a
  minifier needs. It makes writing `canada.json` with `json_document` 4.1× as fast and minifying it 1.9× as fast; the
  "N" halves of *edit*, *minify*, and *write* show it.
- **Small documents.** On a 2.5 KB message, the fastest libraries take about a microsecond on the Mac and 0.7–1.1 on
  x86-64. yyjson sums it 4% faster than `json_document` on the Mac and validates it in 1.06× its time. On x86-64,
  simdjson sums it 18–25% faster with GCC, and with GCC 16 simdjson and yyjson also validate it 13% faster.

### Reading into structs

A view can be converted into your own types with the same [`from_json()`](../../features/arbitrary_types.md) as `json`,
including the ones the [`NLOHMANN_DEFINE_TYPE_*`](../../api/macros/nlohmann_define_type_non_intrusive.md) macros
generate. That is as fast as picking the fields by hand from the view; only for the many small records of
`jeopardy.json` does it take 24% longer. On the Mac, Glaze, serde_json, and Boost.JSON's `parse_into`, reading into the
same structs and checking everything, take 1.7×, 2.3×, and 3.1× as long (geometric mean over the four files). On a
`json` value, reading into the structs takes about as long as `json::parse()` alone.

### nlohmann/json without `json_document`

And nlohmann/json without `json_document`? `json` builds a tree of separate allocations, and it shows: for *select*,
*edit*, and *minify* it takes several times as long as `json_document`, like Boost.JSON and RapidJSON. Where no tree is
needed, the fused parser ([One loop instead of two](#one-loop-instead-of-two)) puts it among the fastest:
[`json::accept()`](../../api/basic_json/accept.md) validates the four files in 1.40× `json_document`'s time on the Mac,
ahead of every other library, and a SAX handler sums them in 1.35×, behind only yyjson and simdjson. Boost.JSON takes
1.8× and 1.5× as long as `json` there, and 1.4× and 1.3–1.4× on x86-64. `dump()` writes faster than Boost.JSON,
RapidJSON and serde_json, and about as fast as Glaze.

Much of Boost.JSON's lead in building a tree comes from its allocator: here it builds the tree in a
`monotonic_resource`, an arena that is freed in one go, which saves it 30–41%. With its default allocator, which
allocates every string, array, and object on its own as `json` does, `boost::json::parse()` with precise numbers takes
11% longer than `json::parse()` on `twitter.json`, 19% longer on `citm_catalog.json`, and about as long (1% longer) on
`canada.json` (on the Mac, freeing the tree included).

### Results on x86-64

On x86-64, the same programs ran on a rented bare-metal server, an Amazon EC2 `c7i.metal-24xl` with an Intel Xeon
Platinum 8488C (Sapphire Rapids) and Ubuntu 26.04, pinned to one core, with nothing else running on the machine. We
built them with `-march=haswell`, so nothing is compiled for AVX-512, and three compilers: the newest GCC, 16.2 (the
figure below), GCC 13.4, and Clang 23 (both in [Appendix E](#e-comparison-with-other-libraries)). simdjson picks its
kernel when the program starts, though, and uses AVX-512 on this CPU; no other library here does. The compiler matters
less than one might think. On the Mac, GCC 16 and Clang 23 put the same library first in every column as Apple clang,
and on x86-64, the three compilers disagree only about *sum*.

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog nj-charts--heat" viewBox="0 0 784 510" role="img" aria-labelledby="nj-blog-uc-x86-gcc nj-blog-uc-x86-gcc-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-uc-x86-gcc">Use cases: time of each library relative to the fastest, x86-64 with G&#8203;CC 16.2</title>
<desc id="nj-blog-uc-x86-gcc-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.17; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.80 doing less, N); nlohmann/json json_document minify: 1.00 (0.80 doing less, N); nlohmann/json json_document write: 1.00 (0.65 doing less, N); simdjson validate: 1.40; simdjson sum: 1.00; simdjson select: 1.14 (0.44 doing less, P); simdjson edit: n/a; simdjson minify: 1.52 (0.11 doing less, P); simdjson write: 2.09; yyjson validate: 1.94; yyjson sum: 1.52; yyjson select: 1.51; yyjson edit: 1.63; yyjson minify: 1.41 (1.20 doing less, N); yyjson write: 1.24; sonic-cpp validate: no fully validating way (2.06 doing less, U); sonic-cpp sum: no fully validating way (1.52 doing less, U); sonic-cpp select: no fully validating way (1.65 doing less, U); sonic-cpp edit: no fully validating way (1.36 doing less, U); sonic-cpp minify: no fully validating way (1.52 doing less, U); sonic-cpp write: 1.47; sonic-rs (Rust) validate: 1.71; sonic-rs (Rust) sum: 1.31; sonic-rs (Rust) select: 1.41; sonic-rs (Rust) edit: 2.13; sonic-rs (Rust) minify: 1.81; sonic-rs (Rust) write: 2.03; Boost.J&#8203;SON validate: 2.04; Boost.J&#8203;SON sum: 1.66; Boost.J&#8203;SON select: 2.33; Boost.J&#8203;SON edit: 2.31; Boost.J&#8203;SON minify: 2.60; Boost.J&#8203;SON write: 2.27; nlohmann/json json validate: 1.50; nlohmann/json json sum: 1.29; nlohmann/json json select: 6.84; nlohmann/json json edit: 3.71; nlohmann/json json minify: 4.62; nlohmann/json json write: 2.25; simd-json (Rust) validate: 3.20; simd-json (Rust) sum: 2.32; simd-json (Rust) select: 2.99; simd-json (Rust) edit: 3.37; simd-json (Rust) minify: 3.81; simd-json (Rust) write: 2.57; Glaze validate: 2.21; Glaze sum: 4.47; Glaze select: 1.65 (0.65 doing less, P); Glaze edit: 4.83; Glaze minify: 5.11 (0.87 doing less, P); Glaze write: 2.18; RapidJSON validate: 3.26 (2.77 doing less, U); RapidJSON sum: 2.76 (2.44 doing less, U); RapidJSON select: 3.44 (3.26 doing less, U); RapidJSON edit: 3.00 (2.84 doing less, U); RapidJSON minify: 3.01 (2.25 doing less, U N); RapidJSON write: 3.28; serde_json (Rust) validate: 2.23 (1.87 doing less, U); serde_json (Rust) sum: 2.82; serde_json (Rust) select: 2.03 (1.85 doing less, U); serde_json (Rust) edit: 5.07; serde_json (Rust) minify: 5.37; serde_json (Rust) write: 2.66.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 161 µs&#10;citm_catalog.json: 314 µs&#10;canada.json: 674 µs&#10;jeopardy.json: 23,002 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.17× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 212 µs&#10;citm_catalog.json: 527 µs&#10;canada.json: 1,865 µs&#10;jeopardy.json: 46,072 µs">
<rect class="nj-heat-1" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.17</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;twitter.json: 177 µs · structs (from_json)&#10;citm_catalog.json: 394 µs · parse&#10;canada.json: 699 µs · structs (from_json)&#10;jeopardy.json: 46,890 µs · parse">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 285 µs&#10;citm_catalog.json: 593 µs&#10;canada.json: 2,935 µs&#10;jeopardy.json: 103,015 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.80× the time of the fastest fully validating library&#10;twitter.json: 283 µs · editable (source numbers) (validates fully)&#10;citm_catalog.json: 593 µs · editable (validates fully)&#10;canada.json: 1,211 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 103,015 µs · editable (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.80</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 253 µs&#10;citm_catalog.json: 551 µs&#10;canada.json: 2,759 µs&#10;jeopardy.json: 74,924 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.80× the time of the fastest fully validating library&#10;way: parse + dump (source numbers)&#10;twitter.json: 250 µs (validates fully)&#10;citm_catalog.json: 537 µs (validates fully)&#10;canada.json: 1,186 µs (validates fully)&#10;jeopardy.json: 74,197 µs (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.80</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 79.3 µs&#10;citm_catalog.json: 157 µs&#10;canada.json: 2,058 µs&#10;jeopardy.json: 33,000 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.65× the time of the fastest fully validating library&#10;way: dump (source numbers)&#10;twitter.json: 69.8 µs (validates fully)&#10;citm_catalog.json: 143 µs (validates fully)&#10;canada.json: 467 µs (validates fully)&#10;jeopardy.json: 32,463 µs (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.65</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.40× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 124 µs&#10;citm_catalog.json: 316 µs&#10;canada.json: 1,619 µs&#10;jeopardy.json: 48,032 µs">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.40</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: On-Demand&#10;twitter.json: 162 µs&#10;citm_catalog.json: 413 µs&#10;canada.json: 1,841 µs&#10;jeopardy.json: 40,935 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.14× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 130 µs&#10;citm_catalog.json: 324 µs&#10;canada.json: 1,622 µs&#10;jeopardy.json: 56,255 µs">
<rect class="nj-heat-0" x="409" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="102" text-anchor="middle">1.14</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.44× the time of the fastest fully validating library&#10;twitter.json: 72.0 µs · On-Demand&#10;citm_catalog.json: 228 µs · On-Demand (key selectors)&#10;canada.json: 274 µs · On-Demand&#10;jeopardy.json: 19,511 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="96" text-anchor="middle">0.44</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="102">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.52× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 312 µs&#10;citm_catalog.json: 649 µs&#10;canada.json: 5,335 µs&#10;jeopardy.json: 141,097 µs">
<rect class="nj-heat-2" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.52</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.11× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 28.4 µs&#10;citm_catalog.json: 73.3 µs&#10;canada.json: 132 µs&#10;jeopardy.json: 18,285 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">0.11</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.09× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 168 µs&#10;citm_catalog.json: 320 µs&#10;canada.json: 3,632 µs&#10;jeopardy.json: 82,490 µs">
<rect class="nj-heat-2" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">2.09</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.94× the time of the fastest library (fully validating)&#10;twitter.json: 201 µs · read&#10;citm_catalog.json: 569 µs · read&#10;canada.json: 1,479 µs · read (raw numbers)&#10;jeopardy.json: 66,298 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">1.94</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.52× the time of the fastest library (fully validating)&#10;twitter.json: 243 µs · insitu (copy)&#10;citm_catalog.json: 675 µs · insitu (copy)&#10;canada.json: 2,261 µs · read&#10;jeopardy.json: 72,368 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.52</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.51× the time of the fastest library (fully validating)&#10;twitter.json: 197 µs · insitu (copy)&#10;citm_catalog.json: 575 µs · insitu (copy)&#10;canada.json: 1,470 µs · read (raw numbers)&#10;jeopardy.json: 72,154 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="138" text-anchor="middle">1.51</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.63× the time of the fastest library (fully validating)&#10;twitter.json: 473 µs · insitu (copy) + mut copy&#10;citm_catalog.json: 1,030 µs · insitu (copy) + mut copy&#10;canada.json: 4,352 µs · mut copy&#10;jeopardy.json: 170,778 µs · insitu (copy) + mut copy&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="138" text-anchor="middle">1.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.41× the time of the fastest library (fully validating)&#10;twitter.json: 354 µs · read + write&#10;citm_catalog.json: 773 µs · read + write&#10;canada.json: 3,881 µs · read + write&#10;jeopardy.json: 108,260 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.20× the time of the fastest fully validating library&#10;twitter.json: 354 µs · read + write (validates fully)&#10;citm_catalog.json: 773 µs · read + write (validates fully)&#10;canada.json: 2,009 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 108,260 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">1.20</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.24× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 129 µs&#10;citm_catalog.json: 193 µs&#10;canada.json: 2,025 µs&#10;jeopardy.json: 39,462 µs">
<rect class="nj-heat-1" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">1.24</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.06× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 249 µs&#10;citm_catalog.json: 607 µs&#10;canada.json: 1,895 µs&#10;jeopardy.json: 49,126 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="168" text-anchor="middle">2.06</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.52× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 287 µs&#10;citm_catalog.json: 738 µs&#10;canada.json: 2,244 µs&#10;jeopardy.json: 56,954 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="168" text-anchor="middle">1.52</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;1.65× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 252 µs&#10;citm_catalog.json: 609 µs&#10;canada.json: 1,903 µs&#10;jeopardy.json: 57,482 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="168" text-anchor="middle">1.65</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.36× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 364 µs&#10;citm_catalog.json: 903 µs&#10;canada.json: 5,172 µs&#10;jeopardy.json: 101,668 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="168" text-anchor="middle">1.36</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;1.52× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 372 µs&#10;citm_catalog.json: 904 µs&#10;canada.json: 5,165 µs&#10;jeopardy.json: 88,729 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="168" text-anchor="middle">1.52</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.47× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 120 µs&#10;citm_catalog.json: 298 µs&#10;canada.json: 3,275 µs&#10;jeopardy.json: 34,116 µs">
<rect class="nj-heat-1" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">1.47</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.71× the time of the fastest library (fully validating)&#10;twitter.json: 290 µs · Value&#10;citm_catalog.json: 548 µs · IgnoredAny&#10;canada.json: 1,234 µs · IgnoredAny&#10;jeopardy.json: 34,104 µs · IgnoredAny">
<rect class="nj-heat-2" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="210" text-anchor="middle">1.71</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.31× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 287 µs&#10;citm_catalog.json: 604 µs&#10;canada.json: 2,643 µs&#10;jeopardy.json: 32,088 µs">
<rect class="nj-heat-1" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="210" text-anchor="middle">1.31</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.41× the time of the fastest library (fully validating)&#10;twitter.json: 294 µs · Value&#10;citm_catalog.json: 609 µs · structs&#10;canada.json: 1,237 µs · structs&#10;jeopardy.json: 40,453 µs · structs">
<rect class="nj-heat-1" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="210" text-anchor="middle">1.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.13× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 668 µs&#10;citm_catalog.json: 1,374 µs&#10;canada.json: 4,662 µs&#10;jeopardy.json: 246,664 µs">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="210" text-anchor="middle">2.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.81× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 521 µs&#10;citm_catalog.json: 1,163 µs&#10;canada.json: 4,568 µs&#10;jeopardy.json: 112,037 µs">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="210" text-anchor="middle">1.81</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.03× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 230 µs&#10;citm_catalog.json: 515 µs&#10;canada.json: 2,458 µs&#10;jeopardy.json: 49,042 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">2.03</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.04× the time of the fastest library (fully validating)&#10;twitter.json: 451 µs · S&#8203;AX&#10;citm_catalog.json: 675 µs · S&#8203;AX (numbers: none)&#10;canada.json: 1,102 µs · S&#8203;AX (numbers: none)&#10;jeopardy.json: 40,709 µs · S&#8203;AX (numbers: none)">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.04</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;1.66× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 453 µs&#10;citm_catalog.json: 683 µs&#10;canada.json: 2,991 µs&#10;jeopardy.json: 40,992 µs">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.66</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;2.33× the time of the fastest library (fully validating)&#10;twitter.json: 509 µs · parse_into structs&#10;citm_catalog.json: 728 µs · parse_into structs&#10;canada.json: 3,345 µs · parse&#10;jeopardy.json: 54,057 µs · parse_into structs">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.33</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;2.31× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 970 µs&#10;citm_catalog.json: 1,240 µs&#10;canada.json: 6,520 µs&#10;jeopardy.json: 186,182 µs">
<rect class="nj-heat-2" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.31</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;2.60× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 980 µs&#10;citm_catalog.json: 1,226 µs&#10;canada.json: 6,526 µs&#10;jeopardy.json: 168,104 µs">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">2.60</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;2.27× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 244 µs&#10;citm_catalog.json: 408 µs&#10;canada.json: 3,162 µs&#10;jeopardy.json: 71,417 µs">
<rect class="nj-heat-2" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">2.27</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.50× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 228 µs&#10;citm_catalog.json: 509 µs&#10;canada.json: 1,425 µs&#10;jeopardy.json: 24,220 µs">
<rect class="nj-heat-2" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.50</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.29× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 279 µs&#10;citm_catalog.json: 603 µs&#10;canada.json: 2,154 µs&#10;jeopardy.json: 38,169 µs">
<rect class="nj-heat-1" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.29</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;6.84× the time of the fastest library (fully validating)&#10;twitter.json: 1,702 µs · parse&#10;citm_catalog.json: 2,626 µs · parse&#10;canada.json: 4,787 µs · structs (from_json)&#10;jeopardy.json: 233,043 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">6.84</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.71× the time of the fastest library (fully validating)&#10;twitter.json: 1,539 µs · ordered_json&#10;citm_catalog.json: 2,433 µs · ordered_json&#10;canada.json: 7,166 µs · parse&#10;jeopardy.json: 360,524 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.71</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;4.62× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 2,075 µs&#10;citm_catalog.json: 2,952 µs&#10;canada.json: 7,166 µs&#10;jeopardy.json: 297,955 µs">
<rect class="nj-heat-3" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">4.62</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.25× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 305 µs&#10;citm_catalog.json: 370 µs&#10;canada.json: 2,385 µs&#10;jeopardy.json: 80,091 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.25</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;3.20× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 323 µs&#10;citm_catalog.json: 887 µs&#10;canada.json: 2,670 µs&#10;jeopardy.json: 107,087 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">3.20</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;2.32× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 384 µs&#10;citm_catalog.json: 1,021 µs&#10;canada.json: 3,151 µs&#10;jeopardy.json: 118,952 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">2.32</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;2.99× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 401 µs&#10;citm_catalog.json: 1,106 µs&#10;canada.json: 3,070 µs&#10;jeopardy.json: 134,048 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="318" text-anchor="middle">2.99</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;3.37× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,224 µs&#10;citm_catalog.json: 2,630 µs&#10;canada.json: 8,994 µs&#10;jeopardy.json: 226,271 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">3.37</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.81× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,194 µs&#10;citm_catalog.json: 2,602 µs&#10;canada.json: 8,985 µs&#10;jeopardy.json: 217,085 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="318" text-anchor="middle">3.81</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;2.57× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 390 µs&#10;citm_catalog.json: 501 µs&#10;canada.json: 3,146 µs&#10;jeopardy.json: 59,808 µs">
<rect class="nj-heat-3" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.57</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.21× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 365 µs&#10;citm_catalog.json: 819 µs&#10;canada.json: 1,368 µs&#10;jeopardy.json: 45,611 µs">
<rect class="nj-heat-2" x="225" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="354" text-anchor="middle">2.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;4.47× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 1,307 µs&#10;citm_catalog.json: 2,173 µs&#10;canada.json: 5,243 µs&#10;jeopardy.json: 135,830 µs">
<rect class="nj-heat-3" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">4.47</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.65× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 324 µs&#10;citm_catalog.json: 836 µs&#10;canada.json: 1,337 µs&#10;jeopardy.json: 46,893 µs">
<rect class="nj-heat-2" x="409" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="354" text-anchor="middle">1.65</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.65× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 210 µs&#10;citm_catalog.json: 214 µs&#10;canada.json: 263 µs&#10;jeopardy.json: 34,599 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="348" text-anchor="middle">0.65</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;4.83× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,997 µs&#10;citm_catalog.json: 3,422 µs&#10;canada.json: 11,754 µs&#10;jeopardy.json: 344,348 µs">
<rect class="nj-heat-3" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">4.83</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;5.11× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,928 µs&#10;citm_catalog.json: 3,380 µs&#10;canada.json: 11,774 µs&#10;jeopardy.json: 256,577 µs">
<rect class="nj-heat-4" x="593" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="354" text-anchor="middle">5.11</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;0.87× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 259 µs&#10;citm_catalog.json: 749 µs&#10;canada.json: 1,610 µs&#10;jeopardy.json: 51,976 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="348" text-anchor="middle">0.87</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;2.18× the time of the fastest library (fully validating)&#10;twitter.json: 265 µs · generic&#10;citm_catalog.json: 423 µs · generic&#10;canada.json: 2,384 µs · generic (strict)&#10;jeopardy.json: 72,074 µs · generic">
<rect class="nj-heat-2" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">2.18</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;3.26× the time of the fastest library (fully validating)&#10;twitter.json: 720 µs · insitu (copy)&#10;citm_catalog.json: 834 µs · S&#8203;AX (string stream, default precision)&#10;canada.json: 2,085 µs · S&#8203;AX (string stream, default precision)&#10;jeopardy.json: 71,142 µs · S&#8203;AX (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="390" text-anchor="middle">3.26</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;2.77× the time of the fastest fully validating library&#10;twitter.json: 527 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 671 µs · S&#8203;AX (default precision) (no encoding check)&#10;canada.json: 2,080 µs · S&#8203;AX (string stream, default precision) (no encoding check)&#10;jeopardy.json: 62,900 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="271" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="384" text-anchor="middle">2.77</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;2.76× the time of the fastest library (fully validating)&#10;twitter.json: 768 µs · insitu (copy)&#10;citm_catalog.json: 848 µs · S&#8203;AX (string stream)&#10;canada.json: 6,147 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 73,302 µs · S&#8203;AX (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="317" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="390" text-anchor="middle">2.76</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.44× the time of the fastest fully validating library&#10;twitter.json: 554 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 769 µs · S&#8203;AX (no encoding check)&#10;canada.json: 6,147 µs · S&#8203;AX (string stream) (validates fully)&#10;jeopardy.json: 67,805 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-2" x="363" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="384" text-anchor="middle">2.44</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;3.44× the time of the fastest library (fully validating)&#10;twitter.json: 731 µs · insitu (copy)&#10;citm_catalog.json: 999 µs · Document (string stream)&#10;canada.json: 5,153 µs · Document (raw numbers)&#10;jeopardy.json: 84,837 µs · Document (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">3.44</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.26× the time of the fastest fully validating library&#10;twitter.json: 635 µs · Document (no encoding check)&#10;citm_catalog.json: 948 µs · Document (no encoding check)&#10;canada.json: 5,153 µs · Document (raw numbers) (validates fully)&#10;jeopardy.json: 83,243 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">3.26</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;3.00× the time of the fastest library (fully validating)&#10;twitter.json: 1,214 µs · insitu (copy)&#10;citm_catalog.json: 1,525 µs · insitu (copy)&#10;canada.json: 13,209 µs · Document (string stream)&#10;jeopardy.json: 169,737 µs · Document (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="390" text-anchor="middle">3.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;2.84× the time of the fastest fully validating library&#10;twitter.json: 1,045 µs · Document (no encoding check)&#10;citm_catalog.json: 1,444 µs · Document (no encoding check)&#10;canada.json: 13,209 µs · Document (string stream) (validates fully)&#10;jeopardy.json: 166,376 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="547" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="384" text-anchor="middle">2.84</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;3.01× the time of the fastest library (fully validating)&#10;way: S&#8203;AX to Writer (string stream)&#10;twitter.json: 1,077 µs&#10;citm_catalog.json: 1,214 µs&#10;canada.json: 12,631 µs&#10;jeopardy.json: 142,919 µs">
<rect class="nj-heat-3" x="593" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="390" text-anchor="middle">3.01</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;2.25× the time of the fastest fully validating library&#10;twitter.json: 840 µs · S&#8203;AX to Writer (no encoding check)&#10;citm_catalog.json: 1,112 µs · S&#8203;AX to Writer (no encoding check)&#10;canada.json: 5,855 µs · S&#8203;AX to Writer (raw numbers) (validates fully)&#10;jeopardy.json: 133,903 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-2" x="639" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="384" text-anchor="middle">2.25</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="397" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;3.28× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 368 µs&#10;citm_catalog.json: 500 µs&#10;canada.json: 6,527 µs&#10;jeopardy.json: 81,166 µs">
<rect class="nj-heat-3" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">3.28</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.23× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 387 µs&#10;citm_catalog.json: 992 µs&#10;canada.json: 1,558 µs&#10;jeopardy.json: 32,686 µs">
<rect class="nj-heat-2" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">2.23</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;1.87× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 258 µs&#10;citm_catalog.json: 846 µs&#10;canada.json: 1,428 µs&#10;jeopardy.json: 30,731 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">1.87</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.82× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 772 µs&#10;citm_catalog.json: 1,228 µs&#10;canada.json: 4,790 µs&#10;jeopardy.json: 70,198 µs">
<rect class="nj-heat-3" x="317" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="426" text-anchor="middle">2.82</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.03× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 434 µs&#10;citm_catalog.json: 1,055 µs&#10;canada.json: 1,560 µs&#10;jeopardy.json: 53,880 µs">
<rect class="nj-heat-2" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">2.03</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;1.85× the time of the fastest fully validating library&#10;twitter.json: 367 µs · structs&#10;citm_catalog.json: 946 µs · structs&#10;canada.json: 1,420 µs · structs&#10;jeopardy.json: 53,880 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">1.85</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.07× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,423 µs&#10;citm_catalog.json: 3,549 µs&#10;canada.json: 10,095 µs&#10;jeopardy.json: 389,645 µs">
<rect class="nj-heat-4" x="501" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="426" text-anchor="middle">5.07</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.37× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,396 µs&#10;citm_catalog.json: 3,633 µs&#10;canada.json: 10,095 µs&#10;jeopardy.json: 271,504 µs">
<rect class="nj-heat-4" x="593" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="426" text-anchor="middle">5.37</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.66× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 399 µs&#10;citm_catalog.json: 590 µs&#10;canada.json: 2,432 µs&#10;jeopardy.json: 73,863 µs">
<rect class="nj-heat-3" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">2.66</text>
</g>
<text class="nj-charts-tick nj-charts-tick--l" x="8" y="472">time relative to the fastest fully validating library, less is better</text>
<g><rect class="nj-heat-0" x="8" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="46" y="496" text-anchor="middle">below 1.15</text></g>
<g><rect class="nj-heat-1" x="88" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="126" y="496" text-anchor="middle">1.15 to 1.5</text></g>
<g><rect class="nj-heat-2" x="168" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="206" y="496" text-anchor="middle">1.5 to 2.5</text></g>
<g><rect class="nj-heat-3" x="248" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="286" y="496" text-anchor="middle">2.5 to 5</text></g>
<g><rect class="nj-heat-4" x="328" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="366" y="496" text-anchor="middle">5 and more</text></g>
<rect class="nj-heat-na" x="420" y="482" width="40" height="20" rx="3"/>
<text class="nj-charts-tick" x="440" y="496">n/a</text>
<text class="nj-charts-tick nj-charts-tick--l" x="468" y="496">no A&#8203;PI for it</text>
</svg>

</div>

<p class="nj-caption" markdown>The same comparison on the x86-64 server with GCC 16.2, with the same cells and halves as
the figure above. Less is better; hover over or tap a cell for the times and the way. The figures for GCC 13 and Clang
23 are in [Appendix E](#e-comparison-with-other-libraries).</p>

`json_document` has the lowest mean in five of the six columns with GCC and in all six with Clang. The exception is
*sum* with GCC, where simdjson takes 0.81–0.85× its time; with Clang, `json_document` is 4% ahead of simdjson. Between
two runs, a library's time relative to `json_document`'s moved by 2.9–5.8% at the 95th percentile (3.0% on the Mac). In
*validate*, the next ways are simdjson's at 1.40–1.48× and `json::accept()` at 1.46–1.50×, which builds nothing either
([One loop instead of two](#one-loop-instead-of-two)); validating no longer builds an index (theme
<a class="nj-theme" href="#theme-8" title="theme 8">8</a>). If every library may reuse its parser, simdjson comes within
1.09–1.16×. Behind those means, `json_document` loses on single files:

- **simdjson with AVX-512, on `twitter.json`.** With every compiler, simdjson validates `twitter.json` in 0.77–0.81×
  `json_document`'s time, sums it in 0.77–0.84×, and selects from it in 0.73–0.81× (the minified copy alike). It also
  selects from `citm_catalog.json` in 0.82–0.92×. With GCC, its On-Demand API sums `citm_catalog.json` in 0.72–0.78×
  and `canada.json` in 0.88–0.99×. On `canada.json`, `json_document` validates and selects fastest with every compiler,
  and on `jeopardy.json` it validates faster than a fresh simdjson parser.
- **Fresh large documents.** For the 56 MB `jeopardy.json`, a fresh document needs a fresh 52 MB index, and on Linux the
  page faults of that much new memory are a large part of the time: copying the file into fresh memory alone takes about
  half as long as `json_document`'s parse. Boost.JSON's SAX parser and sonic-rs, which build nothing, sum it in
  0.69–0.91× the time, and `json`'s SAX handler in 0.76–0.83×; sonic-rs also selects from it into structs in 0.86–0.87×.
  Reusing the document cuts `json_document`'s time by 31–32%, to 31–32 ms, about as fast as sonic-rs's 32 ms.
  Validating needs no index: `json_document::accept()` takes 23 ms, `json::accept()` 24–25 ms, sonic-rs 34 ms, and a
  fresh simdjson parser 48–49 ms; only simdjson's reused parser is faster, at 17–19 ms. On the Mac, a fresh document
  costs hardly more than a reused one.
- **The minified `citm_catalog.json`.** Without the indentation, Boost.JSON's SAX parser sums it in 0.78–0.84×
  `json_document`'s time, and `json`'s SAX handler and yyjson in 0.84–0.95×.

The rest is close: yyjson sums and selects from the minified `twitter.json` and `citm_catalog.json` 2–13% faster with
GCC, and writes `canada.json` 2% faster with GCC 16.

The full tables, with each library's variants, are in [Appendix E](#e-comparison-with-other-libraries).

### Files and checks we didn't choose { #files-and-checks-we-didnt-choose }

The four files are the ones 3.13.0 was tuned on, so we also ran *validate*, *sum*, *minify*, and *write* on the 19 other
files of simdjson's [`jsonexamples`](https://github.com/simdjson/simdjson-data/tree/master/jsonexamples). By geometric
mean, `json_document` stays the fastest in *minify* and *write* on every compiler, and in *validate* and *sum* on the
Mac. On x86-64, simdjson with AVX-512 sums them in 0.73–0.87× its time and validates them in 0.94× and 0.98× with GCC 16
and GCC 13; with Clang, `json_document` validates them 2% faster. `json::accept()` validates them in 1.4–1.5× the time
of `json_document` on x86-64. File by file, for *validate*:

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog" viewBox="0 0 620 482" role="img" aria-labelledby="nj-blog-heldout nj-blog-heldout-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-heldout">Validating 19 files 3.13.0 was not tuned on: json_document&#x27;s time relative to the fastest other library per file</title>
<desc id="nj-blog-heldout-d">Dot plot per file, less is better; below 1.0 json_document is the fastest fully validating library. mesh: Mac 0.67, x86-64 0.57 (simdjson); marine_ik: Mac 0.59, x86-64 0.72 (Boost.J&#8203;SON); semanticscholar-corpus: Mac 0.77, x86-64 0.73 (sonic-rs (Rust)); gsoc-2018: Mac 0.59, x86-64 0.77 (simdjson); mesh.pretty: Mac 0.86, x86-64 0.90 (simdjson); twitterescaped: Mac 0.94, x86-64 1.05 (simdjson); numbers: Mac 0.62, x86-64 1.05 (Boost.J&#8203;SON); twitter_timeline: Mac 0.97, x86-64 1.16 (simdjson); twitter_api_compact_response: Mac 0.91, x86-64 1.17 (simdjson); github_events: Mac 0.79, x86-64 1.18 (simdjson); twitter_api_response: Mac 0.95, x86-64 1.25 (simdjson); instruments: Mac 0.92, x86-64 1.27 (simdjson); tree-pretty: Mac 0.93, x86-64 1.38 (simdjson); update-center: Mac 0.88, x86-64 1.42 (simdjson); google_maps_api_compact_response: Mac 0.86, x86-64 1.43 (yyjson); google_maps_api_response: Mac 0.91, x86-64 1.45 (simdjson); repeat: Mac 0.65, x86-64 1.54 (simdjson); apache_builds: Mac 1.10, x86-64 1.60 (simdjson); random: Mac 0.81, x86-64 1.60 (simdjson).</desc>
<line class="nj-charts-grid" x1="262" y1="50" x2="262" y2="438"/>
<text class="nj-charts-tick" x="262" y="454">0.4&#215;</text>
<line class="nj-charts-grid" x1="291.867" y1="50" x2="291.867" y2="438"/>
<text class="nj-charts-tick" x="291.867" y="454">0.5&#215;</text>
<line class="nj-charts-grid" x1="321.733" y1="50" x2="321.733" y2="438"/>
<text class="nj-charts-tick" x="321.733" y="454">0.6&#215;</text>
<line class="nj-charts-grid" x1="351.6" y1="50" x2="351.6" y2="438"/>
<text class="nj-charts-tick" x="351.6" y="454">0.7&#215;</text>
<line class="nj-charts-grid" x1="381.467" y1="50" x2="381.467" y2="438"/>
<text class="nj-charts-tick" x="381.467" y="454">0.8&#215;</text>
<line class="nj-charts-grid" x1="411.333" y1="50" x2="411.333" y2="438"/>
<text class="nj-charts-tick" x="411.333" y="454">0.9&#215;</text>
<line class="nj-charts-grid" x1="441.2" y1="50" x2="441.2" y2="438"/>
<text class="nj-charts-tick" x="441.2" y="454">1.0&#215;</text>
<line class="nj-charts-grid" x1="471.067" y1="50" x2="471.067" y2="438"/>
<text class="nj-charts-tick" x="471.067" y="454">1.1&#215;</text>
<text class="nj-charts-tick" x="374" y="472">json&#95;document&#8217;s time / the fastest other library&#8217;s, less is better</text>
<circle class="nj-charts-json-dot" cx="13" cy="14" r="5"/><text class="nj-charts-leg" x="23" y="18.5">Apple M1 Max</text>
<circle class="nj-charts-ojson-dot" cx="134.2" cy="14" r="5"/><text class="nj-charts-leg" x="144.2" y="18.5">x86-64, G&#8203;CC 16.2</text>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="48">next on x86-64</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="68" text-anchor="end">mesh</text>
<circle class="nj-charts-json-dot" cx="341.4" cy="60.5" r="4.5"><title>mesh, Apple M1 Max: 0.67&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="312.3" cy="67.5" r="4.5"><title>mesh, x86-64, G&#8203;CC 16.2: 0.57&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="68">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="88" text-anchor="end">marine&#95;ik</text>
<circle class="nj-charts-json-dot" cx="319.7" cy="80.5" r="4.5"><title>marine&#95;ik, Apple M1 Max: 0.59&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="357.4" cy="87.5" r="4.5"><title>marine&#95;ik, x86-64, G&#8203;CC 16.2: 0.72&#215; the time of Boost.J&#8203;SON</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="88">Boost.J&#8203;SON</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="108" text-anchor="end">semanticscholar-corpus</text>
<circle class="nj-charts-json-dot" cx="373.3" cy="100.5" r="4.5"><title>semanticscholar-corpus, Apple M1 Max: 0.77&#215; the time of sonic-rs (Rust)</title></circle>
<circle class="nj-charts-ojson-dot" cx="359.6" cy="107.5" r="4.5"><title>semanticscholar-corpus, x86-64, G&#8203;CC 16.2: 0.73&#215; the time of sonic-rs (Rust)</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="108">sonic-rs (Rust)</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="128" text-anchor="end">gsoc-2018</text>
<circle class="nj-charts-json-dot" cx="319.2" cy="120.5" r="4.5"><title>gsoc-2018, Apple M1 Max: 0.59&#215; the time of sonic-rs (Rust)</title></circle>
<circle class="nj-charts-ojson-dot" cx="371.4" cy="127.5" r="4.5"><title>gsoc-2018, x86-64, G&#8203;CC 16.2: 0.77&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="128">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="148" text-anchor="end">mesh.pretty</text>
<circle class="nj-charts-json-dot" cx="398.0" cy="140.5" r="4.5"><title>mesh.pretty, Apple M1 Max: 0.86&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="411.3" cy="147.5" r="4.5"><title>mesh.pretty, x86-64, G&#8203;CC 16.2: 0.90&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="148">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="168" text-anchor="end">twitterescaped</text>
<circle class="nj-charts-json-dot" cx="423.9" cy="160.5" r="4.5"><title>twitterescaped, Apple M1 Max: 0.94&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="454.7" cy="167.5" r="4.5"><title>twitterescaped, x86-64, G&#8203;CC 16.2: 1.05&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="168">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="188" text-anchor="end">numbers</text>
<circle class="nj-charts-json-dot" cx="326.8" cy="180.5" r="4.5"><title>numbers, Apple M1 Max: 0.62&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="455.0" cy="187.5" r="4.5"><title>numbers, x86-64, G&#8203;CC 16.2: 1.05&#215; the time of Boost.J&#8203;SON</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="188">Boost.J&#8203;SON</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="208" text-anchor="end">twitter&#95;timeline</text>
<circle class="nj-charts-json-dot" cx="431.5" cy="200.5" r="4.5"><title>twitter&#95;timeline, Apple M1 Max: 0.97&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="207.5" r="4.5"><title>twitter&#95;timeline, x86-64, G&#8203;CC 16.2: 1.16&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="208">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="228" text-anchor="end">twitter&#95;api&#95;compact&#95;response</text>
<circle class="nj-charts-json-dot" cx="414.0" cy="220.5" r="4.5"><title>twitter&#95;api&#95;compact&#95;response, Apple M1 Max: 0.91&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="227.5" r="4.5"><title>twitter&#95;api&#95;compact&#95;response, x86-64, G&#8203;CC 16.2: 1.17&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="228">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="248" text-anchor="end">github&#95;events</text>
<circle class="nj-charts-json-dot" cx="377.4" cy="240.5" r="4.5"><title>github&#95;events, Apple M1 Max: 0.79&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="247.5" r="4.5"><title>github&#95;events, x86-64, G&#8203;CC 16.2: 1.18&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="248">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="268" text-anchor="end">twitter&#95;api&#95;response</text>
<circle class="nj-charts-json-dot" cx="427.0" cy="260.5" r="4.5"><title>twitter&#95;api&#95;response, Apple M1 Max: 0.95&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="267.5" r="4.5"><title>twitter&#95;api&#95;response, x86-64, G&#8203;CC 16.2: 1.25&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="268">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="288" text-anchor="end">instruments</text>
<circle class="nj-charts-json-dot" cx="417.4" cy="280.5" r="4.5"><title>instruments, Apple M1 Max: 0.92&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="287.5" r="4.5"><title>instruments, x86-64, G&#8203;CC 16.2: 1.27&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="288">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="308" text-anchor="end">tree-pretty</text>
<circle class="nj-charts-json-dot" cx="419.9" cy="300.5" r="4.5"><title>tree-pretty, Apple M1 Max: 0.93&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="307.5" r="4.5"><title>tree-pretty, x86-64, G&#8203;CC 16.2: 1.38&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="308">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="328" text-anchor="end">update-center</text>
<circle class="nj-charts-json-dot" cx="405.3" cy="320.5" r="4.5"><title>update-center, Apple M1 Max: 0.88&#215; the time of sonic-rs (Rust)</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="327.5" r="4.5"><title>update-center, x86-64, G&#8203;CC 16.2: 1.42&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="328">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="348" text-anchor="end">google&#95;maps&#95;api&#95;compact&#95;response</text>
<circle class="nj-charts-json-dot" cx="398.5" cy="340.5" r="4.5"><title>google&#95;maps&#95;api&#95;compact&#95;response, Apple M1 Max: 0.86&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="347.5" r="4.5"><title>google&#95;maps&#95;api&#95;compact&#95;response, x86-64, G&#8203;CC 16.2: 1.43&#215; the time of yyjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="348">yyjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="368" text-anchor="end">google&#95;maps&#95;api&#95;response</text>
<circle class="nj-charts-json-dot" cx="415.8" cy="360.5" r="4.5"><title>google&#95;maps&#95;api&#95;response, Apple M1 Max: 0.91&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="367.5" r="4.5"><title>google&#95;maps&#95;api&#95;response, x86-64, G&#8203;CC 16.2: 1.45&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="368">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="388" text-anchor="end">repeat</text>
<circle class="nj-charts-json-dot" cx="336.7" cy="380.5" r="4.5"><title>repeat, Apple M1 Max: 0.65&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="387.5" r="4.5"><title>repeat, x86-64, G&#8203;CC 16.2: 1.54&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="388">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="408" text-anchor="end">apache&#95;builds</text>
<circle class="nj-charts-json-dot" cx="471.0" cy="400.5" r="4.5"><title>apache&#95;builds, Apple M1 Max: 1.10&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="407.5" r="4.5"><title>apache&#95;builds, x86-64, G&#8203;CC 16.2: 1.60&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="408">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="428" text-anchor="end">random</text>
<circle class="nj-charts-json-dot" cx="383.8" cy="420.5" r="4.5"><title>random, Apple M1 Max: 0.81&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="427.5" r="4.5"><title>random, x86-64, G&#8203;CC 16.2: 1.60&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="428">simdjson</text>
<line class="nj-charts-ref" x1="441.2" y1="50" x2="441.2" y2="438"/>
<text class="nj-charts-tick" x="441.2" y="44">as fast as the next</text>
</svg>

</div>

<p class="nj-caption" markdown>*validate* on the 19 files: `json_document`'s fastest fully validating way against the
fastest other library's, per file; below 1.0× it is the fastest. Less is better. The right column names the next library
on x86-64 (GCC 16.2).</p>

On the Mac, `json_document` validates 18 of the 19 files fastest; simdjson validates `apache_builds` 9% faster. On
x86-64, simdjson's AVX-512 kernel validates 11–12 of them faster, up to 1.6× as fast (`random` and `apache_builds`),
yyjson `google_maps_api_compact_response` and Boost.JSON `numbers`. `json_document` stays the fastest on five files with
every compiler (six with GCC 13): by 1.3–1.8× on the number-heavy `mesh`, `marine_ik`, `gsoc-2018`, and
`semanticscholar-corpus`, whose floats it converts only when read, and by 2–11% on `mesh.pretty`. On the virtual server
without AVX-512 that we measured on before, a Haswell-class CPU, `json_document` validated all 19 files fastest with GCC
16 and Clang 23 and 18 with GCC 13. Before validating without an index (theme <a class="nj-theme" href="#theme-8"
title="theme 8">8</a>) and skipping fraction digits 16 bytes at a time (theme <a class="nj-theme" href="#theme-2"
title="theme 2">2</a>), Boost.JSON validated the number-heavy files up to 1.5× as fast on that server.

The four probes are broken inputs that tell full validation from less ([Appendix E](#e-comparison-with-other-libraries)
lists them). As a further check, every *validate* way also ran the 318 files of
[JSONTestSuite](https://github.com/nst/JSONTestSuite). [Appendix E](#e-comparison-with-other-libraries) lists the
exceptions, one of them ours. The suite also found that Glaze's generic reader accepts garbage after the value by
default, so the figures use its strict option.

We did not measure memory use, a CPU with AVX-512, MSVC, writing from structs, or streaming input.

## What didn't work

The pull requests record the ideas that measured worse, which is as useful as the ones that made it:

| idea | result |
| --- | --- |
| make every walk iterative | up to 20% slower on ordinary documents |
| move the key out of the lexer's reused buffer | 11.9% slower (later a win, see theme <a class="nj-theme" href="#theme-4" title="theme 4">4</a>) |
| inline `scan_literal()` | Clang's dispatch grew from 233 to 278 instructions and got slower |
| short-string table for strings up to 64 bytes | lost against 32 |
| leave the serializer's buffers uninitialized | timings moved 18% apart in opposite directions on two similar workloads, so dropped; done later, when instruction counts showed 170 instructions saved per `dump()` |
| move the throws of the JSON Pointer lookups out of line too | no measurable gain, dropped; they stay inline |
| `json_document`: an "all ASCII" flag per string | `dump()` with `ensure_ascii` faster, but parsing 1–13% slower |
| `json_document`: convert floats while parsing | `canada.json` parse 36–90% slower |
| `json_document`: note a large object inline in the parse loop | `canada.json` 37% slower |
| `json_document`: vector-scan every string in `set()` | 14–16% slower on 16-byte strings |

<p class="nj-table-caption" markdown>Ideas that were measured and dropped. [Appendix H](#h-pull-requests-by-theme) links
the pull requests that tried them.</p>

## The price

None of this is free at compile time. `json.hpp` grew from 25,526 to 49,106 lines (`json_view.hpp` is a separate header
of 12,053 lines that you only pay for if you include it). To see what that means for a program, we compiled two small
ones with both versions:

- `count_numbers` reads `twitter.json` and adds up all of its numbers, like the *sum* use case in [How it
  compares](#six-use-cases);
- `server_config` reads a configuration file into a struct with `to_json()` and `from_json()`, changes it, and writes it
  back with `dump(2)`.

Each is one translation unit. We timed it with the 3.12.0 and the 3.13.0 header, and then with 3.13.0 as a precompiled
header and as a C++20 module, in a debug build (`-O0`) and an optimized one (`-O2`):

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog" viewBox="0 0 600 618" role="img" aria-labelledby="nj-blog-price nj-blog-price-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-price">Compile time of two programs with 3.13.0, alone, with a precompiled header and as a module, compared with 3.12.0</title>
<desc id="nj-blog-price-d">Horizontal bars of the change in compile time against 3.12.0, less is better. Apple clang 21, -O0 (debug), count_numbers, 3.13.0: +41%; Apple clang 21, -O0 (debug), count_numbers, 3.13.0, precompiled header: -25%; Apple clang 21, -O0 (debug), count_numbers, 3.13.0, module: -2%; Apple clang 21, -O0 (debug), server_config, 3.13.0: +42%; Apple clang 21, -O0 (debug), server_config, 3.13.0, precompiled header: -22%; Apple clang 21, -O0 (debug), server_config, 3.13.0, module: +3%; Apple clang 21, -O2, count_numbers, 3.13.0: +48%; Apple clang 21, -O2, count_numbers, 3.13.0, precompiled header: +3%; Apple clang 21, -O2, count_numbers, 3.13.0, module: +21%; Apple clang 21, -O2, server_config, 3.13.0: +46%; Apple clang 21, -O2, server_config, 3.13.0, precompiled header: +13%; Apple clang 21, -O2, server_config, 3.13.0, module: +24%; G&#8203;CC 16, -O0 (debug), count_numbers, 3.13.0: +64%; G&#8203;CC 16, -O0 (debug), count_numbers, 3.13.0, precompiled header: +10%; G&#8203;CC 16, -O0 (debug), count_numbers, 3.13.0, module: +9%; G&#8203;CC 16, -O0 (debug), server_config, 3.13.0: +50%; G&#8203;CC 16, -O0 (debug), server_config, 3.13.0, precompiled header: +13%; G&#8203;CC 16, -O0 (debug), server_config, 3.13.0, module: +13%; G&#8203;CC 16, -O2, count_numbers, 3.13.0: +62%; G&#8203;CC 16, -O2, count_numbers, 3.13.0, precompiled header: +27%; G&#8203;CC 16, -O2, count_numbers, 3.13.0, module: +27%; G&#8203;CC 16, -O2, server_config, 3.13.0: +54%; G&#8203;CC 16, -O2, server_config, 3.13.0, precompiled header: +31%; G&#8203;CC 16, -O2, server_config, 3.13.0, module: +31%.</desc>
<rect class="nj-charts-c2" x="8" y="6" width="12" height="12" rx="3"/>
<text class="nj-charts-leg" x="26" y="16.5">3.13.0</text>
<rect class="nj-charts-c1" x="97.2" y="6" width="12" height="12" rx="3"/>
<text class="nj-charts-leg" x="115.2" y="16.5">3.13.0, precompiled header</text>
<rect class="nj-charts-c3" x="350.4" y="6" width="12" height="12" rx="3"/>
<text class="nj-charts-leg" x="368.4" y="16.5">3.13.0, module</text>
<text class="nj-charts-tick" x="320.833" y="46">as fast as 3.12.0</text>
<text class="nj-charts-panel" x="8" y="68">Apple clang 21, -O0 (debug)</text>
<line class="nj-charts-grid" x1="184.167" y1="74" x2="184.167" y2="170"/>
<line class="nj-charts-grid" x1="252.5" y1="74" x2="252.5" y2="170"/>
<line class="nj-charts-grid" x1="389.167" y1="74" x2="389.167" y2="170"/>
<line class="nj-charts-grid" x1="457.5" y1="74" x2="457.5" y2="170"/>
<line class="nj-charts-grid" x1="525.833" y1="74" x2="525.833" y2="170"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="101" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M320.833 78 H456.917 Q460.917 78 460.917 82 V85 Q460.917 89 456.917 89 H320.833 Z"><title>count_numbers, Apple clang 21, -O0 (debug), 3.13.0: 1,245 ms against 886 ms with 3.12.0 (+41%)</title></path>
<text class="nj-charts-val" x="465.917" y="87.5">+41%</text>
<path class="nj-charts-c1" d="M320.833 92 H239.417 Q235.417 92 235.417 96 V99 Q235.417 103 239.417 103 H320.833 Z"><title>count_numbers, Apple clang 21, -O0 (debug), 3.13.0, precompiled header: 664 ms against 886 ms with 3.12.0 (&#8722;25%)</title></path>
<text class="nj-charts-val" x="230.417" y="101.5" text-anchor="end">&#8722;25%</text>
<path class="nj-charts-c3" d="M320.833 106 H318 Q314 106 314 110 V113 Q314 117 318 117 H320.833 Z"><title>count_numbers, Apple clang 21, -O0 (debug), 3.13.0, module: 871 ms against 886 ms with 3.12.0 (&#8722;2%)</title></path>
<text class="nj-charts-val" x="309" y="115.5" text-anchor="end">&#8722;2%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="150" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M320.833 127 H460.333 Q464.333 127 464.333 131 V134 Q464.333 138 460.333 138 H320.833 Z"><title>server_config, Apple clang 21, -O0 (debug), 3.13.0: 1,472 ms against 1,037 ms with 3.12.0 (+42%)</title></path>
<text class="nj-charts-val" x="469.333" y="136.5">+42%</text>
<path class="nj-charts-c1" d="M320.833 141 H249.667 Q245.667 141 245.667 145 V148 Q245.667 152 249.667 152 H320.833 Z"><title>server_config, Apple clang 21, -O0 (debug), 3.13.0, precompiled header: 809 ms against 1,037 ms with 3.12.0 (&#8722;22%)</title></path>
<text class="nj-charts-val" x="240.667" y="150.5" text-anchor="end">&#8722;22%</text>
<path class="nj-charts-c3" d="M320.833 155 H327.083 Q331.083 155 331.083 159 V162 Q331.083 166 327.083 166 H320.833 Z"><title>server_config, Apple clang 21, -O0 (debug), 3.13.0, module: 1,072 ms against 1,037 ms with 3.12.0 (+3%)</title></path>
<text class="nj-charts-val" x="336.083" y="164.5">+3%</text>
<text class="nj-charts-panel" x="8" y="198">Apple clang 21, -O2</text>
<line class="nj-charts-grid" x1="184.167" y1="204" x2="184.167" y2="300"/>
<line class="nj-charts-grid" x1="252.5" y1="204" x2="252.5" y2="300"/>
<line class="nj-charts-grid" x1="389.167" y1="204" x2="389.167" y2="300"/>
<line class="nj-charts-grid" x1="457.5" y1="204" x2="457.5" y2="300"/>
<line class="nj-charts-grid" x1="525.833" y1="204" x2="525.833" y2="300"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="231" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M320.833 208 H480.833 Q484.833 208 484.833 212 V215 Q484.833 219 480.833 219 H320.833 Z"><title>count_numbers, Apple clang 21, -O2, 3.13.0: 1,992 ms against 1,348 ms with 3.12.0 (+48%)</title></path>
<text class="nj-charts-val" x="489.833" y="217.5">+48%</text>
<path class="nj-charts-c1" d="M320.833 222 H327.083 Q331.083 222 331.083 226 V229 Q331.083 233 327.083 233 H320.833 Z"><title>count_numbers, Apple clang 21, -O2, 3.13.0, precompiled header: 1,391 ms against 1,348 ms with 3.12.0 (+3%)</title></path>
<text class="nj-charts-val" x="336.083" y="231.5">+3%</text>
<path class="nj-charts-c3" d="M320.833 236 H388.583 Q392.583 236 392.583 240 V243 Q392.583 247 388.583 247 H320.833 Z"><title>count_numbers, Apple clang 21, -O2, 3.13.0, module: 1,637 ms against 1,348 ms with 3.12.0 (+21%)</title></path>
<text class="nj-charts-val" x="397.583" y="245.5">+21%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="280" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M320.833 257 H474 Q478 257 478 261 V264 Q478 268 474 268 H320.833 Z"><title>server_config, Apple clang 21, -O2, 3.13.0: 2,412 ms against 1,647 ms with 3.12.0 (+46%)</title></path>
<text class="nj-charts-val" x="483" y="266.5">+46%</text>
<path class="nj-charts-c1" d="M320.833 271 H361.25 Q365.25 271 365.25 275 V278 Q365.25 282 361.25 282 H320.833 Z"><title>server_config, Apple clang 21, -O2, 3.13.0, precompiled header: 1,854 ms against 1,647 ms with 3.12.0 (+13%)</title></path>
<text class="nj-charts-val" x="370.25" y="280.5">+13%</text>
<path class="nj-charts-c3" d="M320.833 285 H398.833 Q402.833 285 402.833 289 V292 Q402.833 296 398.833 296 H320.833 Z"><title>server_config, Apple clang 21, -O2, 3.13.0, module: 2,047 ms against 1,647 ms with 3.12.0 (+24%)</title></path>
<text class="nj-charts-val" x="407.833" y="294.5">+24%</text>
<text class="nj-charts-panel" x="8" y="328">G&#8203;CC 16, -O0 (debug)</text>
<line class="nj-charts-grid" x1="184.167" y1="334" x2="184.167" y2="430"/>
<line class="nj-charts-grid" x1="252.5" y1="334" x2="252.5" y2="430"/>
<line class="nj-charts-grid" x1="389.167" y1="334" x2="389.167" y2="430"/>
<line class="nj-charts-grid" x1="457.5" y1="334" x2="457.5" y2="430"/>
<line class="nj-charts-grid" x1="525.833" y1="334" x2="525.833" y2="430"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="361" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M320.833 338 H535.5 Q539.5 338 539.5 342 V345 Q539.5 349 535.5 349 H320.833 Z"><title>count_numbers, G&#8203;CC 16, -O0 (debug), 3.13.0: 2,490 ms against 1,514 ms with 3.12.0 (+64%)</title></path>
<text class="nj-charts-val" x="544.5" y="347.5">+64%</text>
<path class="nj-charts-c1" d="M320.833 352 H351 Q355 352 355 356 V359 Q355 363 351 363 H320.833 Z"><title>count_numbers, G&#8203;CC 16, -O0 (debug), 3.13.0, precompiled header: 1,667 ms against 1,514 ms with 3.12.0 (+10%)</title></path>
<text class="nj-charts-val" x="360" y="361.5">+10%</text>
<path class="nj-charts-c3" d="M320.833 366 H347.583 Q351.583 366 351.583 370 V373 Q351.583 377 347.583 377 H320.833 Z"><title>count_numbers, G&#8203;CC 16, -O0 (debug), 3.13.0, module: 1,652 ms against 1,514 ms with 3.12.0 (+9%)</title></path>
<text class="nj-charts-val" x="356.583" y="375.5">+9%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="410" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M320.833 387 H487.667 Q491.667 387 491.667 391 V394 Q491.667 398 487.667 398 H320.833 Z"><title>server_config, G&#8203;CC 16, -O0 (debug), 3.13.0: 2,926 ms against 1,948 ms with 3.12.0 (+50%)</title></path>
<text class="nj-charts-val" x="496.667" y="396.5">+50%</text>
<path class="nj-charts-c1" d="M320.833 401 H361.25 Q365.25 401 365.25 405 V408 Q365.25 412 361.25 412 H320.833 Z"><title>server_config, G&#8203;CC 16, -O0 (debug), 3.13.0, precompiled header: 2,192 ms against 1,948 ms with 3.12.0 (+13%)</title></path>
<text class="nj-charts-val" x="370.25" y="410.5">+13%</text>
<path class="nj-charts-c3" d="M320.833 415 H361.25 Q365.25 415 365.25 419 V422 Q365.25 426 361.25 426 H320.833 Z"><title>server_config, G&#8203;CC 16, -O0 (debug), 3.13.0, module: 2,208 ms against 1,948 ms with 3.12.0 (+13%)</title></path>
<text class="nj-charts-val" x="370.25" y="424.5">+13%</text>
<text class="nj-charts-panel" x="8" y="458">G&#8203;CC 16, -O2</text>
<line class="nj-charts-grid" x1="184.167" y1="464" x2="184.167" y2="560"/>
<line class="nj-charts-grid" x1="252.5" y1="464" x2="252.5" y2="560"/>
<line class="nj-charts-grid" x1="389.167" y1="464" x2="389.167" y2="560"/>
<line class="nj-charts-grid" x1="457.5" y1="464" x2="457.5" y2="560"/>
<line class="nj-charts-grid" x1="525.833" y1="464" x2="525.833" y2="560"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="491" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M320.833 468 H528.667 Q532.667 468 532.667 472 V475 Q532.667 479 528.667 479 H320.833 Z"><title>count_numbers, G&#8203;CC 16, -O2, 3.13.0: 3,653 ms against 2,254 ms with 3.12.0 (+62%)</title></path>
<text class="nj-charts-val" x="537.667" y="477.5">+62%</text>
<path class="nj-charts-c1" d="M320.833 482 H409.083 Q413.083 482 413.083 486 V489 Q413.083 493 409.083 493 H320.833 Z"><title>count_numbers, G&#8203;CC 16, -O2, 3.13.0, precompiled header: 2,863 ms against 2,254 ms with 3.12.0 (+27%)</title></path>
<text class="nj-charts-val" x="418.083" y="491.5">+27%</text>
<path class="nj-charts-c3" d="M320.833 496 H409.083 Q413.083 496 413.083 500 V503 Q413.083 507 409.083 507 H320.833 Z"><title>count_numbers, G&#8203;CC 16, -O2, 3.13.0, module: 2,854 ms against 2,254 ms with 3.12.0 (+27%)</title></path>
<text class="nj-charts-val" x="418.083" y="505.5">+27%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="540" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M320.833 517 H501.333 Q505.333 517 505.333 521 V524 Q505.333 528 501.333 528 H320.833 Z"><title>server_config, G&#8203;CC 16, -O2, 3.13.0: 4,589 ms against 2,984 ms with 3.12.0 (+54%)</title></path>
<text class="nj-charts-val" x="510.333" y="526.5">+54%</text>
<path class="nj-charts-c1" d="M320.833 531 H422.75 Q426.75 531 426.75 535 V538 Q426.75 542 422.75 542 H320.833 Z"><title>server_config, G&#8203;CC 16, -O2, 3.13.0, precompiled header: 3,913 ms against 2,984 ms with 3.12.0 (+31%)</title></path>
<text class="nj-charts-val" x="431.75" y="540.5">+31%</text>
<path class="nj-charts-c3" d="M320.833 545 H422.75 Q426.75 545 426.75 549 V552 Q426.75 556 422.75 556 H320.833 Z"><title>server_config, G&#8203;CC 16, -O2, 3.13.0, module: 3,897 ms against 2,984 ms with 3.12.0 (+31%)</title></path>
<text class="nj-charts-val" x="431.75" y="554.5">+31%</text>
<line class="nj-charts-ref" x1="320.833" y1="52" x2="320.833" y2="574"/>
<text class="nj-charts-tick" x="184.167" y="590">&#8722;40%</text>
<text class="nj-charts-tick" x="252.5" y="590">&#8722;20%</text>
<text class="nj-charts-tick" x="320.833" y="590">0</text>
<text class="nj-charts-tick" x="389.167" y="590">+20%</text>
<text class="nj-charts-tick" x="457.5" y="590">+40%</text>
<text class="nj-charts-tick" x="525.833" y="590">+60%</text>
<text class="nj-charts-tick" x="355" y="608">compile time compared with 3.12.0, less is better</text>
</svg>

</div>

<p class="nj-caption" markdown>How much longer or shorter each program takes to compile than with 3.12.0, less is
better: Apple clang 21 and GCC 16.2, CPU time of the compiler, median of 5 interleaved runs, C++20, Apple M1 Max. The
one-off cost of building the precompiled header or the module is not included. Hover over a bar for the time in
milliseconds; [Appendix G](#g-how-we-measured) has all times, the programs, and the commands.</p>

3.13.0 takes 41–64% longer to compile these programs. A good part of that is reading the header, and a precompiled
header or a module does that once instead of in every translation unit:

- **In debug builds,** which are what you wait for while you edit, a precompiled 3.13.0 compiles faster than 3.12.0 with
  Apple clang, and within 10–13% of it with GCC.
- **In optimized builds,** less of the increase goes away, because the optimizer still works through all the code a
  program instantiates. A precompiled header or a module wins back 42–93% of it.
- **The one-off cost** is 0.9 s (Apple clang) or 2.5 s (GCC) to build the precompiled header, and 1.5–1.6 s or 2.4 s to
  build the module, once per set of compiler flags. A precompiled header pays for itself after two to four translation
  units, a module after three to five.
- **Modules have caveats.** Apple clang needs `-fcxx-modules`, [module support](../../features/modules.md) still depends
  heavily on the compiler version, and macros don't cross a module boundary: with `import nlohmann.json;`, the
  `NLOHMANN_DEFINE_TYPE_*` macros aren't available, which is why `server_config` writes `to_json()` and `from_json()` by
  hand.

The [compile-time page](../../integration/compile_times.md) measures these and the other options, such as including
`<nlohmann/json_fwd.hpp>` in headers that only name `json`, and
[`JSON_NO_AUTOMATIC_UDLS`](../../api/macros/json_no_automatic_udls.md). We did not measure binary size or peak memory.

## Summing up

Hardly any of the techniques in this post are new. What we think made the difference is their combination, under the
conditions of a header-only C++11 library whose API and output had to stay the same.

## Thanks

Most of what is in this post was invented by other people.

**Code we adapted.** The library contains code adapted from these four projects. We use it under the MIT License, and
the source files that contain it carry the authors' copyright lines and say what was taken; the
[README](https://github.com/nlohmann/json#license) lists them too.

- [fast_float](https://github.com/fastfloat/fast_float) (Apache-2.0, MIT, or BSL-1.0) by Daniel Lemire and contributors:
  the Eisel-Lemire algorithm, its table of powers of five, its digit comparison for long numbers, and its parsing of
  eight digits at a time (N. Mushtak and D. Lemire, ["Fast number parsing without
  fallback"](https://arxiv.org/abs/2212.06644), 2023). W. D. Clinger for the [fast
  path](https://doi.org/10.1145/93542.93557), M. Eisel for the algorithm.
- [Żmij](https://github.com/vitaut/zmij) (MIT) by Victor Zverovich, with the digit conversion of Xiang JunBo, the NEON
  sequence and compressed powers of ten of Dougall Johnson, and the SSE support of Tobias Schlüter: ported to C++11.
- [simdjson](https://github.com/simdjson/simdjson) (Apache-2.0 or MIT) by Daniel Lemire, Geoff Langdale, John Keiser,
  and contributors: the "lookup4" UTF-8 check and its tables (J. Keiser and D. Lemire, ["Validating UTF-8 In Less Than
  One Instruction Per Byte"](https://arxiv.org/abs/2010.03090), 2021), in `json.hpp`'s lexer and in `json_view.hpp`.
- [yyjson](https://github.com/ibireme/yyjson) (MIT) by YaoYuan: table-driven `\u` decoding and the unrolled checks at
  fixed offsets in `json_view.hpp`'s parser.

**Ideas we took.** From these we took the idea, not their code, in the order they appear above:

- [serde_json](https://github.com/serde-rs/json) (MIT or Apache-2.0): deriving positions from the offset only on error.
- Sean Eron Anderson's [Bit Twiddling Hacks](https://graphics.stanford.edu/~seander/bithacks.html) (snippets in the
  public domain): the zero-byte test behind every word-at-a-time scan.
- [Glaze](https://github.com/stephenberry/glaze) (MIT): skipping indentation in 8-byte steps (`skip_matching_ws`).
- [SQLite](https://sqlite.org) (public domain): writing short strings with a table loop, as its `jsonAppendString()`
  does.
- [orjson](https://github.com/ijl/orjson) (Apache-2.0 or MIT; its escape table MPL-2.0) and
  [sonic-rs](https://github.com/cloudwego/sonic-rs) (Apache-2.0), from which orjson adapted it: escape sequences as
  fixed-size table rows (`QUOTE_TAB`).
- [simdjson](https://github.com/simdjson/simdjson)'s tape and [yyjson](https://github.com/ibireme/yyjson)'s 16-byte
  immutable document: a flat index in document order instead of a tree.
- [Boost.JSON](https://github.com/boostorg/json) (BSL-1.0): switching to a hash table for large objects.
- [RapidJSON](https://github.com/Tencent/rapidjson) (MIT): recursion as the default, iterative parsing as an option.

I thank the people who sent or shaped pull requests:

- [@gregmarr](https://github.com/gregmarr) reviewed most of them and suggested the sized-sentinel fast path, the peek
  design for exact stream positions, one SIMD switch for the whole library, and the vector check of `json_view`'s
  strings on edit;
- [@veselink1](https://github.com/veselink1) and [@michaelsam94](https://github.com/michaelsam94) wrote the allocator
  and exception-safety fixes for the destructor that 3.13.0 [took over][5762]; the non-recursive destructor itself goes
  back to [a pull request](https://github.com/nlohmann/json/pull/1436) by [@nickaein](https://github.com/nickaein) in
  2019;
- [@commit-msuyog](https://github.com/commit-msuyog) gave the 128-bit multiplication behind Eisel-Lemire MSVC
  intrinsics;
- [@ayush-singh-0601](https://github.com/ayush-singh-0601) started the fix for deep values in the binary writers;
- [@avionicharshit-byte](https://github.com/avionicharshit-byte) made `diff()` linear for shrinking arrays;
- [@mvanslobbe](https://github.com/mvanslobbe) sped up the parser's separator check;
- [@alexprabhat99](https://github.com/alexprabhat99) removed the temporary values behind CBOR and MessagePack object
  keys.

`twitter.json`, `citm_catalog.json` and `canada.json` come from Milo Yip's
[nativejson-benchmark](https://github.com/miloyip/nativejson-benchmark) (MIT).

## Appendix

### A. Test files

| file | size | what it is | what makes it hard |
| --- | --: | --- | --- |
| `twitter.json` | 632 KB | 100 tweets from Twitter's search API, with their users | strings: 58% of the bytes are keys and strings, 15% of the bytes are non-ASCII (almost all of it Japanese text), and 13,345 keys |
| `citm_catalog.json` | 1.7 MB | a concert hall's catalog of events, performances and seat categories, in French | structure: 21,388 small objects and arrays, 14,392 integers, keys that average 8 bytes, and 71% whitespace from indentation |
| `canada.json` | 2.3 MB | the outline of Canada in GeoJSON | numbers: 111,080 floating-point coordinates, most with 16 or 17 significant digits, in 56,045 arrays, and almost no whitespace |
| `jeopardy.json` | 56 MB | 216,930 Jeopardy! questions as one array of objects | size: 1.5 million short strings in objects of 7 members; far larger than the CPU caches |

<p class="nj-table-caption" markdown>The test files. The first three are from Milo Yip's
[nativejson-benchmark](https://github.com/miloyip/nativejson-benchmark). The counts are of the parsed values; the share
of whitespace, string, and non-ASCII bytes is of the file as distributed. Several changes target the indentation of
`citm_catalog.json`: in the timeline benchmark, a minified copy of it parses 1.9× as fast as with 3.12.0, against 3.4×
for the file as distributed.</p>

### B. 3.12.0 against 3.13.0

The rows of the first chart:

| workload | 3.12.0 | 3.13.0 | speedup | Intel |
| --- | --: | --: | --: | --: |
| `json::parse()` of `twitter.json` | 3.19 ms | 0.902 ms | 3.5× | 2.9× |
| `json::parse()` of `citm_catalog.json` | 7.31 ms | 1.45 ms | 5.0× | 4.0× |
| `json::parse()` of `canada.json` | 15.1 ms | 3.73 ms | 4.0× | 7.1× |
| `json::parse()` of `canada.json`, indented by 4 spaces | 33.7 ms | 4.55 ms | 7.4× | 8.5× |
| `ordered_json::parse()` of `citm_catalog.json` | 10.9 ms | 1.34 ms | 8.1× | 8.2× |
| `json::parse()` of `twitter.json` from an `std::ifstream` | 3.35 ms | 1.36 ms | 2.5× | 2.3× |
| `json::parse()` of `citm_catalog.json` from a `FILE*` | 34.8 ms | 2.34 ms | 14.9× | 10.3× |
| `json::accept()` of `citm_catalog.json` | 6.38 ms | 0.474 ms | 13.5× | 14.6× |
| `dump()` of `twitter.json` | 1.40 ms | 0.212 ms | 6.6× | 6.0× |
| `dump()` of `canada.json` | 6.69 ms | 2.30 ms | 2.9× | 3.4× |
| `dump(4)` of `citm_catalog.json` | 1.93 ms | 0.415 ms | 4.6× | 3.9× |
| `to_cbor()` of `twitter.json` | 0.638 ms | 0.140 ms | 4.5× | 6.6× |
| `from_cbor()` of `twitter.json` from memory | 3.05 ms | 0.865 ms | 3.5× | 3.3× |
| `from_cbor()` of `twitter.json` from a `FILE*` | 9.84 ms | 1.06 ms | 9.3× | 8.6× |
| `diff()` of `canada.json` with every eighth scalar changed | 38.1 ms | 3.74 ms | 10.2× | 11.3× |
| iterating over every value of `canada.json` | 0.871 ms | 0.427 ms | 2.0× | 1.91× |
| copying `citm_catalog.json` and destroying the copy | 1.62 ms | 1.47 ms | 1.10× | 1.09× |
| `==` of `citm_catalog.json` and a copy | 0.258 ms | 0.255 ms | 1.01× | 0.90× |

<p class="nj-table-caption" markdown>Time per call with 3.12.0 and 3.13.0, Google Benchmark suite on an Apple M1 Max,
median of 12 runs; the speedup is the old time divided by the new one. The Intel column is the speedup on the Intel
MacBook Pro of [Appendix G](#g-how-we-measured). The parse rows do not include destroying the result (the suite pauses
the timer for that).</p>

??? info "All 184 benchmarks of the suite"

    | benchmark | 3.12.0 | 3.13.0 | speedup | Intel |
    | --- | --: | --: | --: | --: |
    | `Accept/canada` | 12.7 ms | 1.32 ms | 9.59× | 27.3× |
    | `Accept/citm_catalog` | 6.38 ms | 474 µs | 13.5× | 14.6× |
    | `Accept/floats` | 113 ms | 17.2 ms | 6.60× | 17.6× |
    | `Accept/jeopardy` | 217 ms | 27.7 ms | 7.81× | 11.7× |
    | `Accept/signed_ints` | 115 ms | 23.3 ms | 4.94× | 6.08× |
    | `Accept/small_signed_ints` | 56.3 ms | 13.2 ms | 4.25× | 5.86× |
    | `Accept/twitter` | 2.47 ms | 233 µs | 10.6× | 15.4× |
    | `Accept/unsigned_ints` | 114 ms | 22.9 ms | 4.99× | 6.31× |
    | `BinaryToCbor/1024` | 310 ns | 104 ns | 3.00× | 3.80× |
    | `BinaryToCbor/128` | 255 ns | 114 ns | 2.24× | 2.23× |
    | `BinaryToCbor/16384` | 982 ns | 411 ns | 2.39× | 3.41× |
    | `BinaryToCbor/16` | 245 ns | 48.3 ns | 5.08× | 6.14× |
    | `BinaryToCbor/2048` | 330 ns | 122 ns | 2.70× | 3.64× |
    | `BinaryToCbor/256` | 276 ns | 89.5 ns | 3.08× | 3.19× |
    | `BinaryToCbor/32768` | 1.58 µs | 801 ns | 1.97× | 1.89× |
    | `BinaryToCbor/32` | 255 ns | 49.7 ns | 5.13× | 6.07× |
    | `BinaryToCbor/4096` | 408 ns | 169 ns | 2.41× | 3.51× |
    | `BinaryToCbor/512` | 293 ns | 98.3 ns | 2.98× | 3.00× |
    | `BinaryToCbor/64` | 258 ns | 83.4 ns | 3.09× | 3.73× |
    | `BinaryToCbor/8192` | 514 ns | 248 ns | 2.07× | 3.31× |
    | `BinaryToCbor/8` | 247 ns | 48.7 ns | 5.07× | 6.07× |
    | `Copy/canada` | 3.67 ms | 2.92 ms | 1.26× | 1.19× |
    | `Copy/citm_catalog` | 1.62 ms | 1.47 ms | 1.10× | 1.09× |
    | `Copy/twitter` | 800 µs | 726 µs | 1.10× | 1.08× |
    | `CopyAssign/canada` | 3.73 ms | 2.95 ms | 1.26× | 1.18× |
    | `CopyAssign/citm_catalog` | 1.66 ms | 1.50 ms | 1.10× | 1.14× |
    | `CopyAssign/twitter` | 810 µs | 768 µs | 1.05× | 1.06× |
    | `CopyOnly/canada` | 1.53 ms | 1.53 ms | 1.00× | 0.985× |
    | `CopyOnly/citm_catalog` | 745 µs | 795 µs | 0.938× | 0.951× |
    | `CopyOnly/twitter` | 398 µs | 411 µs | 0.969× | 0.996× |
    | `CopyRing/canada` | 3.73 ms | 2.94 ms | 1.27× | 1.16× |
    | `CopyRing/citm_catalog` | 1.71 ms | 1.55 ms | 1.10× | 1.20× |
    | `CopyRing/twitter` | 859 µs | 799 µs | 1.07× | 1.11× |
    | `DestroyOnly/canada` | 2.14 ms | 1.38 ms | 1.55× | 1.36× |
    | `DestroyOnly/citm_catalog` | 879 µs | 679 µs | 1.29× | 1.20× |
    | `DestroyOnly/twitter` | 401 µs | 326 µs | 1.23× | 1.15× |
    | `Diff/canada` | 38.1 ms | 3.74 ms | 10.2× | 11.3× |
    | `Diff/citm_catalog` | 6.81 ms | 1.09 ms | 6.27× | 7.92× |
    | `Diff/twitter` | 4.86 ms | 640 µs | 7.59× | 8.66× |
    | `Dump/canada / -` | 6.69 ms | 2.30 ms | 2.91× | 3.36× |
    | `Dump/canada / 4` | 8.86 ms | 3.03 ms | 2.92× | 2.99× |
    | `Dump/citm_catalog / -` | 1.38 ms | 292 µs | 4.74× | 4.06× |
    | `Dump/citm_catalog / 4` | 1.93 ms | 415 µs | 4.64× | 3.88× |
    | `Dump/floats / -` | 63.1 ms | 23.6 ms | 2.67× | 2.60× |
    | `Dump/floats / 4` | 71.0 ms | 24.6 ms | 2.89× | 2.77× |
    | `Dump/jeopardy / -` | 201 ms | 31.2 ms | 6.44× | 3.68× |
    | `Dump/jeopardy / 4` | 219 ms | 34.5 ms | 6.35× | 2.59× |
    | `Dump/signed_ints / -` | 23.6 ms | 10.7 ms | 2.21× | 1.46× |
    | `Dump/signed_ints / 4` | 31.8 ms | 11.2 ms | 2.83× | 2.00× |
    | `Dump/small_signed_ints / -` | 17.8 ms | 7.93 ms | 2.25× | 1.78× |
    | `Dump/small_signed_ints / 4` | 24.9 ms | 8.73 ms | 2.85× | 2.10× |
    | `Dump/twitter / -` | 1.40 ms | 212 µs | 6.58× | 5.96× |
    | `Dump/twitter / 4` | 1.58 ms | 249 µs | 6.36× | 5.47× |
    | `Dump/unsigned_ints / -` | 23.5 ms | 8.05 ms | 2.91× | 1.58× |
    | `Dump/unsigned_ints / 4` | 31.7 ms | 8.42 ms | 3.76× | 2.17× |
    | `Equal/canada` | 456 µs | 333 µs | 1.37× | 1.23× |
    | `Equal/citm_catalog` | 258 µs | 255 µs | 1.01× | 0.896× |
    | `Equal/twitter` | 137 µs | 128 µs | 1.07× | 1.03× |
    | `Flatten/canada` | 28.5 ms | 11.3 ms | 2.52× | 2.61× |
    | `Flatten/citm_catalog` | 6.40 ms | 2.99 ms | 2.14× | 2.45× |
    | `Flatten/twitter` | 3.48 ms | 2.04 ms | 1.70× | 2.18× |
    | `FlattenOrdered/citm_catalog` | 255 ms | 1.40 ms | 182× | 211× |
    | `FlattenOrdered/twitter` | 49.6 ms | 863 µs | 57.6× | 55.4× |
    | `FromBinaryBuffer/bjdata / canada` | 8.10 ms | 4.08 ms | 1.99× | 2.06× |
    | `FromBinaryBuffer/bjdata / twitter` | 3.13 ms | 873 µs | 3.58× | 3.13× |
    | `FromBinaryBuffer/bjdata_optimized / canada` | 8.58 ms | 2.41 ms | 3.56× | 3.51× |
    | `FromBinaryBuffer/bjdata_optimized / twitter` | 3.13 ms | 866 µs | 3.61× | 3.16× |
    | `FromBinaryBuffer/bson / canada` | 9.28 ms | 4.35 ms | 2.14× | 2.13× |
    | `FromBinaryBuffer/bson / citm_catalog` | 3.87 ms | 1.59 ms | 2.44× | 2.64× |
    | `FromBinaryBuffer/bson / twitter` | 3.08 ms | 892 µs | 3.45× | 3.24× |
    | `FromBinaryBuffer/cbor / canada` | 8.26 ms | 2.10 ms | 3.93× | 3.87× |
    | `FromBinaryBuffer/cbor / citm_catalog` | 3.69 ms | 1.34 ms | 2.76× | 3.03× |
    | `FromBinaryBuffer/cbor / floats` | 28.9 ms | 5.39 ms | 5.37× | 3.66× |
    | `FromBinaryBuffer/cbor / jeopardy` | 354 ms | 101 ms | 3.51× | 3.80× |
    | `FromBinaryBuffer/cbor / signed_ints` | 35.6 ms | 9.76 ms | 3.64× | 2.53× |
    | `FromBinaryBuffer/cbor / twitter` | 3.05 ms | 865 µs | 3.52× | 3.25× |
    | `FromBinaryBuffer/msgpack / canada` | 8.24 ms | 2.10 ms | 3.93× | 3.92× |
    | `FromBinaryBuffer/msgpack / citm_catalog` | 3.71 ms | 1.29 ms | 2.88× | 3.07× |
    | `FromBinaryBuffer/msgpack / jeopardy` | 356 ms | 93.7 ms | 3.80× | 3.98× |
    | `FromBinaryBuffer/msgpack / twitter` | 3.03 ms | 831 µs | 3.65× | 3.27× |
    | `FromBinaryBuffer/ubjson / canada` | 8.10 ms | 4.14 ms | 1.96× | 2.12× |
    | `FromBinaryBuffer/ubjson / citm_catalog` | 3.84 ms | 1.63 ms | 2.36× | 2.57× |
    | `FromBinaryBuffer/ubjson / jeopardy` | 366 ms | 99.4 ms | 3.68× | 3.71× |
    | `FromBinaryBuffer/ubjson / twitter` | 3.12 ms | 872 µs | 3.58× | 3.17× |
    | `FromBinaryBuffer/ubjson_optimized / canada` | 8.45 ms | 2.38 ms | 3.55× | 3.53× |
    | `FromBinaryBuffer/ubjson_optimized / twitter` | 3.10 ms | 860 µs | 3.61× | 3.16× |
    | `FromBinaryFile/bjdata / twitter` | 10.4 ms | 1.46 ms | 7.12× | 7.22× |
    | `FromBinaryFile/bson / twitter` | 10.2 ms | 1.23 ms | 8.30× | 8.17× |
    | `FromBinaryFile/cbor / canada` | 14.2 ms | 2.42 ms | 5.89× | 5.71× |
    | `FromBinaryFile/cbor / twitter` | 9.84 ms | 1.06 ms | 9.31× | 8.65× |
    | `FromBinaryFile/ubjson / canada` | 13.5 ms | 6.35 ms | 2.13× | 2.50× |
    | `FromBinaryFile/ubjson / twitter` | 10.4 ms | 1.44 ms | 7.20× | 7.26× |
    | `FromBinaryShape/containers / bjdata` | 14.1 ms | 7.07 ms | 1.99× | 1.98× |
    | `FromBinaryShape/containers / bson` | 16.6 ms | 7.72 ms | 2.15× | 2.14× |
    | `FromBinaryShape/containers / cbor` | 13.8 ms | 3.95 ms | 3.49× | 3.56× |
    | `FromBinaryShape/containers / msgpack` | 13.8 ms | 3.95 ms | 3.48× | 3.56× |
    | `FromBinaryShape/containers / ubjson_optimized` | 14.7 ms | 4.44 ms | 3.32× | 3.23× |
    | `FromBinaryShape/containers / ubjson` | 14.0 ms | 7.04 ms | 1.99× | 2.00× |
    | `FromBinaryShape/nested / bjdata` | 95.6 µs | 37.9 µs | 2.52× | 2.56× |
    | `FromBinaryShape/nested / bson` | 102 µs | 42.2 µs | 2.41× | 2.53× |
    | `FromBinaryShape/nested / cbor` | 93.7 µs | 35.2 µs | 2.66× | 2.68× |
    | `FromBinaryShape/nested / msgpack` | 92.2 µs | 34.8 µs | 2.65× | 2.65× |
    | `FromBinaryShape/nested / ubjson` | 96.1 µs | 37.9 µs | 2.53× | 2.61× |
    | `FromBinaryShape/scalars / bjdata` | 24.5 ms | 11.2 ms | 2.19× | 2.19× |
    | `FromBinaryShape/scalars / cbor` | 25.6 ms | 5.56 ms | 4.60× | 3.72× |
    | `FromBinaryShape/scalars / msgpack` | 24.3 ms | 5.38 ms | 4.52× | 3.59× |
    | `FromBinaryShape/scalars / ubjson` | 24.6 ms | 11.1 ms | 2.21× | 2.01× |
    | `FromBinaryShape/singles / msgpack` | 9.80 ms | 3.84 ms | 2.55× | 2.75× |
    | `FromBinaryShape/singles / cbor` | 9.80 ms | 3.85 ms | 2.55× | 2.69× |
    | `FromCborChunkedString/10000 chunks` | 90.1 µs | 61.2 µs | 1.47× | 1.45× |
    | `FromMsgpack/canada` | 14.4 ms | 2.41 ms | 5.99× | 5.59× |
    | `FromMsgpack/citm_catalog` | 8.92 ms | 1.65 ms | 5.40× | 5.81× |
    | `FromMsgpack/floats` | 59.5 ms | 27.9 ms | 2.13× | 2.87× |
    | `FromMsgpack/jeopardy` | 1.14 s | 112 ms | 10.2× | 10.4× |
    | `FromMsgpack/signed_ints` | 62.3 ms | 32.7 ms | 1.91× | 2.46× |
    | `FromMsgpack/small_signed_ints` | 62.9 ms | 33.7 ms | 1.86× | 2.42× |
    | `FromMsgpack/twitter` | 9.92 ms | 1000 µs | 9.92× | 8.95× |
    | `FromMsgpack/unsigned_ints` | 55.6 ms | 28.1 ms | 1.98× | 2.83× |
    | `GetArray<std::array<int, 1000>>` | 2.23 µs | 640 ns | 3.49× | 5.78× |
    | `GetArray<std::deque<int>>` | 8.12 µs | 1.16 µs | 6.97× | 4.40× |
    | `GetArray<std::set<int>>` | 58.2 µs | 41.5 µs | 1.40× | 1.33× |
    | `GetArray<std::vector<int>>` | 6.67 µs | 668 ns | 9.98× | 4.00× |
    | `GetMap/citm_catalog` | 3.40 ms | 2.43 ms | 1.40× | 1.49× |
    | `GetVectorDouble/floats` | 6.68 ms | 659 µs | 10.1× | 2.93× |
    | `GetVectorInt/signed_ints` | 8.00 ms | 3.39 ms | 2.36× | 1.96× |
    | `Iterate/canada` | 871 µs | 427 µs | 2.04× | 1.91× |
    | `Iterate/citm_catalog` | 299 µs | 147 µs | 2.04× | 1.62× |
    | `Iterate/twitter` | 87.8 µs | 57.1 µs | 1.54× | 1.33× |
    | `JsonPointerAt/citm_catalog` | 1.84 ms | 1.15 ms | 1.60× | 1.45× |
    | `JsonPointerAt/twitter` | 791 µs | 593 µs | 1.33× | 1.11× |
    | `JsonPointerContains/citm_catalog` | 2.70 ms | 1.24 ms | 2.17× | 2.37× |
    | `JsonPointerContains/twitter` | 1.29 ms | 610 µs | 2.12× | 1.97× |
    | `JsonPointerParse/citm_catalog` | 5.70 ms | 2.22 ms | 2.57× | 3.64× |
    | `JsonPointerParse/twitter` | 2.45 ms | 1.00 ms | 2.45× | 3.12× |
    | `JsonPointerToString/citm_catalog` | 6.58 ms | 1.91 ms | 3.45× | 4.29× |
    | `JsonPointerToString/twitter` | 2.14 ms | 812 µs | 2.63× | 2.64× |
    | `ParseFILE/canada` | 52.3 ms | 5.95 ms | 8.80× | 8.91× |
    | `ParseFILE/citm_catalog` | 34.8 ms | 2.34 ms | 14.9× | 10.3× |
    | `ParseFILE/twitter` | 13.6 ms | 1.31 ms | 10.4× | 7.95× |
    | `ParseFile/canada` | 17.4 ms | 6.24 ms | 2.80× | 4.76× |
    | `ParseFile/citm_catalog` | 7.73 ms | 2.44 ms | 3.17× | 2.95× |
    | `ParseFile/floats` | 128 ms | 48.2 ms | 2.66× | 5.72× |
    | `ParseFile/jeopardy` | 330 ms | 158 ms | 2.09× | 2.18× |
    | `ParseFile/signed_ints` | 126 ms | 46.0 ms | 2.74× | 3.23× |
    | `ParseFile/small_signed_ints` | 63.7 ms | 33.2 ms | 1.92× | 2.56× |
    | `ParseFile/twitter` | 3.35 ms | 1.36 ms | 2.47× | 2.35× |
    | `ParseFile/unsigned_ints` | 122 ms | 47.4 ms | 2.57× | 3.07× |
    | `ParseIndented/canada / 4` | 33.7 ms | 4.55 ms | 7.40× | 8.52× |
    | `ParseIndented/citm_catalog / 4` | 7.26 ms | 1.46 ms | 4.96× | 4.06× |
    | `ParseIndented/jeopardy / 4` | 337 ms | 113 ms | 2.97× | 2.79× |
    | `ParseIndented/twitter / 4` | 3.59 ms | 956 µs | 3.76× | 2.82× |
    | `ParseStreamValues/ndjson` | 7.13 ms | 3.75 ms | 1.90× | 2.00× |
    | `ParseStreamValues/numbers` | 1.92 ms | 385 µs | 4.99× | 5.90× |
    | `ParseString/canada` | 15.1 ms | 3.73 ms | 4.05× | 7.05× |
    | `ParseString/citm_catalog` | 7.31 ms | 1.45 ms | 5.05× | 4.04× |
    | `ParseString/floats` | 119 ms | 24.5 ms | 4.85× | 9.44× |
    | `ParseString/jeopardy` | 304 ms | 112 ms | 2.72× | 2.73× |
    | `ParseString/signed_ints` | 120 ms | 29.0 ms | 4.15× | 4.36× |
    | `ParseString/small_signed_ints` | 60.7 ms | 17.7 ms | 3.43× | 3.64× |
    | `ParseString/twitter` | 3.19 ms | 902 µs | 3.53× | 2.92× |
    | `ParseString/unsigned_ints` | 119 ms | 28.4 ms | 4.18× | 4.34× |
    | `ParseStringOrdered/canada` | 15.0 ms | 3.77 ms | 3.99× | 7.20× |
    | `ParseStringOrdered/citm_catalog` | 10.9 ms | 1.34 ms | 8.11× | 8.20× |
    | `ParseStringOrdered/jeopardy` | 360 ms | 98.0 ms | 3.68× | 3.82× |
    | `ParseStringOrdered/twitter` | 4.36 ms | 792 µs | 5.50× | 6.07× |
    | `Patch/canada` | 10.0 ms | 3.40 ms | 2.94× | 2.42× |
    | `Patch/citm_catalog` | 2.55 ms | 1.64 ms | 1.56× | 1.41× |
    | `Patch/twitter` | 1.47 ms | 870 µs | 1.69× | 1.47× |
    | `SaxParse/canada` | 12.8 ms | 2.52 ms | 5.08× | 11.6× |
    | `SaxParse/citm_catalog` | 6.40 ms | 652 µs | 9.83× | 9.37× |
    | `SaxParse/twitter` | 2.48 ms | 333 µs | 7.44× | 8.16× |
    | `ToCbor/canada` | 1.37 ms | 559 µs | 2.45× | 2.18× |
    | `ToCbor/citm_catalog` | 1.03 ms | 253 µs | 4.06× | 5.67× |
    | `ToCbor/floats` | 8.90 ms | 1.84 ms | 4.83× | 2.32× |
    | `ToCbor/jeopardy` | 71.6 ms | 20.5 ms | 3.49× | 2.93× |
    | `ToCbor/signed_ints` | 11.3 ms | 2.73 ms | 4.15× | 2.13× |
    | `ToCbor/small_signed_ints` | 10.2 ms | 2.38 ms | 4.30× | 3.00× |
    | `ToCbor/twitter` | 638 µs | 140 µs | 4.54× | 6.63× |
    | `ToCbor/unsigned_ints` | 8.02 ms | 2.74 ms | 2.93× | 1.65× |
    | `ToJsonStrings/copy` | 5.86 ms | 5.59 ms | 1.05× | 1.07× |
    | `ToJsonStrings/move` | 5.84 ms | 3.06 ms | 1.91× | 1.86× |
    | `Unflatten/canada` | 41.2 ms | 11.0 ms | 3.73× | 4.29× |
    | `Unflatten/citm_catalog` | 9.79 ms | 3.61 ms | 2.71× | 3.28× |
    | `Unflatten/twitter` | 4.64 ms | 2.19 ms | 2.12× | 2.34× |

### C. The timeline

The other four workloads we followed:

- `accept()` of `twitter.json`: the lexer alone, since `accept()` only validates and builds nothing;
- `parse()` of `twitter.json` from an `std::ifstream`: reading from a stream instead of a string;
- `dump()` of `canada.json`: writing floating-point numbers;
- `to_cbor()` of `twitter.json`: writing a binary format.

<div class="nj-charts-grid-wrap" markdown>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-accept_twitter nj-blog-tl-accept_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-accept_twitter">accept() twitter.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-accept_twitter-d">accept() twitter.json: speedup over 3.12.0 at each of 387 commits, ending at 10x. Labeled steps, by theme: 4, 1, 4, 4, 2, 2, 1.</desc>
<text class="nj-charts-panel" x="8" y="18">accept() twitter.json</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="172.5" x2="330" y2="172.5"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="176.5">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="137" x2="330" y2="137"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="141">4&#215;</text>
<line class="nj-charts-grid" x1="44" y1="101.5" x2="330" y2="101.5"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="105.5">8&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">16&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.1 45.5,208.1 45.5,207.9 46.2,207.9 46.2,208.0 47.0,208.0 47.0,207.8 47.7,207.8 47.7,207.9 48.4,207.9 48.4,208.0 49.2,208.0 49.2,208.1 49.9,208.1 49.9,208.3 50.7,208.3 50.7,207.3 51.4,207.3 51.4,207.9 52.2,207.9 52.2,208.1 52.9,208.1 52.9,208.0 53.6,208.0 53.6,207.9 54.4,207.9 54.4,207.8 55.1,207.8 55.1,207.9 55.9,207.9 55.9,207.9 56.6,207.9 56.6,207.8 57.3,207.8 57.3,208.1 58.1,208.1 58.1,207.4 58.8,207.4 58.8,208.0 59.6,208.0 59.6,208.0 60.3,208.0 60.3,207.8 61.0,207.8 61.0,207.9 61.8,207.9 61.8,208.0 62.5,208.0 62.5,207.4 63.3,207.4 63.3,207.9 64.0,207.9 64.0,207.7 64.7,207.7 64.7,207.8 65.5,207.8 65.5,208.0 66.2,208.0 66.2,208.0 67.0,208.0 67.0,207.5 67.7,207.5 67.7,207.8 68.5,207.8 68.5,207.7 69.2,207.7 69.2,207.8 69.9,207.8 69.9,208.1 70.7,208.1 70.7,207.8 71.4,207.8 71.4,207.3 72.2,207.3 72.2,207.9 72.9,207.9 72.9,207.4 73.6,207.4 73.6,207.8 74.4,207.8 74.4,207.5 75.1,207.5 75.1,208.1 75.9,208.1 75.9,207.7 76.6,207.7 76.6,207.7 77.3,207.7 77.3,208.1 78.1,208.1 78.1,208.2 78.8,208.2 78.8,207.9 79.6,207.9 79.6,207.8 80.3,207.8 80.3,207.9 81.0,207.9 81.0,207.9 81.8,207.9 81.8,207.6 82.5,207.6 82.5,207.9 83.3,207.9 83.3,207.9 84.0,207.9 84.0,208.0 84.8,208.0 84.8,197.9 85.5,197.9 85.5,198.5 86.2,198.5 86.2,198.7 87.0,198.7 87.0,198.3 87.7,198.3 87.7,198.7 88.5,198.7 88.5,198.0 89.2,198.0 89.2,198.0 89.9,198.0 89.9,198.5 90.7,198.5 90.7,198.3 91.4,198.3 91.4,198.4 92.2,198.4 92.2,198.7 92.9,198.7 92.9,198.0 93.6,198.0 93.6,198.4 94.4,198.4 94.4,198.5 95.1,198.5 95.1,198.7 95.9,198.7 95.9,198.5 96.6,198.5 96.6,198.5 97.3,198.5 97.3,198.4 98.1,198.4 98.1,198.9 98.8,198.9 98.8,198.3 99.6,198.3 99.6,198.5 100.3,198.5 100.3,199.2 101.1,199.2 101.1,198.8 101.8,198.8 101.8,197.9 102.5,197.9 102.5,198.0 103.3,198.0 103.3,198.4 104.0,198.4 104.0,198.7 104.8,198.7 104.8,198.7 105.5,198.7 105.5,198.7 106.2,198.7 106.2,197.9 107.0,197.9 107.0,197.8 107.7,197.8 107.7,198.3 108.5,198.3 108.5,198.5 109.2,198.5 109.2,198.9 109.9,198.9 109.9,198.0 110.7,198.0 110.7,198.3 111.4,198.3 111.4,198.6 112.2,198.6 112.2,198.4 112.9,198.4 112.9,198.6 113.6,198.6 113.6,197.1 114.4,197.1 114.4,198.2 115.1,198.2 115.1,198.3 115.9,198.3 115.9,198.1 116.6,198.1 116.6,198.0 117.4,198.0 117.4,198.0 118.1,198.0 118.1,198.3 118.8,198.3 118.8,198.3 119.6,198.3 119.6,198.1 120.3,198.1 120.3,198.5 121.1,198.5 121.1,198.0 121.8,198.0 121.8,198.0 122.5,198.0 122.5,159.4 123.3,159.4 123.3,159.2 124.0,159.2 124.0,158.7 124.8,158.7 124.8,158.5 125.5,158.5 125.5,159.3 126.2,159.3 126.2,158.9 127.0,158.9 127.0,158.8 127.7,158.8 127.7,159.2 128.5,159.2 128.5,159.3 129.2,159.3 129.2,159.4 129.9,159.4 129.9,158.6 130.7,158.6 130.7,159.3 131.4,159.3 131.4,158.8 132.2,158.8 132.2,159.3 132.9,159.3 132.9,158.4 133.7,158.4 133.7,159.3 134.4,159.3 134.4,158.4 135.1,158.4 135.1,159.3 135.9,159.3 135.9,159.2 136.6,159.2 136.6,158.5 137.4,158.5 137.4,158.8 138.1,158.8 138.1,158.8 138.8,158.8 138.8,159.6 139.6,159.6 139.6,159.2 140.3,159.2 140.3,158.7 141.1,158.7 141.1,159.3 141.8,159.3 141.8,158.5 142.5,158.5 142.5,158.8 143.3,158.8 143.3,158.5 144.0,158.5 144.0,158.4 144.8,158.4 144.8,157.9 145.5,157.9 145.5,159.2 146.2,159.2 146.2,157.9 147.0,157.9 147.0,159.1 147.7,159.1 147.7,159.0 148.5,159.0 148.5,158.7 149.2,158.7 149.2,159.0 150.0,159.0 150.0,158.5 150.7,158.5 150.7,158.1 151.4,158.1 151.4,157.9 152.2,157.9 152.2,158.0 152.9,158.0 152.9,158.4 153.7,158.4 153.7,158.2 154.4,158.2 154.4,158.4 155.1,158.4 155.1,158.5 155.9,158.5 155.9,158.5 156.6,158.5 156.6,158.1 157.4,158.1 157.4,158.8 158.1,158.8 158.1,158.3 158.8,158.3 158.8,158.8 159.6,158.8 159.6,158.5 160.3,158.5 160.3,158.3 161.1,158.3 161.1,157.8 161.8,157.8 161.8,158.2 162.5,158.2 162.5,158.2 163.3,158.2 163.3,158.3 164.0,158.3 164.0,157.2 164.8,157.2 164.8,157.5 165.5,157.5 165.5,157.5 166.3,157.5 166.3,157.8 167.0,157.8 167.0,158.4 167.7,158.4 167.7,158.2 168.5,158.2 168.5,158.1 169.2,158.1 169.2,157.7 170.0,157.7 170.0,157.9 170.7,157.9 170.7,157.5 171.4,157.5 171.4,157.3 172.2,157.3 172.2,158.6 172.9,158.6 172.9,158.2 173.7,158.2 173.7,157.9 174.4,157.9 174.4,158.1 175.1,158.1 175.1,157.3 175.9,157.3 175.9,157.7 176.6,157.7 176.6,158.1 177.4,158.1 177.4,157.9 178.1,157.9 178.1,158.5 178.8,158.5 178.8,157.3 179.6,157.3 179.6,157.8 180.3,157.8 180.3,158.2 181.1,158.2 181.1,157.7 181.8,157.7 181.8,158.3 182.6,158.3 182.6,157.3 183.3,157.3 183.3,158.4 184.0,158.4 184.0,157.9 184.8,157.9 184.8,158.1 185.5,158.1 185.5,157.4 186.3,157.4 186.3,158.0 187.0,158.0 187.0,157.0 187.7,157.0 187.7,157.9 188.5,157.9 188.5,157.6 189.2,157.6 189.2,158.0 190.0,158.0 190.0,158.1 190.7,158.1 190.7,157.9 191.4,157.9 191.4,158.5 192.2,158.5 192.2,158.9 192.9,158.9 192.9,158.7 193.7,158.7 193.7,157.4 194.4,157.4 194.4,157.6 195.2,157.6 195.2,157.7 195.9,157.7 195.9,157.8 196.6,157.8 196.6,158.2 197.4,158.2 197.4,157.8 198.1,157.8 198.1,158.1 198.9,158.1 198.9,158.1 199.6,158.1 199.6,158.5 200.3,158.5 200.3,157.4 201.1,157.4 201.1,158.6 201.8,158.6 201.8,157.4 202.6,157.4 202.6,158.6 203.3,158.6 203.3,158.2 204.0,158.2 204.0,157.9 204.8,157.9 204.8,158.3 205.5,158.3 205.5,157.4 206.3,157.4 206.3,159.3 207.0,159.3 207.0,153.4 207.7,153.4 207.7,153.7 208.5,153.7 208.5,153.7 209.2,153.7 209.2,154.1 210.0,154.1 210.0,154.0 210.7,154.0 210.7,153.9 211.5,153.9 211.5,153.9 212.2,153.9 212.2,153.9 212.9,153.9 212.9,154.3 213.7,154.3 213.7,153.7 214.4,153.7 214.4,153.4 215.2,153.4 215.2,153.6 215.9,153.6 215.9,154.7 216.6,154.7 216.6,154.4 217.4,154.4 217.4,154.4 218.1,154.4 218.1,153.9 218.9,153.9 218.9,154.0 219.6,154.0 219.6,154.1 220.3,154.1 220.3,154.7 221.1,154.7 221.1,154.1 221.8,154.1 221.8,154.1 222.6,154.1 222.6,154.4 223.3,154.4 223.3,154.3 224.0,154.3 224.0,154.0 224.8,154.0 224.8,154.5 225.5,154.5 225.5,141.0 226.3,141.0 226.3,136.5 227.0,136.5 227.0,136.3 227.8,136.3 227.8,133.5 228.5,133.5 228.5,132.5 229.2,132.5 229.2,132.4 230.0,132.4 230.0,133.4 230.7,133.4 230.7,133.4 231.5,133.4 231.5,133.6 232.2,133.6 232.2,133.7 232.9,133.7 232.9,133.2 233.7,133.2 233.7,133.2 234.4,133.2 234.4,133.4 235.2,133.4 235.2,133.8 235.9,133.8 235.9,132.9 236.6,132.9 236.6,133.5 237.4,133.5 237.4,133.0 238.1,133.0 238.1,133.3 238.9,133.3 238.9,133.4 239.6,133.4 239.6,132.5 240.3,132.5 240.3,133.0 241.1,133.0 241.1,133.6 241.8,133.6 241.8,133.2 242.6,133.2 242.6,132.5 243.3,132.5 243.3,133.0 244.1,133.0 244.1,133.6 244.8,133.6 244.8,132.5 245.5,132.5 245.5,132.9 246.3,132.9 246.3,133.2 247.0,133.2 247.0,133.3 247.8,133.3 247.8,132.5 248.5,132.5 248.5,133.5 249.2,133.5 249.2,133.5 250.0,133.5 250.0,132.8 250.7,132.8 250.7,133.0 251.5,133.0 251.5,132.2 252.2,132.2 252.2,132.5 252.9,132.5 252.9,126.4 253.7,126.4 253.7,124.8 254.4,124.8 254.4,124.8 255.2,124.8 255.2,124.6 255.9,124.6 255.9,124.0 256.6,124.0 256.6,124.4 257.4,124.4 257.4,124.3 258.1,124.3 258.1,124.4 258.9,124.4 258.9,124.6 259.6,124.6 259.6,124.9 260.4,124.9 260.4,124.9 261.1,124.9 261.1,123.8 261.8,123.8 261.8,124.2 262.6,124.2 262.6,124.6 263.3,124.6 263.3,124.4 264.1,124.4 264.1,125.2 264.8,125.2 264.8,125.2 265.5,125.2 265.5,125.1 266.3,125.1 266.3,125.9 267.0,125.9 267.0,126.0 267.8,126.0 267.8,125.5 268.5,125.5 268.5,125.7 269.2,125.7 269.2,126.1 270.0,126.1 270.0,126.2 270.7,126.2 270.7,126.3 271.5,126.3 271.5,126.0 272.2,126.0 272.2,125.6 272.9,125.6 272.9,126.3 273.7,126.3 273.7,126.3 274.4,126.3 274.4,126.0 275.2,126.0 275.2,126.0 275.9,126.0 275.9,125.6 276.7,125.6 276.7,126.0 277.4,126.0 277.4,125.7 278.1,125.7 278.1,124.9 278.9,124.9 278.9,125.5 279.6,125.5 279.6,124.7 280.4,124.7 280.4,125.0 281.1,125.0 281.1,125.4 281.8,125.4 281.8,125.7 282.6,125.7 282.6,125.3 283.3,125.3 283.3,124.7 284.1,124.7 284.1,124.7 284.8,124.7 284.8,125.4 285.5,125.4 285.5,125.8 286.3,125.8 286.3,124.8 287.0,124.8 287.0,125.1 287.8,125.1 287.8,124.9 288.5,124.9 288.5,125.4 289.2,125.4 289.2,125.3 290.0,125.3 290.0,125.2 290.7,125.2 290.7,125.1 291.5,125.1 291.5,124.5 292.2,124.5 292.2,125.0 293.0,125.0 293.0,124.9 293.7,124.9 293.7,124.6 294.4,124.6 294.4,124.2 295.2,124.2 295.2,124.7 295.9,124.7 295.9,124.7 296.7,124.7 296.7,124.6 297.4,124.6 297.4,124.8 298.1,124.8 298.1,125.6 298.9,125.6 298.9,125.5 299.6,125.5 299.6,126.0 300.4,126.0 300.4,124.9 301.1,124.9 301.1,125.1 301.8,125.1 301.8,125.8 302.6,125.8 302.6,124.9 303.3,124.9 303.3,125.1 304.1,125.1 304.1,125.3 304.8,125.3 304.8,124.8 305.5,124.8 305.5,124.3 306.3,124.3 306.3,126.2 307.0,126.2 307.0,126.5 307.8,126.5 307.8,126.0 308.5,126.0 308.5,124.0 309.3,124.0 309.3,125.9 310.0,125.9 310.0,125.6 310.7,125.6 310.7,88.1 311.5,88.1 311.5,88.3 312.2,88.3 312.2,88.1 313.0,88.1 313.0,88.4 313.7,88.4 313.7,88.3 314.4,88.3 314.4,88.0 315.2,88.0 315.2,88.2 315.9,88.2 315.9,88.4 316.7,88.4 316.7,88.2 317.4,88.2 317.4,88.2 318.1,88.2 318.1,88.1 318.9,88.1 318.9,88.0 319.6,88.0 319.6,87.9 320.4,87.9 320.4,87.9 321.1,87.9 321.1,88.0 321.8,88.0 321.8,88.0 322.6,88.0 322.6,88.6 323.3,88.6 323.3,88.4 324.1,88.4 324.1,88.0 324.8,88.0 324.8,88.0 325.6,88.0 325.6,88.2 326.3,88.2 326.3,88.2 327.0,88.2 327.0,87.8 327.8,87.8 327.8,88.5 328.5,88.5 328.5,88.0 329.3,88.0 329.3,87.8 330.0,87.8 330.0,88.3"/>
<circle class="nj-charts-json-dot" cx="84.8" cy="197.9" r="3.5"><title>#5234: 1.22&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="84.8" y1="54.0" x2="84.8" y2="192.9"/>
<circle class="nj-theme-dot" cx="84.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="84.8" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="122.5" cy="159.4" r="3.5"><title>#5283: 2.6&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="122.5" y1="54.0" x2="122.5" y2="154.4"/>
<circle class="nj-theme-dot" cx="122.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="122.5" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="207.0" cy="153.4" r="3.5"><title>#5592: 2.9&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="207.0" y1="54.0" x2="207.0" y2="148.4"/>
<circle class="nj-theme-dot" cx="207.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="207.0" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="225.5" cy="141.0" r="3.5"><title>#5809: 3.7&#215;</title></circle>
<circle class="nj-charts-json-dot" cx="226.3" cy="136.5" r="3.5"><title>#5810: 4.0&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="226.3" y1="36.0" x2="226.3" y2="131.5"/>
<circle class="nj-theme-dot" cx="217.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="217.3" y="32.0" text-anchor="middle">4</text>
<circle class="nj-theme-dot" cx="235.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="235.3" y="32.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="252.9" cy="126.4" r="3.5"><title>#5853: 4.9&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="252.9" y1="54.0" x2="252.9" y2="121.4"/>
<circle class="nj-theme-dot" cx="252.9" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="252.9" y="50.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="310.7" cy="88.1" r="3.5"><title>#6031: 10&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="310.7" y1="54.0" x2="310.7" y2="83.1"/>
<circle class="nj-theme-dot" cx="310.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="310.7" y="50.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-parse_twitter_ifstream nj-blog-tl-parse_twitter_ifstream-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-parse_twitter_ifstream">parse() twitter.json, std::ifstream: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-parse_twitter_ifstream-d">parse() twitter.json, std::ifstream: speedup over 3.12.0 at each of 387 commits, ending at 2.2x. Labeled steps, by theme: 1, 1.</desc>
<text class="nj-charts-panel" x="8" y="18">parse() twitter.json, std::ifstream</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="137" x2="330" y2="137"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="141">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">4&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,209.3 45.5,209.3 45.5,206.6 46.2,206.6 46.2,208.3 47.0,208.3 47.0,205.9 47.7,205.9 47.7,209.3 48.4,209.3 48.4,208.3 49.2,208.3 49.2,207.9 49.9,207.9 49.9,209.4 50.7,209.4 50.7,205.8 51.4,205.8 51.4,206.7 52.2,206.7 52.2,209.2 52.9,209.2 52.9,208.1 53.6,208.1 53.6,206.9 54.4,206.9 54.4,207.5 55.1,207.5 55.1,207.5 55.9,207.5 55.9,207.6 56.6,207.6 56.6,206.9 57.3,206.9 57.3,206.9 58.1,206.9 58.1,208.4 58.8,208.4 58.8,208.6 59.6,208.6 59.6,209.1 60.3,209.1 60.3,207.7 61.0,207.7 61.0,207.0 61.8,207.0 61.8,206.7 62.5,206.7 62.5,206.1 63.3,206.1 63.3,207.5 64.0,207.5 64.0,206.4 64.7,206.4 64.7,206.7 65.5,206.7 65.5,206.8 66.2,206.8 66.2,209.3 67.0,209.3 67.0,206.7 67.7,206.7 67.7,206.8 68.5,206.8 68.5,206.6 69.2,206.6 69.2,206.8 69.9,206.8 69.9,209.2 70.7,209.2 70.7,207.6 71.4,207.6 71.4,205.9 72.2,205.9 72.2,209.1 72.9,209.1 72.9,206.6 73.6,206.6 73.6,207.4 74.4,207.4 74.4,207.0 75.1,207.0 75.1,209.1 75.9,209.1 75.9,205.8 76.6,205.8 76.6,206.9 77.3,206.9 77.3,208.0 78.1,208.0 78.1,208.5 78.8,208.5 78.8,206.6 79.6,206.6 79.6,206.0 80.3,206.0 80.3,207.9 81.0,207.9 81.0,206.6 81.8,206.6 81.8,206.5 82.5,206.5 82.5,206.6 83.3,206.6 83.3,207.2 84.0,207.2 84.0,208.0 84.8,208.0 84.8,208.1 85.5,208.1 85.5,206.7 86.2,206.7 86.2,207.8 87.0,207.8 87.0,206.7 87.7,206.7 87.7,208.1 88.5,208.1 88.5,205.9 89.2,205.9 89.2,206.8 89.9,206.8 89.9,208.0 90.7,208.0 90.7,207.3 91.4,207.3 91.4,206.7 92.2,206.7 92.2,209.3 92.9,209.3 92.9,206.5 93.6,206.5 93.6,207.2 94.4,207.2 94.4,208.2 95.1,208.2 95.1,209.3 95.9,209.3 95.9,207.8 96.6,207.8 96.6,206.9 97.3,206.9 97.3,206.7 98.1,206.7 98.1,209.0 98.8,209.0 98.8,208.0 99.6,208.0 99.6,208.1 100.3,208.1 100.3,209.1 101.1,209.1 101.1,208.1 101.8,208.1 101.8,205.6 102.5,205.6 102.5,207.0 103.3,207.0 103.3,206.7 104.0,206.7 104.0,207.9 104.8,207.9 104.8,206.7 105.5,206.7 105.5,206.9 106.2,206.9 106.2,206.8 107.0,206.8 107.0,206.4 107.7,206.4 107.7,207.1 108.5,207.1 108.5,208.6 109.2,208.6 109.2,208.7 109.9,208.7 109.9,206.6 110.7,206.6 110.7,209.3 111.4,209.3 111.4,208.0 112.2,208.0 112.2,206.7 112.9,206.7 112.9,207.7 113.6,207.7 113.6,206.9 114.4,206.9 114.4,208.8 115.1,208.8 115.1,208.7 115.9,208.7 115.9,207.7 116.6,207.7 116.6,208.8 117.4,208.8 117.4,207.8 118.1,207.8 118.1,210.3 118.8,210.3 118.8,208.9 119.6,208.9 119.6,208.9 120.3,208.9 120.3,209.0 121.1,209.0 121.1,208.0 121.8,208.0 121.8,207.7 122.5,207.7 122.5,208.3 123.3,208.3 123.3,207.0 124.0,207.0 124.0,207.2 124.8,207.2 124.8,207.5 125.5,207.5 125.5,208.0 126.2,208.0 126.2,207.6 127.0,207.6 127.0,207.9 127.7,207.9 127.7,207.6 128.5,207.6 128.5,208.5 129.2,208.5 129.2,209.2 129.9,209.2 129.9,206.3 130.7,206.3 130.7,208.7 131.4,208.7 131.4,207.6 132.2,207.6 132.2,207.4 132.9,207.4 132.9,207.5 133.7,207.5 133.7,209.0 134.4,209.0 134.4,206.9 135.1,206.9 135.1,209.3 135.9,209.3 135.9,209.9 136.6,209.9 136.6,207.0 137.4,207.0 137.4,207.3 138.1,207.3 138.1,208.1 138.8,208.1 138.8,209.8 139.6,209.8 139.6,208.1 140.3,208.1 140.3,208.1 141.1,208.1 141.1,208.5 141.8,208.5 141.8,208.2 142.5,208.2 142.5,210.4 143.3,210.4 143.3,207.7 144.0,207.7 144.0,207.2 144.8,207.2 144.8,206.7 145.5,206.7 145.5,209.9 146.2,209.9 146.2,206.6 147.0,206.6 147.0,209.9 147.7,209.9 147.7,208.8 148.5,208.8 148.5,208.8 149.2,208.8 149.2,209.5 150.0,209.5 150.0,208.9 150.7,208.9 150.7,206.4 151.4,206.4 151.4,207.2 152.2,207.2 152.2,207.0 152.9,207.0 152.9,207.2 153.7,207.2 153.7,206.6 154.4,206.6 154.4,207.2 155.1,207.2 155.1,208.0 155.9,208.0 155.9,207.6 156.6,207.6 156.6,207.9 157.4,207.9 157.4,207.5 158.1,207.5 158.1,205.6 158.8,205.6 158.8,208.0 159.6,208.0 159.6,209.7 160.3,209.7 160.3,207.9 161.1,207.9 161.1,207.6 161.8,207.6 161.8,208.5 162.5,208.5 162.5,207.9 163.3,207.9 163.3,210.4 164.0,210.4 164.0,206.7 164.8,206.7 164.8,207.7 165.5,207.7 165.5,209.2 166.3,209.2 166.3,206.8 167.0,206.8 167.0,209.3 167.7,209.3 167.7,208.0 168.5,208.0 168.5,208.0 169.2,208.0 169.2,207.9 170.0,207.9 170.0,208.2 170.7,208.2 170.7,207.9 171.4,207.9 171.4,207.0 172.2,207.0 172.2,208.8 172.9,208.8 172.9,208.0 173.7,208.0 173.7,208.0 174.4,208.0 174.4,209.2 175.1,209.2 175.1,206.7 175.9,206.7 175.9,206.7 176.6,206.7 176.6,208.5 177.4,208.5 177.4,208.9 178.1,208.9 178.1,210.1 178.8,210.1 178.8,206.4 179.6,206.4 179.6,209.4 180.3,209.4 180.3,210.1 181.1,210.1 181.1,207.6 181.8,207.6 181.8,209.5 182.6,209.5 182.6,208.7 183.3,208.7 183.3,211.1 184.0,211.1 184.0,210.1 184.8,210.1 184.8,211.7 185.5,211.7 185.5,208.8 186.3,208.8 186.3,209.2 187.0,209.2 187.0,207.7 187.7,207.7 187.7,208.1 188.5,208.1 188.5,206.4 189.2,206.4 189.2,206.7 190.0,206.7 190.0,207.3 190.7,207.3 190.7,207.8 191.4,207.8 191.4,208.7 192.2,208.7 192.2,210.1 192.9,210.1 192.9,210.0 193.7,210.0 193.7,206.9 194.4,206.9 194.4,209.0 195.2,209.0 195.2,208.7 195.9,208.7 195.9,209.1 196.6,209.1 196.6,208.6 197.4,208.6 197.4,208.9 198.1,208.9 198.1,207.3 198.9,207.3 198.9,208.9 199.6,208.9 199.6,209.2 200.3,209.2 200.3,207.3 201.1,207.3 201.1,210.5 201.8,210.5 201.8,207.5 202.6,207.5 202.6,207.9 203.3,207.9 203.3,209.4 204.0,209.4 204.0,207.5 204.8,207.5 204.8,209.0 205.5,209.0 205.5,207.7 206.3,207.7 206.3,209.4 207.0,209.4 207.0,207.7 207.7,207.7 207.7,210.1 208.5,210.1 208.5,208.7 209.2,208.7 209.2,208.7 210.0,208.7 210.0,211.1 210.7,211.1 210.7,208.8 211.5,208.8 211.5,210.9 212.2,210.9 212.2,209.5 212.9,209.5 212.9,210.4 213.7,210.4 213.7,210.2 214.4,210.2 214.4,208.8 215.2,208.8 215.2,210.4 215.9,210.4 215.9,211.6 216.6,211.6 216.6,211.5 217.4,211.5 217.4,209.5 218.1,209.5 218.1,209.4 218.9,209.4 218.9,209.2 219.6,209.2 219.6,208.8 220.3,208.8 220.3,210.0 221.1,210.0 221.1,209.1 221.8,209.1 221.8,208.0 222.6,208.0 222.6,209.3 223.3,209.3 223.3,208.1 224.0,208.1 224.0,209.0 224.8,209.0 224.8,211.5 225.5,211.5 225.5,210.6 226.3,210.6 226.3,210.5 227.0,210.5 227.0,210.0 227.8,210.0 227.8,210.2 228.5,210.2 228.5,208.7 229.2,208.7 229.2,209.0 230.0,209.0 230.0,208.9 230.7,208.9 230.7,210.0 231.5,210.0 231.5,211.7 232.2,211.7 232.2,210.1 232.9,210.1 232.9,209.1 233.7,209.1 233.7,208.8 234.4,208.8 234.4,209.1 235.2,209.1 235.2,206.9 235.9,206.9 235.9,205.9 236.6,205.9 236.6,208.6 237.4,208.6 237.4,206.1 238.1,206.1 238.1,207.0 238.9,207.0 238.9,206.5 239.6,206.5 239.6,204.8 240.3,204.8 240.3,206.3 241.1,206.3 241.1,206.7 241.8,206.7 241.8,207.1 242.6,207.1 242.6,206.4 243.3,206.4 243.3,138.8 244.1,138.8 244.1,140.7 244.8,140.7 244.8,140.3 245.5,140.3 245.5,141.1 246.3,141.1 246.3,143.1 247.0,143.1 247.0,140.7 247.8,140.7 247.8,140.2 248.5,140.2 248.5,141.7 249.2,141.7 249.2,143.4 250.0,143.4 250.0,143.0 250.7,143.0 250.7,141.0 251.5,141.0 251.5,140.4 252.2,140.4 252.2,142.0 252.9,142.0 252.9,141.8 253.7,141.8 253.7,138.4 254.4,138.4 254.4,134.8 255.2,134.8 255.2,137.0 255.9,137.0 255.9,133.2 256.6,133.2 256.6,132.9 257.4,132.9 257.4,133.2 258.1,133.2 258.1,132.6 258.9,132.6 258.9,127.0 259.6,127.0 259.6,124.4 260.4,124.4 260.4,126.3 261.1,126.3 261.1,123.9 261.8,123.9 261.8,126.7 262.6,126.7 262.6,128.5 263.3,128.5 263.3,124.5 264.1,124.5 264.1,124.2 264.8,124.2 264.8,124.9 265.5,124.9 265.5,124.8 266.3,124.8 266.3,125.1 267.0,125.1 267.0,127.3 267.8,127.3 267.8,124.2 268.5,124.2 268.5,125.1 269.2,125.1 269.2,127.0 270.0,127.0 270.0,125.2 270.7,125.2 270.7,127.1 271.5,127.1 271.5,125.0 272.2,125.0 272.2,127.1 272.9,127.1 272.9,128.9 273.7,128.9 273.7,129.4 274.4,129.4 274.4,126.9 275.2,126.9 275.2,127.4 275.9,127.4 275.9,127.0 276.7,127.0 276.7,127.4 277.4,127.4 277.4,125.8 278.1,125.8 278.1,125.7 278.9,125.7 278.9,126.6 279.6,126.6 279.6,125.1 280.4,125.1 280.4,127.2 281.1,127.2 281.1,129.2 281.8,129.2 281.8,126.0 282.6,126.0 282.6,126.5 283.3,126.5 283.3,125.5 284.1,125.5 284.1,125.2 284.8,125.2 284.8,127.9 285.5,127.9 285.5,128.3 286.3,128.3 286.3,125.0 287.0,125.0 287.0,125.9 287.8,125.9 287.8,125.5 288.5,125.5 288.5,126.4 289.2,126.4 289.2,125.6 290.0,125.6 290.0,125.0 290.7,125.0 290.7,128.7 291.5,128.7 291.5,124.8 292.2,124.8 292.2,126.1 293.0,126.1 293.0,125.9 293.7,125.9 293.7,125.2 294.4,125.2 294.4,126.3 295.2,126.3 295.2,125.5 295.9,125.5 295.9,125.8 296.7,125.8 296.7,126.0 297.4,126.0 297.4,125.6 298.1,125.6 298.1,128.4 298.9,128.4 298.9,127.3 299.6,127.3 299.6,128.8 300.4,128.8 300.4,123.9 301.1,123.9 301.1,125.4 301.8,125.4 301.8,126.9 302.6,126.9 302.6,125.9 303.3,125.9 303.3,124.8 304.1,124.8 304.1,125.2 304.8,125.2 304.8,125.2 305.5,125.2 305.5,124.9 306.3,124.9 306.3,126.6 307.0,126.6 307.0,127.5 307.8,127.5 307.8,125.1 308.5,125.1 308.5,124.0 309.3,124.0 309.3,123.7 310.0,123.7 310.0,126.7 310.7,126.7 310.7,124.2 311.5,124.2 311.5,124.3 312.2,124.3 312.2,124.6 313.0,124.6 313.0,125.3 313.7,125.3 313.7,124.0 314.4,124.0 314.4,124.5 315.2,124.5 315.2,124.4 315.9,124.4 315.9,124.4 316.7,124.4 316.7,124.1 317.4,124.1 317.4,124.7 318.1,124.7 318.1,124.5 318.9,124.5 318.9,124.9 319.6,124.9 319.6,123.9 320.4,123.9 320.4,125.0 321.1,125.0 321.1,123.9 321.8,123.9 321.8,124.7 322.6,124.7 322.6,124.8 323.3,124.8 323.3,124.4 324.1,124.4 324.1,124.8 324.8,124.8 324.8,124.9 325.6,124.9 325.6,124.5 326.3,124.5 326.3,125.2 327.0,125.2 327.0,124.4 327.8,124.4 327.8,125.4 328.5,125.4 328.5,124.5 329.3,124.5 329.3,123.9 330.0,123.9 330.0,125.4"/>
<circle class="nj-charts-json-dot" cx="243.3" cy="138.8" r="3.5"><title>#5828: 1.97&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="243.3" y1="54.0" x2="243.3" y2="133.8"/>
<circle class="nj-theme-dot" cx="243.3" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="243.3" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="258.9" cy="127.0" r="3.5"><title>#5884: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="258.9" y1="36.0" x2="258.9" y2="122.0"/>
<circle class="nj-theme-dot" cx="258.9" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="258.9" y="32.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-dump_canada nj-blog-tl-dump_canada-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-dump_canada">dump() canada.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-dump_canada-d">dump() canada.json: speedup over 3.12.0 at each of 387 commits, ending at 3.3x. Labeled steps, by theme: 6, 3.</desc>
<text class="nj-charts-panel" x="8" y="18">dump() canada.json</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="160.667" x2="330" y2="160.667"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="164.667">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="113.333" x2="330" y2="113.333"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="117.333">4&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">8&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.0 45.5,208.0 45.5,207.2 46.2,207.2 46.2,207.9 47.0,207.9 47.0,206.7 47.7,206.7 47.7,207.5 48.4,207.5 48.4,207.7 49.2,207.7 49.2,207.3 49.9,207.3 49.9,207.9 50.7,207.9 50.7,206.6 51.4,206.6 51.4,207.5 52.2,207.5 52.2,208.0 52.9,208.0 52.9,207.6 53.6,207.6 53.6,207.2 54.4,207.2 54.4,207.5 55.1,207.5 55.1,206.6 55.9,206.6 55.9,207.1 56.6,207.1 56.6,207.1 57.3,207.1 57.3,207.2 58.1,207.2 58.1,206.6 58.8,206.6 58.8,207.5 59.6,207.5 59.6,207.6 60.3,207.6 60.3,207.7 61.0,207.7 61.0,207.2 61.8,207.2 61.8,206.5 62.5,206.5 62.5,206.8 63.3,206.8 63.3,207.1 64.0,207.1 64.0,207.0 64.7,207.0 64.7,207.1 65.5,207.1 65.5,206.7 66.2,206.7 66.2,208.2 67.0,208.2 67.0,207.5 67.7,207.5 67.7,206.6 68.5,206.6 68.5,206.7 69.2,206.7 69.2,206.3 69.9,206.3 69.9,208.4 70.7,208.4 70.7,207.3 71.4,207.3 71.4,206.8 72.2,206.8 72.2,208.0 72.9,208.0 72.9,207.8 73.6,207.8 73.6,207.1 74.4,207.1 74.4,207.5 75.1,207.5 75.1,207.9 75.9,207.9 75.9,206.3 76.6,206.3 76.6,206.8 77.3,206.8 77.3,207.5 78.1,207.5 78.1,208.1 78.8,208.1 78.8,206.6 79.6,206.6 79.6,207.2 80.3,207.2 80.3,207.2 81.0,207.2 81.0,207.4 81.8,207.4 81.8,207.0 82.5,207.0 82.5,206.7 83.3,206.7 83.3,206.5 84.0,206.5 84.0,207.6 84.8,207.6 84.8,207.4 85.5,207.4 85.5,207.2 86.2,207.2 86.2,207.5 87.0,207.5 87.0,207.6 87.7,207.6 87.7,208.0 88.5,208.0 88.5,208.2 89.2,208.2 89.2,206.7 89.9,206.7 89.9,207.4 90.7,207.4 90.7,206.7 91.4,206.7 91.4,206.6 92.2,206.6 92.2,208.0 92.9,208.0 92.9,208.0 93.6,208.0 93.6,206.3 94.4,206.3 94.4,208.3 95.1,208.3 95.1,207.8 95.9,207.8 95.9,207.4 96.6,207.4 96.6,206.3 97.3,206.3 97.3,208.1 98.1,208.1 98.1,207.5 98.8,207.5 98.8,207.4 99.6,207.4 99.6,207.5 100.3,207.5 100.3,207.7 101.1,207.7 101.1,208.0 101.8,208.0 101.8,207.0 102.5,207.0 102.5,207.5 103.3,207.5 103.3,207.2 104.0,207.2 104.0,207.7 104.8,207.7 104.8,207.3 105.5,207.3 105.5,208.0 106.2,208.0 106.2,206.7 107.0,206.7 107.0,206.6 107.7,206.6 107.7,207.2 108.5,207.2 108.5,208.1 109.2,208.1 109.2,208.1 109.9,208.1 109.9,206.7 110.7,206.7 110.7,207.8 111.4,207.8 111.4,207.6 112.2,207.6 112.2,207.4 112.9,207.4 112.9,207.1 113.6,207.1 113.6,207.5 114.4,207.5 114.4,208.8 115.1,208.8 115.1,209.2 115.9,209.2 115.9,208.4 116.6,208.4 116.6,208.3 117.4,208.3 117.4,208.0 118.1,208.0 118.1,209.0 118.8,209.0 118.8,208.5 119.6,208.5 119.6,209.1 120.3,209.1 120.3,209.2 121.1,209.2 121.1,208.6 121.8,208.6 121.8,207.7 122.5,207.7 122.5,207.7 123.3,207.7 123.3,207.5 124.0,207.5 124.0,202.2 124.8,202.2 124.8,202.3 125.5,202.3 125.5,201.7 126.2,201.7 126.2,202.3 127.0,202.3 127.0,201.9 127.7,201.9 127.7,201.2 128.5,201.2 128.5,202.1 129.2,202.1 129.2,202.6 129.9,202.6 129.9,201.5 130.7,201.5 130.7,202.3 131.4,202.3 131.4,202.3 132.2,202.3 132.2,201.7 132.9,201.7 132.9,201.3 133.7,201.3 133.7,202.5 134.4,202.5 134.4,201.1 135.1,201.1 135.1,202.9 135.9,202.9 135.9,202.2 136.6,202.2 136.6,201.7 137.4,201.7 137.4,201.7 138.1,201.7 138.1,201.6 138.8,201.6 138.8,203.0 139.6,203.0 139.6,202.7 140.3,202.7 140.3,202.4 141.1,202.4 141.1,202.8 141.8,202.8 141.8,202.1 142.5,202.1 142.5,203.1 143.3,203.1 143.3,202.3 144.0,202.3 144.0,202.3 144.8,202.3 144.8,201.8 145.5,201.8 145.5,203.1 146.2,203.1 146.2,201.8 147.0,201.8 147.0,202.6 147.7,202.6 147.7,202.6 148.5,202.6 148.5,202.9 149.2,202.9 149.2,202.3 150.0,202.3 150.0,202.3 150.7,202.3 150.7,201.6 151.4,201.6 151.4,201.5 152.2,201.5 152.2,202.4 152.9,202.4 152.9,201.7 153.7,201.7 153.7,201.2 154.4,201.2 154.4,202.2 155.1,202.2 155.1,201.6 155.9,201.6 155.9,201.6 156.6,201.6 156.6,201.8 157.4,201.8 157.4,202.1 158.1,202.1 158.1,201.7 158.8,201.7 158.8,201.4 159.6,201.4 159.6,202.2 160.3,202.2 160.3,202.7 161.1,202.7 161.1,202.4 161.8,202.4 161.8,201.7 162.5,201.7 162.5,201.7 163.3,201.7 163.3,202.3 164.0,202.3 164.0,201.6 164.8,201.6 164.8,201.7 165.5,201.7 165.5,202.2 166.3,202.2 166.3,202.2 167.0,202.2 167.0,202.4 167.7,202.4 167.7,201.7 168.5,201.7 168.5,202.1 169.2,202.1 169.2,201.6 170.0,201.6 170.0,202.2 170.7,202.2 170.7,201.9 171.4,201.9 171.4,201.9 172.2,201.9 172.2,202.5 172.9,202.5 172.9,201.6 173.7,201.6 173.7,202.1 174.4,202.1 174.4,202.3 175.1,202.3 175.1,201.8 175.9,201.8 175.9,201.5 176.6,201.5 176.6,202.3 177.4,202.3 177.4,202.2 178.1,202.2 178.1,202.9 178.8,202.9 178.8,201.3 179.6,201.3 179.6,202.2 180.3,202.2 180.3,203.6 181.1,203.6 181.1,201.9 181.8,201.9 181.8,202.4 182.6,202.4 182.6,201.7 183.3,201.7 183.3,202.7 184.0,202.7 184.0,202.3 184.8,202.3 184.8,202.5 185.5,202.5 185.5,202.1 186.3,202.1 186.3,203.4 187.0,203.4 187.0,202.1 187.7,202.1 187.7,202.3 188.5,202.3 188.5,201.9 189.2,201.9 189.2,202.3 190.0,202.3 190.0,201.7 190.7,201.7 190.7,202.4 191.4,202.4 191.4,202.3 192.2,202.3 192.2,202.9 192.9,202.9 192.9,202.9 193.7,202.9 193.7,202.2 194.4,202.2 194.4,202.4 195.2,202.4 195.2,202.2 195.9,202.2 195.9,202.7 196.6,202.7 196.6,202.5 197.4,202.5 197.4,202.5 198.1,202.5 198.1,201.5 198.9,201.5 198.9,203.1 199.6,203.1 199.6,203.2 200.3,203.2 200.3,201.5 201.1,201.5 201.1,203.3 201.8,203.3 201.8,202.4 202.6,202.4 202.6,201.8 203.3,201.8 203.3,202.5 204.0,202.5 204.0,201.7 204.8,201.7 204.8,202.1 205.5,202.1 205.5,202.0 206.3,202.0 206.3,202.9 207.0,202.9 207.0,202.1 207.7,202.1 207.7,202.6 208.5,202.6 208.5,202.3 209.2,202.3 209.2,202.4 210.0,202.4 210.0,202.9 210.7,202.9 210.7,201.9 211.5,201.9 211.5,203.4 212.2,203.4 212.2,202.3 212.9,202.3 212.9,202.3 213.7,202.3 213.7,202.7 214.4,202.7 214.4,202.5 215.2,202.5 215.2,202.3 215.9,202.3 215.9,203.8 216.6,203.8 216.6,202.7 217.4,202.7 217.4,202.1 218.1,202.1 218.1,202.0 218.9,202.0 218.9,202.7 219.6,202.7 219.6,201.9 220.3,201.9 220.3,202.0 221.1,202.0 221.1,202.3 221.8,202.3 221.8,202.7 222.6,202.7 222.6,201.6 223.3,201.6 223.3,202.1 224.0,202.1 224.0,202.3 224.8,202.3 224.8,203.0 225.5,203.0 225.5,202.7 226.3,202.7 226.3,202.9 227.0,202.9 227.0,203.1 227.8,203.1 227.8,202.6 228.5,202.6 228.5,130.7 229.2,130.7 229.2,130.0 230.0,130.0 230.0,130.6 230.7,130.6 230.7,130.9 231.5,130.9 231.5,130.9 232.2,130.9 232.2,130.8 232.9,130.8 232.9,130.5 233.7,130.5 233.7,130.8 234.4,130.8 234.4,130.7 235.2,130.7 235.2,130.7 235.9,130.7 235.9,130.3 236.6,130.3 236.6,131.1 237.4,131.1 237.4,131.0 238.1,131.0 238.1,130.7 238.9,130.7 238.9,131.0 239.6,131.0 239.6,130.1 240.3,130.1 240.3,129.5 241.1,129.5 241.1,130.8 241.8,130.8 241.8,131.1 242.6,131.1 242.6,130.2 243.3,130.2 243.3,130.0 244.1,130.0 244.1,129.9 244.8,129.9 244.8,130.1 245.5,130.1 245.5,129.9 246.3,129.9 246.3,129.6 247.0,129.6 247.0,129.9 247.8,129.9 247.8,130.5 248.5,130.5 248.5,130.5 249.2,130.5 249.2,130.7 250.0,130.7 250.0,130.0 250.7,130.0 250.7,130.0 251.5,130.0 251.5,130.3 252.2,130.3 252.2,130.4 252.9,130.4 252.9,131.1 253.7,131.1 253.7,130.5 254.4,130.5 254.4,130.5 255.2,130.5 255.2,131.4 255.9,131.4 255.9,129.8 256.6,129.8 256.6,131.0 257.4,131.0 257.4,130.3 258.1,130.3 258.1,130.5 258.9,130.5 258.9,131.1 259.6,131.1 259.6,130.3 260.4,130.3 260.4,126.5 261.1,126.5 261.1,127.2 261.8,127.2 261.8,127.8 262.6,127.8 262.6,127.4 263.3,127.4 263.3,126.5 264.1,126.5 264.1,127.2 264.8,127.2 264.8,126.4 265.5,126.4 265.5,126.7 266.3,126.7 266.3,126.9 267.0,126.9 267.0,127.0 267.8,127.0 267.8,126.5 268.5,126.5 268.5,126.9 269.2,126.9 269.2,126.8 270.0,126.8 270.0,126.0 270.7,126.0 270.7,127.6 271.5,127.6 271.5,126.7 272.2,126.7 272.2,126.6 272.9,126.6 272.9,127.3 273.7,127.3 273.7,127.3 274.4,127.3 274.4,127.2 275.2,127.2 275.2,127.4 275.9,127.4 275.9,127.5 276.7,127.5 276.7,127.2 277.4,127.2 277.4,127.6 278.1,127.6 278.1,126.6 278.9,126.6 278.9,127.3 279.6,127.3 279.6,127.1 280.4,127.1 280.4,127.8 281.1,127.8 281.1,128.4 281.8,128.4 281.8,127.6 282.6,127.6 282.6,126.7 283.3,126.7 283.3,127.2 284.1,127.2 284.1,127.0 284.8,127.0 284.8,127.7 285.5,127.7 285.5,128.4 286.3,128.4 286.3,126.9 287.0,126.9 287.0,127.1 287.8,127.1 287.8,127.4 288.5,127.4 288.5,127.4 289.2,127.4 289.2,127.0 290.0,127.0 290.0,126.7 290.7,126.7 290.7,127.7 291.5,127.7 291.5,126.9 292.2,126.9 292.2,127.4 293.0,127.4 293.0,127.2 293.7,127.2 293.7,126.9 294.4,126.9 294.4,127.0 295.2,127.0 295.2,127.4 295.9,127.4 295.9,127.3 296.7,127.3 296.7,127.4 297.4,127.4 297.4,127.5 298.1,127.5 298.1,128.1 298.9,128.1 298.9,127.3 299.6,127.3 299.6,127.7 300.4,127.7 300.4,126.9 301.1,126.9 301.1,127.0 301.8,127.0 301.8,128.6 302.6,128.6 302.6,127.0 303.3,127.0 303.3,128.3 304.1,128.3 304.1,127.8 304.8,127.8 304.8,126.8 305.5,126.8 305.5,127.6 306.3,127.6 306.3,127.5 307.0,127.5 307.0,127.9 307.8,127.9 307.8,127.5 308.5,127.5 308.5,127.8 309.3,127.8 309.3,127.5 310.0,127.5 310.0,127.5 310.7,127.5 310.7,127.3 311.5,127.3 311.5,127.4 312.2,127.4 312.2,127.4 313.0,127.4 313.0,127.3 313.7,127.3 313.7,127.2 314.4,127.2 314.4,127.4 315.2,127.4 315.2,127.5 315.9,127.5 315.9,127.3 316.7,127.3 316.7,127.5 317.4,127.5 317.4,127.1 318.1,127.1 318.1,127.3 318.9,127.3 318.9,127.5 319.6,127.5 319.6,127.2 320.4,127.2 320.4,127.5 321.1,127.5 321.1,127.2 321.8,127.2 321.8,127.4 322.6,127.4 322.6,127.4 323.3,127.4 323.3,127.5 324.1,127.5 324.1,127.7 324.8,127.7 324.8,127.5 325.6,127.5 325.6,127.3 326.3,127.3 326.3,128.0 327.0,128.0 327.0,127.5 327.8,127.5 327.8,127.8 328.5,127.8 328.5,127.8 329.3,127.8 329.3,127.3 330.0,127.3 330.0,127.5"/>
<circle class="nj-charts-json-dot" cx="124.0" cy="202.2" r="3.5"><title>#5285: 1.09&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="124.0" y1="54.0" x2="124.0" y2="197.2"/>
<circle class="nj-theme-dot" cx="124.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="124.0" y="50.0" text-anchor="middle">6</text>
<circle class="nj-charts-json-dot" cx="228.5" cy="130.7" r="3.5"><title>#5634: 3.1&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="228.5" y1="54.0" x2="228.5" y2="125.7"/>
<circle class="nj-theme-dot" cx="228.5" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="228.5" y="50.0" text-anchor="middle">3</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-to_cbor_twitter nj-blog-tl-to_cbor_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-to_cbor_twitter">to_cbor() twitter: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-to_cbor_twitter-d">to_cbor() twitter: speedup over 3.12.0 at each of 387 commits, ending at 5.0x. Labeled steps, by theme: 4, 6, 6.</desc>
<text class="nj-charts-panel" x="8" y="18">to_cbor() twitter</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="160.667" x2="330" y2="160.667"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="164.667">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="113.333" x2="330" y2="113.333"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="117.333">4&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">8&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="111.425" y1="208" x2="111.425" y2="212"/>
<text class="nj-charts-tick" x="111.425" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="184.777" y1="208" x2="184.777" y2="212"/>
<text class="nj-charts-tick" x="184.777" y="225">Oct</text>
<line class="nj-charts-axis" x1="284.062" y1="208" x2="284.062" y2="212"/>
<text class="nj-charts-tick" x="284.062" y="225">Nov</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.0 45.5,208.0 45.5,204.9 46.2,204.9 46.2,205.2 47.0,205.2 47.0,204.7 47.7,204.7 47.7,205.2 48.4,205.2 48.4,205.0 49.2,205.0 49.2,204.9 49.9,204.9 49.9,205.0 50.7,205.0 50.7,205.0 51.4,205.0 51.4,205.1 52.2,205.1 52.2,205.4 52.9,205.4 52.9,205.0 53.6,205.0 53.6,205.2 54.4,205.2 54.4,211.6 55.1,211.6 55.1,206.8 55.9,206.8 55.9,204.2 56.6,204.2 56.6,207.6 57.3,207.6 57.3,204.1 58.1,204.1 58.1,203.8 58.8,203.8 58.8,204.2 59.6,204.2 59.6,205.1 60.3,205.1 60.3,204.4 61.0,204.4 61.0,204.3 61.8,204.3 61.8,204.0 62.5,204.0 62.5,202.7 63.3,202.7 63.3,204.2 64.0,204.2 64.0,204.2 64.7,204.2 64.7,204.2 65.5,204.2 65.5,204.4 66.2,204.4 66.2,206.2 67.0,206.2 67.0,204.3 67.7,204.3 67.7,204.1 68.5,204.1 68.5,204.3 69.2,204.3 69.2,204.3 69.9,204.3 69.9,204.3 70.7,204.3 70.7,204.3 71.4,204.3 71.4,204.4 72.2,204.4 72.2,204.8 72.9,204.8 72.9,208.4 73.6,208.4 73.6,203.5 74.4,203.5 74.4,206.2 75.1,206.2 75.1,204.4 75.9,204.4 75.9,203.2 76.6,203.2 76.6,204.1 77.3,204.1 77.3,204.2 78.1,204.2 78.1,203.7 78.8,203.7 78.8,204.2 79.6,204.2 79.6,203.2 80.3,203.2 80.3,204.2 81.0,204.2 81.0,204.4 81.8,204.4 81.8,203.8 82.5,203.8 82.5,204.4 83.3,204.4 83.3,204.7 84.0,204.7 84.0,204.6 84.8,204.6 84.8,208.7 85.5,208.7 85.5,205.2 86.2,205.2 86.2,205.5 87.0,205.5 87.0,205.2 87.7,205.2 87.7,205.3 88.5,205.3 88.5,206.8 89.2,206.8 89.2,204.6 89.9,204.6 89.9,205.5 90.7,205.5 90.7,205.1 91.4,205.1 91.4,204.7 92.2,204.7 92.2,205.7 92.9,205.7 92.9,205.0 93.6,205.0 93.6,204.9 94.4,204.9 94.4,206.5 95.1,206.5 95.1,205.6 95.9,205.6 95.9,205.0 96.6,205.0 96.6,209.2 97.3,209.2 97.3,205.9 98.1,205.9 98.1,206.5 98.8,206.5 98.8,205.5 99.6,205.5 99.6,205.3 100.3,205.3 100.3,205.3 101.1,205.3 101.1,205.1 101.8,205.1 101.8,204.4 102.5,204.4 102.5,204.6 103.3,204.6 103.3,204.8 104.0,204.8 104.0,204.2 104.8,204.2 104.8,203.8 105.5,203.8 105.5,204.4 106.2,204.4 106.2,202.8 107.0,202.8 107.0,203.5 107.7,203.5 107.7,204.0 108.5,204.0 108.5,204.3 109.2,204.3 109.2,202.9 109.9,202.9 109.9,203.3 110.7,203.3 110.7,204.4 111.4,204.4 111.4,204.5 112.2,204.5 112.2,204.1 112.9,204.1 112.9,208.3 113.6,208.3 113.6,203.8 114.4,203.8 114.4,207.0 115.1,207.0 115.1,205.9 115.9,205.9 115.9,205.4 116.6,205.4 116.6,205.3 117.4,205.3 117.4,205.8 118.1,205.8 118.1,205.4 118.8,205.4 118.8,205.6 119.6,205.6 119.6,206.3 120.3,206.3 120.3,205.5 121.1,205.5 121.1,204.8 121.8,204.8 121.8,204.6 122.5,204.6 122.5,206.1 123.3,206.1 123.3,204.6 124.0,204.6 124.0,204.1 124.8,204.1 124.8,204.3 125.5,204.3 125.5,205.6 126.2,205.6 126.2,203.9 127.0,203.9 127.0,204.0 127.7,204.0 127.7,203.9 128.5,203.9 128.5,204.6 129.2,204.6 129.2,204.1 129.9,204.1 129.9,203.9 130.7,203.9 130.7,204.8 131.4,204.8 131.4,203.2 132.2,203.2 132.2,203.3 132.9,203.3 132.9,204.7 133.7,204.7 133.7,208.3 134.4,208.3 134.4,204.3 135.1,204.3 135.1,207.4 135.9,207.4 135.9,204.4 136.6,204.4 136.6,208.2 137.4,208.2 137.4,205.0 138.1,205.0 138.1,204.9 138.8,204.9 138.8,208.8 139.6,208.8 139.6,207.9 140.3,207.9 140.3,206.2 141.1,206.2 141.1,204.2 141.8,204.2 141.8,204.1 142.5,204.1 142.5,204.2 143.3,204.2 143.3,202.2 144.0,202.2 144.0,205.6 144.8,205.6 144.8,203.0 145.5,203.0 145.5,203.4 146.2,203.4 146.2,202.7 147.0,202.7 147.0,203.6 147.7,203.6 147.7,203.3 148.5,203.3 148.5,203.2 149.2,203.2 149.2,204.9 150.0,204.9 150.0,202.9 150.7,202.9 150.7,202.2 151.4,202.2 151.4,202.5 152.2,202.5 152.2,202.9 152.9,202.9 152.9,202.9 153.7,202.9 153.7,202.3 154.4,202.3 154.4,202.9 155.1,202.9 155.1,203.7 155.9,203.7 155.9,204.1 156.6,204.1 156.6,203.9 157.4,203.9 157.4,203.7 158.1,203.7 158.1,203.3 158.8,203.3 158.8,203.8 159.6,203.8 159.6,205.0 160.3,205.0 160.3,208.0 161.1,208.0 161.1,205.1 161.8,205.1 161.8,206.5 162.5,206.5 162.5,205.4 163.3,205.4 163.3,205.4 164.0,205.4 164.0,207.0 164.8,207.0 164.8,204.9 165.5,204.9 165.5,205.4 166.3,205.4 166.3,203.6 167.0,203.6 167.0,205.7 167.7,205.7 167.7,204.5 168.5,204.5 168.5,205.0 169.2,205.0 169.2,205.2 170.0,205.2 170.0,204.9 170.7,204.9 170.7,204.5 171.4,204.5 171.4,204.9 172.2,204.9 172.2,205.3 172.9,205.3 172.9,203.9 173.7,203.9 173.7,204.8 174.4,204.8 174.4,204.8 175.1,204.8 175.1,203.6 175.9,203.6 175.9,203.4 176.6,203.4 176.6,203.8 177.4,203.8 177.4,205.1 178.1,205.1 178.1,205.5 178.8,205.5 178.8,204.0 179.6,204.0 179.6,204.9 180.3,204.9 180.3,205.0 181.1,205.0 181.1,206.4 181.8,206.4 181.8,205.1 182.6,205.1 182.6,204.5 183.3,204.5 183.3,204.8 184.0,204.8 184.0,205.2 184.8,205.2 184.8,205.0 185.5,205.0 185.5,204.6 186.3,204.6 186.3,203.9 187.0,203.9 187.0,203.5 187.7,203.5 187.7,203.6 188.5,203.6 188.5,204.2 189.2,204.2 189.2,205.9 190.0,205.9 190.0,205.2 190.7,205.2 190.7,204.8 191.4,204.8 191.4,207.3 192.2,207.3 192.2,205.2 192.9,205.2 192.9,208.6 193.7,208.6 193.7,204.3 194.4,204.3 194.4,203.9 195.2,203.9 195.2,203.2 195.9,203.2 195.9,203.9 196.6,203.9 196.6,205.9 197.4,205.9 197.4,204.8 198.1,204.8 198.1,204.7 198.9,204.7 198.9,203.6 199.6,203.6 199.6,203.7 200.3,203.7 200.3,208.2 201.1,208.2 201.1,208.4 201.8,208.4 201.8,208.2 202.6,208.2 202.6,208.1 203.3,208.1 203.3,208.5 204.0,208.5 204.0,209.0 204.8,209.0 204.8,208.3 205.5,208.3 205.5,208.6 206.3,208.6 206.3,205.4 207.0,205.4 207.0,205.3 207.7,205.3 207.7,206.0 208.5,206.0 208.5,206.2 209.2,206.2 209.2,205.9 210.0,205.9 210.0,206.3 210.7,206.3 210.7,208.4 211.5,208.4 211.5,209.0 212.2,209.0 212.2,208.9 212.9,208.9 212.9,209.3 213.7,209.3 213.7,210.4 214.4,210.4 214.4,207.9 215.2,207.9 215.2,208.1 215.9,208.1 215.9,208.2 216.6,208.2 216.6,208.8 217.4,208.8 217.4,208.6 218.1,208.6 218.1,153.7 218.9,153.7 218.9,153.8 219.6,153.8 219.6,153.8 220.3,153.8 220.3,153.3 221.1,153.3 221.1,153.6 221.8,153.6 221.8,156.0 222.6,156.0 222.6,156.0 223.3,156.0 223.3,155.9 224.0,155.9 224.0,156.0 224.8,156.0 224.8,156.3 225.5,156.3 225.5,154.1 226.3,154.1 226.3,154.0 227.0,154.0 227.0,153.8 227.8,153.8 227.8,156.1 228.5,156.1 228.5,155.8 229.2,155.8 229.2,154.2 230.0,154.2 230.0,154.1 230.7,154.1 230.7,154.3 231.5,154.3 231.5,154.2 232.2,154.2 232.2,154.2 232.9,154.2 232.9,154.1 233.7,154.1 233.7,153.7 234.4,153.7 234.4,153.9 235.2,153.9 235.2,154.4 235.9,154.4 235.9,156.0 236.6,156.0 236.6,156.5 237.4,156.5 237.4,156.8 238.1,156.8 238.1,156.3 238.9,156.3 238.9,156.1 239.6,156.1 239.6,155.6 240.3,155.6 240.3,156.0 241.1,156.0 241.1,156.4 241.8,156.4 241.8,156.2 242.6,156.2 242.6,155.8 243.3,155.8 243.3,155.1 244.1,155.1 244.1,156.8 244.8,156.8 244.8,155.4 245.5,155.4 245.5,155.9 246.3,155.9 246.3,155.9 247.0,155.9 247.0,155.9 247.8,155.9 247.8,155.3 248.5,155.3 248.5,155.8 249.2,155.8 249.2,156.0 250.0,156.0 250.0,123.4 250.7,123.4 250.7,123.3 251.5,123.3 251.5,123.1 252.2,123.1 252.2,125.9 252.9,125.9 252.9,125.8 253.7,125.8 253.7,125.4 254.4,125.4 254.4,123.0 255.2,123.0 255.2,123.6 255.9,123.6 255.9,123.0 256.6,123.0 256.6,123.0 257.4,123.0 257.4,122.4 258.1,122.4 258.1,123.2 258.9,123.2 258.9,123.4 259.6,123.4 259.6,123.2 260.4,123.2 260.4,123.1 261.1,123.1 261.1,96.9 261.8,96.9 261.8,97.9 262.6,97.9 262.6,98.3 263.3,98.3 263.3,97.5 264.1,97.5 264.1,97.6 264.8,97.6 264.8,97.3 265.5,97.3 265.5,97.6 266.3,97.6 266.3,97.7 267.0,97.7 267.0,97.5 267.8,97.5 267.8,97.2 268.5,97.2 268.5,97.3 269.2,97.3 269.2,97.2 270.0,97.2 270.0,97.4 270.7,97.4 270.7,98.2 271.5,98.2 271.5,97.5 272.2,97.5 272.2,97.3 272.9,97.3 272.9,98.5 273.7,98.5 273.7,98.0 274.4,98.0 274.4,97.7 275.2,97.7 275.2,97.9 275.9,97.9 275.9,97.8 276.7,97.8 276.7,97.6 277.4,97.6 277.4,97.7 278.1,97.7 278.1,97.8 278.9,97.8 278.9,98.4 279.6,98.4 279.6,97.5 280.4,97.5 280.4,98.2 281.1,98.2 281.1,98.2 281.8,98.2 281.8,97.8 282.6,97.8 282.6,97.3 283.3,97.3 283.3,97.8 284.1,97.8 284.1,97.6 284.8,97.6 284.8,97.8 285.5,97.8 285.5,97.9 286.3,97.9 286.3,97.8 287.0,97.8 287.0,97.4 287.8,97.4 287.8,97.2 288.5,97.2 288.5,98.0 289.2,98.0 289.2,98.3 290.0,98.3 290.0,97.9 290.7,97.9 290.7,98.1 291.5,98.1 291.5,97.7 292.2,97.7 292.2,98.0 293.0,98.0 293.0,97.9 293.7,97.9 293.7,97.7 294.4,97.7 294.4,97.6 295.2,97.6 295.2,97.9 295.9,97.9 295.9,98.0 296.7,98.0 296.7,98.0 297.4,98.0 297.4,97.5 298.1,97.5 298.1,97.9 298.9,97.9 298.9,98.6 299.6,98.6 299.6,97.7 300.4,97.7 300.4,97.5 301.1,97.5 301.1,97.5 301.8,97.5 301.8,98.1 302.6,98.1 302.6,98.2 303.3,98.2 303.3,98.3 304.1,98.3 304.1,98.3 304.8,98.3 304.8,98.3 305.5,98.3 305.5,97.8 306.3,97.8 306.3,97.7 307.0,97.7 307.0,98.4 307.8,98.4 307.8,97.9 308.5,97.9 308.5,98.0 309.3,98.0 309.3,98.2 310.0,98.2 310.0,97.5 310.7,97.5 310.7,97.5 311.5,97.5 311.5,97.5 312.2,97.5 312.2,97.2 313.0,97.2 313.0,97.4 313.7,97.4 313.7,97.9 314.4,97.9 314.4,97.3 315.2,97.3 315.2,97.7 315.9,97.7 315.9,97.4 316.7,97.4 316.7,97.5 317.4,97.5 317.4,97.3 318.1,97.3 318.1,97.4 318.9,97.4 318.9,98.5 319.6,98.5 319.6,97.4 320.4,97.4 320.4,97.3 321.1,97.3 321.1,97.8 321.8,97.8 321.8,97.9 322.6,97.9 322.6,97.5 323.3,97.5 323.3,97.2 324.1,97.2 324.1,97.4 324.8,97.4 324.8,97.0 325.6,97.0 325.6,97.1 326.3,97.1 326.3,96.8 327.0,96.8 327.0,97.6 327.8,97.6 327.8,97.3 328.5,97.3 328.5,97.5 329.3,97.5 329.3,97.1 330.0,97.1 330.0,97.8"/>
<circle class="nj-charts-json-dot" cx="218.1" cy="153.7" r="3.5"><title>#5328: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="218.1" y1="54.0" x2="218.1" y2="148.7"/>
<circle class="nj-theme-dot" cx="218.1" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="218.1" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="250.0" cy="123.4" r="3.5"><title>#5824: 3.5&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="250.0" y1="54.0" x2="250.0" y2="118.4"/>
<circle class="nj-theme-dot" cx="250.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="250.0" y="50.0" text-anchor="middle">6</text>
<circle class="nj-charts-json-dot" cx="261.1" cy="96.9" r="3.5"><title>#5885: 5.1&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="261.1" y1="36.0" x2="261.1" y2="91.9"/>
<circle class="nj-theme-dot" cx="261.1" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="261.1" y="32.0" text-anchor="middle">6</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
</div>

<p class="nj-caption" markdown>Speedup over 3.12.0 after each commit that changed the headers, for the four workloads
not shown in the timeline section. More is better; the badges are theme numbers.</p>

The parse panels include destroying the result: the benchmark returns `json::parse(text).size()`, so the changes to the
destructor ([#5762][5762], [#5835][5835]) show up there too, as steps of up to 6% in either direction. When `accept()`
of `twitter.json` got 2.5% slower over the 20 commits before [#6031][6031], we timed the two ends against each other in one binary with
six code layouts: they were equal within 0.2%.

| workload | theme | pull request | change | step |
| --- | :-: | --- | --- | --: |
| `parse()` `citm_catalog.json` | <span class="nj-theme">4</span> | [#5234][5234] | the token buffer is filled only for error messages | −35% |
| | <span class="nj-theme">1</span> | [#5283][5283] | fast paths for contiguous input | −19% |
| | <span class="nj-theme">4</span> | [#5592][5592] | check for the expected `:` or `,` before the lexer's token switch | −7% |
| | <span class="nj-theme">4</span> | [#5809][5809] | positions derived only on error | −12% |
| | <span class="nj-theme">2</span> | [#5810][5810] | indentation skipped eight bytes at a time | −12% |
| | <span class="nj-theme">4</span> | [#5882][5882] | arrays allocated once, at their final size | −6% |
| | <span class="nj-theme">1</span> | [#6031][6031] | one loop for parser and lexer on contiguous input | −11% |
| `parse()` `canada.json` | <span class="nj-theme">4</span> | [#5234][5234] | the token buffer is filled only for error messages | −10% |
| | <span class="nj-theme">1</span> | [#5283][5283] | fast paths for contiguous input | −24% |
| | <span class="nj-theme">3</span> | [#5617][5617] | Eisel-Lemire instead of `strtod` | −9% |
| | <span class="nj-theme">3</span> | [#5738][5738] | own float parser, string scan, `\u` table | −14% |
| | <span class="nj-theme">3</span> | [#5851][5851] | digits accumulated while validating, eight at a time | −12% |
| | <span class="nj-theme">4</span> | [#5882][5882] | arrays allocated once, at their final size | −15% |
| | <span class="nj-theme">1</span> | [#6031][6031] | one loop for parser and lexer on contiguous input | −15% |
| `accept()` `twitter.json` | <span class="nj-theme">4</span> | [#5234][5234] | the token buffer is filled only for error messages | −18% |
| | <span class="nj-theme">1</span> | [#5283][5283] | fast paths for contiguous input | −53% |
| | <span class="nj-theme">4</span> | [#5592][5592] | check for the expected `:` or `,` before the lexer's token switch | −11% |
| | <span class="nj-theme">4</span> | [#5809][5809] | positions derived only on error | −23% |
| | <span class="nj-theme">2</span> | [#5810][5810] | indentation skipped eight bytes at a time | −9% |
| | <span class="nj-theme">2</span> | [#5853][5853] | strings scanned 16 bytes at a time with SSE2 or NEON | −11% |
| | <span class="nj-theme">1</span> | [#6031][6031] | one loop for parser and lexer on contiguous input | −52% |
| `parse()` `twitter.json`, `std::ifstream` | <span class="nj-theme">1</span> | [#5828][5828] | scanning the stream's get area in bulk | −48% |
| | <span class="nj-theme">1</span> | [#5884][5884] | inline get-area path, binary reads | −5% |
| `dump()` `twitter.json` | <span class="nj-theme">6</span> | [#5285][5285] | a write buffer and bulk copies of strings | −70% |
| | <span class="nj-theme">2</span> | [#5738][5738] | own float parser, string scan, `\u` table | −19% |
| | <span class="nj-theme">2</span> | [#5878][5878] | short strings checked with a table | −6% |
| | <span class="nj-theme">2</span> | [#5883][5883] | strings of 16–32 bytes as two overlapping vectors | −34% |
| `dump()` `canada.json` | <span class="nj-theme">6</span> | [#5285][5285] | a write buffer and bulk copies of strings | −8% |
| | <span class="nj-theme">3</span> | [#5634][5634] | Żmij instead of Grisu2 | −65% |
| `from_cbor()` `twitter.json` | <span class="nj-theme">1</span> | [#5233][5233] | binary strings read in bulk | −32% |
| | <span class="nj-theme">4</span> | [#5501][5501] | the result moved instead of copied | −33% |
| | <span class="nj-theme nj-theme--other">U</span> | [#5185][5185], [#5531][5531] | UTF-8 validation of every text string | +37% |
| | <span class="nj-theme nj-theme--other">U</span> | [#5746][5746] | the validation made an option ([#5741][5741]) | −27% |
| | <span class="nj-theme">4</span> | [#6028][6028] | binary strings appended without filling them with zeros first | −6% |
| `to_cbor()` `twitter.json` | <span class="nj-theme">4</span> | [#5328][5328] | no temporary `basic_json` per object key (by [@alexprabhat99](https://github.com/alexprabhat99)) | −55% |
| | <span class="nj-theme">6</span> | [#5824][5824] | a cursor instead of `vector::insert()` | −38% |
| | <span class="nj-theme">6</span> | [#5885][5885] | runs of numbers encoded in a loop | −32% |

<p class="nj-table-caption" markdown>The labeled steps of the timeline: the change in time at the first commit of each
pull request, against the commit before it.
[#5592][5592] is by [@mvanslobbe](https://github.com/mvanslobbe).</p>

### D. Algorithmic fixes

| operation | 3.12.0 | 3.13.0 | speedup | cause | PR |
| --- | --: | --: | --: | --- | --- |
| `diff()` of an array of 64,000 numbers against an empty array | 4,131 ms | 11.2 ms | 369× | each `remove` was inserted at the front of the patch | [#5461][5461] |
| `diff()` of an array of 20,000 objects against every second one of them | 134 ms | 7.16 ms | 19× | the same | [#5461][5461] |
| `parse()` with a callback that rejects half of 32,000 objects | 826 ms | 7.67 ms | 108× | each rejected value was searched for from the start of its parent | [#5457][5457] |
| `<` on two equal values nested 24 levels deep (C++11 to C++17) | 53.8 ms | 0.004 ms | exponential | `std::vector`'s `<` asks `a < b` and `b < a`, and both recurse | [#5390][5390] |
| `<` on `citm_catalog.json` and a copy, 10× (C++11 to C++17) | 270 ms | 3.78 ms | 71× | the same | [#5390][5390] |
| `flatten()` of `citm_catalog.json` as `ordered_json` | 261 ms | 1.59 ms | 164× | every new key was looked up linearly | [#5834][5834] |
| `to_bson()` of a value nested 200 levels deep, 100× | 19.6 ms | 0.392 ms | 50× | each document's size was computed by walking everything below it again | [#5553][5553], [#5979][5979] |
| 100,000 × `push_back()` on an `ordered_json` with [`JSON_DIAGNOSTICS`](../../api/macros/json_diagnostics.md) | 1,515 ms | 0.936 ms | 1,619× | every insert re-pointed the parent pointers of all elements | [#5832][5832] |
| 10,000 × `at(i)` on an `ordered_json` array with `JSON_DIAGNOSTICS` | 30.4 ms | 0.0095 ms | 3,204× | the same | [#5832][5832] |

<p class="nj-table-caption" markdown>Operations that were quadratic or worse in 3.12.0, timed with both versions (C++17,
`-O3`, median of 9 interleaved runs).</p>

### E. Comparison with other libraries

**Method.** The programs are in
[`tests/benchmarks/json_view/others`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/json_view/others),
whose README lists every variant, the pinned versions and checksums of every library, and the build commands. The
libraries: [yyjson](https://github.com/ibireme/yyjson) 0.13.0, [simdjson](https://github.com/simdjson/simdjson) 5.1.1,
[sonic-cpp](https://github.com/bytedance/sonic-cpp) 1.0.2, [RapidJSON](https://github.com/Tencent/rapidjson) (master,
24b5e7a, as its last release is from 2016), [Glaze](https://github.com/stephenberry/glaze) 9.1.0,
[Boost.JSON](https://github.com/boostorg/json) 1.92, and in Rust [sonic-rs](https://github.com/cloudwego/sonic-rs)
0.5.10, [simd-json](https://github.com/simd-lite/simd-json) 0.19.0 and [serde_json](https://github.com/serde-rs/json)
1.0.154. C++23 with `-O3`; on the Mac Apple clang 21 (the compiler of the current Xcode), on x86-64 GCC 16.2, GCC 13.4
and Clang 23 with `-march=haswell` on Ubuntu 26.04, pinned to one core; Rust 1.100 on the Mac and 1.99 with `-C
target-cpu=haswell` on x86-64. Every variant runs in every round, in a different order each round (a shuffle with a
fixed seed), each timed call after an untimed one; the time is the best of 2 × 30 rounds on the Mac (1 × 30 for the Rust
programs) and 2 × 30 on x86-64 (6 rounds per run for `jeopardy.json`). Boost.JSON uses a monotonic resource and precise
number parsing, RapidJSON `kParseFullPrecisionFlag` (except in *validate*, which reads no number), serde_json
`float_roundtrip`: every number a library converts has to be exact. That rule, like the others here, is our choice.
Between two runs, a C++ library's time relative to `json_document`'s moved by 0.3% at the median and 3.0% at the 95th
percentile on the Mac, and by 0.4–0.6% and 2.9–5.8% on x86-64. The x86-64 server is a whole machine rented by the hour
(EC2 `c7i.metal-24xl`), so anyone can rerun the comparison on the same hardware.

**Validation levels.** A way validates fully if it rejects all four broken inputs (cut short by one byte, a stray comma,
an invalid UTF-8 byte in a string, garbage after the value); "U" accepts the invalid UTF-8 byte; "P" accepts one of the
other three. The probes separate the ways that check everything from those that check less; JSONTestSuite is the
conformance check. sonic-cpp 1.0.2 does not check UTF-8. RapidJSON does only with `kParseValidateEncodingFlag`, and
serde_json reading into `IgnoredAny` or structs from bytes doesn't check the strings it skips, unless the input is
checked with `std::str::from_utf8` first; both are shown both ways. simdjson's On-Demand API, Glaze's `lazy_json`,
`simdjson::minify()` and Glaze's `minify_json()` don't validate what they skip, Glaze's structs only with
`validate_skipped`, and Glaze's generic reader rejects garbage after the value only with `validate_trailing_whitespace`
(its strict variants also set `escape_control_characters`, without which it writes control characters unescaped).

**Conformance.** Every *validate* way ran the 318 files of [JSONTestSuite](https://github.com/nst/JSONTestSuite), on the
Mac and on x86-64 (GCC 16.2), with 3.13.0. No way rejected a file that must be accepted. Of those that must be rejected,
a few got through: `123` followed by a NUL byte in nlohmann/json and RapidJSON (nlohmann/json treats NUL as the end of
the input; [`JSON_STRICT_NUL_HANDLING`](../../api/macros/json_strict_nul_handling.md) changes that for `json` and
`json_document`), an incomplete UTF-8 byte-order mark in RapidJSON, an invalid `\u` escape in sonic-rs's `IgnoredAny`,
and, in 17 files, garbage after the value in Glaze's generic reader without `validate_trailing_whitespace`. sonic-rs,
and RapidJSON's SAX reader with GCC 16.2 on x86-64, crash with a stack overflow on the two files nested 100,000 levels
deep (arrays, and arrays and objects in turn). The x86-64 server has AVX-512, which simdjson uses through its runtime
dispatch even though everything is compiled with `-march=haswell`; the Mac has no AVX-512. yyjson and simdjson are
compiled as separate files without link-time optimization, while the header-only libraries inline into the benchmark.
Built with link-time optimization, and simdjson as C++23 like the rest, they moved by less than 3% against
`json_document` on average (Apple clang and GCC 16, measured on the Mac and on the earlier virtual server).

**Choices.** A library's time is its fastest fully validating way per file; "(U …)", "(P …)" and "(N …)" give a faster
way that checks or does less. A cell of the figures is the geometric mean of a library's four times, divided by the
smallest such mean in its column. Variants that keep a parser or document across calls are measured but not chosen, and
so are in-place ways with the copy made before the timer starts; with every library reused, the first place in each
column stays the same. Variants that leave numbers unconverted while reading are chosen where they pass the checks
(yyjson's and RapidJSON's raw numbers, Boost.JSON's `number_precision::none`). Variants that write each number by
copying its text instead of formatting it (`json_document` with `number_format::source`, yyjson's and RapidJSON's raw
numbers) count as doing less, "N": their output keeps the source's spelling of each number. They matter most for
`canada.json`. Glaze's `generic` with `double` numbers fails the checks wherever it has to write the 64-bit ids of
`twitter.json`. The struct variants of nlohmann/json, Glaze, simdjson, and serde read into the same types; Boost.JSON's
`parse_into` has no type that skips a value, so it holds a little more.

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog nj-charts--heat" viewBox="0 0 784 510" role="img" aria-labelledby="nj-blog-uc-x86-clang nj-blog-uc-x86-clang-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-uc-x86-clang">Use cases: time of each library relative to the fastest, x86-64 with Clang 23</title>
<desc id="nj-blog-uc-x86-clang-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.00; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.82 doing less, N); nlohmann/json json_document minify: 1.00 (0.83 doing less, N); nlohmann/json json_document write: 1.00 (0.74 doing less, N); simdjson validate: 1.48; simdjson sum: 1.04; simdjson select: 1.21 (0.44 doing less, P); simdjson edit: n/a; simdjson minify: 1.56 (0.11 doing less, P); simdjson write: 2.15; yyjson validate: 2.02; yyjson sum: 1.27; yyjson select: 1.59; yyjson edit: 1.63; yyjson minify: 1.41 (1.27 doing less, N); yyjson write: 1.26; sonic-cpp validate: no fully validating way (2.01 doing less, U); sonic-cpp sum: no fully validating way (1.29 doing less, U); sonic-cpp select: no fully validating way (1.64 doing less, U); sonic-cpp edit: no fully validating way (1.35 doing less, U); sonic-cpp minify: no fully validating way (1.51 doing less, U); sonic-cpp write: 1.43; sonic-rs (Rust) validate: 1.73; sonic-rs (Rust) sum: 1.12; sonic-rs (Rust) select: 1.43; sonic-rs (Rust) edit: 2.14; sonic-rs (Rust) minify: 1.83; sonic-rs (Rust) write: 2.03; Boost.J&#8203;SON validate: 2.01; Boost.J&#8203;SON sum: 1.40; Boost.J&#8203;SON select: 2.33; Boost.J&#8203;SON edit: 2.39; Boost.J&#8203;SON minify: 2.69; Boost.J&#8203;SON write: 2.34; nlohmann/json json validate: 1.46; nlohmann/json json sum: 1.06; nlohmann/json json select: 7.50; nlohmann/json json edit: 4.02; nlohmann/json json minify: 5.03; nlohmann/json json write: 2.48; simd-json (Rust) validate: 3.23; simd-json (Rust) sum: 2.00; simd-json (Rust) select: 3.04; simd-json (Rust) edit: 3.38; simd-json (Rust) minify: 3.84; simd-json (Rust) write: 2.57; serde_json (Rust) validate: 2.26 (1.89 doing less, U); serde_json (Rust) sum: 2.42; serde_json (Rust) select: 2.06 (1.88 doing less, U); serde_json (Rust) edit: 5.10; serde_json (Rust) minify: 5.41; serde_json (Rust) write: 2.66; Glaze validate: 1.92; Glaze sum: 4.14 (3.96 doing less, P); Glaze select: 1.55 (0.68 doing less, P); Glaze edit: 5.74; Glaze minify: 6.13 (0.80 doing less, P); Glaze write: 2.19; RapidJSON validate: 4.11 (3.28 doing less, U); RapidJSON sum: 3.11 (2.40 doing less, U); RapidJSON select: 4.58 (3.62 doing less, U); RapidJSON edit: 3.37 (2.86 doing less, U); RapidJSON minify: 3.68 (2.44 doing less, U N); RapidJSON write: 2.94.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 158 µs&#10;citm_catalog.json: 301 µs&#10;canada.json: 692 µs&#10;jeopardy.json: 22,891 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 208 µs&#10;citm_catalog.json: 501 µs&#10;canada.json: 1,918 µs&#10;jeopardy.json: 46,213 µs">
<rect class="nj-heat-0" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 170 µs&#10;citm_catalog.json: 374 µs&#10;canada.json: 714 µs&#10;jeopardy.json: 46,743 µs">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 276 µs&#10;citm_catalog.json: 594 µs&#10;canada.json: 2,949 µs&#10;jeopardy.json: 103,847 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.82× the time of the fastest fully validating library&#10;twitter.json: 276 µs · editable (validates fully)&#10;citm_catalog.json: 594 µs · editable (validates fully)&#10;canada.json: 1,324 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 103,734 µs · editable (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 257 µs&#10;citm_catalog.json: 535 µs&#10;canada.json: 2,705 µs&#10;jeopardy.json: 74,831 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.83× the time of the fastest fully validating library&#10;twitter.json: 257 µs · parse + dump (validates fully)&#10;citm_catalog.json: 535 µs · parse + dump (validates fully)&#10;canada.json: 1,321 µs · parse + dump (source numbers) (validates fully)&#10;jeopardy.json: 74,348 µs · parse + dump (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.83</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 80.0 µs&#10;citm_catalog.json: 162 µs&#10;canada.json: 1,978 µs&#10;jeopardy.json: 33,185 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.74× the time of the fastest fully validating library&#10;twitter.json: 80.0 µs · dump (validates fully)&#10;citm_catalog.json: 162 µs · dump (validates fully)&#10;canada.json: 602 µs · dump (source numbers) (validates fully)&#10;jeopardy.json: 32,746 µs · dump (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.74</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.48× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 129 µs&#10;citm_catalog.json: 339 µs&#10;canada.json: 1,706 µs&#10;jeopardy.json: 49,134 µs">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.04× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 174 µs&#10;citm_catalog.json: 479 µs&#10;canada.json: 2,160 µs&#10;jeopardy.json: 59,125 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.04</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.21× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 137 µs&#10;citm_catalog.json: 345 µs&#10;canada.json: 1,704 µs&#10;jeopardy.json: 57,080 µs">
<rect class="nj-heat-1" x="409" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="102" text-anchor="middle">1.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.44× the time of the fastest fully validating library&#10;twitter.json: 69.1 µs · On-Demand structs&#10;citm_catalog.json: 219 µs · On-Demand&#10;canada.json: 261 µs · On-Demand (key selectors)&#10;jeopardy.json: 19,564 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="96" text-anchor="middle">0.44</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="102">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.56× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 335 µs&#10;citm_catalog.json: 706 µs&#10;canada.json: 4,879 µs&#10;jeopardy.json: 143,106 µs">
<rect class="nj-heat-2" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.56</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.11× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 25.8 µs&#10;citm_catalog.json: 66.2 µs&#10;canada.json: 133 µs&#10;jeopardy.json: 18,402 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">0.11</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.15× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 189 µs&#10;citm_catalog.json: 356 µs&#10;canada.json: 3,256 µs&#10;jeopardy.json: 83,260 µs">
<rect class="nj-heat-2" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">2.15</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;2.02× the time of the fastest library (fully validating)&#10;twitter.json: 206 µs · read&#10;citm_catalog.json: 531 µs · insitu (copy)&#10;canada.json: 1,676 µs · insitu (copy)&#10;jeopardy.json: 69,260 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">2.02</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.27× the time of the fastest library (fully validating)&#10;twitter.json: 241 µs · read&#10;citm_catalog.json: 634 µs · read&#10;canada.json: 2,079 µs · insitu (copy)&#10;jeopardy.json: 75,758 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.27</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.59× the time of the fastest library (fully validating)&#10;twitter.json: 202 µs · insitu (copy)&#10;citm_catalog.json: 532 µs · read&#10;canada.json: 1,674 µs · read&#10;jeopardy.json: 75,109 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="138" text-anchor="middle">1.59</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.63× the time of the fastest library (fully validating)&#10;way: mut copy&#10;twitter.json: 482 µs&#10;citm_catalog.json: 1,008 µs&#10;canada.json: 4,242 µs&#10;jeopardy.json: 173,943 µs">
<rect class="nj-heat-2" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="138" text-anchor="middle">1.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.41× the time of the fastest library (fully validating)&#10;twitter.json: 359 µs · insitu (copy) + write&#10;citm_catalog.json: 725 µs · read + write&#10;canada.json: 3,731 µs · insitu (copy) + write&#10;jeopardy.json: 113,348 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.27× the time of the fastest fully validating library&#10;twitter.json: 359 µs · insitu (copy) + write (validates fully)&#10;citm_catalog.json: 725 µs · read + write (validates fully)&#10;canada.json: 2,460 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 113,348 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">1.27</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.26× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 132 µs&#10;citm_catalog.json: 190 µs&#10;canada.json: 2,053 µs&#10;jeopardy.json: 41,226 µs">
<rect class="nj-heat-1" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">1.26</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.01× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 246 µs&#10;citm_catalog.json: 564 µs&#10;canada.json: 1,750 µs&#10;jeopardy.json: 50,682 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="168" text-anchor="middle">2.01</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.29× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 293 µs&#10;citm_catalog.json: 692 µs&#10;canada.json: 2,141 µs&#10;jeopardy.json: 58,785 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="168" text-anchor="middle">1.29</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;1.64× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 261 µs&#10;citm_catalog.json: 572 µs&#10;canada.json: 1,752 µs&#10;jeopardy.json: 59,327 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="168" text-anchor="middle">1.64</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.35× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 364 µs&#10;citm_catalog.json: 843 µs&#10;canada.json: 5,309 µs&#10;jeopardy.json: 102,212 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="168" text-anchor="middle">1.35</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;1.51× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 366 µs&#10;citm_catalog.json: 842 µs&#10;canada.json: 5,313 µs&#10;jeopardy.json: 89,464 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="168" text-anchor="middle">1.51</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.43× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 115 µs&#10;citm_catalog.json: 262 µs&#10;canada.json: 3,560 µs&#10;jeopardy.json: 33,218 µs">
<rect class="nj-heat-1" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">1.43</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.73× the time of the fastest library (fully validating)&#10;twitter.json: 290 µs · Value&#10;citm_catalog.json: 548 µs · IgnoredAny&#10;canada.json: 1,234 µs · IgnoredAny&#10;jeopardy.json: 34,104 µs · IgnoredAny">
<rect class="nj-heat-2" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="210" text-anchor="middle">1.73</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.12× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 287 µs&#10;citm_catalog.json: 604 µs&#10;canada.json: 2,643 µs&#10;jeopardy.json: 32,088 µs">
<rect class="nj-heat-0" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="210" text-anchor="middle">1.12</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.43× the time of the fastest library (fully validating)&#10;twitter.json: 294 µs · Value&#10;citm_catalog.json: 609 µs · structs&#10;canada.json: 1,237 µs · structs&#10;jeopardy.json: 40,453 µs · structs">
<rect class="nj-heat-1" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="210" text-anchor="middle">1.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.14× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 668 µs&#10;citm_catalog.json: 1,374 µs&#10;canada.json: 4,662 µs&#10;jeopardy.json: 246,664 µs">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="210" text-anchor="middle">2.14</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.83× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 521 µs&#10;citm_catalog.json: 1,163 µs&#10;canada.json: 4,568 µs&#10;jeopardy.json: 112,037 µs">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="210" text-anchor="middle">1.83</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.03× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 230 µs&#10;citm_catalog.json: 515 µs&#10;canada.json: 2,458 µs&#10;jeopardy.json: 49,042 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">2.03</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.01× the time of the fastest library (fully validating)&#10;twitter.json: 395 µs · S&#8203;AX (numbers: none)&#10;citm_catalog.json: 672 µs · S&#8203;AX (numbers: none)&#10;canada.json: 1,144 µs · S&#8203;AX (numbers: none)&#10;jeopardy.json: 40,109 µs · S&#8203;AX">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.01</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;1.40× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 392 µs&#10;citm_catalog.json: 675 µs&#10;canada.json: 3,399 µs&#10;jeopardy.json: 39,552 µs">
<rect class="nj-heat-1" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.40</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;2.33× the time of the fastest library (fully validating)&#10;twitter.json: 422 µs · parse_into structs&#10;citm_catalog.json: 715 µs · parse_into structs&#10;canada.json: 3,815 µs · parse&#10;jeopardy.json: 53,913 µs · parse_into structs">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.33</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;2.39× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 936 µs&#10;citm_catalog.json: 1,302 µs&#10;canada.json: 6,990 µs&#10;jeopardy.json: 191,545 µs">
<rect class="nj-heat-2" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.39</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;2.69× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 949 µs&#10;citm_catalog.json: 1,277 µs&#10;canada.json: 6,991 µs&#10;jeopardy.json: 173,183 µs">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">2.69</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;2.34× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 253 µs&#10;citm_catalog.json: 438 µs&#10;canada.json: 3,162 µs&#10;jeopardy.json: 72,223 µs">
<rect class="nj-heat-2" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">2.34</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.46× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 219 µs&#10;citm_catalog.json: 494 µs&#10;canada.json: 1,247 µs&#10;jeopardy.json: 25,192 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.46</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.06× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 256 µs&#10;citm_catalog.json: 601 µs&#10;canada.json: 2,131 µs&#10;jeopardy.json: 35,298 µs">
<rect class="nj-heat-0" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.06</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;7.50× the time of the fastest library (fully validating)&#10;twitter.json: 1,858 µs · structs (from_json)&#10;citm_catalog.json: 2,782 µs · parse&#10;canada.json: 5,057 µs · parse&#10;jeopardy.json: 256,520 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">7.50</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;4.02× the time of the fastest library (fully validating)&#10;twitter.json: 1,556 µs · ordered_json&#10;citm_catalog.json: 2,610 µs · ordered_json&#10;canada.json: 8,452 µs · parse&#10;jeopardy.json: 380,266 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">4.02</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;5.03× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 2,190 µs&#10;citm_catalog.json: 3,111 µs&#10;canada.json: 8,509 µs&#10;jeopardy.json: 306,446 µs">
<rect class="nj-heat-4" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">5.03</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.48× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 308 µs&#10;citm_catalog.json: 382 µs&#10;canada.json: 3,330 µs&#10;jeopardy.json: 81,811 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.48</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;3.23× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 323 µs&#10;citm_catalog.json: 887 µs&#10;canada.json: 2,670 µs&#10;jeopardy.json: 107,087 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">3.23</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;2.00× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 384 µs&#10;citm_catalog.json: 1,021 µs&#10;canada.json: 3,151 µs&#10;jeopardy.json: 118,952 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">2.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;3.04× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 401 µs&#10;citm_catalog.json: 1,106 µs&#10;canada.json: 3,070 µs&#10;jeopardy.json: 134,048 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="318" text-anchor="middle">3.04</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;3.38× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,224 µs&#10;citm_catalog.json: 2,630 µs&#10;canada.json: 8,994 µs&#10;jeopardy.json: 226,271 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">3.38</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.84× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,194 µs&#10;citm_catalog.json: 2,602 µs&#10;canada.json: 8,985 µs&#10;jeopardy.json: 217,085 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="318" text-anchor="middle">3.84</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;2.57× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 390 µs&#10;citm_catalog.json: 501 µs&#10;canada.json: 3,146 µs&#10;jeopardy.json: 59,808 µs">
<rect class="nj-heat-3" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.57</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.26× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 387 µs&#10;citm_catalog.json: 992 µs&#10;canada.json: 1,558 µs&#10;jeopardy.json: 32,686 µs">
<rect class="nj-heat-2" x="225" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="354" text-anchor="middle">2.26</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;1.89× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 258 µs&#10;citm_catalog.json: 846 µs&#10;canada.json: 1,428 µs&#10;jeopardy.json: 30,731 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="348" text-anchor="middle">1.89</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="361" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.42× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 772 µs&#10;citm_catalog.json: 1,228 µs&#10;canada.json: 4,790 µs&#10;jeopardy.json: 70,198 µs">
<rect class="nj-heat-2" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">2.42</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.06× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 434 µs&#10;citm_catalog.json: 1,055 µs&#10;canada.json: 1,560 µs&#10;jeopardy.json: 53,880 µs">
<rect class="nj-heat-2" x="409" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="354" text-anchor="middle">2.06</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;1.88× the time of the fastest fully validating library&#10;twitter.json: 367 µs · structs&#10;citm_catalog.json: 946 µs · structs&#10;canada.json: 1,420 µs · structs&#10;jeopardy.json: 53,880 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="348" text-anchor="middle">1.88</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="361" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.10× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,423 µs&#10;citm_catalog.json: 3,549 µs&#10;canada.json: 10,095 µs&#10;jeopardy.json: 389,645 µs">
<rect class="nj-heat-4" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">5.10</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.41× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,396 µs&#10;citm_catalog.json: 3,633 µs&#10;canada.json: 10,095 µs&#10;jeopardy.json: 271,504 µs">
<rect class="nj-heat-4" x="593" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="354" text-anchor="middle">5.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.66× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 399 µs&#10;citm_catalog.json: 590 µs&#10;canada.json: 2,432 µs&#10;jeopardy.json: 73,863 µs">
<rect class="nj-heat-3" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">2.66</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;1.92× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 314 µs&#10;citm_catalog.json: 688 µs&#10;canada.json: 1,119 µs&#10;jeopardy.json: 42,232 µs">
<rect class="nj-heat-2" x="225" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="390" text-anchor="middle">1.92</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;4.14× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 1,362 µs&#10;citm_catalog.json: 2,299 µs&#10;canada.json: 6,012 µs&#10;jeopardy.json: 143,894 µs">
<rect class="nj-heat-3" x="317" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="390" text-anchor="middle">4.14</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum, checking less&#10;3.96× the time of the fastest fully validating library&#10;twitter.json: 1,358 µs · generic (double)&#10;citm_catalog.json: 2,286 µs · generic (double)&#10;canada.json: 6,012 µs · generic (double, strict) (validates fully)&#10;jeopardy.json: 122,038 µs · lazy_json&#10;accepts trailing garbage after the value: Glaze&#x27;s default (validate_trailing_whitespace checks it)&#10;reads lazily: lazy_json reads only what you ask for and steps over the rest">
<rect class="nj-heat-3" x="363" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="384" text-anchor="middle">3.96</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="397" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.55× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 303 µs&#10;citm_catalog.json: 750 µs&#10;canada.json: 1,129 µs&#10;jeopardy.json: 47,576 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">1.55</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.68× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 200 µs&#10;citm_catalog.json: 226 µs&#10;canada.json: 280 µs&#10;jeopardy.json: 35,865 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">0.68</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;5.74× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,229 µs&#10;citm_catalog.json: 4,175 µs&#10;canada.json: 15,470 µs&#10;jeopardy.json: 379,283 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.74</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;6.13× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,161 µs&#10;citm_catalog.json: 4,119 µs&#10;canada.json: 15,484 µs&#10;jeopardy.json: 284,691 µs">
<rect class="nj-heat-4" x="593" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="390" text-anchor="middle">6.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;0.80× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 234 µs&#10;citm_catalog.json: 659 µs&#10;canada.json: 1,511 µs&#10;jeopardy.json: 48,839 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="384" text-anchor="middle">0.80</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="397" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;2.19× the time of the fastest library (fully validating)&#10;twitter.json: 214 µs · generic&#10;citm_catalog.json: 392 µs · generic&#10;canada.json: 3,058 µs · generic (strict)&#10;jeopardy.json: 75,717 µs · generic">
<rect class="nj-heat-2" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.19</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;4.11× the time of the fastest library (fully validating)&#10;twitter.json: 937 µs · S&#8203;AX (default precision)&#10;citm_catalog.json: 900 µs · S&#8203;AX (default precision)&#10;canada.json: 2,075 µs · S&#8203;AX (string stream, default precision)&#10;jeopardy.json: 123,143 µs · S&#8203;AX (raw numbers)">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">4.11</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;3.28× the time of the fastest fully validating library&#10;twitter.json: 623 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 728 µs · S&#8203;AX (default precision) (no encoding check)&#10;canada.json: 2,075 µs · S&#8203;AX (string stream, default precision) (validates fully)&#10;jeopardy.json: 93,128 µs · S&#8203;AX (string stream, default precision) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">3.28</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;3.11× the time of the fastest library (fully validating)&#10;twitter.json: 977 µs · S&#8203;AX&#10;citm_catalog.json: 1,025 µs · S&#8203;AX&#10;canada.json: 6,628 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 129,798 µs · S&#8203;AX">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">3.11</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.40× the time of the fastest fully validating library&#10;twitter.json: 606 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 804 µs · S&#8203;AX (no encoding check)&#10;canada.json: 6,588 µs · S&#8203;AX (string stream) (no encoding check)&#10;jeopardy.json: 94,996 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-2" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.40</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;4.58× the time of the fastest library (fully validating)&#10;twitter.json: 1,034 µs · Document&#10;citm_catalog.json: 1,171 µs · Document&#10;canada.json: 5,223 µs · Document (raw numbers)&#10;jeopardy.json: 147,421 µs · Document">
<rect class="nj-heat-3" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">4.58</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.62× the time of the fastest fully validating library&#10;twitter.json: 694 µs · Document (no encoding check)&#10;citm_catalog.json: 901 µs · Document (no encoding check)&#10;canada.json: 5,223 µs · Document (raw numbers) (validates fully)&#10;jeopardy.json: 111,804 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.62</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;3.37× the time of the fastest library (fully validating)&#10;twitter.json: 1,344 µs · Document&#10;citm_catalog.json: 1,610 µs · Document&#10;canada.json: 13,274 µs · Document (string stream)&#10;jeopardy.json: 224,631 µs · Document">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">3.37</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;2.86× the time of the fastest fully validating library&#10;twitter.json: 989 µs · Document (no encoding check)&#10;citm_catalog.json: 1,349 µs · Document (no encoding check)&#10;canada.json: 13,274 µs · Document (string stream) (validates fully)&#10;jeopardy.json: 188,305 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">2.86</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;3.68× the time of the fastest library (fully validating)&#10;twitter.json: 1,273 µs · S&#8203;AX to Writer&#10;citm_catalog.json: 1,412 µs · S&#8203;AX to Writer&#10;canada.json: 13,200 µs · S&#8203;AX to Writer (string stream)&#10;jeopardy.json: 215,385 µs · Document + Writer">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">3.68</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;2.44× the time of the fastest fully validating library&#10;twitter.json: 887 µs · S&#8203;AX to Writer (no encoding check)&#10;citm_catalog.json: 1,141 µs · S&#8203;AX to Writer (no encoding check)&#10;canada.json: 6,113 µs · S&#8203;AX to Writer (raw numbers) (validates fully)&#10;jeopardy.json: 159,026 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-2" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">2.44</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;2.94× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 296 µs&#10;citm_catalog.json: 454 µs&#10;canada.json: 6,485 µs&#10;jeopardy.json: 73,086 µs">
<rect class="nj-heat-3" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">2.94</text>
</g>
<text class="nj-charts-tick nj-charts-tick--l" x="8" y="472">time relative to the fastest fully validating library, less is better</text>
<g><rect class="nj-heat-0" x="8" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="46" y="496" text-anchor="middle">below 1.15</text></g>
<g><rect class="nj-heat-1" x="88" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="126" y="496" text-anchor="middle">1.15 to 1.5</text></g>
<g><rect class="nj-heat-2" x="168" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="206" y="496" text-anchor="middle">1.5 to 2.5</text></g>
<g><rect class="nj-heat-3" x="248" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="286" y="496" text-anchor="middle">2.5 to 5</text></g>
<g><rect class="nj-heat-4" x="328" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="366" y="496" text-anchor="middle">5 and more</text></g>
<rect class="nj-heat-na" x="420" y="482" width="40" height="20" rx="3"/>
<text class="nj-charts-tick" x="440" y="496">n/a</text>
<text class="nj-charts-tick nj-charts-tick--l" x="468" y="496">no A&#8203;PI for it</text>
</svg>

</div>

<p class="nj-caption" markdown>The use cases on the x86-64 server with Clang 23. Less is better; hover over or tap a
cell for the times and the way.</p>

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog nj-charts--heat" viewBox="0 0 784 510" role="img" aria-labelledby="nj-blog-uc-x86-gcc13 nj-blog-uc-x86-gcc13-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-uc-x86-gcc13">Use cases: time of each library relative to the fastest, x86-64 with G&#8203;CC 13</title>
<desc id="nj-blog-uc-x86-gcc13-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.23; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.82 doing less, N); nlohmann/json json_document minify: 1.00 (0.81 doing less, N); nlohmann/json json_document write: 1.00 (0.67 doing less, N); simdjson validate: 1.43; simdjson sum: 1.00; simdjson select: 1.15 (0.44 doing less, P); simdjson edit: n/a; simdjson minify: 1.48 (0.11 doing less, P); simdjson write: 2.01; yyjson validate: 1.94; yyjson sum: 1.59; yyjson select: 1.50; yyjson edit: 1.67; yyjson minify: 1.38 (1.13 doing less, N); yyjson write: 1.16; sonic-cpp validate: no fully validating way (2.10 doing less, U); sonic-cpp sum: no fully validating way (1.60 doing less, U); sonic-cpp select: no fully validating way (1.65 doing less, U); sonic-cpp edit: no fully validating way (1.39 doing less, U); sonic-cpp minify: no fully validating way (1.56 doing less, U); sonic-cpp write: 1.51; sonic-rs (Rust) validate: 1.69; sonic-rs (Rust) sum: 1.34; sonic-rs (Rust) select: 1.38; sonic-rs (Rust) edit: 2.10; sonic-rs (Rust) minify: 1.78; sonic-rs (Rust) write: 2.01; Boost.J&#8203;SON validate: 2.05; Boost.J&#8203;SON sum: 1.73; Boost.J&#8203;SON select: 2.31; Boost.J&#8203;SON edit: 2.43; Boost.J&#8203;SON minify: 2.74; Boost.J&#8203;SON write: 2.48; nlohmann/json json validate: 1.46; nlohmann/json json sum: 1.25; nlohmann/json json select: 6.68; nlohmann/json json edit: 3.76; nlohmann/json json minify: 4.54; nlohmann/json json write: 2.24; simd-json (Rust) validate: 3.15; simd-json (Rust) sum: 2.39; simd-json (Rust) select: 2.92; simd-json (Rust) edit: 3.32; simd-json (Rust) minify: 3.74; simd-json (Rust) write: 2.54; Glaze validate: 2.09; Glaze sum: 4.93 (4.68 doing less, P); Glaze select: 1.61 (0.64 doing less, P); Glaze edit: 4.93; Glaze minify: 5.22 (0.88 doing less, P); Glaze write: 1.95; serde_json (Rust) validate: 2.20 (1.85 doing less, U); serde_json (Rust) sum: 2.90; serde_json (Rust) select: 1.98 (1.80 doing less, U); serde_json (Rust) edit: 5.00; serde_json (Rust) minify: 5.27; serde_json (Rust) write: 2.63; RapidJSON validate: 4.28 (3.34 doing less, U); RapidJSON sum: 3.85 (2.82 doing less, U); RapidJSON select: 4.37 (3.56 doing less, U); RapidJSON edit: 3.45 (2.95 doing less, U); RapidJSON minify: 3.66 (2.43 doing less, U N); RapidJSON write: 3.21.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 163 µs&#10;citm_catalog.json: 317 µs&#10;canada.json: 707 µs&#10;jeopardy.json: 22,634 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.23× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 212 µs&#10;citm_catalog.json: 535 µs&#10;canada.json: 1,959 µs&#10;jeopardy.json: 46,233 µs">
<rect class="nj-heat-1" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.23</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 175 µs&#10;citm_catalog.json: 411 µs&#10;canada.json: 739 µs&#10;jeopardy.json: 47,064 µs">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 281 µs&#10;citm_catalog.json: 610 µs&#10;canada.json: 3,060 µs&#10;jeopardy.json: 103,192 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.82× the time of the fastest fully validating library&#10;twitter.json: 281 µs · editable (validates fully)&#10;citm_catalog.json: 610 µs · editable (validates fully)&#10;canada.json: 1,387 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 103,192 µs · editable (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 258 µs&#10;citm_catalog.json: 557 µs&#10;canada.json: 2,872 µs&#10;jeopardy.json: 74,762 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.81× the time of the fastest fully validating library&#10;twitter.json: 255 µs · parse + dump (source numbers) (validates fully)&#10;citm_catalog.json: 557 µs · parse + dump (validates fully)&#10;canada.json: 1,259 µs · parse + dump (source numbers) (validates fully)&#10;jeopardy.json: 74,491 µs · parse + dump (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.81</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 80.5 µs&#10;citm_catalog.json: 158 µs&#10;canada.json: 2,124 µs&#10;jeopardy.json: 32,579 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.67× the time of the fastest fully validating library&#10;twitter.json: 75.2 µs · dump (source numbers) (validates fully)&#10;citm_catalog.json: 148 µs · dump (source numbers) (validates fully)&#10;canada.json: 498 µs · dump (source numbers) (validates fully)&#10;jeopardy.json: 32,579 µs · dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.67</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.43× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 132 µs&#10;citm_catalog.json: 335 µs&#10;canada.json: 1,616 µs&#10;jeopardy.json: 48,463 µs">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: On-Demand&#10;twitter.json: 165 µs&#10;citm_catalog.json: 387 µs&#10;canada.json: 1,721 µs&#10;jeopardy.json: 41,228 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.15× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 137 µs&#10;citm_catalog.json: 343 µs&#10;canada.json: 1,616 µs&#10;jeopardy.json: 56,960 µs">
<rect class="nj-heat-0" x="409" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="102" text-anchor="middle">1.15</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.44× the time of the fastest fully validating library&#10;twitter.json: 74.2 µs · On-Demand (key selectors)&#10;citm_catalog.json: 230 µs · On-Demand (key selectors)&#10;canada.json: 278 µs · On-Demand&#10;jeopardy.json: 19,882 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="96" text-anchor="middle">0.44</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="102">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.48× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 325 µs&#10;citm_catalog.json: 669 µs&#10;canada.json: 4,935 µs&#10;jeopardy.json: 139,695 µs">
<rect class="nj-heat-1" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.11× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 28.6 µs&#10;citm_catalog.json: 73.4 µs&#10;canada.json: 132 µs&#10;jeopardy.json: 18,644 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">0.11</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.01× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 169 µs&#10;citm_catalog.json: 323 µs&#10;canada.json: 3,239 µs&#10;jeopardy.json: 80,814 µs">
<rect class="nj-heat-2" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">2.01</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.94× the time of the fastest library (fully validating)&#10;twitter.json: 213 µs · insitu (copy)&#10;citm_catalog.json: 547 µs · read&#10;canada.json: 1,476 µs · read (raw numbers)&#10;jeopardy.json: 67,966 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">1.94</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.59× the time of the fastest library (fully validating)&#10;twitter.json: 251 µs · insitu (copy)&#10;citm_catalog.json: 648 µs · read&#10;canada.json: 2,390 µs · read&#10;jeopardy.json: 74,294 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.59</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.50× the time of the fastest library (fully validating)&#10;twitter.json: 211 µs · insitu (copy)&#10;citm_catalog.json: 552 µs · read&#10;canada.json: 1,480 µs · read (raw numbers)&#10;jeopardy.json: 73,477 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="409" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="138" text-anchor="middle">1.50</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.67× the time of the fastest library (fully validating)&#10;twitter.json: 499 µs · insitu (copy) + mut copy&#10;citm_catalog.json: 1,013 µs · insitu (copy) + mut copy&#10;canada.json: 4,676 µs · insitu (copy) + mut copy&#10;jeopardy.json: 177,912 µs · mut copy&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="138" text-anchor="middle">1.67</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.38× the time of the fastest library (fully validating)&#10;twitter.json: 340 µs · read + write&#10;citm_catalog.json: 724 µs · insitu (copy) + write&#10;canada.json: 4,199 µs · read + write&#10;jeopardy.json: 109,351 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.38</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.13× the time of the fastest fully validating library&#10;twitter.json: 340 µs · read + write (validates fully)&#10;citm_catalog.json: 720 µs · read (raw numbers) + write (validates fully)&#10;canada.json: 1,912 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 109,351 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-0" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">1.13</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.16× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 111 µs&#10;citm_catalog.json: 167 µs&#10;canada.json: 2,183 µs&#10;jeopardy.json: 38,692 µs">
<rect class="nj-heat-1" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">1.16</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.10× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 260 µs&#10;citm_catalog.json: 626 µs&#10;canada.json: 1,959 µs&#10;jeopardy.json: 50,164 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="168" text-anchor="middle">2.10</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.60× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 294 µs&#10;citm_catalog.json: 746 µs&#10;canada.json: 2,339 µs&#10;jeopardy.json: 57,826 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="168" text-anchor="middle">1.60</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;1.65× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 252 µs&#10;citm_catalog.json: 636 µs&#10;canada.json: 1,969 µs&#10;jeopardy.json: 58,807 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="168" text-anchor="middle">1.65</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.39× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 381 µs&#10;citm_catalog.json: 948 µs&#10;canada.json: 5,392 µs&#10;jeopardy.json: 104,318 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="168" text-anchor="middle">1.39</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;1.56× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 390 µs&#10;citm_catalog.json: 963 µs&#10;canada.json: 5,388 µs&#10;jeopardy.json: 90,851 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="168" text-anchor="middle">1.56</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.51× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 131 µs&#10;citm_catalog.json: 293 µs&#10;canada.json: 3,421 µs&#10;jeopardy.json: 34,783 µs">
<rect class="nj-heat-2" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">1.51</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.69× the time of the fastest library (fully validating)&#10;twitter.json: 290 µs · Value&#10;citm_catalog.json: 548 µs · IgnoredAny&#10;canada.json: 1,234 µs · IgnoredAny&#10;jeopardy.json: 34,104 µs · IgnoredAny">
<rect class="nj-heat-2" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="210" text-anchor="middle">1.69</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.34× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 287 µs&#10;citm_catalog.json: 604 µs&#10;canada.json: 2,643 µs&#10;jeopardy.json: 32,088 µs">
<rect class="nj-heat-1" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="210" text-anchor="middle">1.34</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.38× the time of the fastest library (fully validating)&#10;twitter.json: 294 µs · Value&#10;citm_catalog.json: 609 µs · structs&#10;canada.json: 1,237 µs · structs&#10;jeopardy.json: 40,453 µs · structs">
<rect class="nj-heat-1" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="210" text-anchor="middle">1.38</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.10× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 668 µs&#10;citm_catalog.json: 1,374 µs&#10;canada.json: 4,662 µs&#10;jeopardy.json: 246,664 µs">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="210" text-anchor="middle">2.10</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.78× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 521 µs&#10;citm_catalog.json: 1,163 µs&#10;canada.json: 4,568 µs&#10;jeopardy.json: 112,037 µs">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="210" text-anchor="middle">1.78</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.01× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 230 µs&#10;citm_catalog.json: 515 µs&#10;canada.json: 2,458 µs&#10;jeopardy.json: 49,042 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">2.01</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.05× the time of the fastest library (fully validating)&#10;twitter.json: 469 µs · S&#8203;AX&#10;citm_catalog.json: 673 µs · S&#8203;AX (numbers: none)&#10;canada.json: 1,110 µs · S&#8203;AX (numbers: none)&#10;jeopardy.json: 41,431 µs · S&#8203;AX (numbers: none)">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.05</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;1.73× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 470 µs&#10;citm_catalog.json: 686 µs&#10;canada.json: 3,030 µs&#10;jeopardy.json: 41,988 µs">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.73</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;2.31× the time of the fastest library (fully validating)&#10;twitter.json: 501 µs · parse_into structs&#10;citm_catalog.json: 738 µs · parse_into structs&#10;canada.json: 3,510 µs · parse&#10;jeopardy.json: 54,976 µs · parse_into structs">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.31</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;2.43× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 1,023 µs&#10;citm_catalog.json: 1,414 µs&#10;canada.json: 6,793 µs&#10;jeopardy.json: 192,570 µs">
<rect class="nj-heat-2" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;2.74× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 1,043 µs&#10;citm_catalog.json: 1,408 µs&#10;canada.json: 6,792 µs&#10;jeopardy.json: 174,241 µs">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">2.74</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;2.48× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 261 µs&#10;citm_catalog.json: 540 µs&#10;canada.json: 3,272 µs&#10;jeopardy.json: 71,770 µs">
<rect class="nj-heat-2" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">2.48</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.46× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 215 µs&#10;citm_catalog.json: 464 µs&#10;canada.json: 1,527 µs&#10;jeopardy.json: 24,556 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.46</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.25× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 252 µs&#10;citm_catalog.json: 570 µs&#10;canada.json: 2,166 µs&#10;jeopardy.json: 35,846 µs">
<rect class="nj-heat-1" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.25</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;6.68× the time of the fastest library (fully validating)&#10;twitter.json: 1,692 µs · parse&#10;citm_catalog.json: 2,506 µs · parse&#10;canada.json: 5,048 µs · structs (from_json)&#10;jeopardy.json: 232,140 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">6.68</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.76× the time of the fastest library (fully validating)&#10;twitter.json: 1,546 µs · ordered_json&#10;citm_catalog.json: 2,561 µs · ordered_json&#10;canada.json: 7,456 µs · parse&#10;jeopardy.json: 365,109 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.76</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;4.54× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 2,054 µs&#10;citm_catalog.json: 2,863 µs&#10;canada.json: 7,502 µs&#10;jeopardy.json: 296,521 µs">
<rect class="nj-heat-3" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">4.54</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.24× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 296 µs&#10;citm_catalog.json: 380 µs&#10;canada.json: 2,451 µs&#10;jeopardy.json: 80,667 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.24</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;3.15× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 323 µs&#10;citm_catalog.json: 887 µs&#10;canada.json: 2,670 µs&#10;jeopardy.json: 107,087 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">3.15</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;2.39× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 384 µs&#10;citm_catalog.json: 1,021 µs&#10;canada.json: 3,151 µs&#10;jeopardy.json: 118,952 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">2.39</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;2.92× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 401 µs&#10;citm_catalog.json: 1,106 µs&#10;canada.json: 3,070 µs&#10;jeopardy.json: 134,048 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="318" text-anchor="middle">2.92</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;3.32× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,224 µs&#10;citm_catalog.json: 2,630 µs&#10;canada.json: 8,994 µs&#10;jeopardy.json: 226,271 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">3.32</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.74× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,194 µs&#10;citm_catalog.json: 2,602 µs&#10;canada.json: 8,985 µs&#10;jeopardy.json: 217,085 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="318" text-anchor="middle">3.74</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;2.54× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 390 µs&#10;citm_catalog.json: 501 µs&#10;canada.json: 3,146 µs&#10;jeopardy.json: 59,808 µs">
<rect class="nj-heat-3" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.54</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.09× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 337 µs&#10;citm_catalog.json: 830 µs&#10;canada.json: 1,204 µs&#10;jeopardy.json: 47,033 µs">
<rect class="nj-heat-2" x="225" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="354" text-anchor="middle">2.09</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;4.93× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 1,381 µs&#10;citm_catalog.json: 2,416 µs&#10;canada.json: 5,536 µs&#10;jeopardy.json: 145,097 µs">
<rect class="nj-heat-3" x="317" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="354" text-anchor="middle">4.93</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum, checking less&#10;4.68× the time of the fastest fully validating library&#10;twitter.json: 1,301 µs · generic (double)&#10;citm_catalog.json: 2,270 µs · generic (double)&#10;canada.json: 5,410 µs · generic (double)&#10;jeopardy.json: 136,554 µs · lazy_json&#10;accepts trailing garbage after the value: Glaze&#x27;s default (validate_trailing_whitespace checks it)&#10;reads lazily: lazy_json reads only what you ask for and steps over the rest">
<rect class="nj-heat-3" x="363" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="348" text-anchor="middle">4.68</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.61× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 325 µs&#10;citm_catalog.json: 955 µs&#10;canada.json: 1,134 µs&#10;jeopardy.json: 47,661 µs">
<rect class="nj-heat-2" x="409" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="354" text-anchor="middle">1.61</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.64× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 205 µs&#10;citm_catalog.json: 224 µs&#10;canada.json: 262 µs&#10;jeopardy.json: 34,634 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="348" text-anchor="middle">0.64</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;4.93× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,007 µs&#10;citm_catalog.json: 3,558 µs&#10;canada.json: 12,681 µs&#10;jeopardy.json: 352,094 µs">
<rect class="nj-heat-3" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">4.93</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;5.22× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,953 µs&#10;citm_catalog.json: 3,499 µs&#10;canada.json: 12,670 µs&#10;jeopardy.json: 264,336 µs">
<rect class="nj-heat-4" x="593" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="354" text-anchor="middle">5.22</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;0.88× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 280 µs&#10;citm_catalog.json: 826 µs&#10;canada.json: 1,492 µs&#10;jeopardy.json: 53,780 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="348" text-anchor="middle">0.88</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;1.95× the time of the fastest library (fully validating)&#10;way: generic&#10;twitter.json: 193 µs&#10;citm_catalog.json: 388 µs&#10;canada.json: 2,334 µs&#10;jeopardy.json: 73,274 µs">
<rect class="nj-heat-2" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">1.95</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.20× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 387 µs&#10;citm_catalog.json: 992 µs&#10;canada.json: 1,558 µs&#10;jeopardy.json: 32,686 µs">
<rect class="nj-heat-2" x="225" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="390" text-anchor="middle">2.20</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;1.85× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 258 µs&#10;citm_catalog.json: 846 µs&#10;canada.json: 1,428 µs&#10;jeopardy.json: 30,731 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="384" text-anchor="middle">1.85</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.90× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 772 µs&#10;citm_catalog.json: 1,228 µs&#10;canada.json: 4,790 µs&#10;jeopardy.json: 70,198 µs">
<rect class="nj-heat-3" x="317" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="390" text-anchor="middle">2.90</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;1.98× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 434 µs&#10;citm_catalog.json: 1,055 µs&#10;canada.json: 1,560 µs&#10;jeopardy.json: 53,880 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">1.98</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;1.80× the time of the fastest fully validating library&#10;twitter.json: 367 µs · structs&#10;citm_catalog.json: 946 µs · structs&#10;canada.json: 1,420 µs · structs&#10;jeopardy.json: 53,880 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">1.80</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.00× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,423 µs&#10;citm_catalog.json: 3,549 µs&#10;canada.json: 10,095 µs&#10;jeopardy.json: 389,645 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.27× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,396 µs&#10;citm_catalog.json: 3,633 µs&#10;canada.json: 10,095 µs&#10;jeopardy.json: 271,504 µs">
<rect class="nj-heat-4" x="593" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="390" text-anchor="middle">5.27</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.63× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 399 µs&#10;citm_catalog.json: 590 µs&#10;canada.json: 2,432 µs&#10;jeopardy.json: 73,863 µs">
<rect class="nj-heat-3" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.63</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;4.28× the time of the fastest library (fully validating)&#10;twitter.json: 951 µs · insitu (copy)&#10;citm_catalog.json: 959 µs · S&#8203;AX (default precision)&#10;canada.json: 2,406 µs · S&#8203;AX (default precision)&#10;jeopardy.json: 126,804 µs · S&#8203;AX (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">4.28</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;3.34× the time of the fastest fully validating library&#10;twitter.json: 637 µs · S&#8203;AX (raw numbers) (no encoding check)&#10;citm_catalog.json: 742 µs · S&#8203;AX (default precision) (no encoding check)&#10;canada.json: 2,406 µs · S&#8203;AX (default precision) (validates fully)&#10;jeopardy.json: 90,124 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">3.34</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;3.85× the time of the fastest library (fully validating)&#10;twitter.json: 1,007 µs · insitu (copy)&#10;citm_catalog.json: 1,091 µs · S&#8203;AX&#10;canada.json: 6,884 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 132,180 µs · S&#8203;AX (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">3.85</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.82× the time of the fastest fully validating library&#10;twitter.json: 621 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 810 µs · S&#8203;AX (no encoding check)&#10;canada.json: 6,838 µs · S&#8203;AX (string stream) (no encoding check)&#10;jeopardy.json: 83,148 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;4.37× the time of the fastest library (fully validating)&#10;twitter.json: 972 µs · insitu (copy)&#10;citm_catalog.json: 1,210 µs · insitu (copy)&#10;canada.json: 5,602 µs · Document (raw numbers)&#10;jeopardy.json: 138,557 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">4.37</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.56× the time of the fastest fully validating library&#10;twitter.json: 731 µs · Document (no encoding check)&#10;citm_catalog.json: 988 µs · Document (no encoding check)&#10;canada.json: 5,602 µs · Document (raw numbers) (validates fully)&#10;jeopardy.json: 98,816 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.56</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;3.45× the time of the fastest library (fully validating)&#10;twitter.json: 1,469 µs · insitu (copy)&#10;citm_catalog.json: 1,708 µs · insitu (copy)&#10;canada.json: 13,755 µs · Document (string stream)&#10;jeopardy.json: 223,070 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">3.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;2.95× the time of the fastest fully validating library&#10;twitter.json: 1,094 µs · Document (no encoding check)&#10;citm_catalog.json: 1,486 µs · Document (no encoding check)&#10;canada.json: 13,755 µs · Document (string stream) (validates fully)&#10;jeopardy.json: 183,792 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">2.95</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;3.66× the time of the fastest library (fully validating)&#10;twitter.json: 1,389 µs · S&#8203;AX to Writer&#10;citm_catalog.json: 1,464 µs · S&#8203;AX to Writer&#10;canada.json: 13,219 µs · S&#8203;AX to Writer (string stream)&#10;jeopardy.json: 204,970 µs · S&#8203;AX to Writer (string stream)">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">3.66</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;2.43× the time of the fastest fully validating library&#10;twitter.json: 900 µs · S&#8203;AX to Writer (raw numbers) (no encoding check)&#10;citm_catalog.json: 1,211 µs · S&#8203;AX to Writer (no encoding check)&#10;canada.json: 6,518 µs · S&#8203;AX to Writer (raw numbers) (validates fully)&#10;jeopardy.json: 150,245 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-2" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">2.43</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;3.21× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 355 µs&#10;citm_catalog.json: 500 µs&#10;canada.json: 6,686 µs&#10;jeopardy.json: 78,122 µs">
<rect class="nj-heat-3" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">3.21</text>
</g>
<text class="nj-charts-tick nj-charts-tick--l" x="8" y="472">time relative to the fastest fully validating library, less is better</text>
<g><rect class="nj-heat-0" x="8" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="46" y="496" text-anchor="middle">below 1.15</text></g>
<g><rect class="nj-heat-1" x="88" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="126" y="496" text-anchor="middle">1.15 to 1.5</text></g>
<g><rect class="nj-heat-2" x="168" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="206" y="496" text-anchor="middle">1.5 to 2.5</text></g>
<g><rect class="nj-heat-3" x="248" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="286" y="496" text-anchor="middle">2.5 to 5</text></g>
<g><rect class="nj-heat-4" x="328" y="482" width="76" height="20" rx="3"/>
<text class="nj-charts-cell nj-charts-cell--small" x="366" y="496" text-anchor="middle">5 and more</text></g>
<rect class="nj-heat-na" x="420" y="482" width="40" height="20" rx="3"/>
<text class="nj-charts-tick" x="440" y="496">n/a</text>
<text class="nj-charts-tick nj-charts-tick--l" x="468" y="496">no A&#8203;PI for it</text>
</svg>

</div>

<p class="nj-caption" markdown>The use cases on the x86-64 server with GCC 13.4. Less is better; hover over or tap a
cell for the times and the way.</p>

??? info "Times in µs on the Apple M1 Max"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 168 | 313 | 865 | 20,582 | 0.8 |
    | nlohmann/json `json` | accept | 232 | 459 | 1,239 | 27,461 | 1.0 |
    | yyjson | insitu (copy), read, read (raw numbers) | 179 | 472 | 1,490 | 30,452 | 0.9 |
    | simdjson | DOM | 212 | 462 | 1,889 | 28,974 | 1.0 |
    | sonic-rs (Rust) | Value | 325 | 686 | 1,935 | 31,234 | 1.4 |
    | Glaze | validate_json | 331 | 855 | 1,302 | 46,377 | 1.4 |
    | simd-json (Rust) | tape (copy) | 290 | 718 | 2,289 | 38,707 | 1.6 |
    | sonic-cpp | Document [U] | – (U 380) | – (U 982) | – (U 2,580) | – (U 41,126) | – (U 1.6) |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 461 (U 357) | 1,104 (U 1,055) | 1,561 (U 1,460) | 46,689 (U 45,135) | 2.0 (U 1.6) |
    | Boost.JSON | SAX, SAX (numbers: none) | 530 | 989 | 1,449 | 54,540 | 2.3 |
    | RapidJSON | SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,312 (U 690) | 1,392 (U 1,029) | 1,976 | 134,644 (U 64,302) | 6.0 (U 2.6) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 219 | 484 | 1,802 | 28,838 | 1.2 |
    | yyjson | insitu (copy), read | 229 | 573 | 1,939 | 37,474 | 1.1 |
    | simdjson | DOM, On-Demand | 247 | 566 | 2,374 | 34,863 | 1.3 |
    | nlohmann/json `json` | sax | 303 | 594 | 2,208 | 45,434 | 1.6 |
    | sonic-rs (Rust) | visitor | 372 | 779 | 2,727 | 41,807 | 1.6 |
    | simd-json (Rust) | visitor (copy) | 365 | 868 | 2,729 | 48,056 | 2.0 |
    | sonic-cpp | Document [U] | – (U 428) | – (U 1,085) | – (U 2,959) | – (U 48,328) | – (U 1.9) |
    | Boost.JSON | SAX | 537 | 1,007 | 3,053 | 54,616 | 2.3 |
    | serde_json (Rust) | visitor | 661 | 1,238 | 4,799 | 68,254 | 2.5 |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 972 | 2,054 | 6,342 | 99,827 | 4.8 (P 3.5) |
    | RapidJSON | SAX, SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) (no encoding check) [U] | 1,346 (U 730) | 1,454 (U 1,132) | 6,453 | 135,579 (U 70,706) | 6.1 (U 2.9) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 179 | 362 | 942 | 24,436 | 1.0 |
    | yyjson | insitu (copy), read, read (raw numbers) | 190 | 480 | 1,488 | 32,288 | 1.1 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P], On-Demand structs [P] | 193 (P 125) | 448 (P 352) | 1,888 (P 568) | 30,483 (P 19,629) | 1.1 (P 0.7) |
    | Glaze | structs (validate_skipped), structs [P] | 312 (P 238) | 848 (P 253) | 1,302 (P 310) | 46,251 (P 37,390) | 1.4 (P 1.2) |
    | sonic-rs (Rust) | Value | 333 | 694 | 1,937 | 40,455 | 1.6 |
    | sonic-cpp | Document [U] | – (U 386) | – (U 989) | – (U 2,574) | – (U 45,604) | – (U 1.7) |
    | simd-json (Rust) | structs (copy) | 370 | 913 | 2,655 | 57,851 | 2.0 |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 484 (U 412) | 1,126 (U 1,086) | 1,559 (U 1,454) | 63,574 | 2.2 (U 1.9) |
    | Boost.JSON | parse, parse_into structs | 620 | 1,205 | 3,632 | 67,371 | 2.7 |
    | RapidJSON | insitu (copy), insitu (copy) (no encoding check) [U] | 1,317 (U 703) | 1,564 (U 1,152) | 6,761 | 143,406 (U 67,167) | 6.4 (U 2.7) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,217 | 2,108 | 5,090 | 163,979 | 6.5 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 281 | 557 | 2,737 (N 1,446) | 57,427 | 1.9 |
    | yyjson | insitu (copy) + mut copy | 440 | 905 | 3,691 | 83,313 | 2.4 |
    | sonic-cpp | Document [U] | – (U 489) | – (U 1,219) | – (U 5,641) | – (U 63,124) | – (U 2.6) |
    | sonic-rs (Rust) | Value | 636 | 1,263 | 4,393 | 142,331 | 3.8 |
    | simd-json (Rust) | borrowed (copy), owned (copy) | 952 | 2,112 | 7,687 | 110,610 | 5.4 |
    | nlohmann/json `json` | ordered_json, parse | 1,120 | 2,035 | 7,331 | 158,720 | 6.1 |
    | Boost.JSON | parse | 1,362 | 2,002 | 6,523 | 156,766 | 6.5 |
    | Glaze | generic (strict), generic [P] | 1,529 | 3,236 | 10,925 | 179,055 | 8.2 |
    | RapidJSON | Document, Document (string stream), insitu (copy), insitu (copy) (no encoding check) [U] | 1,928 (U 1,358) | 2,385 (U 1,993) | 13,768 | 222,367 (U 147,900) | 10.3 (U 6.5) |
    | serde_json (Rust) | Value | 2,036 | 3,323 | 9,645 | 255,608 | 9.4 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 256 | 495 | 2,570 (N 1,341) | 37,436 | 1.4 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N] | 291 | 641 | 3,217 (N 2,519) | 50,196 | 1.6 |
    | simdjson | DOM + to_string, minify [P] | 413 (P 61.3) | 830 (P 168) | 5,072 (P 228) | 60,913 (P 5,674) | 2.3 (P 0.3) |
    | sonic-rs (Rust) | Value | 550 | 1,148 | 4,388 | 65,218 | 2.9 |
    | sonic-cpp | Document + Serialize [U] | – (U 497) | – (U 1,217) | – (U 5,626) | – (U 60,900) | – (U 2.5) |
    | simd-json (Rust) | borrowed (copy) | 969 | 2,107 | 7,698 | 108,355 | 5.4 |
    | Boost.JSON | parse + serialize | 1,382 | 1,991 | 6,534 | 152,254 | 6.7 |
    | nlohmann/json `json` | parse + dump | 1,443 | 2,382 | 7,341 | 181,781 | 7.5 |
    | RapidJSON | Document + Writer, SAX to Writer, SAX to Writer (raw numbers) (no encoding check) [U N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,501 (U 1,045) | 1,784 (U 1,474) | 14,332 (U N 10,853) | 173,504 (U 122,744) | 8.0 (U 4.9) |
    | Glaze | generic (strict), minify_json [P] | 1,510 (P 279) | 3,204 (P 730) | 10,919 (P 1,708) | 170,463 (P 39,468) | 7.9 (P 1.3) |
    | serde_json (Rust) | Value | 2,020 | 3,296 | 9,635 | 232,185 | 9.4 |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 75.2 (N 72.8) | 136 | 1,626 (N 398) | 14,602 | 0.5 |
    | yyjson | write | 101 | 164 | 1,716 | 19,722 | 0.7 |
    | sonic-cpp | Serialize | 112 | 236 | 3,046 | 19,821 | 0.9 |
    | nlohmann/json `json` | dump | 215 | 287 | 2,242 | 31,455 | 1.2 |
    | simdjson | to_string | 195 | 384 | 3,194 | 31,714 | 1.3 |
    | Glaze | generic, generic (strict) | 210 | 468 | 1,696 | 33,414 | 1.3 |
    | sonic-rs (Rust) | Value | 218 | 459 | 2,432 | 33,952 | 1.5 |
    | simd-json (Rust) | borrowed | 368 | 490 | 2,744 | 47,185 | 1.8 |
    | serde_json (Rust) | Value | 340 | 497 | 2,257 | 50,311 | 2.0 |
    | Boost.JSON | serialize | 498 | 502 | 2,871 | 62,307 | 2.8 |
    | RapidJSON | Writer | 606 | 838 | 6,906 | 82,072 | 3.9 |

??? info "Times in µs on x86-64 with GCC 16.2"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 161 | 314 | 674 | 23,002 | 0.8 |
    | simdjson | DOM | 124 | 316 | 1,619 | 48,032 | 0.7 |
    | nlohmann/json `json` | accept | 228 | 509 | 1,425 | 24,220 | 0.9 |
    | sonic-rs (Rust) | IgnoredAny, Value | 290 | 548 | 1,234 | 34,104 | 1.2 |
    | yyjson | insitu (copy), read, read (raw numbers) | 201 | 569 | 1,479 | 66,298 | 0.7 |
    | sonic-cpp | Document [U] | – (U 249) | – (U 607) | – (U 1,895) | – (U 49,126) | – (U 0.9) |
    | Boost.JSON | SAX, SAX (numbers: none) | 451 | 675 | 1,102 | 40,709 | 1.5 |
    | Glaze | validate_json | 365 | 819 | 1,368 | 45,611 | 1.5 |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 387 (U 258) | 992 (U 846) | 1,558 (U 1,428) | 32,686 (U 30,731) | 1.5 (U 1.0) |
    | simd-json (Rust) | tape (copy) | 323 | 887 | 2,670 | 107,087 | 1.7 |
    | RapidJSON | SAX (default precision) (no encoding check) [U], SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy) | 720 (U 527) | 834 (U 671) | 2,085 | 71,142 (U 62,900) | 2.6 (U 1.9) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | simdjson | On-Demand | 162 | 413 | 1,841 | 40,935 | 0.9 |
    | **nlohmann/json `json_document`** | parse | 212 | 527 | 1,865 | 46,072 | 1.2 |
    | nlohmann/json `json` | sax | 279 | 603 | 2,154 | 38,169 | 1.2 |
    | sonic-rs (Rust) | visitor | 287 | 604 | 2,643 | 32,088 | 1.3 |
    | yyjson | insitu (copy), read | 243 | 675 | 2,261 | 72,368 | 1.0 |
    | sonic-cpp | Document [U] | – (U 287) | – (U 738) | – (U 2,244) | – (U 56,954) | – (U 1.2) |
    | Boost.JSON | SAX | 453 | 683 | 2,991 | 40,992 | 1.6 |
    | simd-json (Rust) | visitor (copy) | 384 | 1,021 | 3,151 | 118,952 | 2.1 |
    | serde_json (Rust) | visitor | 772 | 1,228 | 4,790 | 70,198 | 2.5 |
    | RapidJSON | SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 768 (U 554) | 848 (U 769) | 6,147 | 73,302 (U 67,805) | 2.8 (U 1.9) |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 1,307 | 2,173 | 5,243 | 135,830 | 4.6 (P 3.4) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse, structs (from_json) | 177 | 394 | 699 | 46,890 | 1.0 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P] | 130 (P 72.0) | 324 (P 228) | 1,622 (P 274) | 56,255 (P 19,511) | 0.9 (P 0.5) |
    | yyjson | insitu (copy), read (raw numbers) | 197 | 575 | 1,470 | 72,154 | 0.9 |
    | sonic-rs (Rust) | Value, structs | 294 | 609 | 1,237 | 40,453 | 1.3 |
    | sonic-cpp | Document [U] | – (U 252) | – (U 609) | – (U 1,903) | – (U 57,482) | – (U 1.0) |
    | Glaze | structs (validate_skipped), structs [P] | 324 (P 210) | 836 (P 214) | 1,337 (P 263) | 46,893 (P 34,599) | 1.2 (P 0.9) |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 434 (U 367) | 1,055 (U 946) | 1,560 (U 1,420) | 53,880 | 1.7 (U 1.6) |
    | Boost.JSON | parse, parse_into structs | 509 | 728 | 3,345 | 54,057 | 2.0 |
    | simd-json (Rust) | structs (copy) | 401 | 1,106 | 3,070 | 134,048 | 2.1 |
    | RapidJSON | Document (no encoding check) [U], Document (raw numbers), Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 731 (U 635) | 999 (U 948) | 5,153 | 84,837 | 2.8 (U 2.1) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,702 | 2,626 | 4,787 | 233,043 | 8.6 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 285 | 593 | 2,935 (N 1,211) | 103,015 | 1.8 |
    | sonic-cpp | Document [U] | – (U 364) | – (U 903) | – (U 5,172) | – (U 101,668) | – (U 1.8) |
    | yyjson | insitu (copy) + mut copy, mut copy | 473 | 1,030 | 4,352 | 170,778 | 2.1 |
    | sonic-rs (Rust) | Value | 668 | 1,374 | 4,662 | 246,664 | 4.2 |
    | Boost.JSON | parse | 970 | 1,240 | 6,520 | 186,182 | 4.2 |
    | RapidJSON | Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,214 (U 1,045) | 1,525 (U 1,444) | 13,209 | 169,737 | 5.0 (U 4.1) |
    | simd-json (Rust) | borrowed (copy) | 1,224 | 2,630 | 8,994 | 226,271 | 5.8 |
    | nlohmann/json `json` | ordered_json, parse | 1,539 | 2,433 | 7,166 | 360,524 | 7.0 |
    | Glaze | generic (strict), generic [P] | 1,997 | 3,422 | 11,754 | 344,348 | 8.4 |
    | serde_json (Rust) | Value | 2,423 | 3,549 | 10,095 | 389,645 | 9.5 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 253 | 551 | 2,759 (N 1,186) | 74,924 | 1.4 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 354 | 773 | 3,881 (N 2,009) | 108,260 | 1.6 |
    | sonic-cpp | Document + Serialize [U] | – (U 372) | – (U 904) | – (U 5,165) | – (U 88,729) | – (U 1.7) |
    | simdjson | DOM + to_string, minify [P] | 312 (P 28.4) | 649 (P 73.3) | 5,335 (P 132) | 141,097 (P 18,285) | 1.8 (P 0.1) |
    | sonic-rs (Rust) | Value | 521 | 1,163 | 4,568 | 112,037 | 2.9 |
    | Boost.JSON | parse + serialize | 980 | 1,226 | 6,526 | 168,104 | 4.3 |
    | RapidJSON | SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,077 (U 840) | 1,214 (U 1,112) | 12,631 (N 5,855) | 142,919 (U 133,903) | 4.3 (U 3.6) |
    | simd-json (Rust) | borrowed (copy) | 1,194 | 2,602 | 8,985 | 217,085 | 5.7 |
    | nlohmann/json `json` | parse + dump | 2,075 | 2,952 | 7,166 | 297,955 | 9.7 |
    | Glaze | generic (strict), minify_json [P] | 1,928 (P 259) | 3,380 (P 749) | 11,774 (P 1,610) | 256,577 (P 51,976) | 8.0 (P 1.3) |
    | serde_json (Rust) | Value | 2,396 | 3,633 | 10,095 | 271,504 | 9.6 |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 79.3 (N 69.8) | 157 (N 143) | 2,058 (N 467) | 33,000 | 0.5 (N 0.4) |
    | yyjson | write | 129 | 193 | 2,025 | 39,462 | 0.8 |
    | sonic-cpp | Serialize | 120 | 298 | 3,275 | 34,116 | 0.7 |
    | simdjson | to_string | 168 | 320 | 3,632 | 82,490 | 0.9 |
    | sonic-rs (Rust) | Value | 230 | 515 | 2,458 | 49,042 | 1.3 |
    | Boost.JSON | serialize | 244 | 408 | 3,162 | 71,417 | 1.2 |
    | nlohmann/json `json` | dump | 305 | 370 | 2,385 | 80,091 | 1.1 |
    | Glaze | generic, generic (strict) | 265 | 423 | 2,384 | 72,074 | 1.4 |
    | simd-json (Rust) | borrowed | 390 | 501 | 3,146 | 59,808 | 1.5 |
    | serde_json (Rust) | Value | 399 | 590 | 2,432 | 73,863 | 2.2 |
    | RapidJSON | Writer | 368 | 500 | 6,527 | 81,166 | 2.2 |

??? info "Times in µs on x86-64 with GCC 13.4"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 163 | 317 | 707 | 22,634 | 0.8 |
    | nlohmann/json `json` | accept | 215 | 464 | 1,527 | 24,556 | 0.9 |
    | simdjson | DOM | 132 | 335 | 1,616 | 48,463 | 0.8 |
    | sonic-rs (Rust) | IgnoredAny, Value | 290 | 548 | 1,234 | 34,104 | 1.2 |
    | yyjson | insitu (copy), read, read (raw numbers) | 213 | 547 | 1,476 | 67,966 | 0.9 |
    | sonic-cpp | Document [U] | – (U 260) | – (U 626) | – (U 1,959) | – (U 50,164) | – (U 1.0) |
    | Glaze | validate_json | 337 | 830 | 1,204 | 47,033 | 1.4 |
    | Boost.JSON | SAX, SAX (numbers: none) | 469 | 673 | 1,110 | 41,431 | 1.6 |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 387 (U 258) | 992 (U 846) | 1,558 (U 1,428) | 32,686 (U 30,731) | 1.5 (U 1.0) |
    | simd-json (Rust) | tape (copy) | 323 | 887 | 2,670 | 107,087 | 1.7 |
    | RapidJSON | SAX (default precision), SAX (default precision) (no encoding check) [U], SAX (raw numbers) (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], SAX (string stream, default precision) (no encoding check) [U], insitu (copy) | 951 (U 637) | 959 (U 742) | 2,406 | 126,804 (U 90,124) | 3.5 (U 2.1) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | simdjson | On-Demand | 165 | 387 | 1,721 | 41,228 | 0.9 |
    | **nlohmann/json `json_document`** | parse | 212 | 535 | 1,959 | 46,233 | 1.1 |
    | nlohmann/json `json` | sax | 252 | 570 | 2,166 | 35,846 | 1.2 |
    | sonic-rs (Rust) | visitor | 287 | 604 | 2,643 | 32,088 | 1.3 |
    | yyjson | insitu (copy), read | 251 | 648 | 2,390 | 74,294 | 1.1 |
    | sonic-cpp | Document [U] | – (U 294) | – (U 746) | – (U 2,339) | – (U 57,826) | – (U 1.2) |
    | Boost.JSON | SAX | 470 | 686 | 3,030 | 41,988 | 1.7 |
    | simd-json (Rust) | visitor (copy) | 384 | 1,021 | 3,151 | 118,952 | 2.1 |
    | serde_json (Rust) | visitor | 772 | 1,228 | 4,790 | 70,198 | 2.5 |
    | RapidJSON | SAX, SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 1,007 (U 621) | 1,091 (U 810) | 6,884 | 132,180 (U 83,148) | 4.0 (U 2.3) |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 1,381 (P 1,301) | 2,416 (P 2,270) | 5,536 | 145,097 (P 136,554) | 4.9 (P 3.5) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 175 | 411 | 739 | 47,064 | 1.0 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P] | 137 (P 74.2) | 343 (P 230) | 1,616 (P 278) | 56,960 (P 19,882) | 0.9 (P 0.5) |
    | sonic-rs (Rust) | Value, structs | 294 | 609 | 1,237 | 40,453 | 1.3 |
    | yyjson | insitu (copy), read, read (raw numbers) | 211 | 552 | 1,480 | 73,477 | 1.0 |
    | sonic-cpp | Document [U] | – (U 252) | – (U 636) | – (U 1,969) | – (U 58,807) | – (U 1.0) |
    | Glaze | structs (validate_skipped), structs [P] | 325 (P 205) | 955 (P 224) | 1,134 (P 262) | 47,661 (P 34,634) | 1.2 (P 0.8) |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 434 (U 367) | 1,055 (U 946) | 1,560 (U 1,420) | 53,880 | 1.7 (U 1.6) |
    | Boost.JSON | parse, parse_into structs | 501 | 738 | 3,510 | 54,976 | 2.2 |
    | simd-json (Rust) | structs (copy) | 401 | 1,106 | 3,070 | 134,048 | 2.1 |
    | RapidJSON | Document (no encoding check) [U], Document (raw numbers), insitu (copy), insitu (copy) (no encoding check) [U] | 972 (U 731) | 1,210 (U 988) | 5,602 | 138,557 (U 98,816) | 3.6 (U 2.4) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,692 | 2,506 | 5,048 | 232,140 | 8.8 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 281 | 610 | 3,060 (N 1,387) | 103,192 | 1.8 |
    | sonic-cpp | Document [U] | – (U 381) | – (U 948) | – (U 5,392) | – (U 104,318) | – (U 1.8) |
    | yyjson | insitu (copy) + mut copy, mut copy | 499 | 1,013 | 4,676 | 177,912 | 2.3 |
    | sonic-rs (Rust) | Value | 668 | 1,374 | 4,662 | 246,664 | 4.2 |
    | Boost.JSON | parse | 1,023 | 1,414 | 6,793 | 192,570 | 4.7 |
    | simd-json (Rust) | borrowed (copy) | 1,224 | 2,630 | 8,994 | 226,271 | 5.8 |
    | RapidJSON | Document (no encoding check) [U], Document (string stream), insitu (copy), insitu (copy) (no encoding check) [U] | 1,469 (U 1,094) | 1,708 (U 1,486) | 13,755 | 223,070 (U 183,792) | 6.2 (U 4.5) |
    | nlohmann/json `json` | ordered_json, parse | 1,546 | 2,561 | 7,456 | 365,109 | 7.0 |
    | Glaze | generic (strict), generic [P] | 2,007 | 3,558 | 12,681 | 352,094 | 8.6 |
    | serde_json (Rust) | Value | 2,423 | 3,549 | 10,095 | 389,645 | 9.5 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 258 | 557 | 2,872 (N 1,259) | 74,762 | 1.4 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 340 | 724 | 4,199 (N 1,912) | 109,351 | 1.7 |
    | simdjson | DOM + to_string, minify [P] | 325 (P 28.6) | 669 (P 73.4) | 4,935 (P 132) | 139,695 (P 18,644) | 1.8 (P 0.1) |
    | sonic-cpp | Document + Serialize [U] | – (U 390) | – (U 963) | – (U 5,388) | – (U 90,851) | – (U 1.8) |
    | sonic-rs (Rust) | Value | 521 | 1,163 | 4,568 | 112,037 | 2.9 |
    | Boost.JSON | parse + serialize | 1,043 | 1,408 | 6,792 | 174,241 | 4.8 |
    | simd-json (Rust) | borrowed (copy) | 1,194 | 2,602 | 8,985 | 217,085 | 5.7 |
    | RapidJSON | SAX to Writer, SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) (no encoding check) [U N], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,389 (U N 900) | 1,464 (U 1,211) | 13,219 (N 6,518) | 204,970 (U 150,245) | 7.3 (U 3.9) |
    | nlohmann/json `json` | parse + dump | 2,054 | 2,863 | 7,502 | 296,521 | 9.9 |
    | Glaze | generic (strict), minify_json [P] | 1,953 (P 280) | 3,499 (P 826) | 12,670 (P 1,492) | 264,336 (P 53,780) | 8.0 (P 1.3) |
    | serde_json (Rust) | Value | 2,396 | 3,633 | 10,095 | 271,504 | 9.6 |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 80.5 (N 75.2) | 158 (N 148) | 2,124 (N 498) | 32,579 | 0.5 |
    | yyjson | write | 111 | 167 | 2,183 | 38,692 | 0.7 |
    | sonic-cpp | Serialize | 131 | 293 | 3,421 | 34,783 | 0.8 |
    | simdjson | to_string | 169 | 323 | 3,239 | 80,814 | 0.9 |
    | Glaze | generic | 193 | 388 | 2,334 | 73,274 | 0.9 |
    | sonic-rs (Rust) | Value | 230 | 515 | 2,458 | 49,042 | 1.3 |
    | nlohmann/json `json` | dump | 296 | 380 | 2,451 | 80,667 | 1.1 |
    | Boost.JSON | serialize | 261 | 540 | 3,272 | 71,770 | 1.4 |
    | simd-json (Rust) | borrowed | 390 | 501 | 3,146 | 59,808 | 1.5 |
    | serde_json (Rust) | Value | 399 | 590 | 2,432 | 73,863 | 2.2 |
    | RapidJSON | Writer | 355 | 500 | 6,686 | 78,122 | 2.1 |

??? info "Times in µs on x86-64 with Clang 23"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 158 | 301 | 692 | 22,891 | 0.8 |
    | nlohmann/json `json` | accept | 219 | 494 | 1,247 | 25,192 | 0.9 |
    | simdjson | DOM | 129 | 339 | 1,706 | 49,134 | 0.8 |
    | sonic-rs (Rust) | IgnoredAny, Value | 290 | 548 | 1,234 | 34,104 | 1.2 |
    | sonic-cpp | Document [U] | – (U 246) | – (U 564) | – (U 1,750) | – (U 50,682) | – (U 1.0) |
    | Glaze | validate_json | 314 | 688 | 1,119 | 42,232 | 1.4 |
    | Boost.JSON | SAX, SAX (numbers: none) | 395 | 672 | 1,144 | 40,109 | 1.2 |
    | yyjson | insitu (copy), read | 206 | 531 | 1,676 | 69,260 | 0.9 |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 387 (U 258) | 992 (U 846) | 1,558 (U 1,428) | 32,686 (U 30,731) | 1.5 (U 1.0) |
    | simd-json (Rust) | tape (copy) | 323 | 887 | 2,670 | 107,087 | 1.7 |
    | RapidJSON | SAX (default precision), SAX (default precision) (no encoding check) [U], SAX (no encoding check) [U], SAX (raw numbers), SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy) | 937 (U 623) | 900 (U 728) | 2,075 | 123,143 (U 93,128) | 4.4 (U 2.2) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 208 | 501 | 1,918 | 46,213 | 1.1 |
    | simdjson | DOM | 174 | 479 | 2,160 | 59,125 | 1.1 |
    | nlohmann/json `json` | sax | 256 | 601 | 2,131 | 35,298 | 1.2 |
    | sonic-rs (Rust) | visitor | 287 | 604 | 2,643 | 32,088 | 1.3 |
    | yyjson | insitu (copy), read | 241 | 634 | 2,079 | 75,758 | 1.2 |
    | sonic-cpp | Document [U] | – (U 293) | – (U 692) | – (U 2,141) | – (U 58,785) | – (U 1.2) |
    | Boost.JSON | SAX | 392 | 675 | 3,399 | 39,552 | 1.2 |
    | simd-json (Rust) | visitor (copy) | 384 | 1,021 | 3,151 | 118,952 | 2.1 |
    | serde_json (Rust) | visitor | 772 | 1,228 | 4,790 | 70,198 | 2.5 |
    | RapidJSON | SAX, SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 977 (U 606) | 1,025 (U 804) | 6,628 | 129,798 (U 94,996) | 4.6 (U 2.5) |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 1,362 | 2,299 | 6,012 | 143,894 (P 122,038) | 5.0 (P 3.2) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 170 | 374 | 714 | 46,743 | 1.0 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P], On-Demand structs [P] | 137 (P 69.1) | 345 (P 219) | 1,704 (P 261) | 57,080 (P 19,564) | 0.9 (P 0.5) |
    | sonic-rs (Rust) | Value, structs | 294 | 609 | 1,237 | 40,453 | 1.3 |
    | yyjson | insitu (copy), read | 202 | 532 | 1,674 | 75,109 | 1.0 |
    | Glaze | structs (validate_skipped), structs [P] | 303 (P 200) | 750 (P 226) | 1,129 (P 280) | 47,576 (P 35,865) | 1.2 (P 0.9) |
    | sonic-cpp | Document [U] | – (U 261) | – (U 572) | – (U 1,752) | – (U 59,327) | – (U 1.0) |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 434 (U 367) | 1,055 (U 946) | 1,560 (U 1,420) | 53,880 | 1.7 (U 1.6) |
    | Boost.JSON | parse, parse_into structs | 422 | 715 | 3,815 | 53,913 | 1.7 |
    | simd-json (Rust) | structs (copy) | 401 | 1,106 | 3,070 | 134,048 | 2.1 |
    | RapidJSON | Document, Document (no encoding check) [U], Document (raw numbers), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,034 (U 694) | 1,171 (U 901) | 5,223 | 147,421 (U 111,804) | 4.4 (U 2.8) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,858 | 2,782 | 5,057 | 256,520 | 9.8 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 276 | 594 | 2,949 (N 1,324) | 103,847 | 1.8 (N 1.7) |
    | sonic-cpp | Document [U] | – (U 364) | – (U 843) | – (U 5,309) | – (U 102,212) | – (U 1.7) |
    | yyjson | insitu (copy) + mut copy, mut copy | 482 | 1,008 | 4,242 | 173,943 | 2.4 |
    | sonic-rs (Rust) | Value | 668 | 1,374 | 4,662 | 246,664 | 4.2 |
    | Boost.JSON | parse | 936 | 1,302 | 6,990 | 191,545 | 4.2 |
    | simd-json (Rust) | borrowed (copy) | 1,224 | 2,630 | 8,994 | 226,271 | 5.8 |
    | RapidJSON | Document, Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,344 (U 989) | 1,610 (U 1,349) | 13,274 | 224,631 (U 188,305) | 6.9 (U 4.6) |
    | nlohmann/json `json` | ordered_json, parse | 1,556 | 2,610 | 8,452 | 380,266 | 7.1 |
    | serde_json (Rust) | Value | 2,423 | 3,549 | 10,095 | 389,645 | 9.5 |
    | Glaze | generic (strict), generic [P] | 2,229 | 4,175 | 15,470 | 379,283 | 10.0 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 257 | 535 | 2,705 (N 1,321) | 74,831 | 1.4 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 359 | 725 | 3,731 (N 2,460) | 113,348 | 1.8 |
    | sonic-cpp | Document + Serialize [U] | – (U 366) | – (U 842) | – (U 5,313) | – (U 89,464) | – (U 1.6) |
    | simdjson | DOM + to_string, minify [P] | 335 (P 25.8) | 706 (P 66.2) | 4,879 (P 133) | 143,106 (P 18,402) | 2.0 (P 0.1) |
    | sonic-rs (Rust) | Value | 521 | 1,163 | 4,568 | 112,037 | 2.9 |
    | Boost.JSON | parse + serialize | 949 | 1,277 | 6,991 | 173,183 | 4.2 |
    | simd-json (Rust) | borrowed (copy) | 1,194 | 2,602 | 8,985 | 217,085 | 5.7 |
    | RapidJSON | Document + Writer, SAX to Writer, SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,273 (U 887) | 1,412 (U 1,141) | 13,200 (N 6,113) | 215,385 (U 159,026) | 7.2 (U 5.0) |
    | nlohmann/json `json` | parse + dump | 2,190 | 3,111 | 8,509 | 306,446 | 10.9 |
    | serde_json (Rust) | Value | 2,396 | 3,633 | 10,095 | 271,504 | 9.6 |
    | Glaze | generic (strict), minify_json [P] | 2,161 (P 234) | 4,119 (P 659) | 15,484 (P 1,511) | 284,691 (P 48,839) | 9.6 (P 1.1) |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 80.0 | 162 | 1,978 (N 602) | 33,185 | 0.5 |
    | yyjson | write | 132 | 190 | 2,053 | 41,226 | 0.8 |
    | sonic-cpp | Serialize | 115 | 262 | 3,560 | 33,218 | 0.7 |
    | simdjson | to_string | 189 | 356 | 3,256 | 83,260 | 1.1 |
    | Glaze | generic, generic (strict) | 214 | 392 | 3,058 | 75,717 | 1.1 |
    | sonic-rs (Rust) | Value | 230 | 515 | 2,458 | 49,042 | 1.3 |
    | Boost.JSON | serialize | 253 | 438 | 3,162 | 72,223 | 1.3 |
    | nlohmann/json `json` | dump | 308 | 382 | 3,330 | 81,811 | 1.2 |
    | simd-json (Rust) | borrowed | 390 | 501 | 3,146 | 59,808 | 1.5 |
    | RapidJSON | Writer | 296 | 454 | 6,485 | 73,086 | 1.7 |
    | serde_json (Rust) | Value | 399 | 590 | 2,432 | 73,863 | 2.2 |

### F. Behavior changes

Visible changes that came with the speed:

- **Float output** ([#5634][5634]). Żmij writes the shortest decimal that reads back as the same `double`, and the
  closest one if there are several. Of one million random `double` bit patterns, 1,425 (0.14%) are now written
  differently: 810 with fewer digits (`5.3165205877497296e+16` becomes `5.31652058774973e+16`), 615 with the same number
  of digits but the closer ones. They all read back as the same `double`, and none of one million short decimals
  changes. In `canada.json`, 69 of the 111,126 numbers come out differently.
- **Error positions** ([#5283][5283]). The column reported after a number at the end of a line is now correct; the fast
  paths otherwise report the same byte, line, and column as the byte path, checked on 481,000 documents.
- **SAX float text** ([#5852][5852]). The built-in handlers behind `parse()` and `accept()` get an empty string as the
  text of a float token. A user-written SAX handler still gets the token's text.
- **`FILE*` locking** ([#5828][5828]). The lock is taken once and held for the whole parse instead of once per byte. The
  documentation mentions it, and an opt-out macro restores the old behavior.

### G. How we measured

**What is compared.** "3.12.0" is the released single header and "3.13.0" the released one. Both are compiled from the
*same* benchmark source, the Google Benchmark suite in
[`tests/benchmarks`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks), with the BON8 benchmarks removed
because 3.12.0 has no BON8.

| | |
| --- | --- |
| machine | Apple M1 Max laptop on AC power, macOS 27.0.1 |
| compiler | Apple clang 21, libc++ |
| flags | `-O3 -flto -DNDEBUG`, the compiler's default standard, C++14 |
| suite | 3 rounds × 4 repetitions per version, random interleaving, each round of a version started only when the load average was below 4 and repeated when it rose above 5 while running, except for two rounds that peaked at 6.1 and 7.3 (macOS's indexing and backups kept the load up) and that we kept because they were within 0.6% of the median; the rounds of a version differed by less than 1% overall; the median of all 12 |
| noise | the coefficient of variation was 3% or less for 170 of the 184 rows with 3.12.0 and 169 with 3.13.0; the larger values come from single disturbed repetitions (up to 2.0× the median): without the slowest of its 12 repetitions, every row of 3.12.0 is at 2.8% or less and every row of 3.13.0 at 5.0% or less, 178 of them at 3% or less; the median is not moved by one such repetition |
| inputs | the files of [Appendix A](#a-test-files), and number-heavy files |
| Intel check | the suite again on a MacBook Pro (15-inch, 2016) with an Intel Core i7-6920HQ (Skylake, 4 cores), macOS 12.0.1, Apple clang 13, the same flags with C++11; 4 rounds × 4 repetitions per version, started below a load of 3, repeated above 4; the first round of each version dropped (3.13.0's was 4.1% slower than the others); the coefficient of variation was 3% or less for 162 rows with 3.12.0 and 153 of 184 with 3.13.0, so single rows are less reliable than on the M1 Max; geometric mean 3.28×, and two rows below 1× in every round: `==` of `citm_catalog.json` and a copy (0.90×) and copying it without destroying the copy (0.95×); copying `canada.json` and `twitter.json` that way is within noise of 1× |

<p class="nj-table-caption" markdown>Setup of the Google Benchmark comparison of 3.12.0 and 3.13.0.</p>

**The other measurements.** The timeline is
[`tests/benchmarks/history`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/history): one program,
compiled against `single_include` of 3.12.0 and of each of the 386 commits on `develop` up to 3.13.0 that changed
`json.hpp` or `json_view.hpp` since (C++17, `-O3`, no LTO), 4 rounds in random order, median of the rounds (the mean of
the two middle ones). Two commits that don't compile on their own are left out. The commits up to October 27 were run on
October 27, those up to November 2 on November 3, those up to November 7 on November 7, and the later ones on November
23, each time together with twelve of the earlier commits as a check: per workload, their median moved by 1.5% or less
(3% for `json_view`'s parse of `canada.json`, which only three of them have). The algorithmic fixes come from small
extra programs (C++17, `-O3`, median of 9 interleaved runs). The comparison with other libraries is described in
[Appendix E](#e-comparison-with-other-libraries).

**Compile times.** The two programs of [The price](#the-price), each compiled as one translation unit with `-std=c++20`
(modules need it) and `-O0` or `-O2`, with Apple clang 21 and Homebrew GCC 16.2 on the M1 Max. The time is the CPU time
(user plus system) of the compiler process, the median of 5 rounds. In each round, the 8 builds of the precompiled headers and
modules ran first and the 32 compilations of the programs after them, each group in a random order. The slowest of the
5 runs was within 15% of the fastest for every program and every build of the precompiled header or
the module. Every variant was also linked and run once, with the same output from all of them.

| build | program | 3.12.0 | 3.13.0 | 3.13.0, PCH | 3.13.0, module |
| --- | --- | --: | --: | --: | --: |
| Apple clang `-O0` | `count_numbers` | 886 | 1,245 | 664 | 871 |
|  | `server_config` | 1,037 | 1,472 | 809 | 1,072 |
| Apple clang `-O2` | `count_numbers` | 1,348 | 1,992 | 1,391 | 1,637 |
|  | `server_config` | 1,647 | 2,412 | 1,854 | 2,047 |
| GCC 16 `-O0` | `count_numbers` | 1,514 | 2,490 | 1,667 | 1,652 |
|  | `server_config` | 1,948 | 2,926 | 2,192 | 2,208 |
| GCC 16 `-O2` | `count_numbers` | 2,254 | 3,653 | 2,863 | 2,854 |
|  | `server_config` | 2,984 | 4,589 | 3,913 | 3,897 |

<p class="nj-table-caption" markdown>Compile time in milliseconds of the two programs in [The price](#the-price) (CPU
time of the compiler, median of 5 runs). Building the precompiled header took 918 and 944 ms with Apple clang (`-O0`,
`-O2`) and 2,502 and 2,525 ms with GCC; building the module took 1,559 and 1,542 ms or 2,432 and 2,445 ms.</p>

??? example "The programs and the build commands"

    ```cpp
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

    <p class="nj-code-caption" markdown>`count_numbers.cpp`.</p>

    ```cpp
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

    <p class="nj-code-caption" markdown>`server_config.cpp`.</p>

    ```sh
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

    <p class="nj-code-caption" markdown>The commands for one program at `-O2`; the module variants are linked with
    `json_mod.o`.</p>

**What we did not measure.** The timeline and the algorithmic fixes ran on one Apple silicon laptop with Clang, the
suite also on an Intel laptop with Clang. The comparison with other libraries also ran on an x86-64 server with GCC
16.2, GCC 13, and Clang 23, and on the Mac with GCC 16.2 and Clang 23 as a check. That server is a bare-metal Amazon EC2
`c7i.metal-24xl` (Intel Xeon Platinum 8488C, Sapphire Rapids, with AVX-512) with nothing else running on it. An earlier
run of the comparison on a virtual server with 8 cores that present themselves as Haswell, without AVX-512, put
`json_document` first in the same columns except *sum* with Clang 23, where `json`'s SAX handler was 5% ahead, and
simdjson validated the four files in about 2× `json_document`'s time instead of 1.4–1.5×; its run-to-run noise was
9–12%. The theme sections quote x86-64 numbers where a pull request measured them, mostly with GCC 13 and Clang 18.
Expect smaller gains for some workloads on x86-64 with glibc: its `FILE*` locking is cheaper to begin with, so taking it
once per parse gains less, its allocator behaves differently, and fresh output memory costs more page faults. We did not
measure on Windows, and we did not measure binary size or memory use.

### H. Pull requests by theme

- <a class="nj-theme" href="#theme-1" title="theme 1">1</a> **Specialize for each input source:** contiguous input
  [#5283][5283]; streams and `FILE*` [#5828][5828], [#5884][5884]; the buffer of a `FILE` [#6030][6030]; iterator
  pairs [#6029][6029]; one loop for parser and lexer [#6031][6031]; binary strings in bulk [#5233][5233]; sized
  sentinels [#5268][5268].
- <a class="nj-theme" href="#theme-2" title="theme 2">2</a> **Work on words, not bytes:** word-at-a-time strings, UTF-8
  runs, and digits [#5283][5283], [#5738][5738], [#5851][5851]; indentation [#5810][5810]; `dump()` runs [#5285][5285];
  SSE2 and NEON [#5853][5853], [#5628][5628]; `json_document` with `ensure_ascii` [#5879][5879]; short strings
  [#5878][5878], [#5883][5883]; escape table [#5822][5822]; loop shape [#5490][5490]; fraction digits [#5971][5971];
  BSON keys [#5968][5968]; UTF-8 checks of binary strings [#5982][5982]; one SIMD macro set [#5921][5921]; fewer
  operations per word and vector [#6033][6033].
- <a class="nj-theme" href="#theme-3" title="theme 3">3</a> **Own the number conversions:** Eisel-Lemire [#5617][5617];
  long numbers [#5738][5738]; one pass over the digits [#5851][5851]; Żmij [#5634][5634]; long integers in `dump()`
  [#5964][5964]; MSVC intrinsics for the 128-bit multiplication [#5782][5782].
- <a class="nj-theme" href="#theme-4" title="theme 4">4</a> **Don't do unnecessary work:** float token text
  [#5852][5852]; token buffer [#5234][5234], [#5828][5828]; positions on error [#5809][5809]; binary readers' copy
  [#5501][5501]; `ordered_json` growth [#5609][5609]; arrays at their final size [#5882][5882]; moving keys
  [#5458][5458], [#5855][5855]; separator check [#5592][5592]; CBOR keys [#5328][5328]; `accept()` without copies
  [#5978][5978]; runs of scalars in binary arrays [#5975][5975], [#5980][5980], [#5981][5981], [#6008][6008]; BJData
  marker list [#5555][5555]; `from_json()` into containers [#5833][5833]; binary strings without a zero fill
  [#6028][6028].
- <a class="nj-theme" href="#theme-5" title="theme 5">5</a> **Read the assembly:** stack canary [#5854][5854];
  exceptions and inlining [#5838][5838], [#5840][5840], [#5839][5839], [#5836][5836]; aliasing [#5633][5633]; forced
  inlining [#5878][5878]; branch-free selections [#5908][5908]; code size [#5902][5902]; the order of the iterator's
  type tests [#6039][6039]; forced inlining only when optimizing [#6117][6117].
- <a class="nj-theme" href="#theme-6" title="theme 6">6</a> **Write through a cursor:** write buffer [#5285][5285];
  adapter on the stack [#5449][5449]; binary sinks [#5286][5286]; cursor and runs of numbers [#5824][5824],
  [#5885][5885]; `to_bson()` in one pass [#5979][5979]; a window instead of zeroing the whole capacity [#6020][6020].
- <a class="nj-theme" href="#theme-7" title="theme 7">7</a> **Fix the algorithm first:** `diff()` [#5461][5461]; parse
  callbacks [#5457][5457]; `operator<` [#5390][5390]; `flatten()` [#5834][5834]; `unflatten()` [#5793][5793]; JSON
  Pointer and Patch [#5861][5861], [#5886][5886]; `to_bson()` [#5553][5553]; `JSON_DIAGNOSTICS` [#5832][5832]; bounded
  recursion [#5285][5285], [#5389][5389], [#5547][5547], [#6081][6081]; destructor [#5762][5762], [#5835][5835]; long keys
  and paths [#6076][6076], [#6077][6077].
- <a class="nj-theme" href="#theme-8" title="theme 8">8</a> **Build a different data structure:** `json_document`
  [#5620][5620], [#5627][5627], [#5628][5628], [#5622][5622], [#5908][5908], [#5879][5879]; `accept()` without an index
  [#5970][5970]; reading and indexing [#5888][5888], [#5915][5915], [#5889][5889], [#5890][5890]; editing [#5630][5630],
  [#5919][5919], [#5926][5926].
- **Validation:** guard pages [#5826][5826]; differential fuzzing [#5827][5827]; float checks [#5617][5617],
  [#5908][5908]; mutation checks [#5878][5878].
- **The UTF-8 check that came and went:** [#5185][5185], [#5531][5531], [#5741][5741], [#5746][5746].

### I. Details of the themes

**Eisel-Lemire (theme <a class="nj-theme" href="#theme-3" title="theme 3">3</a>).**
[fast_float](https://github.com/fastfloat/fast_float)'s `compute_float`, which 3.13.0 adapts, works with integers only.
The value is `w · 10^q = w · 5^q · 2^q`, so it normalizes `w` to 64 significant bits, multiplies it with a 128-bit
approximation of `5^q` from a table of 651 entries, and takes the 53 bits of the mantissa plus one rounding bit from the
top of the product. The binary exponent comes from a fixed-point `log2(10)`. If the nine bits below the rounding bit are
all ones, the truncated part of the table entry could still carry into the result; then a second multiplication with the
next 64 bits of `5^q` decides, which happens for about one input in 512. Mushtak and Lemire showed in 2023 that for up
to 19 digits these 128 bits always suffice, so the algorithm needs no fallback. Exact ties between two `double`s, the
only place where rounding half to even matters, can only occur for small exponents, and are handled there. (Clinger's
fast path, by contrast, uses the floating-point unit and assumes the default rounding mode.)

Numbers with more than 19 digits are rare in JSON. For them, Eisel-Lemire runs on the first 19 digits, `w`, and on
`w + 1`: the true value lies between the two, so if both give the same `double`, that is the answer. Only if they differ
does fast_float's digit comparison build the exact midpoint between the two candidates as a big integer and compare all
digits with it.

**Żmij's digits (theme <a class="nj-theme" href="#theme-3" title="theme 3">3</a>).** Żmij's digit conversion, by Xiang
JunBo, is the same divide-by-multiplying idea as the parser's, run backwards on all lanes of a word at once:

```cpp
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

<p class="nj-code-caption" markdown>Żmij's conversion of an eight-digit number to one digit per byte, in three steps of
divide-by-multiplying.</p>

`(x · ⌈2^k / d⌉) >> k` is `x / d` for the range that occurs, and `x + (2^w − d) · (x / d)` rewrites `x` as
`(x / d) · 2^w + x mod d`: the quotient moves up into the next lane. Three steps split 8 digits into 4 + 4, 2 + 2 + 2 +
2, and single digits. A zero digit becomes a zero byte, so leading and trailing zeros are counted with a count of
leading or trailing zero bits instead of divisions.

**The destructor's walk (theme <a class="nj-theme" href="#theme-7" title="theme 7">7</a>).** While the destructor's walk
empties a container, the slot of that container's last child holds the link back to the container's parent:

```cpp
// descend into the last child of cur, reversing the link
basic_json& slot = last_child(cur);
take(tmp, slot);    // the child's contents
take(slot, prev);   // its slot now remembers cur's parent
take(prev, cur);    // cur becomes the parent
take(cur, tmp);     // the child becomes cur
// on the way up: read the parent back out of prev's last slot, pop that slot, free cur
```

<p class="nj-code-caption" markdown>One step down in the destructor's walk: the emptied slot remembers the way back.</p>

`take()` moves the 16 bytes of type and value and leaves a null behind. The way back needs no memory: the slot that
holds the link is the one being emptied, it stays the last child until the walk comes back up, and only then, after the
link is taken out, is it removed. A child is removed only when it is a scalar or an empty container, so each removal
destroys one level at most.

### J. Validation

A faster path is only useful if it gives the same result as the slow one, including the same error at the same byte.
These are the checks behind the themes:

- **Error positions** (theme <a class="nj-theme" href="#theme-1" title="theme 1">1</a>). The contiguous fast paths defer
  to the byte path on anything malformed. On 481,000 documents, 298,333 of them with errors, the contiguous and the byte
  path reported the same exception, message, byte, line and column, except for the one deliberate correction listed in
  [Appendix F](#f-behavior-changes).
- **Stream windows** (theme <a class="nj-theme" href="#theme-1" title="theme 1">1</a>). A test `streambuf` hands out get
  areas of 1–4,096 bytes, so that every token crosses a window edge at every offset, and the result is compared with a
  `streambuf` without a get area, which takes the old path. The `FILE` window is checked the same way, with `FILE`
  buffers of 1 to 70 bytes, unbuffered files, and characters pushed back with `ungetc()` before the parse, on macOS and
  glibc.
- **The fused parser** (theme <a class="nj-theme" href="#theme-1" title="theme 1">1</a>). `contiguous_parser` is
  compared with the byte path on corner cases of literals, numbers, escapes, surrogates and UTF-8, on 1,500 generated
  documents, every truncation of the short ones and random mutations, and on nesting across the 64-level words of its
  stack: the same values with the same number types and float bits, the same exception messages, the same `accept()`
  verdicts and the same `sax_parse()` events, also for handlers that stop early (242,118 assertions). A fuzzer that
  compares the `sax_parse()` events of both paths ran 9 million inputs without a finding.
- **Differential fuzzing of the input kinds.** Every fuzz input is also parsed from an `std::istringstream`, from
  `std::list` iterators (the byte path) and from a `FILE*`, and the value, the exception id, the message, and the byte
  offset must be identical ([#5827][5827]).
- **Guard pages.** The input is copied so that its last byte is the last readable byte of a page, and the next page is
  unmapped. AddressSanitizer misses an over-read into the slack of the same heap allocation, and fuzzers rarely end an
  input exactly at a page boundary; this test crashes on any over-read by one byte ([#5826][5826]).
- **Number conversion** (theme <a class="nj-theme" href="#theme-3" title="theme 3">3</a>). 6.5 million float tokens were
  compared with `strtod`, among them 60,000 exact halfway cases, and 900,000 hard cases from other test suites: all
  bit-identical. `json_document`'s batched float output is byte-identical to the general writer for 10⁹ generated
  tokens.
- **Unchanged output.** For this post, we checked that 3.13.0 writes the same bytes as 3.12.0 in all five binary formats
  for 39 test files, and the same JSON text for `twitter.json` and `citm_catalog.json`. The changes of float output are
  listed in [Appendix F](#f-behavior-changes).
- **`json_document` against `json`.** A fuzzer parses every input with both and requires the same verdict, the same
  value and the same error message, from a borrowed string and from an exact-size buffer without a closing NUL
  ([`fuzzer-parse_json_view.cpp`](https://github.com/nlohmann/json/blob/develop/tests/src/fuzzer-parse_json_view.cpp)).
- **Comparison** (theme <a class="nj-theme" href="#theme-7" title="theme 7">7</a>). The single-pass `operator<` was
  compared with the old code on 68,121 pairs of values.
- **Mutation checks.** Break a fast path on purpose (skip one byte too many, mark `"` as copyable) and make sure the
  tests notice. Marking the quote as copyable in the short-string table fails 4,551 assertions.
- **The comparison with other libraries.** Before anything is timed, every way's result is checked: the same values, the
  same string bytes, the same sum of all numbers (to the last bit where they are added in the same order), and an output
  that reads back as the expected document. The expected values come from nlohmann/json; the Rust programs compute their
  own with serde_json, and the two agree ([Appendix E](#e-comparison-with-other-libraries)).

[5185]: https://github.com/nlohmann/json/pull/5185
[5233]: https://github.com/nlohmann/json/pull/5233
[5234]: https://github.com/nlohmann/json/pull/5234
[5268]: https://github.com/nlohmann/json/pull/5268
[5283]: https://github.com/nlohmann/json/pull/5283
[5285]: https://github.com/nlohmann/json/pull/5285
[5286]: https://github.com/nlohmann/json/pull/5286
[5328]: https://github.com/nlohmann/json/pull/5328
[5389]: https://github.com/nlohmann/json/pull/5389
[5390]: https://github.com/nlohmann/json/pull/5390
[5449]: https://github.com/nlohmann/json/pull/5449
[5457]: https://github.com/nlohmann/json/pull/5457
[5458]: https://github.com/nlohmann/json/pull/5458
[5461]: https://github.com/nlohmann/json/pull/5461
[5490]: https://github.com/nlohmann/json/pull/5490
[5501]: https://github.com/nlohmann/json/pull/5501
[5531]: https://github.com/nlohmann/json/pull/5531
[5547]: https://github.com/nlohmann/json/pull/5547
[5553]: https://github.com/nlohmann/json/pull/5553
[5555]: https://github.com/nlohmann/json/pull/5555
[5592]: https://github.com/nlohmann/json/pull/5592
[5609]: https://github.com/nlohmann/json/pull/5609
[5617]: https://github.com/nlohmann/json/pull/5617
[5620]: https://github.com/nlohmann/json/pull/5620
[5622]: https://github.com/nlohmann/json/pull/5622
[5627]: https://github.com/nlohmann/json/pull/5627
[5628]: https://github.com/nlohmann/json/pull/5628
[5630]: https://github.com/nlohmann/json/pull/5630
[5633]: https://github.com/nlohmann/json/pull/5633
[5634]: https://github.com/nlohmann/json/pull/5634
[5660]: https://github.com/nlohmann/json/issues/5660
[5738]: https://github.com/nlohmann/json/pull/5738
[5741]: https://github.com/nlohmann/json/pull/5741
[5746]: https://github.com/nlohmann/json/pull/5746
[5762]: https://github.com/nlohmann/json/pull/5762
[5782]: https://github.com/nlohmann/json/pull/5782
[5793]: https://github.com/nlohmann/json/pull/5793
[5809]: https://github.com/nlohmann/json/pull/5809
[5810]: https://github.com/nlohmann/json/pull/5810
[5822]: https://github.com/nlohmann/json/pull/5822
[5824]: https://github.com/nlohmann/json/pull/5824
[5826]: https://github.com/nlohmann/json/pull/5826
[5827]: https://github.com/nlohmann/json/pull/5827
[5828]: https://github.com/nlohmann/json/pull/5828
[5832]: https://github.com/nlohmann/json/pull/5832
[5833]: https://github.com/nlohmann/json/pull/5833
[5834]: https://github.com/nlohmann/json/pull/5834
[5835]: https://github.com/nlohmann/json/pull/5835
[5836]: https://github.com/nlohmann/json/pull/5836
[5838]: https://github.com/nlohmann/json/pull/5838
[5839]: https://github.com/nlohmann/json/pull/5839
[5840]: https://github.com/nlohmann/json/pull/5840
[5851]: https://github.com/nlohmann/json/pull/5851
[5852]: https://github.com/nlohmann/json/pull/5852
[5853]: https://github.com/nlohmann/json/pull/5853
[5854]: https://github.com/nlohmann/json/pull/5854
[5855]: https://github.com/nlohmann/json/pull/5855
[5861]: https://github.com/nlohmann/json/pull/5861
[5878]: https://github.com/nlohmann/json/pull/5878
[5879]: https://github.com/nlohmann/json/pull/5879
[5882]: https://github.com/nlohmann/json/pull/5882
[5883]: https://github.com/nlohmann/json/pull/5883
[5884]: https://github.com/nlohmann/json/pull/5884
[5885]: https://github.com/nlohmann/json/pull/5885
[5886]: https://github.com/nlohmann/json/pull/5886
[5888]: https://github.com/nlohmann/json/pull/5888
[5889]: https://github.com/nlohmann/json/pull/5889
[5890]: https://github.com/nlohmann/json/pull/5890
[5902]: https://github.com/nlohmann/json/pull/5902
[5908]: https://github.com/nlohmann/json/pull/5908
[5915]: https://github.com/nlohmann/json/pull/5915
[5919]: https://github.com/nlohmann/json/pull/5919
[5921]: https://github.com/nlohmann/json/pull/5921
[5926]: https://github.com/nlohmann/json/pull/5926
[5964]: https://github.com/nlohmann/json/pull/5964
[5968]: https://github.com/nlohmann/json/pull/5968
[5970]: https://github.com/nlohmann/json/pull/5970
[5971]: https://github.com/nlohmann/json/pull/5971
[5975]: https://github.com/nlohmann/json/pull/5975
[5978]: https://github.com/nlohmann/json/pull/5978
[5979]: https://github.com/nlohmann/json/pull/5979
[5980]: https://github.com/nlohmann/json/pull/5980
[5981]: https://github.com/nlohmann/json/pull/5981
[5982]: https://github.com/nlohmann/json/pull/5982
[6008]: https://github.com/nlohmann/json/pull/6008
[6020]: https://github.com/nlohmann/json/pull/6020
[6028]: https://github.com/nlohmann/json/pull/6028
[6029]: https://github.com/nlohmann/json/pull/6029
[6030]: https://github.com/nlohmann/json/pull/6030
[6031]: https://github.com/nlohmann/json/pull/6031
[6033]: https://github.com/nlohmann/json/pull/6033
[6039]: https://github.com/nlohmann/json/pull/6039
[6076]: https://github.com/nlohmann/json/pull/6076
[6077]: https://github.com/nlohmann/json/pull/6077
[6081]: https://github.com/nlohmann/json/pull/6081
[6117]: https://github.com/nlohmann/json/pull/6117
