# How nlohmann/json 3.13.0 got 3× faster

<p class="nj-byline"><a href="https://github.com/nlohmann">Niels Lohmann</a> · <time datetime="2026-10-28">October 28,
2026</time></p>

<!-- Before publishing: set the date to the release date, and measure every number of this post again with the v3.13.0
     tag (Appendix G describes the setup; tests/benchmarks/json_view/others/README.md has the commands of the
     comparison), including the line counts in "The price". The numbers below are from develop a3e89e57fe, measured
     12-17 (harness in ~/.cache/claude-code/json/blog-remeasure): the suite on the M1 Max (rounds started below a load
     of 5 and repeated above 8), the timeline (the 37 commits after 11-23, with fourteen earlier ones as a check; the
     older points are from 10-27, 11-03, 11-07 and 11-23), the compile times (2 × 5 rounds), Appendix D (9 runs), the stream
     gap, the allocator check, and the comparison: on the Mac with Apple clang (2 runs), GCC 16 and Clang 23 (1 run
     each) and Rust (1 run), on x86-64 with GCC 16.2, GCC 13.4, Clang 23 and Rust (2 runs each, Rust 1, on an EC2
     c7i.metal-24xl), the held-out files and JSONTestSuite on both. The Intel MacBook Pro check
     (Appendix B's Intel column and the Intel numbers in the text) ran again on 12-18 with the same develop. Not
     measured again: the check with link-time optimization in "Conformance" (Appendix E, 11-03) and the numbers the
     theme sections quote from pull requests. -->

Since 2016, the [README](https://github.com/nlohmann/json#readme) of this library has said this about speed:

> There are certainly faster JSON libraries out there. However, if your goal is to speed up your development by adding
> JSON support with a single header, then this library is the way to go.

That sentence is still true, but the gap is a lot smaller now. Swap the 3.12.0 header for the 3.13.0 one, recompile, and
the 184 benchmarks of the library's own suite run 3.3× as fast on an Apple M1 Max (geometric mean; 3.3× on an Intel
MacBook Pro from 2016). Not a line of your code changes. Parsing typical documents got 3.7–5.2× as fast, and writing
them 3.0–7.0×. The new version also adds [`json_document`](../../features/json_view/index.md), a second way to hold a parsed
document, which competes with the fastest C++ and Rust JSON libraries; [How it compares](#how-it-compares) has the
numbers, including where it loses. The price is compile time: two small example programs take 36–72% longer to compile.
A precompiled header or a C++20 module wins back most or all of that in debug builds, and 40–91% of it in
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
<desc id="nj-blog-overview-d">Horizontal bars of the speedup, more is better. twitter.json 3.7x; citm_catalog.json 5.2x; canada.json 4.0x; canada.json, indented 7.5x; citm, ordered_json 8.4x; twitter, std::ifstream 2.4x; citm, FILE* 15x; citm, accept() 14x; dump() twitter 7.0x; dump() canada 3.0x; dump(4) citm 4.8x; to_cbor() twitter 4.4x; twitter, memory 3.5x; twitter, FILE* 9.1x; diff() canada 10x; iterate canada 1.96x; copy + destroy citm 1.11x; == citm 1.01x.</desc>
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
<path class="nj-charts-c1" d="M190 30 H263.137 Q267.137 30 267.137 34 V41 Q267.137 45 263.137 45 H190 Z"><title>twitter.json: 3.7&#215;</title></path>
<text class="nj-charts-val" x="272.137" y="42">3.7&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="66" text-anchor="end">citm_catalog.json</text>
<path class="nj-charts-c1" d="M190 54 H292.425 Q296.425 54 296.425 58 V65 Q296.425 69 292.425 69 H190 Z"><title>citm_catalog.json: 5.2&#215;</title></path>
<text class="nj-charts-val" x="301.425" y="66">5.2&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="90" text-anchor="end">canada.json</text>
<path class="nj-charts-c1" d="M190 78 H269.531 Q273.531 78 273.531 82 V89 Q273.531 93 269.531 93 H190 Z"><title>canada.json: 4.0&#215;</title></path>
<text class="nj-charts-val" x="278.531" y="90">4.0&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="114" text-anchor="end">canada.json, indented</text>
<path class="nj-charts-c1" d="M190 102 H339.863 Q343.863 102 343.863 106 V113 Q343.863 117 339.863 117 H190 Z"><title>canada.json, indented: 7.5&#215;</title></path>
<text class="nj-charts-val" x="348.863" y="114">7.5&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="138" text-anchor="end">citm, ordered_json</text>
<path class="nj-charts-c1" d="M190 126 H359.25 Q363.25 126 363.25 130 V137 Q363.25 141 359.25 141 H190 Z"><title>citm, ordered_json: 8.4&#215;</title></path>
<text class="nj-charts-val" x="368.25" y="138">8.4&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="162" text-anchor="end">twitter, std::ifstream</text>
<path class="nj-charts-c1" d="M190 150 H236.325 Q240.325 150 240.325 154 V161 Q240.325 165 236.325 165 H190 Z"><title>twitter, std::ifstream: 2.4&#215;</title></path>
<text class="nj-charts-val" x="245.325" y="162">2.4&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="186" text-anchor="end">citm, FILE*</text>
<path class="nj-charts-c1" d="M190 174 H490.425 Q494.425 174 494.425 178 V185 Q494.425 189 490.425 189 H190 Z"><title>citm, FILE*: 15&#215;</title></path>
<text class="nj-charts-val" x="499.425" y="186">15&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="210" text-anchor="end">citm, accept()</text>
<path class="nj-charts-c1" d="M190 198 H466.5 Q470.5 198 470.5 202 V209 Q470.5 213 466.5 213 H190 Z"><title>citm, accept(): 14&#215;</title></path>
<text class="nj-charts-val" x="475.5" y="210">14&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="266" text-anchor="end">dump() twitter</text>
<path class="nj-charts-c1" d="M190 254 H331.2 Q335.2 254 335.2 258 V265 Q335.2 269 331.2 269 H190 Z"><title>dump() twitter: 7.0&#215;</title></path>
<text class="nj-charts-val" x="340.2" y="266">7.0&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="290" text-anchor="end">dump() canada</text>
<path class="nj-charts-c1" d="M190 278 H248.494 Q252.494 278 252.494 282 V289 Q252.494 293 248.494 293 H190 Z"><title>dump() canada: 3.0&#215;</title></path>
<text class="nj-charts-val" x="257.494" y="290">3.0&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="314" text-anchor="end">dump(4) citm</text>
<path class="nj-charts-c1" d="M190 302 H285.206 Q289.206 302 289.206 306 V313 Q289.206 317 285.206 317 H190 Z"><title>dump(4) citm: 4.8&#215;</title></path>
<text class="nj-charts-val" x="294.206" y="314">4.8&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="338" text-anchor="end">to_cbor() twitter</text>
<path class="nj-charts-c1" d="M190 326 H277.575 Q281.575 326 281.575 330 V337 Q281.575 341 277.575 341 H190 Z"><title>to_cbor() twitter: 4.4&#215;</title></path>
<text class="nj-charts-val" x="286.575" y="338">4.4&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="394" text-anchor="end">twitter, memory</text>
<path class="nj-charts-c1" d="M190 382 H258.6 Q262.6 382 262.6 386 V393 Q262.6 397 258.6 397 H190 Z"><title>twitter, memory: 3.5&#215;</title></path>
<text class="nj-charts-val" x="267.6" y="394">3.5&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="418" text-anchor="end">twitter, FILE*</text>
<path class="nj-charts-c1" d="M190 406 H374.1 Q378.1 406 378.1 410 V417 Q378.1 421 374.1 421 H190 Z"><title>twitter, FILE*: 9.1&#215;</title></path>
<text class="nj-charts-val" x="383.1" y="418">9.1&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="474" text-anchor="end">diff() canada</text>
<path class="nj-charts-c1" d="M190 462 H398.85 Q402.85 462 402.85 466 V473 Q402.85 477 398.85 477 H190 Z"><title>diff() canada: 10&#215;</title></path>
<text class="nj-charts-val" x="407.85" y="474">10&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="498" text-anchor="end">iterate canada</text>
<path class="nj-charts-c1" d="M190 486 H226.425 Q230.425 486 230.425 490 V497 Q230.425 501 226.425 501 H190 Z"><title>iterate canada: 1.96&#215;</title></path>
<text class="nj-charts-val" x="235.425" y="498">1.96&#215;</text>
<text class="nj-charts-rowlabel nj-charts-tick--r" x="182" y="522" text-anchor="end">copy + destroy citm</text>
<path class="nj-charts-c1" d="M190 510 H208.894 Q212.894 510 212.894 514 V521 Q212.894 525 208.894 525 H190 Z"><title>copy + destroy citm: 1.11&#215;</title></path>
<text class="nj-charts-val" x="217.894" y="522">1.11&#215;</text>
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
<desc id="nj-blog-dist-d">Bars counting the benchmarks per speedup range: below 1x: 1; 1 to 1.5x: 21; 1.5 to 2x: 16; 2 to 3x: 52; 3 to 5x: 56; 5 to 10x: 30; 10x or more: 8. Median 3.0x, geometric mean 3.3x.</desc>
<line class="nj-charts-grid" x1="52" y1="196" x2="548" y2="196"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="200">0</text>
<line class="nj-charts-grid" x1="52" y1="136" x2="548" y2="136"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="140">20</text>
<line class="nj-charts-grid" x1="52" y1="76" x2="548" y2="76"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="80">40</text>
<line class="nj-charts-grid" x1="52" y1="16" x2="548" y2="16"/>
<text class="nj-charts-tick nj-charts-tick--r" x="46" y="20">60</text>
<rect class="nj-charts-c2" x="60.0" y="193.0" width="54.9" height="3.0" rx="3"><title>below 1&#215;: 1</title></rect>
<text class="nj-charts-val" x="87.4" y="188.0" text-anchor="middle">1</text>
<text class="nj-charts-tick" x="87.4" y="212.0">below 1&#215;</text>
<rect class="nj-charts-c1" x="130.9" y="133.0" width="54.9" height="63.0" rx="3"><title>1 to 1.5&#215;: 21</title></rect>
<text class="nj-charts-val" x="158.3" y="128.0" text-anchor="middle">21</text>
<text class="nj-charts-tick" x="158.3" y="212.0">1 to 1.5&#215;</text>
<rect class="nj-charts-c1" x="201.7" y="148.0" width="54.9" height="48.0" rx="3"><title>1.5 to 2&#215;: 16</title></rect>
<text class="nj-charts-val" x="229.1" y="143.0" text-anchor="middle">16</text>
<text class="nj-charts-tick" x="229.1" y="212.0">1.5 to 2&#215;</text>
<rect class="nj-charts-c1" x="272.6" y="40.0" width="54.9" height="156.0" rx="3"><title>2 to 3&#215;: 52</title></rect>
<text class="nj-charts-val" x="300.0" y="35.0" text-anchor="middle">52</text>
<text class="nj-charts-tick" x="300.0" y="212.0">2 to 3&#215;</text>
<rect class="nj-charts-c1" x="343.4" y="28.0" width="54.9" height="168.0" rx="3"><title>3 to 5&#215;: 56</title></rect>
<text class="nj-charts-val" x="370.9" y="23.0" text-anchor="middle">56</text>
<text class="nj-charts-tick" x="370.9" y="212.0">3 to 5&#215;</text>
<rect class="nj-charts-c1" x="414.3" y="106.0" width="54.9" height="90.0" rx="3"><title>5 to 10&#215;: 30</title></rect>
<text class="nj-charts-val" x="441.7" y="101.0" text-anchor="middle">30</text>
<text class="nj-charts-tick" x="441.7" y="212.0">5 to 10&#215;</text>
<rect class="nj-charts-c1" x="485.1" y="172.0" width="54.9" height="24.0" rx="3"><title>10&#215; or more: 8</title></rect>
<text class="nj-charts-val" x="512.6" y="167.0" text-anchor="middle">8</text>
<text class="nj-charts-tick" x="512.6" y="212.0">10&#215; or more</text>
<line class="nj-charts-axis" x1="52" y1="196" x2="548" y2="196"/>
<text class="nj-charts-tick" x="300" y="240">speedup over 3.12.0, more is better</text>
<text class="nj-charts-tick" transform="rotate(-90)" x="-106" y="14">number of benchmarks</text>
</svg>

</div>

<p class="nj-caption" markdown>How many of the suite's 184 benchmarks got how much faster. The one below 1× copies
`citm_catalog.json` without destroying the copy (0.95×). Every row is in [Appendix
B](#b-3120-against-3130).</p>

The median benchmark got 3.0× as fast. On an Intel MacBook Pro (Skylake), the median is 3.1×, but parsing
floating-point numbers gained more (`canada.json` 7.2× instead of 4.0×) and writing integers less (`dump()` 1.7–2.6×
instead of 2.3–3.9×); [Appendix B](#b-3120-against-3130) has both columns. Copying and comparing values gained the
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
of the 423 commits on `develop` that changed `json.hpp` or `json_view.hpp` from 3.12.0 to 3.13.0, and ran all of them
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
<desc id="nj-blog-tl-parse_citm-d">parse() citm_catalog.json: speedup over 3.12.0 at each of 424 commits, ending at 3.9x. Labeled steps, by theme: 4, 1, 4, 4, 2, 4, 1.</desc>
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
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.2 45.4,208.2 45.4,207.8 46.0,207.8 46.0,207.5 46.7,207.5 46.7,206.5 47.4,206.5 47.4,208.3 48.1,208.3 48.1,207.3 48.7,207.3 48.7,206.8 49.4,206.8 49.4,207.8 50.1,207.8 50.1,206.8 50.8,206.8 50.8,207.3 51.4,207.3 51.4,207.6 52.1,207.6 52.1,207.8 52.8,207.8 52.8,207.0 53.5,207.0 53.5,207.3 54.1,207.3 54.1,207.2 54.8,207.2 54.8,207.4 55.5,207.4 55.5,207.5 56.2,207.5 56.2,207.4 56.8,207.4 56.8,206.6 57.5,206.6 57.5,207.6 58.2,207.6 58.2,207.6 58.9,207.6 58.9,207.2 59.6,207.2 59.6,207.0 60.2,207.0 60.2,207.6 60.9,207.6 60.9,206.7 61.6,206.7 61.6,207.4 62.3,207.4 62.3,206.8 62.9,206.8 62.9,207.3 63.6,207.3 63.6,207.7 64.3,207.7 64.3,207.9 65.0,207.9 65.0,207.2 65.6,207.2 65.6,206.4 66.3,206.4 66.3,207.6 67.0,207.6 67.0,206.4 67.7,206.4 67.7,208.0 68.3,208.0 68.3,207.4 69.0,207.4 69.0,206.5 69.7,206.5 69.7,207.5 70.4,207.5 70.4,207.2 71.0,207.2 71.0,206.9 71.7,206.9 71.7,207.6 72.4,207.6 72.4,207.6 73.1,207.6 73.1,207.0 73.7,207.0 73.7,206.9 74.4,206.9 74.4,208.0 75.1,208.0 75.1,207.6 75.8,207.6 75.8,206.6 76.5,206.6 76.5,206.8 77.1,206.8 77.1,207.3 77.8,207.3 77.8,206.9 78.5,206.9 78.5,207.6 79.2,207.6 79.2,207.1 79.8,207.1 79.8,207.6 80.5,207.6 80.5,207.9 81.2,207.9 81.2,178.2 81.9,178.2 81.9,177.5 82.5,177.5 82.5,177.7 83.2,177.7 83.2,177.6 83.9,177.6 83.9,177.7 84.6,177.7 84.6,177.1 85.2,177.1 85.2,176.8 85.9,176.8 85.9,177.7 86.6,177.7 86.6,177.6 87.3,177.6 87.3,176.8 87.9,176.8 87.9,177.8 88.6,177.8 88.6,177.0 89.3,177.0 89.3,176.8 90.0,176.8 90.0,178.0 90.7,178.0 90.7,178.1 91.3,178.1 91.3,177.6 92.0,177.6 92.0,177.6 92.7,177.6 92.7,177.4 93.4,177.4 93.4,177.6 94.0,177.6 94.0,177.8 94.7,177.8 94.7,177.5 95.4,177.5 95.4,177.9 96.1,177.9 96.1,177.7 96.7,177.7 96.7,175.9 97.4,175.9 97.4,177.5 98.1,177.5 98.1,177.6 98.8,177.6 98.8,177.6 99.4,177.6 99.4,176.9 100.1,176.9 100.1,177.5 100.8,177.5 100.8,177.4 101.5,177.4 101.5,177.4 102.1,177.4 102.1,176.9 102.8,176.9 102.8,177.9 103.5,177.9 103.5,177.3 104.2,177.3 104.2,176.6 104.9,176.6 104.9,177.4 105.5,177.4 105.5,177.5 106.2,177.5 106.2,177.5 106.9,177.5 106.9,177.4 107.6,177.4 107.6,177.0 108.2,177.0 108.2,177.7 108.9,177.7 108.9,176.2 109.6,176.2 109.6,176.9 110.3,176.9 110.3,177.5 110.9,177.5 110.9,177.8 111.6,177.8 111.6,177.8 112.3,177.8 112.3,177.9 113.0,177.9 113.0,177.3 113.6,177.3 113.6,177.5 114.3,177.5 114.3,177.4 115.0,177.4 115.0,177.1 115.7,177.1 115.7,162.5 116.3,162.5 116.3,162.2 117.0,162.2 117.0,161.8 117.7,161.8 117.7,162.2 118.4,162.2 118.4,161.2 119.0,161.2 119.0,160.7 119.7,160.7 119.7,159.4 120.4,159.4 120.4,160.3 121.1,160.3 121.1,160.4 121.8,160.4 121.8,160.6 122.4,160.6 122.4,159.5 123.1,159.5 123.1,160.4 123.8,160.4 123.8,159.6 124.5,159.6 124.5,160.0 125.1,160.0 125.1,159.9 125.8,159.9 125.8,160.2 126.5,160.2 126.5,159.6 127.2,159.6 127.2,160.8 127.8,160.8 127.8,160.1 128.5,160.1 128.5,159.1 129.2,159.1 129.2,159.7 129.9,159.7 129.9,159.9 130.5,159.9 130.5,160.5 131.2,160.5 131.2,160.2 131.9,160.2 131.9,159.9 132.6,159.9 132.6,160.5 133.2,160.5 133.2,160.5 133.9,160.5 133.9,160.6 134.6,160.6 134.6,159.7 135.3,159.7 135.3,159.5 136.0,159.5 136.0,160.0 136.6,160.0 136.6,160.2 137.3,160.2 137.3,160.0 138.0,160.0 138.0,160.6 138.7,160.6 138.7,159.9 139.3,159.9 139.3,160.2 140.0,160.2 140.0,160.1 140.7,160.1 140.7,160.8 141.4,160.8 141.4,159.2 142.0,159.2 142.0,159.6 142.7,159.6 142.7,159.2 143.4,159.2 143.4,160.0 144.1,160.0 144.1,159.4 144.7,159.4 144.7,159.6 145.4,159.6 145.4,159.5 146.1,159.5 146.1,160.1 146.8,160.1 146.8,159.0 147.4,159.0 147.4,159.4 148.1,159.4 148.1,160.2 148.8,160.2 148.8,161.4 149.5,161.4 149.5,161.7 150.2,161.7 150.2,161.6 150.8,161.6 150.8,160.3 151.5,160.3 151.5,161.1 152.2,161.1 152.2,161.2 152.9,161.2 152.9,161.7 153.5,161.7 153.5,161.2 154.2,161.2 154.2,160.4 154.9,160.4 154.9,161.6 155.6,161.6 155.6,160.6 156.2,160.6 156.2,161.4 156.9,161.4 156.9,161.3 157.6,161.3 157.6,161.3 158.3,161.3 158.3,161.7 158.9,161.7 158.9,161.2 159.6,161.2 159.6,160.1 160.3,160.1 160.3,160.9 161.0,160.9 161.0,161.5 161.6,161.5 161.6,160.6 162.3,160.6 162.3,161.9 163.0,161.9 163.0,161.4 163.7,161.4 163.7,160.1 164.3,160.1 164.3,160.6 165.0,160.6 165.0,162.0 165.7,162.0 165.7,161.5 166.4,161.5 166.4,162.0 167.1,162.0 167.1,161.3 167.7,161.3 167.7,162.3 168.4,162.3 168.4,162.1 169.1,162.1 169.1,160.8 169.8,160.8 169.8,161.5 170.4,161.5 170.4,161.4 171.1,161.4 171.1,162.2 171.8,162.2 171.8,161.4 172.5,161.4 172.5,161.4 173.1,161.4 173.1,161.8 173.8,161.8 173.8,160.7 174.5,160.7 174.5,160.5 175.2,160.5 175.2,160.5 175.8,160.5 175.8,159.3 176.5,159.3 176.5,159.4 177.2,159.4 177.2,160.4 177.9,160.4 177.9,160.1 178.5,160.1 178.5,160.4 179.2,160.4 179.2,160.4 179.9,160.4 179.9,160.8 180.6,160.8 180.6,159.8 181.3,159.8 181.3,159.4 181.9,159.4 181.9,160.5 182.6,160.5 182.6,160.1 183.3,160.1 183.3,160.7 184.0,160.7 184.0,160.6 184.6,160.6 184.6,159.5 185.3,159.5 185.3,161.1 186.0,161.1 186.0,161.3 186.7,161.3 186.7,161.0 187.3,161.0 187.3,160.8 188.0,160.8 188.0,159.6 188.7,159.6 188.7,161.0 189.4,161.0 189.4,160.6 190.0,160.6 190.0,160.6 190.7,160.6 190.7,161.4 191.4,161.4 191.4,159.8 192.1,159.8 192.1,160.2 192.7,160.2 192.7,155.4 193.4,155.4 193.4,156.1 194.1,156.1 194.1,155.2 194.8,155.2 194.8,156.3 195.5,156.3 195.5,156.1 196.1,156.1 196.1,155.8 196.8,155.8 196.8,156.5 197.5,156.5 197.5,155.8 198.2,155.8 198.2,155.9 198.8,155.9 198.8,155.7 199.5,155.7 199.5,155.0 200.2,155.0 200.2,156.1 200.9,156.1 200.9,156.5 201.5,156.5 201.5,156.3 202.2,156.3 202.2,155.6 202.9,155.6 202.9,154.9 203.6,154.9 203.6,155.8 204.2,155.8 204.2,155.5 204.9,155.5 204.9,155.0 205.6,155.0 205.6,155.2 206.3,155.2 206.3,155.4 206.9,155.4 206.9,155.4 207.6,155.4 207.6,155.6 208.3,155.6 208.3,156.0 209.0,156.0 209.0,155.7 209.7,155.7 209.7,147.1 210.3,147.1 210.3,138.2 211.0,138.2 211.0,138.0 211.7,138.0 211.7,137.7 212.4,137.7 212.4,137.6 213.0,137.6 213.0,137.8 213.7,137.8 213.7,137.7 214.4,137.7 214.4,137.2 215.1,137.2 215.1,137.3 215.7,137.3 215.7,137.5 216.4,137.5 216.4,137.1 217.1,137.1 217.1,135.2 217.8,135.2 217.8,135.1 218.4,135.1 218.4,132.3 219.1,132.3 219.1,133.6 219.8,133.6 219.8,133.4 220.5,133.4 220.5,133.9 221.1,133.9 221.1,133.2 221.8,133.2 221.8,132.9 222.5,132.9 222.5,131.7 223.2,131.7 223.2,132.8 223.8,132.8 223.8,133.0 224.5,133.0 224.5,132.8 225.2,132.8 225.2,132.8 225.9,132.8 225.9,132.6 226.6,132.6 226.6,133.3 227.2,133.3 227.2,131.7 227.9,131.7 227.9,132.3 228.6,132.3 228.6,132.7 229.3,132.7 229.3,133.3 229.9,133.3 229.9,131.5 230.6,131.5 230.6,132.3 231.3,132.3 231.3,133.4 232.0,133.4 232.0,132.1 232.6,132.1 232.6,132.8 233.3,132.8 233.3,131.2 234.0,131.2 234.0,130.8 234.7,130.8 234.7,130.8 235.3,130.8 235.3,129.9 236.0,129.9 236.0,130.1 236.7,130.1 236.7,131.1 237.4,131.1 237.4,129.7 238.0,129.7 238.0,129.2 238.7,129.2 238.7,129.7 239.4,129.7 239.4,129.8 240.1,129.8 240.1,128.6 240.8,128.6 240.8,130.0 241.4,130.0 241.4,130.0 242.1,130.0 242.1,129.4 242.8,129.4 242.8,129.3 243.5,129.3 243.5,130.1 244.1,130.1 244.1,129.6 244.8,129.6 244.8,125.7 245.5,125.7 245.5,125.7 246.2,125.7 246.2,125.7 246.8,125.7 246.8,126.1 247.5,126.1 247.5,126.1 248.2,126.1 248.2,125.2 248.9,125.2 248.9,125.8 249.5,125.8 249.5,126.1 250.2,126.1 250.2,125.7 250.9,125.7 250.9,125.7 251.6,125.7 251.6,125.7 252.2,125.7 252.2,124.7 252.9,124.7 252.9,126.1 253.6,126.1 253.6,126.2 254.3,126.2 254.3,125.8 255.0,125.8 255.0,126.2 255.6,126.2 255.6,125.9 256.3,125.9 256.3,125.8 257.0,125.8 257.0,125.8 257.7,125.8 257.7,125.7 258.3,125.7 258.3,126.6 259.0,126.6 259.0,125.5 259.7,125.5 259.7,126.4 260.4,126.4 260.4,126.1 261.0,126.1 261.0,126.7 261.7,126.7 261.7,125.8 262.4,125.8 262.4,125.9 263.1,125.9 263.1,125.5 263.7,125.5 263.7,126.4 264.4,126.4 264.4,126.9 265.1,126.9 265.1,126.0 265.8,126.0 265.8,125.8 266.4,125.8 266.4,126.2 267.1,126.2 267.1,126.3 267.8,126.3 267.8,125.9 268.5,125.9 268.5,125.4 269.1,125.4 269.1,127.1 269.8,127.1 269.8,126.0 270.5,126.0 270.5,126.4 271.2,126.4 271.2,125.6 271.9,125.6 271.9,125.7 272.5,125.7 272.5,125.5 273.2,125.5 273.2,125.5 273.9,125.5 273.9,125.4 274.6,125.4 274.6,126.1 275.2,126.1 275.2,125.4 275.9,125.4 275.9,125.9 276.6,125.9 276.6,125.5 277.3,125.5 277.3,125.9 277.9,125.9 277.9,125.0 278.6,125.0 278.6,124.6 279.3,124.6 279.3,125.0 280.0,125.0 280.0,124.9 280.6,124.9 280.6,125.0 281.3,125.0 281.3,125.1 282.0,125.1 282.0,125.5 282.7,125.5 282.7,125.1 283.3,125.1 283.3,125.6 284.0,125.6 284.0,125.5 284.7,125.5 284.7,124.9 285.4,124.9 285.4,124.8 286.1,124.8 286.1,125.0 286.7,125.0 286.7,125.0 287.4,125.0 287.4,116.7 288.1,116.7 288.1,116.3 288.8,116.3 288.8,116.8 289.4,116.8 289.4,116.7 290.1,116.7 290.1,116.7 290.8,116.7 290.8,116.7 291.5,116.7 291.5,116.5 292.1,116.5 292.1,116.8 292.8,116.8 292.8,116.8 293.5,116.8 293.5,116.5 294.2,116.5 294.2,116.5 294.8,116.5 294.8,116.6 295.5,116.6 295.5,116.4 296.2,116.4 296.2,116.5 296.9,116.5 296.9,116.2 297.5,116.2 297.5,116.4 298.2,116.4 298.2,117.3 298.9,117.3 298.9,116.8 299.6,116.8 299.6,116.8 300.3,116.8 300.3,116.7 300.9,116.7 300.9,116.7 301.6,116.7 301.6,116.9 302.3,116.9 302.3,116.5 303.0,116.5 303.0,117.0 303.6,117.0 303.6,116.8 304.3,116.8 304.3,116.6 305.0,116.6 305.0,116.7 305.7,116.7 305.7,117.3 306.3,117.3 306.3,116.2 307.0,116.2 307.0,116.8 307.7,116.8 307.7,116.9 308.4,116.9 308.4,116.7 309.0,116.7 309.0,116.5 309.7,116.5 309.7,117.5 310.4,117.5 310.4,116.9 311.1,116.9 311.1,116.5 311.7,116.5 311.7,116.9 312.4,116.9 312.4,115.9 313.1,115.9 313.1,116.9 313.8,116.9 313.8,116.6 314.4,116.6 314.4,117.5 315.1,117.5 315.1,116.5 315.8,116.5 315.8,116.8 316.5,116.8 316.5,116.7 317.2,116.7 317.2,117.0 317.8,117.0 317.8,116.9 318.5,116.9 318.5,116.7 319.2,116.7 319.2,116.9 319.9,116.9 319.9,116.7 320.5,116.7 320.5,116.7 321.2,116.7 321.2,117.6 321.9,117.6 321.9,116.0 322.6,116.0 322.6,115.3 323.2,115.3 323.2,115.5 323.9,115.5 323.9,115.8 324.6,115.8 324.6,115.7 325.3,115.7 325.3,115.5 325.9,115.5 325.9,116.0 326.6,116.0 326.6,115.3 327.3,115.3 327.3,115.3 328.0,115.3 328.0,116.1 328.6,116.1 328.6,114.2 329.3,114.2 329.3,115.9 330.0,115.9 330.0,115.5"/>
<circle class="nj-charts-json-dot" cx="81.2" cy="178.2" r="3.5"><title>#5234: 1.55&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="81.2" y1="54.0" x2="81.2" y2="173.2"/>
<circle class="nj-theme-dot" cx="81.2" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="81.2" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="115.7" cy="162.5" r="3.5"><title>#5283: 1.95&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="115.7" y1="54.0" x2="115.7" y2="157.5"/>
<circle class="nj-theme-dot" cx="115.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="115.7" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="192.7" cy="155.4" r="3.5"><title>#5592: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="192.7" y1="54.0" x2="192.7" y2="150.4"/>
<circle class="nj-theme-dot" cx="192.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="192.7" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="209.7" cy="147.1" r="3.5"><title>#5809: 2.4&#215;</title></circle>
<circle class="nj-charts-json-dot" cx="210.3" cy="138.2" r="3.5"><title>#5810: 2.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="210.3" y1="36.0" x2="210.3" y2="133.2"/>
<circle class="nj-theme-dot" cx="201.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="201.3" y="32.0" text-anchor="middle">4</text>
<circle class="nj-theme-dot" cx="219.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="219.3" y="32.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="244.8" cy="125.7" r="3.5"><title>#5882: 3.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="244.8" y1="54.0" x2="244.8" y2="120.7"/>
<circle class="nj-theme-dot" cx="244.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="244.8" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="287.4" cy="116.7" r="3.5"><title>#6031: 3.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="287.4" y1="54.0" x2="287.4" y2="111.7"/>
<circle class="nj-theme-dot" cx="287.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="287.4" y="50.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-parse_canada nj-blog-tl-parse_canada-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-parse_canada">parse() canada.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-parse_canada-d">parse() canada.json: speedup over 3.12.0 at each of 424 commits, ending at 3.3x. Labeled steps, by theme: 4, 1, 3, 3, 3, 4, 1.</desc>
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
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.1 45.4,208.1 45.4,208.1 46.0,208.1 46.0,207.8 46.7,207.8 46.7,207.5 47.4,207.5 47.4,208.0 48.1,208.0 48.1,208.1 48.7,208.1 48.7,207.8 49.4,207.8 49.4,208.3 50.1,208.3 50.1,207.5 50.8,207.5 50.8,208.0 51.4,208.0 51.4,208.8 52.1,208.8 52.1,208.3 52.8,208.3 52.8,208.1 53.5,208.1 53.5,207.8 54.1,207.8 54.1,209.2 54.8,209.2 54.8,208.4 55.5,208.4 55.5,208.1 56.2,208.1 56.2,208.1 56.8,208.1 56.8,207.3 57.5,207.3 57.5,207.8 58.2,207.8 58.2,207.7 58.9,207.7 58.9,208.1 59.6,208.1 59.6,208.3 60.2,208.3 60.2,207.8 60.9,207.8 60.9,207.6 61.6,207.6 61.6,208.2 62.3,208.2 62.3,207.5 62.9,207.5 62.9,207.8 63.6,207.8 63.6,207.9 64.3,207.9 64.3,207.9 65.0,207.9 65.0,207.6 65.6,207.6 65.6,207.7 66.3,207.7 66.3,208.0 67.0,208.0 67.0,208.1 67.7,208.1 67.7,207.9 68.3,207.9 68.3,207.9 69.0,207.9 69.0,207.4 69.7,207.4 69.7,207.7 70.4,207.7 70.4,207.9 71.0,207.9 71.0,207.5 71.7,207.5 71.7,207.8 72.4,207.8 72.4,208.4 73.1,208.4 73.1,207.0 73.7,207.0 73.7,208.0 74.4,208.0 74.4,208.5 75.1,208.5 75.1,208.0 75.8,208.0 75.8,207.8 76.5,207.8 76.5,208.3 77.1,208.3 77.1,208.0 77.8,208.0 77.8,207.7 78.5,207.7 78.5,207.9 79.2,207.9 79.2,207.6 79.8,207.6 79.8,207.7 80.5,207.7 80.5,208.3 81.2,208.3 81.2,201.0 81.9,201.0 81.9,201.3 82.5,201.3 82.5,200.6 83.2,200.6 83.2,200.7 83.9,200.7 83.9,201.2 84.6,201.2 84.6,200.0 85.2,200.0 85.2,200.8 85.9,200.8 85.9,201.4 86.6,201.4 86.6,200.9 87.3,200.9 87.3,200.6 87.9,200.6 87.9,201.0 88.6,201.0 88.6,200.8 89.3,200.8 89.3,201.1 90.0,201.1 90.0,201.1 90.7,201.1 90.7,201.1 91.3,201.1 91.3,200.6 92.0,200.6 92.0,201.3 92.7,201.3 92.7,201.3 93.4,201.3 93.4,201.0 94.0,201.0 94.0,201.0 94.7,201.0 94.7,201.0 95.4,201.0 95.4,201.4 96.1,201.4 96.1,201.3 96.7,201.3 96.7,199.5 97.4,199.5 97.4,200.4 98.1,200.4 98.1,201.2 98.8,201.2 98.8,200.7 99.4,200.7 99.4,200.2 100.1,200.2 100.1,200.5 100.8,200.5 100.8,200.4 101.5,200.4 101.5,200.4 102.1,200.4 102.1,201.1 102.8,201.1 102.8,201.0 103.5,201.0 103.5,201.4 104.2,201.4 104.2,199.9 104.9,199.9 104.9,201.0 105.5,201.0 105.5,201.1 106.2,201.1 106.2,200.5 106.9,200.5 106.9,200.7 107.6,200.7 107.6,201.3 108.2,201.3 108.2,200.6 108.9,200.6 108.9,200.8 109.6,200.8 109.6,200.4 110.3,200.4 110.3,200.7 110.9,200.7 110.9,200.8 111.6,200.8 111.6,201.0 112.3,201.0 112.3,201.2 113.0,201.2 113.0,200.8 113.6,200.8 113.6,201.1 114.3,201.1 114.3,200.9 115.0,200.9 115.0,200.7 115.7,200.7 115.7,181.8 116.3,181.8 116.3,182.4 117.0,182.4 117.0,182.8 117.7,182.8 117.7,181.9 118.4,181.9 118.4,181.6 119.0,181.6 119.0,182.6 119.7,182.6 119.7,181.8 120.4,181.8 120.4,181.5 121.1,181.5 121.1,182.5 121.8,182.5 121.8,183.2 122.4,183.2 122.4,181.4 123.1,181.4 123.1,182.8 123.8,182.8 123.8,182.1 124.5,182.1 124.5,182.7 125.1,182.7 125.1,181.6 125.8,181.6 125.8,182.5 126.5,182.5 126.5,182.7 127.2,182.7 127.2,182.5 127.8,182.5 127.8,182.1 128.5,182.1 128.5,180.8 129.2,180.8 129.2,182.5 129.9,182.5 129.9,181.7 130.5,181.7 130.5,182.9 131.2,182.9 131.2,182.5 131.9,182.5 131.9,181.8 132.6,181.8 132.6,182.2 133.2,182.2 133.2,184.2 133.9,184.2 133.9,183.5 134.6,183.5 134.6,182.1 135.3,182.1 135.3,181.2 136.0,181.2 136.0,182.2 136.6,182.2 136.6,182.1 137.3,182.1 137.3,181.7 138.0,181.7 138.0,181.8 138.7,181.8 138.7,181.7 139.3,181.7 139.3,182.0 140.0,182.0 140.0,181.7 140.7,181.7 140.7,183.2 141.4,183.2 141.4,182.6 142.0,182.6 142.0,181.4 142.7,181.4 142.7,181.9 143.4,181.9 143.4,181.7 144.1,181.7 144.1,181.6 144.7,181.6 144.7,182.6 145.4,182.6 145.4,182.1 146.1,182.1 146.1,181.7 146.8,181.7 146.8,181.7 147.4,181.7 147.4,182.2 148.1,182.2 148.1,182.0 148.8,182.0 148.8,182.8 149.5,182.8 149.5,188.0 150.2,188.0 150.2,187.6 150.8,187.6 150.8,181.2 151.5,181.2 151.5,181.7 152.2,181.7 152.2,181.8 152.9,181.8 152.9,181.6 153.5,181.6 153.5,181.9 154.2,181.9 154.2,181.3 154.9,181.3 154.9,181.5 155.6,181.5 155.6,181.1 156.2,181.1 156.2,181.0 156.9,181.0 156.9,181.4 157.6,181.4 157.6,181.5 158.3,181.5 158.3,181.4 158.9,181.4 158.9,181.4 159.6,181.4 159.6,181.0 160.3,181.0 160.3,180.4 161.0,180.4 161.0,182.1 161.6,182.1 161.6,181.7 162.3,181.7 162.3,181.6 163.0,181.6 163.0,181.4 163.7,181.4 163.7,180.9 164.3,180.9 164.3,181.3 165.0,181.3 165.0,181.5 165.7,181.5 165.7,181.7 166.4,181.7 166.4,182.0 167.1,182.0 167.1,180.4 167.7,180.4 167.7,182.3 168.4,182.3 168.4,182.2 169.1,182.2 169.1,180.9 169.8,180.9 169.8,181.6 170.4,181.6 170.4,180.8 171.1,180.8 171.1,182.2 171.8,182.2 171.8,181.9 172.5,181.9 172.5,180.9 173.1,180.9 173.1,181.6 173.8,181.6 173.8,181.6 174.5,181.6 174.5,180.6 175.2,180.6 175.2,181.8 175.8,181.8 175.8,179.8 176.5,179.8 176.5,180.7 177.2,180.7 177.2,180.4 177.9,180.4 177.9,181.0 178.5,181.0 178.5,181.1 179.2,181.1 179.2,180.8 179.9,180.8 179.9,180.9 180.6,180.9 180.6,180.4 181.3,180.4 181.3,180.1 181.9,180.1 181.9,181.6 182.6,181.6 182.6,180.8 183.3,180.8 183.3,180.5 184.0,180.5 184.0,180.3 184.6,180.3 184.6,180.0 185.3,180.0 185.3,180.9 186.0,180.9 186.0,180.8 186.7,180.8 186.7,180.9 187.3,180.9 187.3,181.5 188.0,181.5 188.0,180.3 188.7,180.3 188.7,181.2 189.4,181.2 189.4,180.6 190.0,180.6 190.0,181.3 190.7,181.3 190.7,181.3 191.4,181.3 191.4,180.7 192.1,180.7 192.1,176.3 192.7,176.3 192.7,172.5 193.4,172.5 193.4,173.1 194.1,173.1 194.1,172.6 194.8,172.6 194.8,173.2 195.5,173.2 195.5,173.5 196.1,173.5 196.1,173.2 196.8,173.2 196.8,173.3 197.5,173.3 197.5,173.3 198.2,173.3 198.2,173.4 198.8,173.4 198.8,173.1 199.5,173.1 199.5,172.6 200.2,172.6 200.2,172.8 200.9,172.8 200.9,173.6 201.5,173.6 201.5,172.7 202.2,172.7 202.2,172.6 202.9,172.6 202.9,172.0 203.6,172.0 203.6,172.6 204.2,172.6 204.2,172.5 204.9,172.5 204.9,173.3 205.6,173.3 205.6,172.7 206.3,172.7 206.3,173.6 206.9,173.6 206.9,172.5 207.6,172.5 207.6,172.1 208.3,172.1 208.3,173.1 209.0,173.1 209.0,173.2 209.7,173.2 209.7,171.4 210.3,171.4 210.3,172.5 211.0,172.5 211.0,172.5 211.7,172.5 211.7,162.6 212.4,162.6 212.4,162.1 213.0,162.1 213.0,162.8 213.7,162.8 213.7,162.5 214.4,162.5 214.4,163.0 215.1,163.0 215.1,162.7 215.7,162.7 215.7,162.6 216.4,162.6 216.4,162.8 217.1,162.8 217.1,159.8 217.8,159.8 217.8,160.2 218.4,160.2 218.4,161.6 219.1,161.6 219.1,161.3 219.8,161.3 219.8,161.8 220.5,161.8 220.5,160.8 221.1,160.8 221.1,161.0 221.8,161.0 221.8,160.7 222.5,160.7 222.5,159.7 223.2,159.7 223.2,160.3 223.8,160.3 223.8,161.3 224.5,161.3 224.5,161.0 225.2,161.0 225.2,160.8 225.9,160.8 225.9,159.6 226.6,159.6 226.6,160.7 227.2,160.7 227.2,159.5 227.9,159.5 227.9,160.6 228.6,160.6 228.6,159.7 229.3,159.7 229.3,160.8 229.9,160.8 229.9,159.9 230.6,159.9 230.6,161.4 231.3,161.4 231.3,161.0 232.0,161.0 232.0,162.1 232.6,162.1 232.6,162.7 233.3,162.7 233.3,154.3 234.0,154.3 234.0,150.2 234.7,150.2 234.7,150.4 235.3,150.4 235.3,149.9 236.0,149.9 236.0,150.7 236.7,150.7 236.7,149.4 237.4,149.4 237.4,149.0 238.0,149.0 238.0,150.4 238.7,150.4 238.7,148.9 239.4,148.9 239.4,149.2 240.1,149.2 240.1,149.3 240.8,149.3 240.8,149.9 241.4,149.9 241.4,148.7 242.1,148.7 242.1,148.9 242.8,148.9 242.8,149.5 243.5,149.5 243.5,149.6 244.1,149.6 244.1,148.8 244.8,148.8 244.8,137.5 245.5,137.5 245.5,137.6 246.2,137.6 246.2,137.4 246.8,137.4 246.8,137.6 247.5,137.6 247.5,137.3 248.2,137.3 248.2,136.9 248.9,136.9 248.9,137.3 249.5,137.3 249.5,137.6 250.2,137.6 250.2,137.3 250.9,137.3 250.9,137.3 251.6,137.3 251.6,137.2 252.2,137.2 252.2,136.4 252.9,136.4 252.9,137.8 253.6,137.8 253.6,137.5 254.3,137.5 254.3,137.3 255.0,137.3 255.0,137.4 255.6,137.4 255.6,137.4 256.3,137.4 256.3,137.5 257.0,137.5 257.0,137.9 257.7,137.9 257.7,137.3 258.3,137.3 258.3,140.3 259.0,140.3 259.0,137.2 259.7,137.2 259.7,138.2 260.4,138.2 260.4,138.1 261.0,138.1 261.0,137.7 261.7,137.7 261.7,137.0 262.4,137.0 262.4,137.6 263.1,137.6 263.1,137.3 263.7,137.3 263.7,138.1 264.4,138.1 264.4,138.5 265.1,138.5 265.1,137.2 265.8,137.2 265.8,137.3 266.4,137.3 266.4,137.7 267.1,137.7 267.1,138.5 267.8,138.5 267.8,137.5 268.5,137.5 268.5,136.4 269.1,136.4 269.1,137.7 269.8,137.7 269.8,137.4 270.5,137.4 270.5,136.9 271.2,136.9 271.2,136.4 271.9,136.4 271.9,136.4 272.5,136.4 272.5,136.5 273.2,136.5 273.2,136.7 273.9,136.7 273.9,136.9 274.6,136.9 274.6,137.0 275.2,137.0 275.2,136.9 275.9,136.9 275.9,137.1 276.6,137.1 276.6,138.6 277.3,138.6 277.3,138.8 277.9,138.8 277.9,138.1 278.6,138.1 278.6,138.0 279.3,138.0 279.3,138.3 280.0,138.3 280.0,137.8 280.6,137.8 280.6,137.6 281.3,137.6 281.3,138.0 282.0,138.0 282.0,137.9 282.7,137.9 282.7,138.2 283.3,138.2 283.3,137.8 284.0,137.8 284.0,138.4 284.7,138.4 284.7,137.9 285.4,137.9 285.4,137.8 286.1,137.8 286.1,138.3 286.7,138.3 286.7,138.3 287.4,138.3 287.4,127.0 288.1,127.0 288.1,126.7 288.8,126.7 288.8,126.8 289.4,126.8 289.4,126.9 290.1,126.9 290.1,126.6 290.8,126.6 290.8,126.9 291.5,126.9 291.5,126.8 292.1,126.8 292.1,126.8 292.8,126.8 292.8,126.7 293.5,126.7 293.5,127.1 294.2,127.1 294.2,126.9 294.8,126.9 294.8,126.7 295.5,126.7 295.5,126.3 296.2,126.3 296.2,126.7 296.9,126.7 296.9,126.6 297.5,126.6 297.5,126.6 298.2,126.6 298.2,128.0 298.9,128.0 298.9,126.9 299.6,126.9 299.6,127.0 300.3,127.0 300.3,126.6 300.9,126.6 300.9,127.0 301.6,127.0 301.6,126.4 302.3,126.4 302.3,126.9 303.0,126.9 303.0,127.7 303.6,127.7 303.6,126.9 304.3,126.9 304.3,126.9 305.0,126.9 305.0,127.0 305.7,127.0 305.7,127.0 306.3,127.0 306.3,126.7 307.0,126.7 307.0,126.9 307.7,126.9 307.7,126.6 308.4,126.6 308.4,126.8 309.0,126.8 309.0,126.7 309.7,126.7 309.7,127.4 310.4,127.4 310.4,127.7 311.1,127.7 311.1,126.8 311.7,126.8 311.7,127.7 312.4,127.7 312.4,127.3 313.1,127.3 313.1,127.1 313.8,127.1 313.8,127.3 314.4,127.3 314.4,127.8 315.1,127.8 315.1,126.7 315.8,126.7 315.8,127.1 316.5,127.1 316.5,127.1 317.2,127.1 317.2,127.0 317.8,127.0 317.8,127.0 318.5,127.0 318.5,126.8 319.2,126.8 319.2,127.3 319.9,127.3 319.9,127.1 320.5,127.1 320.5,127.2 321.2,127.2 321.2,127.2 321.9,127.2 321.9,126.9 322.6,126.9 322.6,126.3 323.2,126.3 323.2,127.3 323.9,127.3 323.9,126.6 324.6,126.6 324.6,126.5 325.3,126.5 325.3,126.5 325.9,126.5 325.9,126.8 326.6,126.8 326.6,125.8 327.3,125.8 327.3,126.1 328.0,126.1 328.0,127.2 328.6,127.2 328.6,125.8 329.3,125.8 329.3,126.8 330.0,126.8 330.0,126.3"/>
<circle class="nj-charts-json-dot" cx="81.2" cy="201.0" r="3.5"><title>#5234: 1.11&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="81.2" y1="54.0" x2="81.2" y2="196.0"/>
<circle class="nj-theme-dot" cx="81.2" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="81.2" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="115.7" cy="181.8" r="3.5"><title>#5283: 1.47&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="115.7" y1="54.0" x2="115.7" y2="176.8"/>
<circle class="nj-theme-dot" cx="115.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="115.7" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="150.8" cy="181.2" r="3.5"><title>#5617: 1.48&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="150.8" y1="54.0" x2="150.8" y2="176.2"/>
<circle class="nj-theme-dot" cx="150.8" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="150.8" y="50.0" text-anchor="middle">3</text>
<circle class="nj-charts-json-dot" cx="211.7" cy="162.6" r="3.5"><title>#5738: 1.95&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="211.7" y1="54.0" x2="211.7" y2="157.6"/>
<circle class="nj-theme-dot" cx="211.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="211.7" y="50.0" text-anchor="middle">3</text>
<circle class="nj-charts-json-dot" cx="233.3" cy="154.3" r="3.5"><title>#5851: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="233.3" y1="54.0" x2="233.3" y2="149.3"/>
<circle class="nj-theme-dot" cx="233.3" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="233.3" y="50.0" text-anchor="middle">3</text>
<circle class="nj-charts-json-dot" cx="244.8" cy="137.5" r="3.5"><title>#5882: 2.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="244.8" y1="36.0" x2="244.8" y2="132.5"/>
<circle class="nj-theme-dot" cx="244.8" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="244.8" y="32.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="287.4" cy="127.0" r="3.5"><title>#6031: 3.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="287.4" y1="54.0" x2="287.4" y2="122.0"/>
<circle class="nj-theme-dot" cx="287.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="287.4" y="50.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-dump_twitter nj-blog-tl-dump_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-dump_twitter">dump() twitter.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-dump_twitter-d">dump() twitter.json: speedup over 3.12.0 at each of 424 commits, ending at 7.3x. Labeled steps, by theme: 6, 2, 2, 2.</desc>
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
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.0 45.4,208.0 45.4,207.2 46.0,207.2 46.0,207.9 46.7,207.9 46.7,206.8 47.4,206.8 47.4,208.0 48.1,208.0 48.1,207.4 48.7,207.4 48.7,207.3 49.4,207.3 49.4,208.0 50.1,208.0 50.1,206.8 50.8,206.8 50.8,207.2 51.4,207.2 51.4,208.0 52.1,208.0 52.1,207.2 52.8,207.2 52.8,207.5 53.5,207.5 53.5,206.8 54.1,206.8 54.1,206.9 54.8,206.9 54.8,207.5 55.5,207.5 55.5,207.3 56.2,207.3 56.2,207.8 56.8,207.8 56.8,206.8 57.5,206.8 57.5,207.8 58.2,207.8 58.2,207.4 58.9,207.4 58.9,208.0 59.6,208.0 59.6,207.4 60.2,207.4 60.2,207.3 60.9,207.3 60.9,206.9 61.6,206.9 61.6,207.3 62.3,207.3 62.3,207.4 62.9,207.4 62.9,207.6 63.6,207.6 63.6,207.5 64.3,207.5 64.3,207.6 65.0,207.6 65.0,207.4 65.6,207.4 65.6,207.2 66.3,207.2 66.3,207.1 67.0,207.1 67.0,207.3 67.7,207.3 67.7,207.7 68.3,207.7 68.3,207.8 69.0,207.8 69.0,206.9 69.7,206.9 69.7,207.6 70.4,207.6 70.4,207.0 71.0,207.0 71.0,207.0 71.7,207.0 71.7,207.3 72.4,207.3 72.4,207.6 73.1,207.6 73.1,206.8 73.7,206.8 73.7,207.7 74.4,207.7 74.4,207.4 75.1,207.4 75.1,207.5 75.8,207.5 75.8,207.1 76.5,207.1 76.5,207.3 77.1,207.3 77.1,207.5 77.8,207.5 77.8,207.3 78.5,207.3 78.5,207.3 79.2,207.3 79.2,206.9 79.8,206.9 79.8,207.4 80.5,207.4 80.5,207.9 81.2,207.9 81.2,207.3 81.9,207.3 81.9,206.8 82.5,206.8 82.5,207.6 83.2,207.6 83.2,207.7 83.9,207.7 83.9,208.6 84.6,208.6 84.6,208.5 85.2,208.5 85.2,208.6 85.9,208.6 85.9,209.2 86.6,209.2 86.6,208.5 87.3,208.5 87.3,208.2 87.9,208.2 87.9,209.3 88.6,209.3 88.6,208.4 89.3,208.4 89.3,208.4 90.0,208.4 90.0,209.0 90.7,209.0 90.7,209.0 91.3,209.0 91.3,208.7 92.0,208.7 92.0,208.9 92.7,208.9 92.7,208.7 93.4,208.7 93.4,209.0 94.0,209.0 94.0,208.8 94.7,208.8 94.7,208.7 95.4,208.7 95.4,209.3 96.1,209.3 96.1,208.6 96.7,208.6 96.7,208.5 97.4,208.5 97.4,208.4 98.1,208.4 98.1,208.0 98.8,208.0 98.8,208.9 99.4,208.9 99.4,208.6 100.1,208.6 100.1,208.9 100.8,208.9 100.8,208.1 101.5,208.1 101.5,208.0 102.1,208.0 102.1,208.6 102.8,208.6 102.8,208.5 103.5,208.5 103.5,209.1 104.2,209.1 104.2,208.0 104.9,208.0 104.9,209.1 105.5,209.1 105.5,208.9 106.2,208.9 106.2,208.5 106.9,208.5 106.9,209.1 107.6,209.1 107.6,209.0 108.2,209.0 108.2,208.8 108.9,208.8 108.9,208.6 109.6,208.6 109.6,208.6 110.3,208.6 110.3,208.2 110.9,208.2 110.9,209.0 111.6,209.0 111.6,209.2 112.3,209.2 112.3,209.1 113.0,209.1 113.0,209.2 113.6,209.2 113.6,209.2 114.3,209.2 114.3,208.5 115.0,208.5 115.0,208.7 115.7,208.7 115.7,209.5 116.3,209.5 116.3,208.4 117.0,208.4 117.0,147.4 117.7,147.4 117.7,148.3 118.4,148.3 118.4,148.4 119.0,148.4 119.0,147.5 119.7,147.5 119.7,147.5 120.4,147.5 120.4,147.7 121.1,147.7 121.1,148.2 121.8,148.2 121.8,148.2 122.4,148.2 122.4,147.3 123.1,147.3 123.1,148.1 123.8,148.1 123.8,147.2 124.5,147.2 124.5,147.5 125.1,147.5 125.1,147.3 125.8,147.3 125.8,148.4 126.5,148.4 126.5,147.4 127.2,147.4 127.2,148.3 127.8,148.3 127.8,148.5 128.5,148.5 128.5,147.7 129.2,147.7 129.2,147.8 129.9,147.8 129.9,148.0 130.5,148.0 130.5,148.5 131.2,148.5 131.2,148.0 131.9,148.0 131.9,148.1 132.6,148.1 132.6,148.2 133.2,148.2 133.2,148.3 133.9,148.3 133.9,149.0 134.6,149.0 134.6,148.7 135.3,148.7 135.3,148.2 136.0,148.2 136.0,148.1 136.6,148.1 136.6,148.9 137.3,148.9 137.3,147.7 138.0,147.7 138.0,149.2 138.7,149.2 138.7,149.1 139.3,149.1 139.3,148.8 140.0,148.8 140.0,148.1 140.7,148.1 140.7,148.7 141.4,148.7 141.4,147.7 142.0,147.7 142.0,147.9 142.7,147.9 142.7,147.7 143.4,147.7 143.4,148.3 144.1,148.3 144.1,148.0 144.7,148.0 144.7,148.2 145.4,148.2 145.4,148.4 146.1,148.4 146.1,148.3 146.8,148.3 146.8,148.1 147.4,148.1 147.4,149.0 148.1,149.0 148.1,147.8 148.8,147.8 148.8,148.8 149.5,148.8 149.5,148.3 150.2,148.3 150.2,148.0 150.8,148.0 150.8,147.8 151.5,147.8 151.5,148.0 152.2,148.0 152.2,147.7 152.9,147.7 152.9,148.2 153.5,148.2 153.5,147.1 154.2,147.1 154.2,147.9 154.9,147.9 154.9,147.9 155.6,147.9 155.6,147.9 156.2,147.9 156.2,147.7 156.9,147.7 156.9,148.0 157.6,148.0 157.6,147.4 158.3,147.4 158.3,147.5 158.9,147.5 158.9,147.5 159.6,147.5 159.6,147.0 160.3,147.0 160.3,147.0 161.0,147.0 161.0,148.2 161.6,148.2 161.6,147.7 162.3,147.7 162.3,148.0 163.0,148.0 163.0,148.2 163.7,148.2 163.7,147.7 164.3,147.7 164.3,147.8 165.0,147.8 165.0,148.2 165.7,148.2 165.7,148.3 166.4,148.3 166.4,148.5 167.1,148.5 167.1,148.1 167.7,148.1 167.7,147.9 168.4,147.9 168.4,148.2 169.1,148.2 169.1,147.5 169.8,147.5 169.8,148.1 170.4,148.1 170.4,147.6 171.1,147.6 171.1,148.4 171.8,148.4 171.8,148.2 172.5,148.2 172.5,148.3 173.1,148.3 173.1,148.7 173.8,148.7 173.8,149.4 174.5,149.4 174.5,148.7 175.2,148.7 175.2,149.5 175.8,149.5 175.8,148.2 176.5,148.2 176.5,148.5 177.2,148.5 177.2,149.1 177.9,149.1 177.9,148.8 178.5,148.8 178.5,149.2 179.2,149.2 179.2,149.3 179.9,149.3 179.9,149.1 180.6,149.1 180.6,148.6 181.3,148.6 181.3,148.9 181.9,148.9 181.9,148.5 182.6,148.5 182.6,148.9 183.3,148.9 183.3,149.0 184.0,149.0 184.0,149.0 184.6,149.0 184.6,148.5 185.3,148.5 185.3,149.1 186.0,149.1 186.0,149.2 186.7,149.2 186.7,148.3 187.3,148.3 187.3,149.4 188.0,149.4 188.0,148.3 188.7,148.3 188.7,149.1 189.4,149.1 189.4,149.0 190.0,149.0 190.0,148.7 190.7,148.7 190.7,149.1 191.4,149.1 191.4,149.0 192.1,149.0 192.1,149.7 192.7,149.7 192.7,148.6 193.4,148.6 193.4,148.4 194.1,148.4 194.1,147.9 194.8,147.9 194.8,148.7 195.5,148.7 195.5,149.0 196.1,149.0 196.1,148.5 196.8,148.5 196.8,149.2 197.5,149.2 197.5,149.0 198.2,149.0 198.2,148.9 198.8,148.9 198.8,148.6 199.5,148.6 199.5,148.6 200.2,148.6 200.2,149.1 200.9,149.1 200.9,149.7 201.5,149.7 201.5,149.4 202.2,149.4 202.2,149.0 202.9,149.0 202.9,149.5 203.6,149.5 203.6,149.5 204.2,149.5 204.2,149.5 204.9,149.5 204.9,149.5 205.6,149.5 205.6,149.1 206.3,149.1 206.3,148.8 206.9,148.8 206.9,149.4 207.6,149.4 207.6,148.5 208.3,148.5 208.3,149.4 209.0,149.4 209.0,149.4 209.7,149.4 209.7,149.2 210.3,149.2 210.3,150.2 211.0,150.2 211.0,149.9 211.7,149.9 211.7,139.0 212.4,139.0 212.4,137.5 213.0,137.5 213.0,137.6 213.7,137.6 213.7,137.9 214.4,137.9 214.4,137.8 215.1,137.8 215.1,138.0 215.7,138.0 215.7,138.0 216.4,138.0 216.4,137.9 217.1,137.9 217.1,137.8 217.8,137.8 217.8,137.6 218.4,137.6 218.4,137.9 219.1,137.9 219.1,137.3 219.8,137.3 219.8,137.8 220.5,137.8 220.5,137.8 221.1,137.8 221.1,138.0 221.8,138.0 221.8,137.0 222.5,137.0 222.5,135.9 223.2,135.9 223.2,136.8 223.8,136.8 223.8,136.8 224.5,136.8 224.5,137.3 225.2,137.3 225.2,137.3 225.9,137.3 225.9,137.5 226.6,137.5 226.6,137.3 227.2,137.3 227.2,136.1 227.9,136.1 227.9,136.9 228.6,136.9 228.6,136.6 229.3,136.6 229.3,136.1 229.9,136.1 229.9,136.2 230.6,136.2 230.6,136.9 231.3,136.9 231.3,136.8 232.0,136.8 232.0,137.1 232.6,137.1 232.6,137.0 233.3,137.0 233.3,136.9 234.0,136.9 234.0,137.2 234.7,137.2 234.7,134.2 235.3,134.2 235.3,135.2 236.0,135.2 236.0,134.0 236.7,134.0 236.7,131.0 237.4,131.0 237.4,129.9 238.0,129.9 238.0,130.2 238.7,130.2 238.7,130.2 239.4,130.2 239.4,130.3 240.1,130.3 240.1,130.8 240.8,130.8 240.8,130.5 241.4,130.5 241.4,109.6 242.1,109.6 242.1,109.5 242.8,109.5 242.8,109.8 243.5,109.8 243.5,109.8 244.1,109.8 244.1,109.3 244.8,109.3 244.8,109.2 245.5,109.2 245.5,109.6 246.2,109.6 246.2,110.0 246.8,110.0 246.8,110.2 247.5,110.2 247.5,110.6 248.2,110.6 248.2,109.6 248.9,109.6 248.9,110.2 249.5,110.2 249.5,109.7 250.2,109.7 250.2,109.5 250.9,109.5 250.9,110.4 251.6,110.4 251.6,110.1 252.2,110.1 252.2,109.6 252.9,109.6 252.9,110.4 253.6,110.4 253.6,110.5 254.3,110.5 254.3,110.2 255.0,110.2 255.0,110.2 255.6,110.2 255.6,110.5 256.3,110.5 256.3,110.4 257.0,110.4 257.0,110.8 257.7,110.8 257.7,110.4 258.3,110.4 258.3,110.1 259.0,110.1 259.0,109.9 259.7,109.9 259.7,110.1 260.4,110.1 260.4,110.8 261.0,110.8 261.0,109.9 261.7,109.9 261.7,110.0 262.4,110.0 262.4,109.3 263.1,109.3 263.1,109.3 263.7,109.3 263.7,111.0 264.4,111.0 264.4,110.3 265.1,110.3 265.1,109.7 265.8,109.7 265.8,109.4 266.4,109.4 266.4,109.7 267.1,109.7 267.1,109.6 267.8,109.6 267.8,109.9 268.5,109.9 268.5,109.4 269.1,109.4 269.1,109.7 269.8,109.7 269.8,109.3 270.5,109.3 270.5,109.4 271.2,109.4 271.2,109.3 271.9,109.3 271.9,109.3 272.5,109.3 272.5,109.2 273.2,109.2 273.2,109.5 273.9,109.5 273.9,109.7 274.6,109.7 274.6,110.2 275.2,110.2 275.2,109.9 275.9,109.9 275.9,110.4 276.6,110.4 276.6,109.7 277.3,109.7 277.3,109.7 277.9,109.7 277.9,109.0 278.6,109.0 278.6,109.1 279.3,109.1 279.3,110.0 280.0,110.0 280.0,109.6 280.6,109.6 280.6,109.4 281.3,109.4 281.3,109.5 282.0,109.5 282.0,110.2 282.7,110.2 282.7,109.4 283.3,109.4 283.3,109.7 284.0,109.7 284.0,110.2 284.7,110.2 284.7,109.6 285.4,109.6 285.4,108.8 286.1,108.8 286.1,110.3 286.7,110.3 286.7,109.4 287.4,109.4 287.4,109.7 288.1,109.7 288.1,109.2 288.8,109.2 288.8,109.5 289.4,109.5 289.4,109.5 290.1,109.5 290.1,109.3 290.8,109.3 290.8,109.6 291.5,109.6 291.5,109.6 292.1,109.6 292.1,109.6 292.8,109.6 292.8,109.3 293.5,109.3 293.5,109.2 294.2,109.2 294.2,109.5 294.8,109.5 294.8,109.5 295.5,109.5 295.5,109.4 296.2,109.4 296.2,109.7 296.9,109.7 296.9,109.3 297.5,109.3 297.5,109.4 298.2,109.4 298.2,109.2 298.9,109.2 298.9,109.9 299.6,109.9 299.6,109.4 300.3,109.4 300.3,110.3 300.9,110.3 300.9,110.2 301.6,110.2 301.6,110.2 302.3,110.2 302.3,110.5 303.0,110.5 303.0,110.1 303.6,110.1 303.6,110.4 304.3,110.4 304.3,110.4 305.0,110.4 305.0,109.5 305.7,109.5 305.7,109.5 306.3,109.5 306.3,106.8 307.0,106.8 307.0,106.9 307.7,106.9 307.7,106.7 308.4,106.7 308.4,106.6 309.0,106.6 309.0,106.8 309.7,106.8 309.7,106.7 310.4,106.7 310.4,106.8 311.1,106.8 311.1,106.4 311.7,106.4 311.7,106.6 312.4,106.6 312.4,107.0 313.1,107.0 313.1,106.7 313.8,106.7 313.8,106.7 314.4,106.7 314.4,107.0 315.1,107.0 315.1,106.5 315.8,106.5 315.8,106.6 316.5,106.6 316.5,106.4 317.2,106.4 317.2,106.5 317.8,106.5 317.8,106.7 318.5,106.7 318.5,106.3 319.2,106.3 319.2,106.9 319.9,106.9 319.9,106.3 320.5,106.3 320.5,106.7 321.2,106.7 321.2,106.8 321.9,106.8 321.9,106.7 322.6,106.7 322.6,106.5 323.2,106.5 323.2,106.8 323.9,106.8 323.9,107.5 324.6,107.5 324.6,106.8 325.3,106.8 325.3,106.6 325.9,106.6 325.9,107.2 326.6,107.2 326.6,106.7 327.3,106.7 327.3,106.8 328.0,106.8 328.0,107.0 328.6,107.0 328.6,106.9 329.3,106.9 329.3,106.4 330.0,106.4 330.0,106.4"/>
<circle class="nj-charts-json-dot" cx="117.0" cy="147.4" r="3.5"><title>#5285: 3.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="117.0" y1="54.0" x2="117.0" y2="142.4"/>
<circle class="nj-theme-dot" cx="117.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="117.0" y="50.0" text-anchor="middle">6</text>
<circle class="nj-charts-json-dot" cx="211.7" cy="139.0" r="3.5"><title>#5738: 3.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="211.7" y1="54.0" x2="211.7" y2="134.0"/>
<circle class="nj-theme-dot" cx="211.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="211.7" y="50.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="236.7" cy="131.0" r="3.5"><title>#5878: 4.5&#215;</title></circle>
<circle class="nj-charts-json-dot" cx="241.4" cy="109.6" r="3.5"><title>#5883: 6.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="241.4" y1="54.0" x2="241.4" y2="104.6"/>
<circle class="nj-theme-dot" cx="241.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="241.4" y="50.0" text-anchor="middle">2</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-from_cbor_twitter nj-blog-tl-from_cbor_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-from_cbor_twitter">from_cbor() twitter: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-from_cbor_twitter-d">from_cbor() twitter: speedup over 3.12.0 at each of 424 commits, ending at 2.8x. Labeled steps, by theme: 1, 4, U, U, 4.</desc>
<text class="nj-charts-panel" x="8" y="18">from_cbor() twitter</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="137" x2="330" y2="137"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="141">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">4&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,209.1 45.4,209.1 45.4,208.2 46.0,208.2 46.0,208.6 46.7,208.6 46.7,208.0 47.4,208.0 47.4,208.4 48.1,208.4 48.1,208.6 48.7,208.6 48.7,208.3 49.4,208.3 49.4,209.1 50.1,209.1 50.1,207.8 50.8,207.8 50.8,208.5 51.4,208.5 51.4,208.6 52.1,208.6 52.1,208.6 52.8,208.6 52.8,207.7 53.5,207.7 53.5,207.1 54.1,207.1 54.1,207.3 54.8,207.3 54.8,206.9 55.5,206.9 55.5,207.1 56.2,207.1 56.2,207.0 56.8,207.0 56.8,207.1 57.5,207.1 57.5,207.1 58.2,207.1 58.2,207.5 58.9,207.5 58.9,207.5 59.6,207.5 59.6,206.9 60.2,206.9 60.2,207.0 60.9,207.0 60.9,206.2 61.6,206.2 61.6,207.1 62.3,207.1 62.3,208.5 62.9,208.5 62.9,208.0 63.6,208.0 63.6,207.8 64.3,207.8 64.3,208.5 65.0,208.5 65.0,207.8 65.6,207.8 65.6,207.0 66.3,207.0 66.3,208.1 67.0,208.1 67.0,208.2 67.7,208.2 67.7,208.6 68.3,208.6 68.3,208.1 69.0,208.1 69.0,207.2 69.7,207.2 69.7,208.3 70.4,208.3 70.4,207.4 71.0,207.4 71.0,207.9 71.7,207.9 71.7,207.7 72.4,207.7 72.4,208.6 73.1,208.6 73.1,207.3 73.7,207.3 73.7,207.9 74.4,207.9 74.4,208.4 75.1,208.4 75.1,208.5 75.8,208.5 75.8,208.0 76.5,208.0 76.5,207.1 77.1,207.1 77.1,208.1 77.8,208.1 77.8,208.1 78.5,208.1 78.5,207.8 79.2,207.8 79.2,207.9 79.8,207.9 79.8,207.9 80.5,207.9 80.5,208.7 81.2,208.7 81.2,208.1 81.9,208.1 81.9,168.9 82.5,168.9 82.5,170.3 83.2,170.3 83.2,169.9 83.9,169.9 83.9,169.0 84.6,169.0 84.6,169.6 85.2,169.6 85.2,169.1 85.9,169.1 85.9,170.1 86.6,170.1 86.6,168.8 87.3,168.8 87.3,167.9 87.9,167.9 87.9,170.4 88.6,170.4 88.6,169.5 89.3,169.5 89.3,169.7 90.0,169.7 90.0,172.9 90.7,172.9 90.7,170.5 91.3,170.5 91.3,170.4 92.0,170.4 92.0,170.1 92.7,170.1 92.7,170.2 93.4,170.2 93.4,170.7 94.0,170.7 94.0,170.5 94.7,170.5 94.7,170.4 95.4,170.4 95.4,171.1 96.1,171.1 96.1,170.2 96.7,170.2 96.7,168.6 97.4,168.6 97.4,168.9 98.1,168.9 98.1,168.8 98.8,168.8 98.8,170.5 99.4,170.5 99.4,169.2 100.1,169.2 100.1,169.8 100.8,169.8 100.8,168.2 101.5,168.2 101.5,168.3 102.1,168.3 102.1,169.9 102.8,169.9 102.8,170.3 103.5,170.3 103.5,170.5 104.2,170.5 104.2,169.2 104.9,169.2 104.9,170.5 105.5,170.5 105.5,170.1 106.2,170.1 106.2,170.0 106.9,170.0 106.9,170.0 107.6,170.0 107.6,169.7 108.2,169.7 108.2,169.9 108.9,169.9 108.9,169.2 109.6,169.2 109.6,169.6 110.3,169.6 110.3,170.0 110.9,170.0 110.9,170.0 111.6,170.0 111.6,170.5 112.3,170.5 112.3,170.8 113.0,170.8 113.0,170.5 113.6,170.5 113.6,170.8 114.3,170.8 114.3,169.2 115.0,169.2 115.0,128.6 115.7,128.6 115.7,121.0 116.3,121.0 116.3,120.5 117.0,120.5 117.0,120.8 117.7,120.8 117.7,120.9 118.4,120.9 118.4,120.2 119.0,120.2 119.0,116.5 119.7,116.5 119.7,117.5 120.4,117.5 120.4,117.4 121.1,117.4 121.1,118.0 121.8,118.0 121.8,118.3 122.4,118.3 122.4,118.0 123.1,118.0 123.1,120.1 123.8,120.1 123.8,118.9 124.5,118.9 124.5,119.6 125.1,119.6 125.1,119.0 125.8,119.0 125.8,120.9 126.5,120.9 126.5,118.6 127.2,118.6 127.2,121.1 127.8,121.1 127.8,120.1 128.5,120.1 128.5,118.4 129.2,118.4 129.2,119.3 129.9,119.3 129.9,119.0 130.5,119.0 130.5,120.2 131.2,120.2 131.2,119.0 131.9,119.0 131.9,119.4 132.6,119.4 132.6,119.8 133.2,119.8 133.2,120.4 133.9,120.4 133.9,120.6 134.6,120.6 134.6,119.6 135.3,119.6 135.3,118.8 136.0,118.8 136.0,118.4 136.6,118.4 136.6,120.2 137.3,120.2 137.3,119.3 138.0,119.3 138.0,119.9 138.7,119.9 138.7,119.6 139.3,119.6 139.3,119.7 140.0,119.7 140.0,119.2 140.7,119.2 140.7,119.5 141.4,119.5 141.4,118.0 142.0,118.0 142.0,150.3 142.7,150.3 142.7,150.5 143.4,150.5 143.4,150.6 144.1,150.6 144.1,151.3 144.7,151.3 144.7,151.4 145.4,151.4 145.4,150.7 146.1,150.7 146.1,152.1 146.8,152.1 146.8,151.8 147.4,151.8 147.4,152.4 148.1,152.4 148.1,150.6 148.8,150.6 148.8,152.8 149.5,152.8 149.5,154.2 150.2,154.2 150.2,152.8 150.8,152.8 150.8,152.9 151.5,152.9 151.5,153.6 152.2,153.6 152.2,151.7 152.9,151.7 152.9,153.8 153.5,153.8 153.5,151.6 154.2,151.6 154.2,152.6 154.9,152.6 154.9,153.5 155.6,153.5 155.6,151.8 156.2,151.8 156.2,152.7 156.9,152.7 156.9,153.6 157.6,153.6 157.6,152.7 158.3,152.7 158.3,152.5 158.9,152.5 158.9,152.7 159.6,152.7 159.6,151.6 160.3,151.6 160.3,153.2 161.0,153.2 161.0,154.6 161.6,154.6 161.6,152.1 162.3,152.1 162.3,152.9 163.0,152.9 163.0,153.9 163.7,153.9 163.7,153.0 164.3,153.0 164.3,152.6 165.0,152.6 165.0,154.0 165.7,154.0 165.7,154.0 166.4,154.0 166.4,154.3 167.1,154.3 167.1,152.5 167.7,152.5 167.7,154.4 168.4,154.4 168.4,154.2 169.1,154.2 169.1,151.8 169.8,151.8 169.8,154.0 170.4,154.0 170.4,153.0 171.1,153.0 171.1,152.2 171.8,152.2 171.8,153.7 172.5,153.7 172.5,153.8 173.1,153.8 173.1,153.9 173.8,153.9 173.8,155.5 174.5,155.5 174.5,153.4 175.2,153.4 175.2,155.4 175.8,155.4 175.8,152.8 176.5,152.8 176.5,154.0 177.2,154.0 177.2,152.3 177.9,152.3 177.9,153.2 178.5,153.2 178.5,153.5 179.2,153.5 179.2,153.6 179.9,153.6 179.9,154.6 180.6,154.6 180.6,152.7 181.3,152.7 181.3,155.4 181.9,155.4 181.9,152.5 182.6,152.5 182.6,153.3 183.3,153.3 183.3,153.3 184.0,153.3 184.0,154.5 184.6,154.5 184.6,152.6 185.3,152.6 185.3,153.0 186.0,153.0 186.0,154.3 186.7,154.3 186.7,122.0 187.3,122.0 187.3,123.3 188.0,123.3 188.0,121.4 188.7,121.4 188.7,122.4 189.4,122.4 189.4,122.6 190.0,122.6 190.0,122.9 190.7,122.9 190.7,123.5 191.4,123.5 191.4,123.0 192.1,123.0 192.1,123.1 192.7,123.1 192.7,123.2 193.4,123.2 193.4,123.3 194.1,123.3 194.1,122.2 194.8,122.2 194.8,123.7 195.5,123.7 195.5,124.3 196.1,124.3 196.1,123.7 196.8,123.7 196.8,123.8 197.5,123.8 197.5,123.1 198.2,123.1 198.2,123.6 198.8,123.6 198.8,123.9 199.5,123.9 199.5,122.7 200.2,122.7 200.2,123.3 200.9,123.3 200.9,123.8 201.5,123.8 201.5,123.0 202.2,123.0 202.2,123.2 202.9,123.2 202.9,122.2 203.6,122.2 203.6,122.9 204.2,122.9 204.2,122.0 204.9,122.0 204.9,121.4 205.6,121.4 205.6,122.1 206.3,122.1 206.3,122.7 206.9,122.7 206.9,122.3 207.6,122.3 207.6,122.5 208.3,122.5 208.3,123.5 209.0,123.5 209.0,124.3 209.7,124.3 209.7,123.8 210.3,123.8 210.3,123.6 211.0,123.6 211.0,123.5 211.7,123.5 211.7,123.2 212.4,123.2 212.4,123.1 213.0,123.1 213.0,122.8 213.7,122.8 213.7,123.9 214.4,123.9 214.4,124.1 215.1,124.1 215.1,124.3 215.7,124.3 215.7,123.9 216.4,123.9 216.4,123.1 217.1,123.1 217.1,121.3 217.8,121.3 217.8,122.2 218.4,122.2 218.4,114.0 219.1,114.0 219.1,112.4 219.8,112.4 219.8,113.8 220.5,113.8 220.5,113.2 221.1,113.2 221.1,113.7 221.8,113.7 221.8,113.4 222.5,113.4 222.5,111.3 223.2,111.3 223.2,111.3 223.8,111.3 223.8,113.3 224.5,113.3 224.5,113.6 225.2,113.6 225.2,112.9 225.9,112.9 225.9,112.5 226.6,112.5 226.6,112.4 227.2,112.4 227.2,113.3 227.9,113.3 227.9,112.7 228.6,112.7 228.6,112.9 229.3,112.9 229.3,112.1 229.9,112.1 229.9,112.5 230.6,112.5 230.6,113.2 231.3,113.2 231.3,113.3 232.0,113.3 232.0,112.4 232.6,112.4 232.6,113.0 233.3,113.0 233.3,112.9 234.0,112.9 234.0,112.6 234.7,112.6 234.7,113.5 235.3,113.5 235.3,113.3 236.0,113.3 236.0,109.2 236.7,109.2 236.7,109.0 237.4,109.0 237.4,109.1 238.0,109.1 238.0,108.5 238.7,108.5 238.7,107.5 239.4,107.5 239.4,108.0 240.1,108.0 240.1,109.2 240.8,109.2 240.8,109.2 241.4,109.2 241.4,109.1 242.1,109.1 242.1,109.5 242.8,109.5 242.8,109.1 243.5,109.1 243.5,109.2 244.1,109.2 244.1,108.5 244.8,108.5 244.8,109.0 245.5,109.0 245.5,109.2 246.2,109.2 246.2,108.7 246.8,108.7 246.8,108.7 247.5,108.7 247.5,109.2 248.2,109.2 248.2,106.9 248.9,106.9 248.9,108.5 249.5,108.5 249.5,109.2 250.2,109.2 250.2,109.1 250.9,109.1 250.9,109.6 251.6,109.6 251.6,109.0 252.2,109.0 252.2,108.3 252.9,108.3 252.9,109.3 253.6,109.3 253.6,109.7 254.3,109.7 254.3,108.4 255.0,108.4 255.0,109.0 255.6,109.0 255.6,109.4 256.3,109.4 256.3,109.8 257.0,109.8 257.0,108.8 257.7,108.8 257.7,108.8 258.3,108.8 258.3,111.4 259.0,111.4 259.0,109.4 259.7,109.4 259.7,109.6 260.4,109.6 260.4,110.5 261.0,110.5 261.0,109.6 261.7,109.6 261.7,109.5 262.4,109.5 262.4,110.1 263.1,110.1 263.1,109.1 263.7,109.1 263.7,111.2 264.4,111.2 264.4,110.0 265.1,110.0 265.1,109.4 265.8,109.4 265.8,109.8 266.4,109.8 266.4,109.5 267.1,109.5 267.1,110.3 267.8,110.3 267.8,109.5 268.5,109.5 268.5,109.3 269.1,109.3 269.1,111.2 269.8,111.2 269.8,108.6 270.5,108.6 270.5,109.8 271.2,109.8 271.2,108.4 271.9,108.4 271.9,108.2 272.5,108.2 272.5,107.7 273.2,107.7 273.2,108.7 273.9,108.7 273.9,108.6 274.6,108.6 274.6,109.9 275.2,109.9 275.2,108.8 275.9,108.8 275.9,110.2 276.6,110.2 276.6,109.3 277.3,109.3 277.3,109.3 277.9,109.3 277.9,107.7 278.6,107.7 278.6,108.1 279.3,108.1 279.3,110.8 280.0,110.8 280.0,108.2 280.6,108.2 280.6,109.9 281.3,109.9 281.3,109.0 282.0,109.0 282.0,108.0 282.7,108.0 282.7,109.3 283.3,109.3 283.3,108.9 284.0,108.9 284.0,108.9 284.7,108.9 284.7,107.7 285.4,107.7 285.4,101.8 286.1,101.8 286.1,102.8 286.7,102.8 286.7,101.4 287.4,101.4 287.4,101.6 288.1,101.6 288.1,102.1 288.8,102.1 288.8,101.8 289.4,101.8 289.4,102.0 290.1,102.0 290.1,101.9 290.8,101.9 290.8,101.8 291.5,101.8 291.5,101.4 292.1,101.4 292.1,100.8 292.8,100.8 292.8,101.3 293.5,101.3 293.5,101.5 294.2,101.5 294.2,101.1 294.8,101.1 294.8,101.1 295.5,101.1 295.5,101.1 296.2,101.1 296.2,101.7 296.9,101.7 296.9,101.2 297.5,101.2 297.5,101.8 298.2,101.8 298.2,101.5 298.9,101.5 298.9,101.4 299.6,101.4 299.6,101.3 300.3,101.3 300.3,101.4 300.9,101.4 300.9,101.7 301.6,101.7 301.6,101.7 302.3,101.7 302.3,101.0 303.0,101.0 303.0,101.4 303.6,101.4 303.6,101.5 304.3,101.5 304.3,101.1 305.0,101.1 305.0,101.8 305.7,101.8 305.7,102.5 306.3,102.5 306.3,102.1 307.0,102.1 307.0,102.1 307.7,102.1 307.7,101.6 308.4,101.6 308.4,101.8 309.0,101.8 309.0,101.2 309.7,101.2 309.7,102.3 310.4,102.3 310.4,102.5 311.1,102.5 311.1,101.2 311.7,101.2 311.7,101.4 312.4,101.4 312.4,101.7 313.1,101.7 313.1,101.5 313.8,101.5 313.8,101.2 314.4,101.2 314.4,101.8 315.1,101.8 315.1,100.9 315.8,100.9 315.8,102.5 316.5,102.5 316.5,102.0 317.2,102.0 317.2,101.8 317.8,101.8 317.8,102.7 318.5,102.7 318.5,101.8 319.2,101.8 319.2,102.4 319.9,102.4 319.9,101.4 320.5,101.4 320.5,101.8 321.2,101.8 321.2,102.2 321.9,102.2 321.9,101.8 322.6,101.8 322.6,100.9 323.2,100.9 323.2,101.7 323.9,101.7 323.9,100.8 324.6,100.8 324.6,101.6 325.3,101.6 325.3,100.1 325.9,100.1 325.9,101.8 326.6,101.8 326.6,101.0 327.3,101.0 327.3,101.2 328.0,101.2 328.0,101.8 328.6,101.8 328.6,101.6 329.3,101.6 329.3,102.5 330.0,102.5 330.0,102.2"/>
<circle class="nj-charts-json-dot" cx="81.9" cy="168.9" r="3.5"><title>#5233: 1.47&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="81.9" y1="54.0" x2="81.9" y2="163.9"/>
<circle class="nj-theme-dot" cx="81.9" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="81.9" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="115.0" cy="128.6" r="3.5"><title>#5501: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="115.0" y1="54.0" x2="115.0" y2="123.6"/>
<circle class="nj-theme-dot" cx="115.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="115.0" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="142.0" cy="150.3" r="3.5"><title>#5185: 1.76&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="142.0" y1="54.0" x2="142.0" y2="145.3"/>
<circle class="nj-theme-dot nj-theme-dot--other" cx="142.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="142.0" y="50.0" text-anchor="middle">U</text>
<circle class="nj-charts-json-dot" cx="186.7" cy="122.0" r="3.5"><title>#5746: 2.3&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="186.7" y1="54.0" x2="186.7" y2="117.0"/>
<circle class="nj-theme-dot nj-theme-dot--other" cx="186.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="186.7" y="50.0" text-anchor="middle">U</text>
<circle class="nj-charts-json-dot" cx="285.4" cy="101.8" r="3.5"><title>#6028: 2.8&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="285.4" y1="54.0" x2="285.4" y2="96.8"/>
<circle class="nj-theme-dot" cx="285.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="285.4" y="50.0" text-anchor="middle">4</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
</div>

<p class="nj-caption" markdown>Speedup over 3.12.0 after each of the 423 commits that changed the headers, from 3.12.0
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
takes 29–37% longer than the string again (the file read with one `read()`, parsing `twitter.json`,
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
million, and `ordered_json` now parses 8–15% *faster* than `json` in our suite (and as fast on `canada.json`), since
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
gotten faster before, is now 4.3× as fast as with 3.12.0 with Clang on an M1 Max, and was 2.8× as fast with GCC 13 on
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
<desc id="nj-blog-cliffs-d">Dot plot on a logarithmic time axis, less is better; an arrow leads from each 3.12.0 time to the 3.13.0 time. diff() 64k numbers vs []: 4166 ms to 11.1 ms; diff() 20k objects vs half: 132 ms to 7.17 ms; parse() callback, 32k objects: 830 ms to 7.95 ms; operator&lt; nested 24 deep: 54.5 ms to 0.004 ms; operator&lt; citm, 10x: 268 ms to 3.91 ms; flatten() citm, ordered_json: 257 ms to 1.6 ms; to_bson() 200 deep, 100x: 19.9 ms to 0.399 ms; push_back() 100k, diagnostics: 1525 ms to 0.938 ms; at(i) 10k, diagnostics: 30.7 ms to 0.0097 ms.</desc>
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
<line class="nj-charts-axis" x1="560.801" y1="48" x2="450.598" y2="48" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="566.801" cy="48" r="5"><title>diff() 64k numbers vs [], 3.12.0: 4166 ms</title></circle>
<circle class="nj-charts-json-dot" cx="443.598" cy="48" r="5"><title>diff() 64k numbers vs [], 3.13.0: 11.1 ms</title></circle>
<text class="nj-charts-factor" x="505.199" y="41">375&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="86" text-anchor="end">diff() 20k objects vs half</text>
<line class="nj-charts-axis" x1="489.056" y1="82" x2="441.514" y2="82" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="495.056" cy="82" r="5"><title>diff() 20k objects vs half, 3.12.0: 132 ms</title></circle>
<circle class="nj-charts-json-dot" cx="434.514" cy="82" r="5"><title>diff() 20k objects vs half, 3.13.0: 7.17 ms</title></circle>
<text class="nj-charts-factor" x="464.785" y="75">18&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="120" text-anchor="end">parse() callback, 32k objects</text>
<line class="nj-charts-axis" x1="527.27" y1="116" x2="443.66" y2="116" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="533.27" cy="116" r="5"><title>parse() callback, 32k objects, 3.12.0: 830 ms</title></circle>
<circle class="nj-charts-json-dot" cx="436.66" cy="116" r="5"><title>parse() callback, 32k objects, 3.13.0: 7.95 ms</title></circle>
<text class="nj-charts-factor" x="484.965" y="109">104&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="154" text-anchor="end">operator&lt; nested 24 deep</text>
<line class="nj-charts-axis" x1="470.67" y1="150" x2="285.813" y2="150" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="476.67" cy="150" r="5"><title>operator&lt; nested 24 deep, 3.12.0: 54.5 ms</title></circle>
<circle class="nj-charts-json-dot" cx="278.813" cy="150" r="5"><title>operator&lt; nested 24 deep, 3.13.0: 0.004 ms</title></circle>
<text class="nj-charts-factor" x="377.742" y="143">13625&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="188" text-anchor="end">operator&lt; citm, 10x</text>
<line class="nj-charts-axis" x1="503.775" y1="184" x2="428.911" y2="184" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="509.775" cy="184" r="5"><title>operator&lt; citm, 10x, 3.12.0: 268 ms</title></circle>
<circle class="nj-charts-json-dot" cx="421.911" cy="184" r="5"><title>operator&lt; citm, 10x, 3.13.0: 3.91 ms</title></circle>
<text class="nj-charts-factor" x="465.843" y="177">69&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="222" text-anchor="end">flatten() citm, ordered_json</text>
<line class="nj-charts-axis" x1="502.904" y1="218" x2="410.34" y2="218" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="508.904" cy="218" r="5"><title>flatten() citm, ordered_json, 3.12.0: 257 ms</title></circle>
<circle class="nj-charts-json-dot" cx="403.34" cy="218" r="5"><title>flatten() citm, ordered_json, 3.13.0: 1.6 ms</title></circle>
<text class="nj-charts-factor" x="456.122" y="211">161&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="256" text-anchor="end">to_bson() 200 deep, 100x</text>
<line class="nj-charts-axis" x1="449.731" y1="252" x2="381.475" y2="252" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="455.731" cy="252" r="5"><title>to_bson() 200 deep, 100x, 3.12.0: 19.9 ms</title></circle>
<circle class="nj-charts-json-dot" cx="374.475" cy="252" r="5"><title>to_bson() 200 deep, 100x, 3.13.0: 0.399 ms</title></circle>
<text class="nj-charts-factor" x="415.103" y="245">50&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="290" text-anchor="end">push_back() 100k, diagnostics</text>
<line class="nj-charts-axis" x1="539.914" y1="286" x2="399.241" y2="286" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="545.914" cy="286" r="5"><title>push_back() 100k, diagnostics, 3.12.0: 1525 ms</title></circle>
<circle class="nj-charts-json-dot" cx="392.241" cy="286" r="5"><title>push_back() 100k, diagnostics, 3.13.0: 0.938 ms</title></circle>
<text class="nj-charts-factor" x="469.077" y="279">1626&#215;</text>
<text class="nj-charts-rowlabel" x="240" y="324" text-anchor="end">at(i) 10k, diagnostics</text>
<line class="nj-charts-axis" x1="458.742" y1="320" x2="304.224" y2="320" marker-end="url(#nj-blog-cliffs-head)"/>
<circle class="nj-charts-ojson-dot" cx="464.742" cy="320" r="5"><title>at(i) 10k, diagnostics, 3.12.0: 30.7 ms</title></circle>
<circle class="nj-charts-json-dot" cx="297.224" cy="320" r="5"><title>at(i) 10k, diagnostics, 3.13.0: 0.0097 ms</title></circle>
<text class="nj-charts-factor" x="380.983" y="313">3165&#215;</text>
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
again before the release. The patch is now 4.3× as fast as with 3.12.0 (2.5 against 10.5 ms); `unflatten()` of the long
key still takes 1.7× as long (12.2 against 7.2 ms), the price of the tree of long prefixes that lets the result ignore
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
  string, and the copy counts toward their time: about 11 µs for `twitter.json` on the Mac, and about 20 µs on x86-64,
  where fresh memory costs page faults. yyjson's normal read makes the same copy internally, which is why both ways take
  about as long. A server that validates a request and then passes it on needs the copy. A program that reads a file
  into a buffer it owns can skip it, so we also timed the in-place ways with the copy made before the timer starts. On
  the Mac, yyjson then comes 3–5% closer, and on `twitter.json` it selects 1.1% faster than `json_document` and sums as
  fast. On x86-64, it then takes 1.16–1.19× `json_document`'s time in *sum*.
- `json_document` reads the string in place and keeps pointing into it. A document that owns its text
  ([`parse_copy()`](../../api/basic_json_document/parse_copy.md)) costs one copy more: 2–7% on the Mac.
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
<desc id="nj-blog-uc-mac-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.00; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.85 doing less, N); nlohmann/json json_document minify: 1.00 (0.84 doing less, N); nlohmann/json json_document write: 1.00 (0.68 doing less, N); yyjson validate: 1.43; yyjson sum: 1.13; yyjson select: 1.31; yyjson edit: 1.49; yyjson minify: 1.26 (1.18 doing less, N); yyjson write: 1.25; simdjson validate: 1.53; simdjson sum: 1.20; simdjson select: 1.34 (0.76 doing less, P); simdjson edit: n/a; simdjson minify: 1.75 (0.18 doing less, P); simdjson write: 2.39; sonic-rs (Rust) validate: 1.94; sonic-rs (Rust) sum: 1.55; sonic-rs (Rust) select: 1.87; sonic-rs (Rust) edit: 2.13; sonic-rs (Rust) minify: 1.97; sonic-rs (Rust) write: 2.43; sonic-cpp validate: no fully validating way (2.54 doing less, U); sonic-cpp sum: no fully validating way (1.86 doing less, U); sonic-cpp select: no fully validating way (2.34 doing less, U); sonic-cpp edit: no fully validating way (1.71 doing less, U); sonic-cpp minify: no fully validating way (2.03 doing less, U); sonic-cpp write: 1.57; simd-json (Rust) validate: 2.08; simd-json (Rust) sum: 1.63; simd-json (Rust) select: 2.41; simd-json (Rust) edit: 2.88; simd-json (Rust) minify: 3.44; simd-json (Rust) write: 3.16; nlohmann/json json validate: 1.38; nlohmann/json json sum: 1.34; nlohmann/json json select: 6.14; nlohmann/json json edit: 3.12; nlohmann/json json minify: 4.40; nlohmann/json json write: 1.99; Glaze validate: 2.05; Glaze sum: 3.87; Glaze select: 1.80 (0.82 doing less, P); Glaze edit: 4.48; Glaze minify: 5.25 (1.03 doing less, P); Glaze write: 2.21; Boost.J&#8203;SON validate: 2.57; Boost.J&#8203;SON sum: 2.01; Boost.J&#8203;SON select: 3.32; Boost.J&#8203;SON edit: 3.28; Boost.J&#8203;SON minify: 3.90; Boost.J&#8203;SON write: 3.73; serde_json (Rust) validate: 2.48 (2.24 doing less, U); serde_json (Rust) sum: 2.64; serde_json (Rust) select: 2.43 (2.29 doing less, U); serde_json (Rust) edit: 5.18; serde_json (Rust) minify: 5.92; serde_json (Rust) write: 2.97; RapidJSON validate: 4.73 (3.11 doing less, U); RapidJSON sum: 4.16 (2.88 doing less, U); RapidJSON select: 6.04 (3.92 doing less, U); RapidJSON edit: 4.88 (3.84 doing less, U); RapidJSON minify: 4.84 (3.62 doing less, U N); RapidJSON write: 5.83.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 172 µs&#10;citm_catalog.json: 318 µs&#10;canada.json: 882 µs&#10;jeopardy.json: 21,057 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 223 µs&#10;citm_catalog.json: 493 µs&#10;canada.json: 1,847 µs&#10;jeopardy.json: 29,284 µs">
<rect class="nj-heat-0" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 183 µs&#10;citm_catalog.json: 369 µs&#10;canada.json: 954 µs&#10;jeopardy.json: 24,767 µs">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 289 µs&#10;citm_catalog.json: 559 µs&#10;canada.json: 2,751 µs&#10;jeopardy.json: 57,782 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.85× the time of the fastest fully validating library&#10;twitter.json: 286 µs · editable (source numbers) (validates fully)&#10;citm_catalog.json: 559 µs · editable (validates fully)&#10;canada.json: 1,458 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 57,734 µs · editable (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.85</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 264 µs&#10;citm_catalog.json: 492 µs&#10;canada.json: 2,574 µs&#10;jeopardy.json: 37,755 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.84× the time of the fastest fully validating library&#10;twitter.json: 253 µs · parse + dump (source numbers) (validates fully)&#10;citm_catalog.json: 491 µs · parse + dump (source numbers) (validates fully)&#10;canada.json: 1,317 µs · parse + dump (source numbers) (validates fully)&#10;jeopardy.json: 37,755 µs · parse + dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.84</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 77.5 µs&#10;citm_catalog.json: 130 µs&#10;canada.json: 1,648 µs&#10;jeopardy.json: 14,768 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.68× the time of the fastest fully validating library&#10;twitter.json: 76.2 µs · dump (source numbers) (validates fully)&#10;citm_catalog.json: 124 µs · dump (source numbers) (validates fully)&#10;canada.json: 371 µs · dump (source numbers) (validates fully)&#10;jeopardy.json: 14,768 µs · dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.68</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.43× the time of the fastest library (fully validating)&#10;twitter.json: 184 µs · read&#10;citm_catalog.json: 486 µs · insitu (copy)&#10;canada.json: 1,511 µs · insitu (copy)&#10;jeopardy.json: 31,241 µs · read&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.13× the time of the fastest library (fully validating)&#10;twitter.json: 234 µs · read&#10;citm_catalog.json: 580 µs · insitu (copy)&#10;canada.json: 1,877 µs · insitu (copy)&#10;jeopardy.json: 38,159 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.31× the time of the fastest library (fully validating)&#10;twitter.json: 193 µs · insitu (copy)&#10;citm_catalog.json: 488 µs · insitu (copy)&#10;canada.json: 1,512 µs · insitu (copy)&#10;jeopardy.json: 32,734 µs · read (raw numbers)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="409" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="102" text-anchor="middle">1.31</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.49× the time of the fastest library (fully validating)&#10;way: insitu (copy) + mut copy&#10;twitter.json: 442 µs&#10;citm_catalog.json: 919 µs&#10;canada.json: 3,697 µs&#10;jeopardy.json: 84,704 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="102" text-anchor="middle">1.49</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.26× the time of the fastest library (fully validating)&#10;twitter.json: 296 µs · read + write&#10;citm_catalog.json: 652 µs · insitu (copy) + write&#10;canada.json: 3,223 µs · insitu (copy) + write&#10;jeopardy.json: 50,923 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.26</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.18× the time of the fastest fully validating library&#10;twitter.json: 296 µs · read + write (validates fully)&#10;citm_catalog.json: 652 µs · insitu (copy) + write (validates fully)&#10;canada.json: 2,518 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 50,923 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">1.18</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.25× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 103 µs&#10;citm_catalog.json: 167 µs&#10;canada.json: 1,748 µs&#10;jeopardy.json: 19,999 µs">
<rect class="nj-heat-1" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">1.25</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.53× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 215 µs&#10;citm_catalog.json: 469 µs&#10;canada.json: 1,919 µs&#10;jeopardy.json: 28,942 µs">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">1.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.20× the time of the fastest library (fully validating)&#10;twitter.json: 251 µs · D&#8203;OM&#10;citm_catalog.json: 578 µs · On-Demand&#10;canada.json: 2,415 µs · D&#8203;OM&#10;jeopardy.json: 35,238 µs · D&#8203;OM">
<rect class="nj-heat-1" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.20</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.34× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 197 µs&#10;citm_catalog.json: 455 µs&#10;canada.json: 1,886 µs&#10;jeopardy.json: 30,761 µs">
<rect class="nj-heat-1" x="409" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="138" text-anchor="middle">1.34</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.76× the time of the fastest fully validating library&#10;twitter.json: 132 µs · On-Demand (key selectors)&#10;citm_catalog.json: 360 µs · On-Demand&#10;canada.json: 565 µs · On-Demand&#10;jeopardy.json: 19,656 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="132" text-anchor="middle">0.76</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="145" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="138">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.75× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 431 µs&#10;citm_catalog.json: 882 µs&#10;canada.json: 5,126 µs&#10;jeopardy.json: 61,068 µs">
<rect class="nj-heat-2" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.75</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.18× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 62.6 µs&#10;citm_catalog.json: 171 µs&#10;canada.json: 227 µs&#10;jeopardy.json: 5,755 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">0.18</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.39× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 198 µs&#10;citm_catalog.json: 387 µs&#10;canada.json: 3,277 µs&#10;jeopardy.json: 32,090 µs">
<rect class="nj-heat-2" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">2.39</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.94× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 331 µs&#10;citm_catalog.json: 694 µs&#10;canada.json: 1,972 µs&#10;jeopardy.json: 31,600 µs">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="174" text-anchor="middle">1.94</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.55× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 372 µs&#10;citm_catalog.json: 794 µs&#10;canada.json: 2,751 µs&#10;jeopardy.json: 42,122 µs">
<rect class="nj-heat-2" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="174" text-anchor="middle">1.55</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.87× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 339 µs&#10;citm_catalog.json: 706 µs&#10;canada.json: 1,970 µs&#10;jeopardy.json: 41,209 µs">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="174" text-anchor="middle">1.87</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.13× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 644 µs&#10;citm_catalog.json: 1,278 µs&#10;canada.json: 4,483 µs&#10;jeopardy.json: 144,174 µs">
<rect class="nj-heat-2" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="174" text-anchor="middle">2.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.97× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 555 µs&#10;citm_catalog.json: 1,152 µs&#10;canada.json: 4,460 µs&#10;jeopardy.json: 66,079 µs">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="174" text-anchor="middle">1.97</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.43× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 220 µs&#10;citm_catalog.json: 459 µs&#10;canada.json: 2,445 µs&#10;jeopardy.json: 34,876 µs">
<rect class="nj-heat-2" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">2.43</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.54× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 387 µs&#10;citm_catalog.json: 1,001 µs&#10;canada.json: 2,626 µs&#10;jeopardy.json: 41,613 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-3" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="204" text-anchor="middle">2.54</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.86× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 435 µs&#10;citm_catalog.json: 1,104 µs&#10;canada.json: 3,016 µs&#10;jeopardy.json: 48,800 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="204" text-anchor="middle">1.86</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;2.34× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 392 µs&#10;citm_catalog.json: 1,007 µs&#10;canada.json: 2,610 µs&#10;jeopardy.json: 46,240 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="204" text-anchor="middle">2.34</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.71× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 493 µs&#10;citm_catalog.json: 1,238 µs&#10;canada.json: 5,638 µs&#10;jeopardy.json: 63,424 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="204" text-anchor="middle">1.71</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;2.03× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 500 µs&#10;citm_catalog.json: 1,234 µs&#10;canada.json: 5,637 µs&#10;jeopardy.json: 60,934 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="204" text-anchor="middle">2.03</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="217" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.57× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 107 µs&#10;citm_catalog.json: 225 µs&#10;canada.json: 3,104 µs&#10;jeopardy.json: 19,753 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">1.57</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;2.08× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 295 µs&#10;citm_catalog.json: 710 µs&#10;canada.json: 2,325 µs&#10;jeopardy.json: 38,896 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.08</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;1.63× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 360 µs&#10;citm_catalog.json: 876 µs&#10;canada.json: 2,770 µs&#10;jeopardy.json: 48,207 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;2.41× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 371 µs&#10;citm_catalog.json: 927 µs&#10;canada.json: 2,697 µs&#10;jeopardy.json: 57,872 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;2.88× the time of the fastest library (fully validating)&#10;twitter.json: 957 µs · borrowed (copy)&#10;citm_catalog.json: 2,138 µs · borrowed (copy)&#10;canada.json: 7,802 µs · owned (copy)&#10;jeopardy.json: 110,563 µs · borrowed (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.88</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.44× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 976 µs&#10;citm_catalog.json: 2,123 µs&#10;canada.json: 7,795 µs&#10;jeopardy.json: 109,062 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">3.44</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;3.16× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 368 µs&#10;citm_catalog.json: 492 µs&#10;canada.json: 2,759 µs&#10;jeopardy.json: 48,934 µs">
<rect class="nj-heat-3" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">3.16</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.38× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 235 µs&#10;citm_catalog.json: 460 µs&#10;canada.json: 1,262 µs&#10;jeopardy.json: 27,188 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.38</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.34× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 304 µs&#10;citm_catalog.json: 602 µs&#10;canada.json: 2,365 µs&#10;jeopardy.json: 44,747 µs">
<rect class="nj-heat-1" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.34</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;6.14× the time of the fastest library (fully validating)&#10;twitter.json: 1,220 µs · parse&#10;citm_catalog.json: 2,186 µs · parse&#10;canada.json: 5,058 µs · structs (from_json)&#10;jeopardy.json: 167,393 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">6.14</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.12× the time of the fastest library (fully validating)&#10;twitter.json: 1,049 µs · ordered_json&#10;citm_catalog.json: 2,011 µs · ordered_json&#10;canada.json: 7,230 µs · parse&#10;jeopardy.json: 159,190 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.12</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;4.40× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 1,461 µs&#10;citm_catalog.json: 2,421 µs&#10;canada.json: 7,249 µs&#10;jeopardy.json: 184,056 µs">
<rect class="nj-heat-3" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">4.40</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;1.99× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 207 µs&#10;citm_catalog.json: 276 µs&#10;canada.json: 2,201 µs&#10;jeopardy.json: 30,522 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">1.99</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.05× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 337 µs&#10;citm_catalog.json: 870 µs&#10;canada.json: 1,327 µs&#10;jeopardy.json: 45,868 µs">
<rect class="nj-heat-2" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">2.05</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;3.87× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 994 µs&#10;citm_catalog.json: 2,103 µs&#10;canada.json: 6,373 µs&#10;jeopardy.json: 100,106 µs">
<rect class="nj-heat-3" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">3.87</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.80× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 315 µs&#10;citm_catalog.json: 864 µs&#10;canada.json: 1,304 µs&#10;jeopardy.json: 46,874 µs">
<rect class="nj-heat-2" x="409" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="318" text-anchor="middle">1.80</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.82× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 243 µs&#10;citm_catalog.json: 258 µs&#10;canada.json: 311 µs&#10;jeopardy.json: 36,868 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="312" text-anchor="middle">0.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="325" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;4.48× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,567 µs&#10;citm_catalog.json: 3,308 µs&#10;canada.json: 11,120 µs&#10;jeopardy.json: 179,741 µs">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">4.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;5.25× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,541 µs&#10;citm_catalog.json: 3,276 µs&#10;canada.json: 11,114 µs&#10;jeopardy.json: 170,224 µs">
<rect class="nj-heat-4" x="593" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="318" text-anchor="middle">5.25</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;1.03× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 286 µs&#10;citm_catalog.json: 740 µs&#10;canada.json: 1,705 µs&#10;jeopardy.json: 39,894 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="297" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="312" text-anchor="middle">1.03</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="325" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;2.21× the time of the fastest library (fully validating)&#10;way: generic&#10;twitter.json: 214 µs&#10;citm_catalog.json: 468 µs&#10;canada.json: 1,730 µs&#10;jeopardy.json: 33,750 µs">
<rect class="nj-heat-2" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.21</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.57× the time of the fastest library (fully validating)&#10;way: S&#8203;AX (numbers: none)&#10;twitter.json: 545 µs&#10;citm_catalog.json: 1,005 µs&#10;canada.json: 1,476 µs&#10;jeopardy.json: 54,907 µs">
<rect class="nj-heat-3" x="225" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="354" text-anchor="middle">2.57</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;2.01× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 548 µs&#10;citm_catalog.json: 1,023 µs&#10;canada.json: 3,105 µs&#10;jeopardy.json: 55,450 µs">
<rect class="nj-heat-2" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">2.01</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;3.32× the time of the fastest library (fully validating)&#10;twitter.json: 628 µs · parse_into structs&#10;citm_catalog.json: 1,228 µs · parse_into structs&#10;canada.json: 3,701 µs · parse&#10;jeopardy.json: 67,820 µs · parse_into structs">
<rect class="nj-heat-3" x="409" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="354" text-anchor="middle">3.32</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;3.28× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 1,384 µs&#10;citm_catalog.json: 2,031 µs&#10;canada.json: 6,633 µs&#10;jeopardy.json: 158,522 µs">
<rect class="nj-heat-3" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">3.28</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;3.90× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 1,412 µs&#10;citm_catalog.json: 2,022 µs&#10;canada.json: 6,629 µs&#10;jeopardy.json: 154,606 µs">
<rect class="nj-heat-3" x="593" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="354" text-anchor="middle">3.90</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;3.73× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 507 µs&#10;citm_catalog.json: 506 µs&#10;canada.json: 2,929 µs&#10;jeopardy.json: 63,157 µs">
<rect class="nj-heat-3" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">3.73</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.48× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 462 µs&#10;citm_catalog.json: 1,125 µs&#10;canada.json: 1,552 µs&#10;jeopardy.json: 47,509 µs">
<rect class="nj-heat-2" x="225" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="390" text-anchor="middle">2.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;2.24× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 355 µs&#10;citm_catalog.json: 1,067 µs&#10;canada.json: 1,479 µs&#10;jeopardy.json: 45,753 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="384" text-anchor="middle">2.24</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.64× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 680 µs&#10;citm_catalog.json: 1,269 µs&#10;canada.json: 4,868 µs&#10;jeopardy.json: 68,714 µs">
<rect class="nj-heat-3" x="317" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="390" text-anchor="middle">2.64</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.43× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 488 µs&#10;citm_catalog.json: 1,146 µs&#10;canada.json: 1,554 µs&#10;jeopardy.json: 63,806 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">2.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;2.29× the time of the fastest fully validating library&#10;twitter.json: 420 µs · structs&#10;citm_catalog.json: 1,105 µs · structs&#10;canada.json: 1,482 µs · structs&#10;jeopardy.json: 63,806 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">2.29</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.18× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,051 µs&#10;citm_catalog.json: 3,368 µs&#10;canada.json: 9,773 µs&#10;jeopardy.json: 274,716 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.18</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.92× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,042 µs&#10;citm_catalog.json: 3,304 µs&#10;canada.json: 9,772 µs&#10;jeopardy.json: 234,722 µs">
<rect class="nj-heat-4" x="593" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="390" text-anchor="middle">5.92</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.97× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 334 µs&#10;citm_catalog.json: 483 µs&#10;canada.json: 2,266 µs&#10;jeopardy.json: 52,392 µs">
<rect class="nj-heat-3" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.97</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;4.73× the time of the fastest library (fully validating)&#10;twitter.json: 1,323 µs · S&#8203;AX (default precision)&#10;citm_catalog.json: 1,413 µs · S&#8203;AX (string stream, default precision)&#10;canada.json: 2,007 µs · S&#8203;AX (string stream, default precision)&#10;jeopardy.json: 135,847 µs · S&#8203;AX (string stream)">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">4.73</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;3.11× the time of the fastest fully validating library&#10;twitter.json: 701 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 1,039 µs · S&#8203;AX (string stream, default precision) (no encoding check)&#10;canada.json: 2,007 µs · S&#8203;AX (string stream, default precision) (validates fully)&#10;jeopardy.json: 64,883 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">3.11</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;4.16× the time of the fastest library (fully validating)&#10;twitter.json: 1,343 µs · S&#8203;AX&#10;citm_catalog.json: 1,480 µs · S&#8203;AX (string stream)&#10;canada.json: 6,558 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 136,110 µs · S&#8203;AX (string stream)">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">4.16</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.88× the time of the fastest fully validating library&#10;twitter.json: 747 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 1,176 µs · S&#8203;AX (string stream) (no encoding check)&#10;canada.json: 6,558 µs · S&#8203;AX (string stream) (validates fully)&#10;jeopardy.json: 71,342 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.88</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;6.04× the time of the fastest library (fully validating)&#10;twitter.json: 1,338 µs · insitu (copy)&#10;citm_catalog.json: 1,590 µs · Document (string stream)&#10;canada.json: 6,847 µs · Document (string stream)&#10;jeopardy.json: 145,730 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-4" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">6.04</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.92× the time of the fastest fully validating library&#10;twitter.json: 702 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 1,163 µs · insitu (copy) (no encoding check)&#10;canada.json: 6,818 µs · Document (string stream) (no encoding check)&#10;jeopardy.json: 67,785 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.92</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;4.88× the time of the fastest library (fully validating)&#10;twitter.json: 1,950 µs · Document&#10;citm_catalog.json: 2,417 µs · Document (string stream)&#10;canada.json: 13,753 µs · Document (string stream)&#10;jeopardy.json: 224,154 µs · Document (string stream)">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">4.88</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;3.84× the time of the fastest fully validating library&#10;twitter.json: 1,376 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 1,989 µs · insitu (copy) (no encoding check)&#10;canada.json: 13,738 µs · Document (string stream) (no encoding check)&#10;jeopardy.json: 148,747 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">3.84</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;4.84× the time of the fastest library (fully validating)&#10;twitter.json: 1,508 µs · S&#8203;AX to Writer&#10;citm_catalog.json: 1,843 µs · S&#8203;AX to Writer&#10;canada.json: 14,338 µs · Document + Writer&#10;jeopardy.json: 173,800 µs · S&#8203;AX to Writer (string stream)">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">4.84</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;3.62× the time of the fastest fully validating library&#10;twitter.json: 1,057 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;citm_catalog.json: 1,518 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;canada.json: 10,866 µs · S&#8203;AX to Writer (raw numbers) (no encoding check)&#10;jeopardy.json: 124,050 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-3" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">3.62</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;5.83× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 604 µs&#10;citm_catalog.json: 822 µs&#10;canada.json: 7,004 µs&#10;jeopardy.json: 81,714 µs">
<rect class="nj-heat-4" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">5.83</text>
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
between (1.38× against yyjson's 1.43×). That includes editing, where the editable document is
faster than yyjson's mutable document: the speed doesn't depend on being read-only.

Some caveats belong next to that:

- **The lead is not the same on every file.** On `twitter.json`, yyjson is within 5–7% in *validate*, *sum*, and
  *select*. Most of the lead comes from `citm_catalog.json`, the floats of `canada.json` (next point) and the size of
  `jeopardy.json`.
- **Floats are converted only when read.** That helps `json_document` in *validate* and *select* on `canada.json`, where
  most others convert 111,080 floats nobody looks at. Libraries that can skip the conversion use that mode there, but
  only Boost.JSON gains much: it validates `canada.json` in 47% of the time. *sum* reads every number, so it is the fair
  comparison for floats; there, `json_document` is still slightly ahead of yyjson.
- **Checking less pays in *select*.** If the input needn't be checked fully, simdjson's On-Demand API and Glaze reading
  into structs select in 0.76× and 0.82× `json_document`'s time (Glaze is faster only on `citm_catalog.json` and
  `canada.json`), and in 0.47–0.48× and 0.68–0.72× on x86-64: the right halves of the *select* column.
- **Indentation.** Two of the four files are indented, which theme
  <a class="nj-theme" href="#theme-2" title="theme 2">2</a> helps. On minified copies of `twitter.json` and
  `citm_catalog.json`, yyjson comes closer in *sum* (1.11 → 1.02) and hardly in *validate* (1.28 → 1.27), and
  `json_document` stays first.
- **Number text can be copied.** With [`number_format::source`](../../api/basic_json_view/number_format.md),
  `json_document` writes each number by copying its text instead of formatting it, and yyjson and RapidJSON can read
  numbers as text and write them back unchanged. The output keeps the source's spelling of each number, which is all a
  minifier needs. It makes writing `canada.json` with `json_document` 4.4× as fast and minifying it 2.0× as fast; the
  "N" halves of *edit*, *minify*, and *write* show it.
- **Small documents.** On a 2.5 KB message, the fastest libraries take about a microsecond on the Mac and 0.7–1.1 on
  x86-64. yyjson sums it 4% faster than `json_document` on the Mac and validates it in 1.05× its time. On x86-64,
  simdjson sums it 22% faster with GCC, and with GCC 16 simdjson and yyjson also validate it 9–12% faster.

### Reading into structs

A view can be converted into your own types with the same [`from_json()`](../../features/arbitrary_types.md) as `json`,
including the ones the [`NLOHMANN_DEFINE_TYPE_*`](../../api/macros/nlohmann_define_type_non_intrusive.md) macros
generate. That is as fast as picking the fields by hand from the view; only for the many small records of
`jeopardy.json` does it take 23% longer. On the Mac, Glaze, serde_json, and Boost.JSON's `parse_into`, reading into the
same structs and checking everything, take 1.7×, 2.3×, and 3.1× as long (geometric mean over the four files). On a
`json` value, reading into the structs takes about as long as `json::parse()` alone.

### nlohmann/json without `json_document`

And nlohmann/json without `json_document`? `json` builds a tree of separate allocations, and it shows: for *select*,
*edit*, and *minify* it takes several times as long as `json_document`, like Boost.JSON and RapidJSON. Where no tree is
needed, the fused parser ([One loop instead of two](#one-loop-instead-of-two)) puts it among the fastest:
[`json::accept()`](../../api/basic_json/accept.md) validates the four files in 1.38× `json_document`'s time on the Mac,
ahead of every other library, and a SAX handler sums them in 1.34×, behind only yyjson and simdjson. Boost.JSON takes
1.9× and 1.5× as long as `json` there, and 1.4–1.5× and 1.3–1.5× on x86-64. `dump()` writes faster than Boost.JSON,
RapidJSON and serde_json, and about as fast as Glaze.

Much of Boost.JSON's lead in building a tree comes from its allocator: here it builds the tree in a
`monotonic_resource`, an arena that is freed in one go, which saves it 29–43%. With its default allocator, which
allocates every string, array, and object on its own as `json` does, `boost::json::parse()` with precise numbers takes
14% longer than `json::parse()` on `twitter.json`, 22% longer on `citm_catalog.json`, and about as long (0.3% longer) on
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
<desc id="nj-blog-uc-x86-gcc-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.11; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.80 doing less, N); nlohmann/json json_document minify: 1.00 (0.82 doing less, N); nlohmann/json json_document write: 1.00 (0.71 doing less, N); simdjson validate: 1.41; simdjson sum: 1.00; simdjson select: 1.22 (0.48 doing less, P); simdjson edit: n/a; simdjson minify: 1.57 (0.12 doing less, P); simdjson write: 2.11; yyjson validate: 1.95; yyjson sum: 1.53; yyjson select: 1.64; yyjson edit: 1.68; yyjson minify: 1.47 (1.24 doing less, N); yyjson write: 1.25; sonic-cpp validate: no fully validating way (2.07 doing less, U); sonic-cpp sum: no fully validating way (1.55 doing less, U); sonic-cpp select: no fully validating way (1.77 doing less, U); sonic-cpp edit: no fully validating way (1.38 doing less, U); sonic-cpp minify: no fully validating way (1.58 doing less, U); sonic-cpp write: 1.45; sonic-rs (Rust) validate: 1.76; sonic-rs (Rust) sum: 1.35; sonic-rs (Rust) select: 1.52; sonic-rs (Rust) edit: 2.21; sonic-rs (Rust) minify: 1.90; sonic-rs (Rust) write: 2.05; Boost.J&#8203;SON validate: 2.05; Boost.J&#8203;SON sum: 1.67; Boost.J&#8203;SON select: 2.50; Boost.J&#8203;SON edit: 2.37; Boost.J&#8203;SON minify: 2.70; Boost.J&#8203;SON write: 2.28; nlohmann/json json validate: 1.45; nlohmann/json json sum: 1.28; nlohmann/json json select: 7.45; nlohmann/json json edit: 3.63; nlohmann/json json minify: 4.69; nlohmann/json json write: 2.09; simd-json (Rust) validate: 3.27; simd-json (Rust) sum: 2.36; simd-json (Rust) select: 3.21; simd-json (Rust) edit: 3.44; simd-json (Rust) minify: 3.97; simd-json (Rust) write: 2.59; Glaze validate: 2.21; Glaze sum: 4.53; Glaze select: 1.79 (0.69 doing less, P); Glaze edit: 5.06; Glaze minify: 5.42 (0.91 doing less, P); Glaze write: 2.19; serde_json (Rust) validate: 2.26 (1.89 doing less, U); serde_json (Rust) sum: 2.85; serde_json (Rust) select: 2.17 (1.98 doing less, U); serde_json (Rust) edit: 5.26; serde_json (Rust) minify: 5.61; serde_json (Rust) write: 2.69; RapidJSON validate: 3.34 (2.80 doing less, U); RapidJSON sum: 2.84 (2.41 doing less, U); RapidJSON select: 3.71 (3.52 doing less, U); RapidJSON edit: 3.17 (3.02 doing less, U); RapidJSON minify: 3.06 (2.31 doing less, U N); RapidJSON write: 3.44.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 163 µs&#10;citm_catalog.json: 312 µs&#10;canada.json: 663 µs&#10;jeopardy.json: 22,947 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.11× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 212 µs&#10;citm_catalog.json: 532 µs&#10;canada.json: 1,880 µs&#10;jeopardy.json: 34,645 µs">
<rect class="nj-heat-0" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.11</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;twitter.json: 174 µs · structs (from_json)&#10;citm_catalog.json: 395 µs · parse&#10;canada.json: 689 µs · structs (from_json)&#10;jeopardy.json: 36,502 µs · parse">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 284 µs&#10;citm_catalog.json: 602 µs&#10;canada.json: 2,915 µs&#10;jeopardy.json: 92,746 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.80× the time of the fastest fully validating library&#10;twitter.json: 283 µs · editable (source numbers) (validates fully)&#10;citm_catalog.json: 602 µs · editable (validates fully)&#10;canada.json: 1,200 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 92,587 µs · editable (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.80</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 254 µs&#10;citm_catalog.json: 548 µs&#10;canada.json: 2,761 µs&#10;jeopardy.json: 64,556 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.82× the time of the fastest fully validating library&#10;twitter.json: 254 µs · parse + dump (validates fully)&#10;citm_catalog.json: 546 µs · parse + dump (source numbers) (validates fully)&#10;canada.json: 1,267 µs · parse + dump (source numbers) (validates fully)&#10;jeopardy.json: 64,336 µs · parse + dump (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 80.8 µs&#10;citm_catalog.json: 154 µs&#10;canada.json: 2,056 µs&#10;jeopardy.json: 33,315 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.71× the time of the fastest fully validating library&#10;way: dump (source numbers)&#10;twitter.json: 78.5 µs (validates fully)&#10;citm_catalog.json: 149 µs (validates fully)&#10;canada.json: 562 µs (validates fully)&#10;jeopardy.json: 33,214 µs (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.71</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.41× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 123 µs&#10;citm_catalog.json: 318 µs&#10;canada.json: 1,623 µs&#10;jeopardy.json: 47,971 µs">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: On-Demand&#10;twitter.json: 159 µs&#10;citm_catalog.json: 409 µs&#10;canada.json: 1,846 µs&#10;jeopardy.json: 40,771 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.22× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 130 µs&#10;citm_catalog.json: 325 µs&#10;canada.json: 1,624 µs&#10;jeopardy.json: 56,438 µs">
<rect class="nj-heat-1" x="409" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="102" text-anchor="middle">1.22</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.48× the time of the fastest fully validating library&#10;twitter.json: 72.2 µs · On-Demand&#10;citm_catalog.json: 229 µs · On-Demand (key selectors)&#10;canada.json: 280 µs · On-Demand&#10;jeopardy.json: 19,577 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="96" text-anchor="middle">0.48</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="102">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.57× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 317 µs&#10;citm_catalog.json: 654 µs&#10;canada.json: 5,275 µs&#10;jeopardy.json: 139,391 µs">
<rect class="nj-heat-2" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.57</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.12× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 28.4 µs&#10;citm_catalog.json: 73.8 µs&#10;canada.json: 142 µs&#10;jeopardy.json: 18,488 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">0.12</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.11× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 171 µs&#10;citm_catalog.json: 322 µs&#10;canada.json: 3,715 µs&#10;jeopardy.json: 82,494 µs">
<rect class="nj-heat-2" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">2.11</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.95× the time of the fastest library (fully validating)&#10;twitter.json: 201 µs · insitu (copy)&#10;citm_catalog.json: 571 µs · read&#10;canada.json: 1,474 µs · read (raw numbers)&#10;jeopardy.json: 65,726 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">1.95</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.53× the time of the fastest library (fully validating)&#10;twitter.json: 242 µs · insitu (copy)&#10;citm_catalog.json: 678 µs · insitu (copy)&#10;canada.json: 2,269 µs · read&#10;jeopardy.json: 71,667 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.64× the time of the fastest library (fully validating)&#10;twitter.json: 202 µs · insitu (copy)&#10;citm_catalog.json: 574 µs · insitu (copy)&#10;canada.json: 1,487 µs · read (raw numbers)&#10;jeopardy.json: 71,477 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="138" text-anchor="middle">1.64</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.68× the time of the fastest library (fully validating)&#10;twitter.json: 475 µs · insitu (copy) + mut copy&#10;citm_catalog.json: 1,045 µs · insitu (copy) + mut copy&#10;canada.json: 4,382 µs · mut copy&#10;jeopardy.json: 170,392 µs · mut copy&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="138" text-anchor="middle">1.68</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.47× the time of the fastest library (fully validating)&#10;twitter.json: 350 µs · read + write&#10;citm_catalog.json: 781 µs · insitu (copy) + write&#10;canada.json: 3,886 µs · insitu (copy) + write&#10;jeopardy.json: 107,934 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.47</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.24× the time of the fastest fully validating library&#10;twitter.json: 350 µs · read + write (validates fully)&#10;citm_catalog.json: 781 µs · insitu (copy) + write (validates fully)&#10;canada.json: 2,002 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 107,934 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">1.24</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.25× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 131 µs&#10;citm_catalog.json: 199 µs&#10;canada.json: 2,022 µs&#10;jeopardy.json: 39,589 µs">
<rect class="nj-heat-1" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">1.25</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.07× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 250 µs&#10;citm_catalog.json: 608 µs&#10;canada.json: 1,905 µs&#10;jeopardy.json: 49,259 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="168" text-anchor="middle">2.07</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.55× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 288 µs&#10;citm_catalog.json: 742 µs&#10;canada.json: 2,259 µs&#10;jeopardy.json: 57,667 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="168" text-anchor="middle">1.55</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;1.77× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 254 µs&#10;citm_catalog.json: 616 µs&#10;canada.json: 1,899 µs&#10;jeopardy.json: 57,676 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="168" text-anchor="middle">1.77</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.38× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 363 µs&#10;citm_catalog.json: 915 µs&#10;canada.json: 5,185 µs&#10;jeopardy.json: 97,416 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="168" text-anchor="middle">1.38</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;1.58× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 377 µs&#10;citm_catalog.json: 916 µs&#10;canada.json: 5,234 µs&#10;jeopardy.json: 86,261 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="168" text-anchor="middle">1.58</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.45× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 124 µs&#10;citm_catalog.json: 290 µs&#10;canada.json: 3,267 µs&#10;jeopardy.json: 31,746 µs">
<rect class="nj-heat-1" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">1.45</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.76× the time of the fastest library (fully validating)&#10;twitter.json: 285 µs · Value&#10;citm_catalog.json: 593 µs · IgnoredAny&#10;canada.json: 1,263 µs · IgnoredAny&#10;jeopardy.json: 34,643 µs · IgnoredAny">
<rect class="nj-heat-2" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="210" text-anchor="middle">1.76</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.35× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 303 µs&#10;citm_catalog.json: 621 µs&#10;canada.json: 2,675 µs&#10;jeopardy.json: 32,295 µs">
<rect class="nj-heat-1" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="210" text-anchor="middle">1.35</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.52× the time of the fastest library (fully validating)&#10;twitter.json: 295 µs · Value&#10;citm_catalog.json: 614 µs · structs&#10;canada.json: 1,263 µs · structs&#10;jeopardy.json: 40,564 µs · structs">
<rect class="nj-heat-2" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="210" text-anchor="middle">1.52</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.21× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 686 µs&#10;citm_catalog.json: 1,401 µs&#10;canada.json: 4,697 µs&#10;jeopardy.json: 245,456 µs">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="210" text-anchor="middle">2.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.90× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 522 µs&#10;citm_catalog.json: 1,175 µs&#10;canada.json: 4,640 µs&#10;jeopardy.json: 113,458 µs">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="210" text-anchor="middle">1.90</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.05× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 228 µs&#10;citm_catalog.json: 526 µs&#10;canada.json: 2,460 µs&#10;jeopardy.json: 51,314 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">2.05</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.05× the time of the fastest library (fully validating)&#10;way: S&#8203;AX (numbers: none)&#10;twitter.json: 453 µs&#10;citm_catalog.json: 673 µs&#10;canada.json: 1,102 µs&#10;jeopardy.json: 40,826 µs">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.05</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;1.67× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 454 µs&#10;citm_catalog.json: 683 µs&#10;canada.json: 2,992 µs&#10;jeopardy.json: 40,898 µs">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.67</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;2.50× the time of the fastest library (fully validating)&#10;twitter.json: 508 µs · parse_into structs&#10;citm_catalog.json: 725 µs · parse_into structs&#10;canada.json: 3,375 µs · parse&#10;jeopardy.json: 53,834 µs · parse_into structs">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.50</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;2.37× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 966 µs&#10;citm_catalog.json: 1,251 µs&#10;canada.json: 6,572 µs&#10;jeopardy.json: 184,560 µs">
<rect class="nj-heat-2" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.37</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;2.70× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 979 µs&#10;citm_catalog.json: 1,232 µs&#10;canada.json: 6,566 µs&#10;jeopardy.json: 166,601 µs">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">2.70</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;2.28× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 242 µs&#10;citm_catalog.json: 416 µs&#10;canada.json: 3,182 µs&#10;jeopardy.json: 71,435 µs">
<rect class="nj-heat-2" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">2.28</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.45× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 220 µs&#10;citm_catalog.json: 497 µs&#10;canada.json: 1,270 µs&#10;jeopardy.json: 24,370 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.28× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 269 µs&#10;citm_catalog.json: 595 µs&#10;canada.json: 2,165 µs&#10;jeopardy.json: 38,198 µs">
<rect class="nj-heat-1" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.28</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;7.45× the time of the fastest library (fully validating)&#10;twitter.json: 1,726 µs · structs (from_json)&#10;citm_catalog.json: 2,654 µs · structs (from_json)&#10;canada.json: 4,948 µs · structs (from_json)&#10;jeopardy.json: 234,195 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">7.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.63× the time of the fastest library (fully validating)&#10;way: ordered_json&#10;twitter.json: 1,311 µs&#10;citm_catalog.json: 2,480 µs&#10;canada.json: 7,062 µs&#10;jeopardy.json: 350,036 µs">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;4.69× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 2,059 µs&#10;citm_catalog.json: 2,976 µs&#10;canada.json: 7,193 µs&#10;jeopardy.json: 272,648 µs">
<rect class="nj-heat-3" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">4.69</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.09× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 277 µs&#10;citm_catalog.json: 358 µs&#10;canada.json: 2,240 µs&#10;jeopardy.json: 73,159 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.09</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;3.27× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 336 µs&#10;citm_catalog.json: 911 µs&#10;canada.json: 2,688 µs&#10;jeopardy.json: 107,850 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">3.27</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;2.36× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 397 µs&#10;citm_catalog.json: 1,027 µs&#10;canada.json: 3,164 µs&#10;jeopardy.json: 117,681 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">2.36</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;3.21× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 400 µs&#10;citm_catalog.json: 1,119 µs&#10;canada.json: 3,106 µs&#10;jeopardy.json: 132,452 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="318" text-anchor="middle">3.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;3.44× the time of the fastest library (fully validating)&#10;twitter.json: 1,220 µs · borrowed (copy)&#10;citm_catalog.json: 2,646 µs · borrowed (copy)&#10;canada.json: 9,021 µs · owned (copy)&#10;jeopardy.json: 223,389 µs · borrowed (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">3.44</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.97× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,217 µs&#10;citm_catalog.json: 2,595 µs&#10;canada.json: 9,020 µs&#10;jeopardy.json: 215,386 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="318" text-anchor="middle">3.97</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;2.59× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 393 µs&#10;citm_catalog.json: 523 µs&#10;canada.json: 3,159 µs&#10;jeopardy.json: 59,009 µs">
<rect class="nj-heat-3" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.59</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.21× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 364 µs&#10;citm_catalog.json: 813 µs&#10;canada.json: 1,374 µs&#10;jeopardy.json: 45,568 µs">
<rect class="nj-heat-2" x="225" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="354" text-anchor="middle">2.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;4.53× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 1,333 µs&#10;citm_catalog.json: 2,220 µs&#10;canada.json: 5,293 µs&#10;jeopardy.json: 131,617 µs">
<rect class="nj-heat-3" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">4.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.79× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 328 µs&#10;citm_catalog.json: 845 µs&#10;canada.json: 1,372 µs&#10;jeopardy.json: 46,615 µs">
<rect class="nj-heat-2" x="409" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="354" text-anchor="middle">1.79</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.69× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 207 µs&#10;citm_catalog.json: 214 µs&#10;canada.json: 263 µs&#10;jeopardy.json: 34,360 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="348" text-anchor="middle">0.69</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;5.06× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,019 µs&#10;citm_catalog.json: 3,572 µs&#10;canada.json: 11,990 µs&#10;jeopardy.json: 351,612 µs">
<rect class="nj-heat-4" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">5.06</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;5.42× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,964 µs&#10;citm_catalog.json: 3,506 µs&#10;canada.json: 11,979 µs&#10;jeopardy.json: 258,721 µs">
<rect class="nj-heat-4" x="593" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="354" text-anchor="middle">5.42</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;0.91× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 265 µs&#10;citm_catalog.json: 754 µs&#10;canada.json: 1,645 µs&#10;jeopardy.json: 52,236 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="348" text-anchor="middle">0.91</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;2.19× the time of the fastest library (fully validating)&#10;twitter.json: 265 µs · generic&#10;citm_catalog.json: 428 µs · generic&#10;canada.json: 2,403 µs · generic (strict)&#10;jeopardy.json: 72,007 µs · generic">
<rect class="nj-heat-2" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">2.19</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.26× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 390 µs&#10;citm_catalog.json: 986 µs&#10;canada.json: 1,560 µs&#10;jeopardy.json: 33,730 µs">
<rect class="nj-heat-2" x="225" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="390" text-anchor="middle">2.26</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;1.89× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 263 µs&#10;citm_catalog.json: 839 µs&#10;canada.json: 1,434 µs&#10;jeopardy.json: 31,073 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="384" text-anchor="middle">1.89</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.85× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 776 µs&#10;citm_catalog.json: 1,232 µs&#10;canada.json: 4,779 µs&#10;jeopardy.json: 70,724 µs">
<rect class="nj-heat-3" x="317" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="390" text-anchor="middle">2.85</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.17× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 433 µs&#10;citm_catalog.json: 1,058 µs&#10;canada.json: 1,562 µs&#10;jeopardy.json: 53,949 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">2.17</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;1.98× the time of the fastest fully validating library&#10;twitter.json: 368 µs · structs&#10;citm_catalog.json: 918 µs · structs&#10;canada.json: 1,444 µs · structs&#10;jeopardy.json: 53,949 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">1.98</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.26× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,456 µs&#10;citm_catalog.json: 3,588 µs&#10;canada.json: 10,300 µs&#10;jeopardy.json: 390,884 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.26</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.61× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,427 µs&#10;citm_catalog.json: 3,664 µs&#10;canada.json: 10,128 µs&#10;jeopardy.json: 272,783 µs">
<rect class="nj-heat-4" x="593" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="390" text-anchor="middle">5.61</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.69× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 408 µs&#10;citm_catalog.json: 610 µs&#10;canada.json: 2,435 µs&#10;jeopardy.json: 73,915 µs">
<rect class="nj-heat-3" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.69</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;3.34× the time of the fastest library (fully validating)&#10;twitter.json: 733 µs · insitu (copy)&#10;citm_catalog.json: 834 µs · S&#8203;AX (string stream)&#10;canada.json: 2,115 µs · S&#8203;AX (string stream, default precision)&#10;jeopardy.json: 73,987 µs · S&#8203;AX (string stream, default precision)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">3.34</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;2.80× the time of the fastest fully validating library&#10;twitter.json: 538 µs · S&#8203;AX (default precision) (no encoding check)&#10;citm_catalog.json: 670 µs · S&#8203;AX (default precision) (no encoding check)&#10;canada.json: 2,115 µs · S&#8203;AX (string stream, default precision) (validates fully)&#10;jeopardy.json: 62,416 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">2.80</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;2.84× the time of the fastest library (fully validating)&#10;twitter.json: 763 µs · insitu (copy)&#10;citm_catalog.json: 868 µs · S&#8203;AX (string stream)&#10;canada.json: 6,142 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 77,754 µs · S&#8203;AX (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">2.84</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.41× the time of the fastest fully validating library&#10;twitter.json: 534 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 751 µs · S&#8203;AX (no encoding check)&#10;canada.json: 6,142 µs · S&#8203;AX (string stream) (validates fully)&#10;jeopardy.json: 67,048 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-2" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.41</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;3.71× the time of the fastest library (fully validating)&#10;twitter.json: 733 µs · insitu (copy)&#10;citm_catalog.json: 989 µs · Document (string stream)&#10;canada.json: 5,198 µs · Document (raw numbers)&#10;jeopardy.json: 86,590 µs · Document (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">3.71</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.52× the time of the fastest fully validating library&#10;twitter.json: 647 µs · Document (no encoding check)&#10;citm_catalog.json: 953 µs · Document (no encoding check)&#10;canada.json: 5,158 µs · Document (raw numbers) (no encoding check)&#10;jeopardy.json: 83,219 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.52</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;3.17× the time of the fastest library (fully validating)&#10;twitter.json: 1,292 µs · insitu (copy)&#10;citm_catalog.json: 1,565 µs · insitu (copy)&#10;canada.json: 13,244 µs · Document (string stream)&#10;jeopardy.json: 175,163 µs · Document (string stream)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">3.17</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;3.02× the time of the fastest fully validating library&#10;twitter.json: 1,118 µs · Document (no encoding check)&#10;citm_catalog.json: 1,522 µs · Document (string stream) (no encoding check)&#10;canada.json: 13,193 µs · Document (string stream) (no encoding check)&#10;jeopardy.json: 172,131 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">3.02</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;3.06× the time of the fastest library (fully validating)&#10;way: S&#8203;AX to Writer (string stream)&#10;twitter.json: 1,023 µs&#10;citm_catalog.json: 1,175 µs&#10;canada.json: 12,689 µs&#10;jeopardy.json: 143,316 µs">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">3.06</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;2.31× the time of the fastest fully validating library&#10;twitter.json: 815 µs · S&#8203;AX to Writer (no encoding check)&#10;citm_catalog.json: 1,109 µs · S&#8203;AX to Writer (no encoding check)&#10;canada.json: 5,981 µs · S&#8203;AX to Writer (raw numbers) (validates fully)&#10;jeopardy.json: 131,232 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-2" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">2.31</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;3.44× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 439 µs&#10;citm_catalog.json: 479 µs&#10;canada.json: 6,593 µs&#10;jeopardy.json: 85,816 µs">
<rect class="nj-heat-3" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">3.44</text>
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
*sum* with GCC, where simdjson takes 0.86–0.90× its time; with Clang, `json_document` is 13% ahead of simdjson. Between
two runs, a library's time relative to `json_document`'s moved by 2.8–4.0% at the 95th percentile (1.8% on the Mac). In
*validate*, the next ways are `json::accept()` at 1.35–1.45×, which builds nothing either ([One loop instead of
two](#one-loop-instead-of-two)), and simdjson's at 1.41–1.48×; validating no longer builds an index (theme
<a class="nj-theme" href="#theme-8" title="theme 8">8</a>). If every library may reuse its parser, simdjson comes within
1.09–1.16×. Behind those means, `json_document` loses on single files:

- **simdjson with AVX-512, on `twitter.json`.** With every compiler, simdjson validates `twitter.json` in 0.75–0.81×
  `json_document`'s time, sums it in 0.75–0.84×, and selects from it in 0.75–0.83× (the minified copy alike). It also
  selects from `citm_catalog.json` in 0.82–0.91×. With GCC, its On-Demand API sums `citm_catalog.json` in 0.71–0.77×
  and `canada.json` in 0.87–0.98×. On `canada.json`, `json_document` validates and selects fastest with every compiler,
  and on `jeopardy.json` it validates faster than a fresh simdjson parser.
- **Fresh large documents.** For the 56 MB `jeopardy.json`, a fresh document needs a fresh 52 MB index, and on Linux the
  page faults of that much new memory are a large part of the time. Since [#6160][6160], `json_document` asks Linux for
  transparent huge pages for large indexes and arenas, which made a fresh parse of `jeopardy.json` 21% faster in the
  pull request's measurement; summing it with a fresh document now takes 34–35 ms, against 46 ms in our earlier run. sonic-rs, which builds nothing, still sums it in 0.93–0.94× the
  time; Boost.JSON's SAX parser now takes 1.15–1.23× as long, and `json`'s SAX handler 0.99–1.10×. Reusing the document
  cuts `json_document`'s time by 12%, to 30–31 ms, a little faster than sonic-rs's 32 ms. Validating needs no index:
  `json_document::accept()` takes 23 ms, `json::accept()` 24–25 ms, sonic-rs 35 ms, and a fresh simdjson parser 48–49
  ms; only simdjson's reused parser is faster, at 17–19 ms. On the Mac, a fresh document costs hardly more than a reused
  one.
- **The minified `citm_catalog.json`.** Without the indentation, Boost.JSON's SAX parser sums it in 0.81–0.85×
  `json_document`'s time, and `json`'s SAX handler and yyjson in 0.83–0.94×.

The rest is close: yyjson sums and selects from the minified `twitter.json` and `citm_catalog.json` 3–12% faster with
GCC, sonic-cpp writes `jeopardy.json` 1–6% faster, and yyjson writes `canada.json` 2% faster with GCC 16.

The full tables, with each library's variants, are in [Appendix E](#e-comparison-with-other-libraries).

### Files and checks we didn't choose { #files-and-checks-we-didnt-choose }

The four files are the ones 3.13.0 was tuned on, so we also ran *validate*, *sum*, *minify*, and *write* on the 19 other
files of simdjson's [`jsonexamples`](https://github.com/simdjson/simdjson-data/tree/master/jsonexamples). By geometric
mean, `json_document` stays the fastest in *minify* and *write* on every compiler, and in *validate* and *sum* on the
Mac. On x86-64, simdjson with AVX-512 sums them in 0.74–0.90× its time and validates them in 0.93× and 0.99× with GCC 16
and GCC 13; with Clang, `json_document` validates them 3% faster. `json::accept()` validates them in 1.3–1.4× the time
of `json_document` on x86-64. File by file, for *validate*:

<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--blog" viewBox="0 0 620 482" role="img" aria-labelledby="nj-blog-heldout nj-blog-heldout-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-heldout">Validating 19 files 3.13.0 was not tuned on: json_document&#x27;s time relative to the fastest other library per file</title>
<desc id="nj-blog-heldout-d">Dot plot per file, less is better; below 1.0 json_document is the fastest fully validating library. mesh: Mac 0.67, x86-64 0.57 (simdjson); semanticscholar-corpus: Mac 0.77, x86-64 0.71 (sonic-rs (Rust)); marine_ik: Mac 0.59, x86-64 0.72 (Boost.J&#8203;SON); gsoc-2018: Mac 0.57, x86-64 0.76 (simdjson); mesh.pretty: Mac 0.85, x86-64 0.92 (simdjson); numbers: Mac 0.71, x86-64 1.02 (Boost.J&#8203;SON); twitterescaped: Mac 0.93, x86-64 1.05 (simdjson); twitter_timeline: Mac 0.97, x86-64 1.17 (simdjson); twitter_api_response: Mac 0.93, x86-64 1.17 (simdjson); twitter_api_compact_response: Mac 0.91, x86-64 1.17 (simdjson); github_events: Mac 0.77, x86-64 1.21 (simdjson); instruments: Mac 0.94, x86-64 1.36 (simdjson); update-center: Mac 0.86, x86-64 1.43 (simdjson); google_maps_api_compact_response: Mac 0.86, x86-64 1.43 (yyjson); tree-pretty: Mac 0.95, x86-64 1.43 (simdjson); google_maps_api_response: Mac 0.91, x86-64 1.46 (simdjson); repeat: Mac 0.68, x86-64 1.54 (simdjson); apache_builds: Mac 1.11, x86-64 1.58 (simdjson); random: Mac 0.82, x86-64 1.62 (simdjson).</desc>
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
<circle class="nj-charts-json-dot" cx="342.7" cy="60.5" r="4.5"><title>mesh, Apple M1 Max: 0.67&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="312.4" cy="67.5" r="4.5"><title>mesh, x86-64, G&#8203;CC 16.2: 0.57&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="68">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="88" text-anchor="end">semanticscholar-corpus</text>
<circle class="nj-charts-json-dot" cx="373.1" cy="80.5" r="4.5"><title>semanticscholar-corpus, Apple M1 Max: 0.77&#215; the time of sonic-rs (Rust)</title></circle>
<circle class="nj-charts-ojson-dot" cx="354.4" cy="87.5" r="4.5"><title>semanticscholar-corpus, x86-64, G&#8203;CC 16.2: 0.71&#215; the time of sonic-rs (Rust)</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="88">sonic-rs (Rust)</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="108" text-anchor="end">marine&#95;ik</text>
<circle class="nj-charts-json-dot" cx="318.8" cy="100.5" r="4.5"><title>marine&#95;ik, Apple M1 Max: 0.59&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="356.2" cy="107.5" r="4.5"><title>marine&#95;ik, x86-64, G&#8203;CC 16.2: 0.72&#215; the time of Boost.J&#8203;SON</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="108">Boost.J&#8203;SON</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="128" text-anchor="end">gsoc-2018</text>
<circle class="nj-charts-json-dot" cx="313.9" cy="120.5" r="4.5"><title>gsoc-2018, Apple M1 Max: 0.57&#215; the time of sonic-rs (Rust)</title></circle>
<circle class="nj-charts-ojson-dot" cx="369.7" cy="127.5" r="4.5"><title>gsoc-2018, x86-64, G&#8203;CC 16.2: 0.76&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="128">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="148" text-anchor="end">mesh.pretty</text>
<circle class="nj-charts-json-dot" cx="395.1" cy="140.5" r="4.5"><title>mesh.pretty, Apple M1 Max: 0.85&#215; the time of Glaze</title></circle>
<circle class="nj-charts-ojson-dot" cx="417.1" cy="147.5" r="4.5"><title>mesh.pretty, x86-64, G&#8203;CC 16.2: 0.92&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l" x="500" y="148">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="168" text-anchor="end">numbers</text>
<circle class="nj-charts-json-dot" cx="354.3" cy="160.5" r="4.5"><title>numbers, Apple M1 Max: 0.71&#215; the time of Boost.J&#8203;SON</title></circle>
<circle class="nj-charts-ojson-dot" cx="448.4" cy="167.5" r="4.5"><title>numbers, x86-64, G&#8203;CC 16.2: 1.02&#215; the time of Boost.J&#8203;SON</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="168">Boost.J&#8203;SON</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="188" text-anchor="end">twitterescaped</text>
<circle class="nj-charts-json-dot" cx="419.1" cy="180.5" r="4.5"><title>twitterescaped, Apple M1 Max: 0.93&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="454.8" cy="187.5" r="4.5"><title>twitterescaped, x86-64, G&#8203;CC 16.2: 1.05&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="188">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="208" text-anchor="end">twitter&#95;timeline</text>
<circle class="nj-charts-json-dot" cx="433.5" cy="200.5" r="4.5"><title>twitter&#95;timeline, Apple M1 Max: 0.97&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="207.5" r="4.5"><title>twitter&#95;timeline, x86-64, G&#8203;CC 16.2: 1.17&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="208">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="228" text-anchor="end">twitter&#95;api&#95;response</text>
<circle class="nj-charts-json-dot" cx="420.4" cy="220.5" r="4.5"><title>twitter&#95;api&#95;response, Apple M1 Max: 0.93&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="227.5" r="4.5"><title>twitter&#95;api&#95;response, x86-64, G&#8203;CC 16.2: 1.17&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="228">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="248" text-anchor="end">twitter&#95;api&#95;compact&#95;response</text>
<circle class="nj-charts-json-dot" cx="414.0" cy="240.5" r="4.5"><title>twitter&#95;api&#95;compact&#95;response, Apple M1 Max: 0.91&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="247.5" r="4.5"><title>twitter&#95;api&#95;compact&#95;response, x86-64, G&#8203;CC 16.2: 1.17&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="248">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="268" text-anchor="end">github&#95;events</text>
<circle class="nj-charts-json-dot" cx="372.3" cy="260.5" r="4.5"><title>github&#95;events, Apple M1 Max: 0.77&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="267.5" r="4.5"><title>github&#95;events, x86-64, G&#8203;CC 16.2: 1.21&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="268">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="288" text-anchor="end">instruments</text>
<circle class="nj-charts-json-dot" cx="424.0" cy="280.5" r="4.5"><title>instruments, Apple M1 Max: 0.94&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="287.5" r="4.5"><title>instruments, x86-64, G&#8203;CC 16.2: 1.36&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="288">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="308" text-anchor="end">update-center</text>
<circle class="nj-charts-json-dot" cx="400.0" cy="300.5" r="4.5"><title>update-center, Apple M1 Max: 0.86&#215; the time of sonic-rs (Rust)</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="307.5" r="4.5"><title>update-center, x86-64, G&#8203;CC 16.2: 1.43&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="308">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="328" text-anchor="end">google&#95;maps&#95;api&#95;compact&#95;response</text>
<circle class="nj-charts-json-dot" cx="398.5" cy="320.5" r="4.5"><title>google&#95;maps&#95;api&#95;compact&#95;response, Apple M1 Max: 0.86&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="327.5" r="4.5"><title>google&#95;maps&#95;api&#95;compact&#95;response, x86-64, G&#8203;CC 16.2: 1.43&#215; the time of yyjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="328">yyjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="348" text-anchor="end">tree-pretty</text>
<circle class="nj-charts-json-dot" cx="425.2" cy="340.5" r="4.5"><title>tree-pretty, Apple M1 Max: 0.95&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="347.5" r="4.5"><title>tree-pretty, x86-64, G&#8203;CC 16.2: 1.43&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="348">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="368" text-anchor="end">google&#95;maps&#95;api&#95;response</text>
<circle class="nj-charts-json-dot" cx="412.9" cy="360.5" r="4.5"><title>google&#95;maps&#95;api&#95;response, Apple M1 Max: 0.91&#215; the time of yyjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="367.5" r="4.5"><title>google&#95;maps&#95;api&#95;response, x86-64, G&#8203;CC 16.2: 1.46&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="368">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="388" text-anchor="end">repeat</text>
<circle class="nj-charts-json-dot" cx="344.1" cy="380.5" r="4.5"><title>repeat, Apple M1 Max: 0.68&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="387.5" r="4.5"><title>repeat, x86-64, G&#8203;CC 16.2: 1.54&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="388">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="408" text-anchor="end">apache&#95;builds</text>
<circle class="nj-charts-json-dot" cx="474.3" cy="400.5" r="4.5"><title>apache&#95;builds, Apple M1 Max: 1.11&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="407.5" r="4.5"><title>apache&#95;builds, x86-64, G&#8203;CC 16.2: 1.58&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="408">simdjson</text>
<text class="nj-charts-rowlabel nj-charts-code" x="252" y="428" text-anchor="end">random</text>
<circle class="nj-charts-json-dot" cx="386.4" cy="420.5" r="4.5"><title>random, Apple M1 Max: 0.82&#215; the time of simdjson</title></circle>
<circle class="nj-charts-ojson-dot" cx="486.0" cy="427.5" r="4.5"><title>random, x86-64, G&#8203;CC 16.2: 1.62&#215; the time of simdjson</title></circle>
<text class="nj-charts-tick nj-charts-tick--l nj-charts-best" x="500" y="428">simdjson</text>
<line class="nj-charts-ref" x1="441.2" y1="50" x2="441.2" y2="438"/>
<text class="nj-charts-tick" x="441.2" y="44">as fast as the next</text>
</svg>

</div>

<p class="nj-caption" markdown>*validate* on the 19 files: `json_document`'s fastest fully validating way against the
fastest other library's, per file; below 1.0× it is the fastest. Less is better. The right column names the next library
on x86-64 (GCC 16.2).</p>

On the Mac, `json_document` validates 18 of the 19 files fastest; simdjson validates `apache_builds` 10% faster. On
x86-64, simdjson's AVX-512 kernel validates 11–12 of them faster, up to 1.6× as fast (`random` and `apache_builds`),
yyjson `google_maps_api_compact_response`, Boost.JSON `numbers`, and, with Clang, Glaze `mesh.pretty`. `json_document`
stays the fastest on five files with every compiler (six with GCC 13): by 1.3–1.8× on the number-heavy `mesh`,
`marine_ik`, `gsoc-2018`, and `semanticscholar-corpus`, whose floats it converts only when read, and by 2–9% on
`mesh.pretty` with GCC and `twitterescaped` with Clang and GCC 13. On the virtual server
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

None of this is free at compile time. `json.hpp` grew from 25,526 to 50,212 lines (`json_view.hpp` is a separate header
of 12,638 lines that you only pay for if you include it). To see what that means for a program, we compiled two small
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
<desc id="nj-blog-price-d">Horizontal bars of the change in compile time against 3.12.0, less is better. Apple clang 21, -O0 (debug), count_numbers, 3.13.0: +40%; Apple clang 21, -O0 (debug), count_numbers, 3.13.0, precompiled header: -27%; Apple clang 21, -O0 (debug), count_numbers, 3.13.0, module: -5%; Apple clang 21, -O0 (debug), server_config, 3.13.0: +36%; Apple clang 21, -O0 (debug), server_config, 3.13.0, precompiled header: -21%; Apple clang 21, -O0 (debug), server_config, 3.13.0, module: +1%; Apple clang 21, -O2, count_numbers, 3.13.0: +50%; Apple clang 21, -O2, count_numbers, 3.13.0, precompiled header: +4%; Apple clang 21, -O2, count_numbers, 3.13.0, module: +18%; Apple clang 21, -O2, server_config, 3.13.0: +44%; Apple clang 21, -O2, server_config, 3.13.0, precompiled header: +11%; Apple clang 21, -O2, server_config, 3.13.0, module: +27%; G&#8203;CC 16, -O0 (debug), count_numbers, 3.13.0: +72%; G&#8203;CC 16, -O0 (debug), count_numbers, 3.13.0, precompiled header: +8%; G&#8203;CC 16, -O0 (debug), count_numbers, 3.13.0, module: +10%; G&#8203;CC 16, -O0 (debug), server_config, 3.13.0: +52%; G&#8203;CC 16, -O0 (debug), server_config, 3.13.0, precompiled header: +11%; G&#8203;CC 16, -O0 (debug), server_config, 3.13.0, module: +13%; G&#8203;CC 16, -O2, count_numbers, 3.13.0: +62%; G&#8203;CC 16, -O2, count_numbers, 3.13.0, precompiled header: +26%; G&#8203;CC 16, -O2, count_numbers, 3.13.0, module: +24%; G&#8203;CC 16, -O2, server_config, 3.13.0: +55%; G&#8203;CC 16, -O2, server_config, 3.13.0, precompiled header: +29%; G&#8203;CC 16, -O2, server_config, 3.13.0, module: +33%.</desc>
<rect class="nj-charts-c2" x="8" y="6" width="12" height="12" rx="3"/>
<text class="nj-charts-leg" x="26" y="16.5">3.13.0</text>
<rect class="nj-charts-c1" x="97.2" y="6" width="12" height="12" rx="3"/>
<text class="nj-charts-leg" x="115.2" y="16.5">3.13.0, precompiled header</text>
<rect class="nj-charts-c3" x="350.4" y="6" width="12" height="12" rx="3"/>
<text class="nj-charts-leg" x="368.4" y="16.5">3.13.0, module</text>
<text class="nj-charts-tick" x="296.429" y="46">as fast as 3.12.0</text>
<text class="nj-charts-panel" x="8" y="68">Apple clang 21, -O0 (debug)</text>
<line class="nj-charts-grid" x1="179.286" y1="74" x2="179.286" y2="170"/>
<line class="nj-charts-grid" x1="237.857" y1="74" x2="237.857" y2="170"/>
<line class="nj-charts-grid" x1="355" y1="74" x2="355" y2="170"/>
<line class="nj-charts-grid" x1="413.571" y1="74" x2="413.571" y2="170"/>
<line class="nj-charts-grid" x1="472.143" y1="74" x2="472.143" y2="170"/>
<line class="nj-charts-grid" x1="530.714" y1="74" x2="530.714" y2="170"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="101" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M296.429 78 H409.571 Q413.571 78 413.571 82 V85 Q413.571 89 409.571 89 H296.429 Z"><title>count_numbers, Apple clang 21, -O0 (debug), 3.13.0: 1,154 ms against 826 ms with 3.12.0 (+40%)</title></path>
<text class="nj-charts-val" x="418.571" y="87.5">+40%</text>
<path class="nj-charts-c1" d="M296.429 92 H221.357 Q217.357 92 217.357 96 V99 Q217.357 103 221.357 103 H296.429 Z"><title>count_numbers, Apple clang 21, -O0 (debug), 3.13.0, precompiled header: 603 ms against 826 ms with 3.12.0 (&#8722;27%)</title></path>
<text class="nj-charts-val" x="212.357" y="101.5" text-anchor="end">&#8722;27%</text>
<path class="nj-charts-c3" d="M296.429 106 H285.786 Q281.786 106 281.786 110 V113 Q281.786 117 285.786 117 H296.429 Z"><title>count_numbers, Apple clang 21, -O0 (debug), 3.13.0, module: 784 ms against 826 ms with 3.12.0 (&#8722;5%)</title></path>
<text class="nj-charts-val" x="276.786" y="115.5" text-anchor="end">&#8722;5%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="150" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M296.429 127 H397.857 Q401.857 127 401.857 131 V134 Q401.857 138 397.857 138 H296.429 Z"><title>server_config, Apple clang 21, -O0 (debug), 3.13.0: 1,276 ms against 941 ms with 3.12.0 (+36%)</title></path>
<text class="nj-charts-val" x="406.857" y="136.5">+36%</text>
<path class="nj-charts-c1" d="M296.429 141 H238.929 Q234.929 141 234.929 145 V148 Q234.929 152 238.929 152 H296.429 Z"><title>server_config, Apple clang 21, -O0 (debug), 3.13.0, precompiled header: 740 ms against 941 ms with 3.12.0 (&#8722;21%)</title></path>
<text class="nj-charts-val" x="229.929" y="150.5" text-anchor="end">&#8722;21%</text>
<path class="nj-charts-c3" d="M296.429 155 H296.429 Q299.357 155 299.357 157.929 V163.071 Q299.357 166 296.429 166 H296.429 Z"><title>server_config, Apple clang 21, -O0 (debug), 3.13.0, module: 948 ms against 941 ms with 3.12.0 (+1%)</title></path>
<text class="nj-charts-val" x="304.357" y="164.5">+1%</text>
<text class="nj-charts-panel" x="8" y="198">Apple clang 21, -O2</text>
<line class="nj-charts-grid" x1="179.286" y1="204" x2="179.286" y2="300"/>
<line class="nj-charts-grid" x1="237.857" y1="204" x2="237.857" y2="300"/>
<line class="nj-charts-grid" x1="355" y1="204" x2="355" y2="300"/>
<line class="nj-charts-grid" x1="413.571" y1="204" x2="413.571" y2="300"/>
<line class="nj-charts-grid" x1="472.143" y1="204" x2="472.143" y2="300"/>
<line class="nj-charts-grid" x1="530.714" y1="204" x2="530.714" y2="300"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="231" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M296.429 208 H438.857 Q442.857 208 442.857 212 V215 Q442.857 219 438.857 219 H296.429 Z"><title>count_numbers, Apple clang 21, -O2, 3.13.0: 1,853 ms against 1,236 ms with 3.12.0 (+50%)</title></path>
<text class="nj-charts-val" x="447.857" y="217.5">+50%</text>
<path class="nj-charts-c1" d="M296.429 222 H304.143 Q308.143 222 308.143 226 V229 Q308.143 233 304.143 233 H296.429 Z"><title>count_numbers, Apple clang 21, -O2, 3.13.0, precompiled header: 1,289 ms against 1,236 ms with 3.12.0 (+4%)</title></path>
<text class="nj-charts-val" x="313.143" y="231.5">+4%</text>
<path class="nj-charts-c3" d="M296.429 236 H345.143 Q349.143 236 349.143 240 V243 Q349.143 247 345.143 247 H296.429 Z"><title>count_numbers, Apple clang 21, -O2, 3.13.0, module: 1,454 ms against 1,236 ms with 3.12.0 (+18%)</title></path>
<text class="nj-charts-val" x="354.143" y="245.5">+18%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="280" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M296.429 257 H421.286 Q425.286 257 425.286 261 V264 Q425.286 268 421.286 268 H296.429 Z"><title>server_config, Apple clang 21, -O2, 3.13.0: 2,184 ms against 1,516 ms with 3.12.0 (+44%)</title></path>
<text class="nj-charts-val" x="430.286" y="266.5">+44%</text>
<path class="nj-charts-c1" d="M296.429 271 H324.643 Q328.643 271 328.643 275 V278 Q328.643 282 324.643 282 H296.429 Z"><title>server_config, Apple clang 21, -O2, 3.13.0, precompiled header: 1,690 ms against 1,516 ms with 3.12.0 (+11%)</title></path>
<text class="nj-charts-val" x="333.643" y="280.5">+11%</text>
<path class="nj-charts-c3" d="M296.429 285 H371.5 Q375.5 285 375.5 289 V292 Q375.5 296 371.5 296 H296.429 Z"><title>server_config, Apple clang 21, -O2, 3.13.0, module: 1,920 ms against 1,516 ms with 3.12.0 (+27%)</title></path>
<text class="nj-charts-val" x="380.5" y="294.5">+27%</text>
<text class="nj-charts-panel" x="8" y="328">G&#8203;CC 16, -O0 (debug)</text>
<line class="nj-charts-grid" x1="179.286" y1="334" x2="179.286" y2="430"/>
<line class="nj-charts-grid" x1="237.857" y1="334" x2="237.857" y2="430"/>
<line class="nj-charts-grid" x1="355" y1="334" x2="355" y2="430"/>
<line class="nj-charts-grid" x1="413.571" y1="334" x2="413.571" y2="430"/>
<line class="nj-charts-grid" x1="472.143" y1="334" x2="472.143" y2="430"/>
<line class="nj-charts-grid" x1="530.714" y1="334" x2="530.714" y2="430"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="361" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M296.429 338 H503.286 Q507.286 338 507.286 342 V345 Q507.286 349 503.286 349 H296.429 Z"><title>count_numbers, G&#8203;CC 16, -O0 (debug), 3.13.0: 2,200 ms against 1,278 ms with 3.12.0 (+72%)</title></path>
<text class="nj-charts-val" x="512.286" y="347.5">+72%</text>
<path class="nj-charts-c1" d="M296.429 352 H315.857 Q319.857 352 319.857 356 V359 Q319.857 363 315.857 363 H296.429 Z"><title>count_numbers, G&#8203;CC 16, -O0 (debug), 3.13.0, precompiled header: 1,386 ms against 1,278 ms with 3.12.0 (+8%)</title></path>
<text class="nj-charts-val" x="324.857" y="361.5">+8%</text>
<path class="nj-charts-c3" d="M296.429 366 H321.714 Q325.714 366 325.714 370 V373 Q325.714 377 321.714 377 H296.429 Z"><title>count_numbers, G&#8203;CC 16, -O0 (debug), 3.13.0, module: 1,402 ms against 1,278 ms with 3.12.0 (+10%)</title></path>
<text class="nj-charts-val" x="330.714" y="375.5">+10%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="410" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M296.429 387 H444.714 Q448.714 387 448.714 391 V394 Q448.714 398 444.714 398 H296.429 Z"><title>server_config, G&#8203;CC 16, -O0 (debug), 3.13.0: 2,518 ms against 1,655 ms with 3.12.0 (+52%)</title></path>
<text class="nj-charts-val" x="453.714" y="396.5">+52%</text>
<path class="nj-charts-c1" d="M296.429 401 H324.643 Q328.643 401 328.643 405 V408 Q328.643 412 324.643 412 H296.429 Z"><title>server_config, G&#8203;CC 16, -O0 (debug), 3.13.0, precompiled header: 1,832 ms against 1,655 ms with 3.12.0 (+11%)</title></path>
<text class="nj-charts-val" x="333.643" y="410.5">+11%</text>
<path class="nj-charts-c3" d="M296.429 415 H330.5 Q334.5 415 334.5 419 V422 Q334.5 426 330.5 426 H296.429 Z"><title>server_config, G&#8203;CC 16, -O0 (debug), 3.13.0, module: 1,878 ms against 1,655 ms with 3.12.0 (+13%)</title></path>
<text class="nj-charts-val" x="339.5" y="424.5">+13%</text>
<text class="nj-charts-panel" x="8" y="458">G&#8203;CC 16, -O2</text>
<line class="nj-charts-grid" x1="179.286" y1="464" x2="179.286" y2="560"/>
<line class="nj-charts-grid" x1="237.857" y1="464" x2="237.857" y2="560"/>
<line class="nj-charts-grid" x1="355" y1="464" x2="355" y2="560"/>
<line class="nj-charts-grid" x1="413.571" y1="464" x2="413.571" y2="560"/>
<line class="nj-charts-grid" x1="472.143" y1="464" x2="472.143" y2="560"/>
<line class="nj-charts-grid" x1="530.714" y1="464" x2="530.714" y2="560"/>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="491" text-anchor="end">count_numbers</text>
<path class="nj-charts-c2" d="M296.429 468 H474 Q478 468 478 472 V475 Q478 479 474 479 H296.429 Z"><title>count_numbers, G&#8203;CC 16, -O2, 3.13.0: 3,419 ms against 2,108 ms with 3.12.0 (+62%)</title></path>
<text class="nj-charts-val" x="483" y="477.5">+62%</text>
<path class="nj-charts-c1" d="M296.429 482 H368.571 Q372.571 482 372.571 486 V489 Q372.571 493 368.571 493 H296.429 Z"><title>count_numbers, G&#8203;CC 16, -O2, 3.13.0, precompiled header: 2,654 ms against 2,108 ms with 3.12.0 (+26%)</title></path>
<text class="nj-charts-val" x="377.571" y="491.5">+26%</text>
<path class="nj-charts-c3" d="M296.429 496 H362.714 Q366.714 496 366.714 500 V503 Q366.714 507 362.714 507 H296.429 Z"><title>count_numbers, G&#8203;CC 16, -O2, 3.13.0, module: 2,620 ms against 2,108 ms with 3.12.0 (+24%)</title></path>
<text class="nj-charts-val" x="371.714" y="505.5">+24%</text>
<text class="nj-charts-rowlabel nj-charts-code" x="142" y="540" text-anchor="end">server_config</text>
<path class="nj-charts-c2" d="M296.429 517 H453.5 Q457.5 517 457.5 521 V524 Q457.5 528 453.5 528 H296.429 Z"><title>server_config, G&#8203;CC 16, -O2, 3.13.0: 4,302 ms against 2,775 ms with 3.12.0 (+55%)</title></path>
<text class="nj-charts-val" x="462.5" y="526.5">+55%</text>
<path class="nj-charts-c1" d="M296.429 531 H377.357 Q381.357 531 381.357 535 V538 Q381.357 542 377.357 542 H296.429 Z"><title>server_config, G&#8203;CC 16, -O2, 3.13.0, precompiled header: 3,583 ms against 2,775 ms with 3.12.0 (+29%)</title></path>
<text class="nj-charts-val" x="386.357" y="540.5">+29%</text>
<path class="nj-charts-c3" d="M296.429 545 H389.071 Q393.071 545 393.071 549 V552 Q393.071 556 389.071 556 H296.429 Z"><title>server_config, G&#8203;CC 16, -O2, 3.13.0, module: 3,677 ms against 2,775 ms with 3.12.0 (+33%)</title></path>
<text class="nj-charts-val" x="398.071" y="554.5">+33%</text>
<line class="nj-charts-ref" x1="296.429" y1="52" x2="296.429" y2="574"/>
<text class="nj-charts-tick" x="179.286" y="590">&#8722;40%</text>
<text class="nj-charts-tick" x="237.857" y="590">&#8722;20%</text>
<text class="nj-charts-tick" x="296.429" y="590">0</text>
<text class="nj-charts-tick" x="355" y="590">+20%</text>
<text class="nj-charts-tick" x="413.571" y="590">+40%</text>
<text class="nj-charts-tick" x="472.143" y="590">+60%</text>
<text class="nj-charts-tick" x="530.714" y="590">+80%</text>
<text class="nj-charts-tick" x="355" y="608">compile time compared with 3.12.0, less is better</text>
</svg>

</div>

<p class="nj-caption" markdown>How much longer or shorter each program takes to compile than with 3.12.0, less is
better: Apple clang 21 and GCC 16.2, CPU time of the compiler, mean of two medians of 5 interleaved runs, C++20, Apple
M1 Max. The one-off cost of building the precompiled header or the module is not included. Hover over a bar for the time
in milliseconds; [Appendix G](#g-how-we-measured) has all times, the programs, and the commands.</p>

3.13.0 takes 36–72% longer to compile these programs. A good part of that is reading the header, and a precompiled
header or a module does that once instead of in every translation unit:

- **In debug builds,** which are what you wait for while you edit, a precompiled 3.13.0 compiles faster than 3.12.0 with
  Apple clang, and within 8–11% of it with GCC.
- **In optimized builds,** less of the increase goes away, because the optimizer still works through all the code a
  program instantiates. A precompiled header or a module wins back 40–91% of it.
- **The one-off cost** is 0.9 s (Apple clang) or 2.3 s (GCC) to build the precompiled header, and 1.4 s or 2.4 s to
  build the module, once per set of compiler flags. A precompiled header pays for itself after two to four translation
  units, a module after three to six.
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
  keys;
- [@Krishna221308](https://github.com/Krishna221308) simplified the mask of the word-at-a-time string scans;
- [@chaosreload](https://github.com/chaosreload) added an ASCII skip to the UTF-8 checks of strings;
- [@santhiprakash](https://github.com/santhiprakash) made reading large `ordered_json` objects from binary formats
  linear;
- [@yss25](https://github.com/yss25) reused string storage in `json_view::get_to`, unescaped JSON Pointer tokens in
  place, and sped up `count()`, `back()` and unordered maps of views;
- [@jarchit27](https://github.com/jarchit27) made the editor's `set` and `erase` reuse the object hash index.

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
| `json::parse()` of `twitter.json` | 3.23 ms | 0.865 ms | 3.7× | 2.9× |
| `json::parse()` of `citm_catalog.json` | 7.33 ms | 1.42 ms | 5.2× | 4.2× |
| `json::parse()` of `canada.json` | 15.1 ms | 3.74 ms | 4.0× | 7.2× |
| `json::parse()` of `canada.json`, indented by 4 spaces | 34.0 ms | 4.55 ms | 7.5× | 8.7× |
| `ordered_json::parse()` of `citm_catalog.json` | 11.0 ms | 1.31 ms | 8.4× | 8.3× |
| `json::parse()` of `twitter.json` from an `std::ifstream` | 3.39 ms | 1.39 ms | 2.4× | 2.3× |
| `json::parse()` of `citm_catalog.json` from a `FILE*` | 34.8 ms | 2.36 ms | 14.8× | 16.2× |
| `json::accept()` of `citm_catalog.json` | 6.44 ms | 0.473 ms | 13.6× | 14.5× |
| `dump()` of `twitter.json` | 1.41 ms | 0.200 ms | 7.0× | 6.5× |
| `dump()` of `canada.json` | 6.78 ms | 2.24 ms | 3.0× | 3.6× |
| `dump(4)` of `citm_catalog.json` | 1.94 ms | 0.403 ms | 4.8× | 4.3× |
| `to_cbor()` of `twitter.json` | 0.639 ms | 0.144 ms | 4.4× | 6.7× |
| `from_cbor()` of `twitter.json` from memory | 3.07 ms | 0.870 ms | 3.5× | 3.1× |
| `from_cbor()` of `twitter.json` from a `FILE*` | 9.98 ms | 1.09 ms | 9.1× | 8.4× |
| `diff()` of `canada.json` with every eighth scalar changed | 38.6 ms | 3.74 ms | 10.3× | 11.0× |
| iterating over every value of `canada.json` | 0.877 ms | 0.448 ms | 1.96× | 1.81× |
| copying `citm_catalog.json` and destroying the copy | 1.63 ms | 1.47 ms | 1.11× | 1.07× |
| `==` of `citm_catalog.json` and a copy | 0.261 ms | 0.258 ms | 1.01× | 0.98× |

<p class="nj-table-caption" markdown>Time per call with 3.12.0 and 3.13.0, Google Benchmark suite on an Apple M1 Max,
median of 12 runs; the speedup is the old time divided by the new one. The Intel column is the speedup on the Intel
MacBook Pro of [Appendix G](#g-how-we-measured). The parse rows do not include destroying the result (the suite pauses
the timer for that).</p>

??? info "All 184 benchmarks of the suite"

    | benchmark | 3.12.0 | 3.13.0 | speedup | Intel |
    | --- | --: | --: | --: | --: |
    | `Accept/canada` | 12.8 ms | 1.29 ms | 9.90× | 28.0× |
    | `Accept/citm_catalog` | 6.44 ms | 473 µs | 13.6× | 14.5× |
    | `Accept/floats` | 114 ms | 17.2 ms | 6.63× | 15.9× |
    | `Accept/jeopardy` | 219 ms | 28.1 ms | 7.79× | 11.5× |
    | `Accept/signed_ints` | 116 ms | 23.2 ms | 4.98× | 6.33× |
    | `Accept/small_signed_ints` | 56.7 ms | 13.4 ms | 4.24× | 5.87× |
    | `Accept/twitter` | 2.49 ms | 232 µs | 10.7× | 13.9× |
    | `Accept/unsigned_ints` | 115 ms | 23.1 ms | 4.97× | 6.67× |
    | `BinaryToCbor/1024` | 313 ns | 107 ns | 2.92× | 3.77× |
    | `BinaryToCbor/128` | 256 ns | 116 ns | 2.20× | 2.28× |
    | `BinaryToCbor/16384` | 979 ns | 417 ns | 2.35× | 3.53× |
    | `BinaryToCbor/16` | 248 ns | 49.7 ns | 4.98× | 6.32× |
    | `BinaryToCbor/2048` | 342 ns | 126 ns | 2.71× | 3.69× |
    | `BinaryToCbor/256` | 279 ns | 91.3 ns | 3.06× | 3.28× |
    | `BinaryToCbor/32768` | 1.60 µs | 857 ns | 1.87× | 2.16× |
    | `BinaryToCbor/32` | 251 ns | 50.7 ns | 4.96× | 6.11× |
    | `BinaryToCbor/4096` | 407 ns | 172 ns | 2.37× | 3.55× |
    | `BinaryToCbor/512` | 309 ns | 101 ns | 3.05× | 2.97× |
    | `BinaryToCbor/64` | 255 ns | 84.7 ns | 3.01× | 3.77× |
    | `BinaryToCbor/8192` | 531 ns | 251 ns | 2.11× | 3.38× |
    | `BinaryToCbor/8` | 245 ns | 49.5 ns | 4.96× | 6.11× |
    | `Copy/canada` | 3.69 ms | 2.91 ms | 1.27× | 1.16× |
    | `Copy/citm_catalog` | 1.63 ms | 1.47 ms | 1.11× | 1.07× |
    | `Copy/twitter` | 811 µs | 735 µs | 1.10× | 1.08× |
    | `CopyAssign/canada` | 3.73 ms | 2.96 ms | 1.26× | 1.17× |
    | `CopyAssign/citm_catalog` | 1.66 ms | 1.52 ms | 1.10× | 1.11× |
    | `CopyAssign/twitter` | 816 µs | 758 µs | 1.08× | 1.07× |
    | `CopyOnly/canada` | 1.54 ms | 1.54 ms | 1.00× | 0.975× |
    | `CopyOnly/citm_catalog` | 752 µs | 795 µs | 0.946× | 0.942× |
    | `CopyOnly/twitter` | 406 µs | 406 µs | 1.00× | 1.01× |
    | `CopyRing/canada` | 3.73 ms | 2.95 ms | 1.26× | 1.18× |
    | `CopyRing/citm_catalog` | 1.72 ms | 1.58 ms | 1.09× | 1.15× |
    | `CopyRing/twitter` | 870 µs | 800 µs | 1.09× | 1.09× |
    | `DestroyOnly/canada` | 2.15 ms | 1.39 ms | 1.55× | 1.35× |
    | `DestroyOnly/citm_catalog` | 889 µs | 685 µs | 1.30× | 1.18× |
    | `DestroyOnly/twitter` | 403 µs | 327 µs | 1.23× | 1.14× |
    | `Diff/canada` | 38.6 ms | 3.74 ms | 10.3× | 11.0× |
    | `Diff/citm_catalog` | 6.85 ms | 1.10 ms | 6.24× | 7.97× |
    | `Diff/twitter` | 4.91 ms | 646 µs | 7.60× | 8.98× |
    | `Dump/canada / -` | 6.78 ms | 2.24 ms | 3.03× | 3.63× |
    | `Dump/canada / 4` | 9.00 ms | 2.99 ms | 3.02× | 3.07× |
    | `Dump/citm_catalog / -` | 1.39 ms | 281 µs | 4.95× | 4.28× |
    | `Dump/citm_catalog / 4` | 1.94 ms | 403 µs | 4.81× | 4.31× |
    | `Dump/floats / -` | 63.9 ms | 23.6 ms | 2.71× | 2.73× |
    | `Dump/floats / 4` | 72.3 ms | 24.5 ms | 2.94× | 2.89× |
    | `Dump/jeopardy / -` | 203 ms | 30.1 ms | 6.74× | 4.80× |
    | `Dump/jeopardy / 4` | 221 ms | 33.7 ms | 6.56× | 3.34× |
    | `Dump/signed_ints / -` | 23.9 ms | 10.5 ms | 2.27× | 1.69× |
    | `Dump/signed_ints / 4` | 32.4 ms | 11.0 ms | 2.93× | 2.31× |
    | `Dump/small_signed_ints / -` | 18.0 ms | 7.93 ms | 2.27× | 1.82× |
    | `Dump/small_signed_ints / 4` | 25.3 ms | 8.53 ms | 2.97× | 2.47× |
    | `Dump/twitter / -` | 1.41 ms | 200 µs | 7.04× | 6.47× |
    | `Dump/twitter / 4` | 1.60 ms | 229 µs | 6.97× | 6.16× |
    | `Dump/unsigned_ints / -` | 23.8 ms | 7.81 ms | 3.05× | 1.88× |
    | `Dump/unsigned_ints / 4` | 32.0 ms | 8.28 ms | 3.87× | 2.59× |
    | `Equal/canada` | 458 µs | 340 µs | 1.35× | 1.10× |
    | `Equal/citm_catalog` | 261 µs | 258 µs | 1.01× | 0.984× |
    | `Equal/twitter` | 138 µs | 129 µs | 1.07× | 1.10× |
    | `Flatten/canada` | 28.7 ms | 11.2 ms | 2.57× | 2.64× |
    | `Flatten/citm_catalog` | 6.46 ms | 3.02 ms | 2.14× | 2.49× |
    | `Flatten/twitter` | 3.52 ms | 2.05 ms | 1.72× | 2.20× |
    | `FlattenOrdered/citm_catalog` | 255 ms | 1.40 ms | 183× | 209× |
    | `FlattenOrdered/twitter` | 49.9 ms | 877 µs | 56.9× | 55.5× |
    | `FromBinaryBuffer/bjdata / canada` | 8.13 ms | 4.25 ms | 1.92× | 2.01× |
    | `FromBinaryBuffer/bjdata / twitter` | 3.14 ms | 885 µs | 3.55× | 3.04× |
    | `FromBinaryBuffer/bjdata_optimized / canada` | 8.58 ms | 2.44 ms | 3.52× | 3.53× |
    | `FromBinaryBuffer/bjdata_optimized / twitter` | 3.15 ms | 879 µs | 3.59× | 3.13× |
    | `FromBinaryBuffer/bson / canada` | 9.32 ms | 4.58 ms | 2.04× | 2.13× |
    | `FromBinaryBuffer/bson / citm_catalog` | 3.89 ms | 1.70 ms | 2.29× | 2.68× |
    | `FromBinaryBuffer/bson / twitter` | 3.11 ms | 935 µs | 3.33× | 3.16× |
    | `FromBinaryBuffer/cbor / canada` | 8.31 ms | 2.11 ms | 3.93× | 3.84× |
    | `FromBinaryBuffer/cbor / citm_catalog` | 3.70 ms | 1.32 ms | 2.81× | 3.00× |
    | `FromBinaryBuffer/cbor / floats` | 29.2 ms | 5.41 ms | 5.40× | 3.85× |
    | `FromBinaryBuffer/cbor / jeopardy` | 360 ms | 99.3 ms | 3.62× | 3.70× |
    | `FromBinaryBuffer/cbor / signed_ints` | 36.0 ms | 9.74 ms | 3.70× | 2.52× |
    | `FromBinaryBuffer/cbor / twitter` | 3.07 ms | 870 µs | 3.52× | 3.07× |
    | `FromBinaryBuffer/msgpack / canada` | 8.28 ms | 2.10 ms | 3.95× | 3.90× |
    | `FromBinaryBuffer/msgpack / citm_catalog` | 3.70 ms | 1.29 ms | 2.87× | 3.06× |
    | `FromBinaryBuffer/msgpack / jeopardy` | 357 ms | 95.0 ms | 3.75× | 3.84× |
    | `FromBinaryBuffer/msgpack / twitter` | 3.06 ms | 846 µs | 3.61× | 3.20× |
    | `FromBinaryBuffer/ubjson / canada` | 8.15 ms | 4.24 ms | 1.92× | 2.08× |
    | `FromBinaryBuffer/ubjson / citm_catalog` | 3.82 ms | 1.64 ms | 2.32× | 2.52× |
    | `FromBinaryBuffer/ubjson / jeopardy` | 367 ms | 100 ms | 3.66× | 3.65× |
    | `FromBinaryBuffer/ubjson / twitter` | 3.15 ms | 881 µs | 3.57× | 3.04× |
    | `FromBinaryBuffer/ubjson_optimized / canada` | 8.44 ms | 2.40 ms | 3.52× | 3.54× |
    | `FromBinaryBuffer/ubjson_optimized / twitter` | 3.15 ms | 868 µs | 3.63× | 3.11× |
    | `FromBinaryFile/bjdata / twitter` | 10.5 ms | 1.49 ms | 7.05× | 7.28× |
    | `FromBinaryFile/bson / twitter` | 10.2 ms | 1.26 ms | 8.09× | 8.09× |
    | `FromBinaryFile/cbor / canada` | 14.4 ms | 2.47 ms | 5.84× | 5.72× |
    | `FromBinaryFile/cbor / twitter` | 9.98 ms | 1.09 ms | 9.12× | 8.43× |
    | `FromBinaryFile/ubjson / canada` | 13.7 ms | 6.46 ms | 2.11× | 2.50× |
    | `FromBinaryFile/ubjson / twitter` | 10.5 ms | 1.49 ms | 7.03× | 7.25× |
    | `FromBinaryShape/containers / bjdata` | 14.4 ms | 7.05 ms | 2.04× | 2.00× |
    | `FromBinaryShape/containers / bson` | 17.2 ms | 7.83 ms | 2.20× | 2.13× |
    | `FromBinaryShape/containers / cbor` | 13.8 ms | 4.01 ms | 3.45× | 3.42× |
    | `FromBinaryShape/containers / msgpack` | 13.8 ms | 3.93 ms | 3.52× | 3.45× |
    | `FromBinaryShape/containers / ubjson_optimized` | 14.9 ms | 4.53 ms | 3.29× | 3.19× |
    | `FromBinaryShape/containers / ubjson` | 14.4 ms | 7.15 ms | 2.01× | 2.00× |
    | `FromBinaryShape/nested / bjdata` | 95.5 µs | 38.3 µs | 2.50× | 2.56× |
    | `FromBinaryShape/nested / bson` | 102 µs | 43.3 µs | 2.35× | 2.49× |
    | `FromBinaryShape/nested / cbor` | 93.8 µs | 35.4 µs | 2.65× | 2.59× |
    | `FromBinaryShape/nested / msgpack` | 91.3 µs | 35.2 µs | 2.60× | 2.60× |
    | `FromBinaryShape/nested / ubjson` | 95.3 µs | 38.2 µs | 2.49× | 2.56× |
    | `FromBinaryShape/scalars / bjdata` | 24.8 ms | 11.5 ms | 2.16× | 2.18× |
    | `FromBinaryShape/scalars / cbor` | 25.7 ms | 5.60 ms | 4.58× | 3.84× |
    | `FromBinaryShape/scalars / msgpack` | 24.5 ms | 5.43 ms | 4.52× | 3.72× |
    | `FromBinaryShape/scalars / ubjson` | 24.8 ms | 11.5 ms | 2.15× | 1.97× |
    | `FromBinaryShape/singles / msgpack` | 9.86 ms | 3.94 ms | 2.51× | 2.69× |
    | `FromBinaryShape/singles / cbor` | 9.81 ms | 3.96 ms | 2.48× | 2.64× |
    | `FromCborChunkedString/10000 chunks` | 90.8 µs | 61.5 µs | 1.48× | 1.60× |
    | `FromMsgpack/canada` | 14.3 ms | 2.38 ms | 6.03× | 5.73× |
    | `FromMsgpack/citm_catalog` | 9.02 ms | 1.66 ms | 5.44× | 5.74× |
    | `FromMsgpack/floats` | 59.7 ms | 28.5 ms | 2.10× | 2.84× |
    | `FromMsgpack/jeopardy` | 1.14 s | 115 ms | 9.93× | 10.2× |
    | `FromMsgpack/signed_ints` | 63.5 ms | 32.8 ms | 1.94× | 2.51× |
    | `FromMsgpack/small_signed_ints` | 63.2 ms | 33.7 ms | 1.88× | 2.44× |
    | `FromMsgpack/twitter` | 9.92 ms | 1.00 ms | 9.88× | 8.68× |
    | `FromMsgpack/unsigned_ints` | 56.5 ms | 27.9 ms | 2.02× | 2.86× |
    | `GetArray<std::array<int, 1000>>` | 2.24 µs | 646 ns | 3.47× | 3.95× |
    | `GetArray<std::deque<int>>` | 8.21 µs | 1.17 µs | 7.05× | 3.25× |
    | `GetArray<std::set<int>>` | 59.3 µs | 41.9 µs | 1.42× | 1.33× |
    | `GetArray<std::vector<int>>` | 6.70 µs | 672 ns | 9.98× | 5.11× |
    | `GetMap/citm_catalog` | 3.41 ms | 2.43 ms | 1.40× | 1.42× |
    | `GetVectorDouble/floats` | 6.73 ms | 651 µs | 10.3× | 3.07× |
    | `GetVectorInt/signed_ints` | 8.03 ms | 3.47 ms | 2.31× | 2.11× |
    | `Iterate/canada` | 877 µs | 448 µs | 1.96× | 1.81× |
    | `Iterate/citm_catalog` | 300 µs | 156 µs | 1.92× | 1.64× |
    | `Iterate/twitter` | 89.1 µs | 56.9 µs | 1.57× | 1.34× |
    | `JsonPointerAt/citm_catalog` | 1.85 ms | 1.14 ms | 1.63× | 1.48× |
    | `JsonPointerAt/twitter` | 795 µs | 585 µs | 1.36× | 1.06× |
    | `JsonPointerContains/citm_catalog` | 2.73 ms | 1.25 ms | 2.18× | 2.43× |
    | `JsonPointerContains/twitter` | 1.32 ms | 610 µs | 2.17× | 1.96× |
    | `JsonPointerParse/citm_catalog` | 5.77 ms | 2.20 ms | 2.62× | 3.70× |
    | `JsonPointerParse/twitter` | 2.49 ms | 1.00 ms | 2.48× | 3.21× |
    | `JsonPointerToString/citm_catalog` | 6.61 ms | 1.91 ms | 3.46× | 4.58× |
    | `JsonPointerToString/twitter` | 2.15 ms | 817 µs | 2.63× | 2.74× |
    | `ParseFILE/canada` | 52.9 ms | 5.97 ms | 8.86× | 11.7× |
    | `ParseFILE/citm_catalog` | 34.8 ms | 2.36 ms | 14.8× | 16.2× |
    | `ParseFILE/twitter` | 13.7 ms | 1.36 ms | 10.1× | 10.2× |
    | `ParseFile/canada` | 17.4 ms | 6.16 ms | 2.83× | 4.83× |
    | `ParseFile/citm_catalog` | 7.91 ms | 2.57 ms | 3.08× | 3.00× |
    | `ParseFile/floats` | 130 ms | 49.4 ms | 2.62× | 5.79× |
    | `ParseFile/jeopardy` | 328 ms | 158 ms | 2.08× | 2.24× |
    | `ParseFile/signed_ints` | 128 ms | 47.0 ms | 2.71× | 3.51× |
    | `ParseFile/small_signed_ints` | 64.1 ms | 33.1 ms | 1.94× | 2.63× |
    | `ParseFile/twitter` | 3.39 ms | 1.39 ms | 2.44× | 2.34× |
    | `ParseFile/unsigned_ints` | 124 ms | 46.6 ms | 2.65× | 3.52× |
    | `ParseIndented/canada / 4` | 34.0 ms | 4.55 ms | 7.46× | 8.68× |
    | `ParseIndented/citm_catalog / 4` | 7.24 ms | 1.42 ms | 5.10× | 4.17× |
    | `ParseIndented/jeopardy / 4` | 337 ms | 111 ms | 3.05× | 2.91× |
    | `ParseIndented/twitter / 4` | 3.62 ms | 919 µs | 3.94× | 2.83× |
    | `ParseStreamValues/ndjson` | 7.12 ms | 3.72 ms | 1.91× | 2.06× |
    | `ParseStreamValues/numbers` | 1.90 ms | 387 µs | 4.89× | 6.16× |
    | `ParseString/canada` | 15.1 ms | 3.74 ms | 4.05× | 7.16× |
    | `ParseString/citm_catalog` | 7.33 ms | 1.42 ms | 5.16× | 4.22× |
    | `ParseString/floats` | 120 ms | 24.7 ms | 4.84× | 9.77× |
    | `ParseString/jeopardy` | 306 ms | 107 ms | 2.87× | 2.87× |
    | `ParseString/signed_ints` | 121 ms | 28.9 ms | 4.17× | 4.23× |
    | `ParseString/small_signed_ints` | 60.8 ms | 17.8 ms | 3.41× | 3.66× |
    | `ParseString/twitter` | 3.23 ms | 865 µs | 3.74× | 2.92× |
    | `ParseString/unsigned_ints` | 120 ms | 28.5 ms | 4.20× | 4.91× |
    | `ParseStringOrdered/canada` | 15.2 ms | 3.79 ms | 4.01× | 7.11× |
    | `ParseStringOrdered/citm_catalog` | 11.0 ms | 1.31 ms | 8.40× | 8.33× |
    | `ParseStringOrdered/jeopardy` | 365 ms | 94.7 ms | 3.86× | 4.06× |
    | `ParseStringOrdered/twitter` | 4.40 ms | 737 µs | 5.97× | 7.05× |
    | `Patch/canada` | 10.1 ms | 3.41 ms | 2.96× | 2.47× |
    | `Patch/citm_catalog` | 2.55 ms | 1.63 ms | 1.57× | 1.41× |
    | `Patch/twitter` | 1.49 ms | 872 µs | 1.71× | 1.48× |
    | `SaxParse/canada` | 12.9 ms | 2.54 ms | 5.06× | 11.8× |
    | `SaxParse/citm_catalog` | 6.45 ms | 665 µs | 9.70× | 9.14× |
    | `SaxParse/twitter` | 2.50 ms | 337 µs | 7.40× | 8.14× |
    | `ToCbor/canada` | 1.38 ms | 550 µs | 2.52× | 2.28× |
    | `ToCbor/citm_catalog` | 1.03 ms | 257 µs | 4.00× | 5.72× |
    | `ToCbor/floats` | 8.98 ms | 1.84 ms | 4.87× | 2.60× |
    | `ToCbor/jeopardy` | 71.7 ms | 21.0 ms | 3.41× | 3.17× |
    | `ToCbor/signed_ints` | 11.5 ms | 2.74 ms | 4.18× | 2.27× |
    | `ToCbor/small_signed_ints` | 10.3 ms | 2.38 ms | 4.33× | 3.08× |
    | `ToCbor/twitter` | 639 µs | 144 µs | 4.44× | 6.68× |
    | `ToCbor/unsigned_ints` | 8.07 ms | 2.75 ms | 2.94× | 1.79× |
    | `ToJsonStrings/copy` | 5.90 ms | 5.59 ms | 1.05× | 1.05× |
    | `ToJsonStrings/move` | 5.90 ms | 3.05 ms | 1.93× | 1.79× |
    | `Unflatten/canada` | 41.2 ms | 10.9 ms | 3.79× | 4.35× |
    | `Unflatten/citm_catalog` | 9.81 ms | 3.59 ms | 2.73× | 3.27× |
    | `Unflatten/twitter` | 4.64 ms | 2.24 ms | 2.08× | 2.37× |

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
<desc id="nj-blog-tl-accept_twitter-d">accept() twitter.json: speedup over 3.12.0 at each of 424 commits, ending at 10x. Labeled steps, by theme: 4, 1, 4, 4, 2, 2, 1.</desc>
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
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.1 45.4,208.1 45.4,207.9 46.0,207.9 46.0,208.0 46.7,208.0 46.7,207.8 47.4,207.8 47.4,207.9 48.1,207.9 48.1,208.0 48.7,208.0 48.7,208.1 49.4,208.1 49.4,208.3 50.1,208.3 50.1,207.3 50.8,207.3 50.8,207.9 51.4,207.9 51.4,208.1 52.1,208.1 52.1,208.0 52.8,208.0 52.8,207.9 53.5,207.9 53.5,207.8 54.1,207.8 54.1,207.9 54.8,207.9 54.8,207.9 55.5,207.9 55.5,207.8 56.2,207.8 56.2,208.1 56.8,208.1 56.8,207.4 57.5,207.4 57.5,208.0 58.2,208.0 58.2,208.0 58.9,208.0 58.9,207.8 59.6,207.8 59.6,207.9 60.2,207.9 60.2,208.0 60.9,208.0 60.9,207.4 61.6,207.4 61.6,207.9 62.3,207.9 62.3,207.7 62.9,207.7 62.9,207.8 63.6,207.8 63.6,208.0 64.3,208.0 64.3,208.0 65.0,208.0 65.0,207.5 65.6,207.5 65.6,207.8 66.3,207.8 66.3,207.7 67.0,207.7 67.0,207.8 67.7,207.8 67.7,208.1 68.3,208.1 68.3,207.8 69.0,207.8 69.0,207.3 69.7,207.3 69.7,207.9 70.4,207.9 70.4,207.4 71.0,207.4 71.0,207.8 71.7,207.8 71.7,207.5 72.4,207.5 72.4,208.1 73.1,208.1 73.1,207.7 73.7,207.7 73.7,207.7 74.4,207.7 74.4,208.1 75.1,208.1 75.1,208.2 75.8,208.2 75.8,207.9 76.5,207.9 76.5,207.8 77.1,207.8 77.1,207.9 77.8,207.9 77.8,207.9 78.5,207.9 78.5,207.6 79.2,207.6 79.2,207.9 79.8,207.9 79.8,207.9 80.5,207.9 80.5,208.0 81.2,208.0 81.2,197.9 81.9,197.9 81.9,198.5 82.5,198.5 82.5,198.7 83.2,198.7 83.2,198.3 83.9,198.3 83.9,198.7 84.6,198.7 84.6,198.0 85.2,198.0 85.2,198.0 85.9,198.0 85.9,198.5 86.6,198.5 86.6,198.3 87.3,198.3 87.3,198.4 87.9,198.4 87.9,198.7 88.6,198.7 88.6,198.0 89.3,198.0 89.3,198.4 90.0,198.4 90.0,198.5 90.7,198.5 90.7,198.7 91.3,198.7 91.3,198.5 92.0,198.5 92.0,198.5 92.7,198.5 92.7,198.4 93.4,198.4 93.4,198.9 94.0,198.9 94.0,198.3 94.7,198.3 94.7,198.5 95.4,198.5 95.4,199.2 96.1,199.2 96.1,198.8 96.7,198.8 96.7,197.9 97.4,197.9 97.4,198.0 98.1,198.0 98.1,198.4 98.8,198.4 98.8,198.7 99.4,198.7 99.4,198.7 100.1,198.7 100.1,198.7 100.8,198.7 100.8,197.9 101.5,197.9 101.5,197.8 102.1,197.8 102.1,198.3 102.8,198.3 102.8,198.5 103.5,198.5 103.5,198.9 104.2,198.9 104.2,198.0 104.9,198.0 104.9,198.3 105.5,198.3 105.5,198.6 106.2,198.6 106.2,198.4 106.9,198.4 106.9,198.6 107.6,198.6 107.6,197.1 108.2,197.1 108.2,198.2 108.9,198.2 108.9,198.3 109.6,198.3 109.6,198.1 110.3,198.1 110.3,198.0 110.9,198.0 110.9,198.0 111.6,198.0 111.6,198.3 112.3,198.3 112.3,198.3 113.0,198.3 113.0,198.1 113.6,198.1 113.6,198.5 114.3,198.5 114.3,198.0 115.0,198.0 115.0,198.0 115.7,198.0 115.7,159.4 116.3,159.4 116.3,159.2 117.0,159.2 117.0,158.7 117.7,158.7 117.7,158.5 118.4,158.5 118.4,159.3 119.0,159.3 119.0,158.9 119.7,158.9 119.7,158.8 120.4,158.8 120.4,159.2 121.1,159.2 121.1,159.3 121.8,159.3 121.8,159.4 122.4,159.4 122.4,158.6 123.1,158.6 123.1,159.3 123.8,159.3 123.8,158.8 124.5,158.8 124.5,159.3 125.1,159.3 125.1,158.4 125.8,158.4 125.8,159.3 126.5,159.3 126.5,158.4 127.2,158.4 127.2,159.3 127.8,159.3 127.8,159.2 128.5,159.2 128.5,158.5 129.2,158.5 129.2,158.8 129.9,158.8 129.9,158.8 130.5,158.8 130.5,159.6 131.2,159.6 131.2,159.2 131.9,159.2 131.9,158.7 132.6,158.7 132.6,159.3 133.2,159.3 133.2,158.5 133.9,158.5 133.9,158.8 134.6,158.8 134.6,158.5 135.3,158.5 135.3,158.4 136.0,158.4 136.0,157.9 136.6,157.9 136.6,159.2 137.3,159.2 137.3,157.9 138.0,157.9 138.0,159.1 138.7,159.1 138.7,159.0 139.3,159.0 139.3,158.7 140.0,158.7 140.0,159.0 140.7,159.0 140.7,158.5 141.4,158.5 141.4,158.1 142.0,158.1 142.0,157.9 142.7,157.9 142.7,158.0 143.4,158.0 143.4,158.4 144.1,158.4 144.1,158.2 144.7,158.2 144.7,158.4 145.4,158.4 145.4,158.5 146.1,158.5 146.1,158.5 146.8,158.5 146.8,158.1 147.4,158.1 147.4,158.8 148.1,158.8 148.1,158.3 148.8,158.3 148.8,158.8 149.5,158.8 149.5,158.5 150.2,158.5 150.2,158.3 150.8,158.3 150.8,157.8 151.5,157.8 151.5,158.2 152.2,158.2 152.2,158.2 152.9,158.2 152.9,158.3 153.5,158.3 153.5,157.2 154.2,157.2 154.2,157.5 154.9,157.5 154.9,157.5 155.6,157.5 155.6,157.8 156.2,157.8 156.2,158.4 156.9,158.4 156.9,158.2 157.6,158.2 157.6,158.1 158.3,158.1 158.3,157.7 158.9,157.7 158.9,157.9 159.6,157.9 159.6,157.5 160.3,157.5 160.3,157.3 161.0,157.3 161.0,158.6 161.6,158.6 161.6,158.2 162.3,158.2 162.3,157.9 163.0,157.9 163.0,158.1 163.7,158.1 163.7,157.3 164.3,157.3 164.3,157.7 165.0,157.7 165.0,158.1 165.7,158.1 165.7,157.9 166.4,157.9 166.4,158.5 167.1,158.5 167.1,157.3 167.7,157.3 167.7,157.8 168.4,157.8 168.4,158.2 169.1,158.2 169.1,157.7 169.8,157.7 169.8,158.3 170.4,158.3 170.4,157.3 171.1,157.3 171.1,158.4 171.8,158.4 171.8,157.9 172.5,157.9 172.5,158.1 173.1,158.1 173.1,157.4 173.8,157.4 173.8,158.0 174.5,158.0 174.5,157.0 175.2,157.0 175.2,157.9 175.8,157.9 175.8,157.6 176.5,157.6 176.5,158.0 177.2,158.0 177.2,158.1 177.9,158.1 177.9,157.9 178.5,157.9 178.5,158.5 179.2,158.5 179.2,158.9 179.9,158.9 179.9,158.7 180.6,158.7 180.6,157.4 181.3,157.4 181.3,157.6 181.9,157.6 181.9,157.7 182.6,157.7 182.6,157.8 183.3,157.8 183.3,158.2 184.0,158.2 184.0,157.8 184.6,157.8 184.6,158.1 185.3,158.1 185.3,158.1 186.0,158.1 186.0,158.5 186.7,158.5 186.7,157.4 187.3,157.4 187.3,158.6 188.0,158.6 188.0,157.4 188.7,157.4 188.7,158.6 189.4,158.6 189.4,158.2 190.0,158.2 190.0,157.9 190.7,157.9 190.7,158.3 191.4,158.3 191.4,157.4 192.1,157.4 192.1,159.3 192.7,159.3 192.7,153.4 193.4,153.4 193.4,153.7 194.1,153.7 194.1,153.7 194.8,153.7 194.8,154.1 195.5,154.1 195.5,154.0 196.1,154.0 196.1,153.9 196.8,153.9 196.8,153.9 197.5,153.9 197.5,153.9 198.2,153.9 198.2,154.3 198.8,154.3 198.8,153.7 199.5,153.7 199.5,153.4 200.2,153.4 200.2,153.6 200.9,153.6 200.9,154.7 201.5,154.7 201.5,154.4 202.2,154.4 202.2,154.4 202.9,154.4 202.9,153.9 203.6,153.9 203.6,154.0 204.2,154.0 204.2,154.1 204.9,154.1 204.9,154.7 205.6,154.7 205.6,154.1 206.3,154.1 206.3,154.1 206.9,154.1 206.9,154.4 207.6,154.4 207.6,154.3 208.3,154.3 208.3,154.0 209.0,154.0 209.0,154.5 209.7,154.5 209.7,141.0 210.3,141.0 210.3,136.5 211.0,136.5 211.0,136.3 211.7,136.3 211.7,133.5 212.4,133.5 212.4,132.5 213.0,132.5 213.0,132.4 213.7,132.4 213.7,133.4 214.4,133.4 214.4,133.4 215.1,133.4 215.1,133.6 215.7,133.6 215.7,133.7 216.4,133.7 216.4,133.2 217.1,133.2 217.1,133.2 217.8,133.2 217.8,133.4 218.4,133.4 218.4,133.8 219.1,133.8 219.1,132.9 219.8,132.9 219.8,133.5 220.5,133.5 220.5,133.0 221.1,133.0 221.1,133.3 221.8,133.3 221.8,133.4 222.5,133.4 222.5,132.5 223.2,132.5 223.2,133.0 223.8,133.0 223.8,133.6 224.5,133.6 224.5,133.2 225.2,133.2 225.2,132.5 225.9,132.5 225.9,133.0 226.6,133.0 226.6,133.6 227.2,133.6 227.2,132.5 227.9,132.5 227.9,132.9 228.6,132.9 228.6,133.2 229.3,133.2 229.3,133.3 229.9,133.3 229.9,132.5 230.6,132.5 230.6,133.5 231.3,133.5 231.3,133.5 232.0,133.5 232.0,132.8 232.6,132.8 232.6,133.0 233.3,133.0 233.3,132.2 234.0,132.2 234.0,132.5 234.7,132.5 234.7,126.4 235.3,126.4 235.3,124.8 236.0,124.8 236.0,124.8 236.7,124.8 236.7,124.6 237.4,124.6 237.4,124.0 238.0,124.0 238.0,124.4 238.7,124.4 238.7,124.3 239.4,124.3 239.4,124.4 240.1,124.4 240.1,124.6 240.8,124.6 240.8,124.9 241.4,124.9 241.4,124.9 242.1,124.9 242.1,123.8 242.8,123.8 242.8,124.2 243.5,124.2 243.5,124.6 244.1,124.6 244.1,124.4 244.8,124.4 244.8,125.2 245.5,125.2 245.5,125.2 246.2,125.2 246.2,125.1 246.8,125.1 246.8,125.9 247.5,125.9 247.5,126.0 248.2,126.0 248.2,125.5 248.9,125.5 248.9,125.7 249.5,125.7 249.5,126.1 250.2,126.1 250.2,126.2 250.9,126.2 250.9,126.3 251.6,126.3 251.6,126.0 252.2,126.0 252.2,125.6 252.9,125.6 252.9,126.3 253.6,126.3 253.6,126.3 254.3,126.3 254.3,126.0 255.0,126.0 255.0,126.0 255.6,126.0 255.6,125.6 256.3,125.6 256.3,126.0 257.0,126.0 257.0,125.7 257.7,125.7 257.7,124.9 258.3,124.9 258.3,125.5 259.0,125.5 259.0,124.7 259.7,124.7 259.7,125.0 260.4,125.0 260.4,125.4 261.0,125.4 261.0,125.7 261.7,125.7 261.7,125.3 262.4,125.3 262.4,124.7 263.1,124.7 263.1,124.7 263.7,124.7 263.7,125.4 264.4,125.4 264.4,125.8 265.1,125.8 265.1,124.8 265.8,124.8 265.8,125.1 266.4,125.1 266.4,124.9 267.1,124.9 267.1,125.4 267.8,125.4 267.8,125.3 268.5,125.3 268.5,125.2 269.1,125.2 269.1,125.1 269.8,125.1 269.8,124.5 270.5,124.5 270.5,125.0 271.2,125.0 271.2,124.9 271.9,124.9 271.9,124.6 272.5,124.6 272.5,124.2 273.2,124.2 273.2,124.7 273.9,124.7 273.9,124.7 274.6,124.7 274.6,124.6 275.2,124.6 275.2,124.8 275.9,124.8 275.9,125.6 276.6,125.6 276.6,125.5 277.3,125.5 277.3,126.0 277.9,126.0 277.9,124.9 278.6,124.9 278.6,125.1 279.3,125.1 279.3,125.8 280.0,125.8 280.0,124.9 280.6,124.9 280.6,125.1 281.3,125.1 281.3,125.3 282.0,125.3 282.0,124.8 282.7,124.8 282.7,124.3 283.3,124.3 283.3,126.2 284.0,126.2 284.0,126.5 284.7,126.5 284.7,126.0 285.4,126.0 285.4,124.0 286.1,124.0 286.1,125.9 286.7,125.9 286.7,125.6 287.4,125.6 287.4,88.1 288.1,88.1 288.1,88.3 288.8,88.3 288.8,88.1 289.4,88.1 289.4,88.4 290.1,88.4 290.1,88.3 290.8,88.3 290.8,88.0 291.5,88.0 291.5,88.2 292.1,88.2 292.1,88.4 292.8,88.4 292.8,88.2 293.5,88.2 293.5,88.2 294.2,88.2 294.2,88.1 294.8,88.1 294.8,88.0 295.5,88.0 295.5,87.9 296.2,87.9 296.2,87.9 296.9,87.9 296.9,88.0 297.5,88.0 297.5,88.0 298.2,88.0 298.2,88.6 298.9,88.6 298.9,88.4 299.6,88.4 299.6,88.0 300.3,88.0 300.3,88.0 300.9,88.0 300.9,88.2 301.6,88.2 301.6,88.2 302.3,88.2 302.3,87.8 303.0,87.8 303.0,88.5 303.6,88.5 303.6,88.0 304.3,88.0 304.3,87.8 305.0,87.8 305.0,88.3 305.7,88.3 305.7,88.8 306.3,88.8 306.3,88.9 307.0,88.9 307.0,88.3 307.7,88.3 307.7,89.4 308.4,89.4 308.4,88.1 309.0,88.1 309.0,87.7 309.7,87.7 309.7,88.2 310.4,88.2 310.4,88.8 311.1,88.8 311.1,88.3 311.7,88.3 311.7,88.6 312.4,88.6 312.4,88.3 313.1,88.3 313.1,88.3 313.8,88.3 313.8,88.5 314.4,88.5 314.4,89.0 315.1,89.0 315.1,88.2 315.8,88.2 315.8,88.9 316.5,88.9 316.5,88.7 317.2,88.7 317.2,88.5 317.8,88.5 317.8,89.0 318.5,89.0 318.5,87.7 319.2,87.7 319.2,89.7 319.9,89.7 319.9,89.2 320.5,89.2 320.5,88.2 321.2,88.2 321.2,89.4 321.9,89.4 321.9,87.9 322.6,87.9 322.6,87.8 323.2,87.8 323.2,87.9 323.9,87.9 323.9,89.2 324.6,89.2 324.6,87.9 325.3,87.9 325.3,87.4 325.9,87.4 325.9,87.9 326.6,87.9 326.6,87.9 327.3,87.9 327.3,87.9 328.0,87.9 328.0,88.7 328.6,88.7 328.6,88.1 329.3,88.1 329.3,88.2 330.0,88.2 330.0,87.9"/>
<circle class="nj-charts-json-dot" cx="81.2" cy="197.9" r="3.5"><title>#5234: 1.22&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="81.2" y1="54.0" x2="81.2" y2="192.9"/>
<circle class="nj-theme-dot" cx="81.2" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="81.2" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="115.7" cy="159.4" r="3.5"><title>#5283: 2.6&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="115.7" y1="54.0" x2="115.7" y2="154.4"/>
<circle class="nj-theme-dot" cx="115.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="115.7" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="192.7" cy="153.4" r="3.5"><title>#5592: 2.9&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="192.7" y1="54.0" x2="192.7" y2="148.4"/>
<circle class="nj-theme-dot" cx="192.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="192.7" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="209.7" cy="141.0" r="3.5"><title>#5809: 3.7&#215;</title></circle>
<circle class="nj-charts-json-dot" cx="210.3" cy="136.5" r="3.5"><title>#5810: 4.0&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="210.3" y1="36.0" x2="210.3" y2="131.5"/>
<circle class="nj-theme-dot" cx="201.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="201.3" y="32.0" text-anchor="middle">4</text>
<circle class="nj-theme-dot" cx="219.3" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="219.3" y="32.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="234.7" cy="126.4" r="3.5"><title>#5853: 4.9&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="234.7" y1="54.0" x2="234.7" y2="121.4"/>
<circle class="nj-theme-dot" cx="234.7" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="234.7" y="50.0" text-anchor="middle">2</text>
<circle class="nj-charts-json-dot" cx="287.4" cy="88.1" r="3.5"><title>#6031: 10&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="287.4" y1="54.0" x2="287.4" y2="83.1"/>
<circle class="nj-theme-dot" cx="287.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="287.4" y="50.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-parse_twitter_ifstream nj-blog-tl-parse_twitter_ifstream-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-parse_twitter_ifstream">parse() twitter.json, std::ifstream: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-parse_twitter_ifstream-d">parse() twitter.json, std::ifstream: speedup over 3.12.0 at each of 424 commits, ending at 2.2x. Labeled steps, by theme: 1, 1.</desc>
<text class="nj-charts-panel" x="8" y="18">parse() twitter.json, std::ifstream</text>
<line class="nj-charts-grid" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="212">1&#215;</text>
<line class="nj-charts-grid" x1="44" y1="137" x2="330" y2="137"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="141">2&#215;</text>
<line class="nj-charts-grid" x1="44" y1="66" x2="330" y2="66"/>
<text class="nj-charts-tick nj-charts-tick--r" x="38" y="70">4&#215;</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="44" y2="212"/>
<text class="nj-charts-tick" x="44" y="225">3.12.0</text>
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,209.3 45.4,209.3 45.4,206.6 46.0,206.6 46.0,208.3 46.7,208.3 46.7,205.9 47.4,205.9 47.4,209.3 48.1,209.3 48.1,208.3 48.7,208.3 48.7,207.9 49.4,207.9 49.4,209.4 50.1,209.4 50.1,205.8 50.8,205.8 50.8,206.7 51.4,206.7 51.4,209.2 52.1,209.2 52.1,208.1 52.8,208.1 52.8,206.9 53.5,206.9 53.5,207.5 54.1,207.5 54.1,207.5 54.8,207.5 54.8,207.6 55.5,207.6 55.5,206.9 56.2,206.9 56.2,206.9 56.8,206.9 56.8,208.4 57.5,208.4 57.5,208.6 58.2,208.6 58.2,209.1 58.9,209.1 58.9,207.7 59.6,207.7 59.6,207.0 60.2,207.0 60.2,206.7 60.9,206.7 60.9,206.1 61.6,206.1 61.6,207.5 62.3,207.5 62.3,206.4 62.9,206.4 62.9,206.7 63.6,206.7 63.6,206.8 64.3,206.8 64.3,209.3 65.0,209.3 65.0,206.7 65.6,206.7 65.6,206.8 66.3,206.8 66.3,206.6 67.0,206.6 67.0,206.8 67.7,206.8 67.7,209.2 68.3,209.2 68.3,207.6 69.0,207.6 69.0,205.9 69.7,205.9 69.7,209.1 70.4,209.1 70.4,206.6 71.0,206.6 71.0,207.4 71.7,207.4 71.7,207.0 72.4,207.0 72.4,209.1 73.1,209.1 73.1,205.8 73.7,205.8 73.7,206.9 74.4,206.9 74.4,208.0 75.1,208.0 75.1,208.5 75.8,208.5 75.8,206.6 76.5,206.6 76.5,206.0 77.1,206.0 77.1,207.9 77.8,207.9 77.8,206.6 78.5,206.6 78.5,206.5 79.2,206.5 79.2,206.6 79.8,206.6 79.8,207.2 80.5,207.2 80.5,208.0 81.2,208.0 81.2,208.1 81.9,208.1 81.9,206.7 82.5,206.7 82.5,207.8 83.2,207.8 83.2,206.7 83.9,206.7 83.9,208.1 84.6,208.1 84.6,205.9 85.2,205.9 85.2,206.8 85.9,206.8 85.9,208.0 86.6,208.0 86.6,207.3 87.3,207.3 87.3,206.7 87.9,206.7 87.9,209.3 88.6,209.3 88.6,206.5 89.3,206.5 89.3,207.2 90.0,207.2 90.0,208.2 90.7,208.2 90.7,209.3 91.3,209.3 91.3,207.8 92.0,207.8 92.0,206.9 92.7,206.9 92.7,206.7 93.4,206.7 93.4,209.0 94.0,209.0 94.0,208.0 94.7,208.0 94.7,208.1 95.4,208.1 95.4,209.1 96.1,209.1 96.1,208.1 96.7,208.1 96.7,205.6 97.4,205.6 97.4,207.0 98.1,207.0 98.1,206.7 98.8,206.7 98.8,207.9 99.4,207.9 99.4,206.7 100.1,206.7 100.1,206.9 100.8,206.9 100.8,206.8 101.5,206.8 101.5,206.4 102.1,206.4 102.1,207.1 102.8,207.1 102.8,208.6 103.5,208.6 103.5,208.7 104.2,208.7 104.2,206.6 104.9,206.6 104.9,209.3 105.5,209.3 105.5,208.0 106.2,208.0 106.2,206.7 106.9,206.7 106.9,207.7 107.6,207.7 107.6,206.9 108.2,206.9 108.2,208.8 108.9,208.8 108.9,208.7 109.6,208.7 109.6,207.7 110.3,207.7 110.3,208.8 110.9,208.8 110.9,207.8 111.6,207.8 111.6,210.3 112.3,210.3 112.3,208.9 113.0,208.9 113.0,208.9 113.6,208.9 113.6,209.0 114.3,209.0 114.3,208.0 115.0,208.0 115.0,207.7 115.7,207.7 115.7,208.3 116.3,208.3 116.3,207.0 117.0,207.0 117.0,207.2 117.7,207.2 117.7,207.5 118.4,207.5 118.4,208.0 119.0,208.0 119.0,207.6 119.7,207.6 119.7,207.9 120.4,207.9 120.4,207.6 121.1,207.6 121.1,208.5 121.8,208.5 121.8,209.2 122.4,209.2 122.4,206.3 123.1,206.3 123.1,208.7 123.8,208.7 123.8,207.6 124.5,207.6 124.5,207.4 125.1,207.4 125.1,207.5 125.8,207.5 125.8,209.0 126.5,209.0 126.5,206.9 127.2,206.9 127.2,209.3 127.8,209.3 127.8,209.9 128.5,209.9 128.5,207.0 129.2,207.0 129.2,207.3 129.9,207.3 129.9,208.1 130.5,208.1 130.5,209.8 131.2,209.8 131.2,208.1 131.9,208.1 131.9,208.1 132.6,208.1 132.6,208.5 133.2,208.5 133.2,208.2 133.9,208.2 133.9,210.4 134.6,210.4 134.6,207.7 135.3,207.7 135.3,207.2 136.0,207.2 136.0,206.7 136.6,206.7 136.6,209.9 137.3,209.9 137.3,206.6 138.0,206.6 138.0,209.9 138.7,209.9 138.7,208.8 139.3,208.8 139.3,208.8 140.0,208.8 140.0,209.5 140.7,209.5 140.7,208.9 141.4,208.9 141.4,206.4 142.0,206.4 142.0,207.2 142.7,207.2 142.7,207.0 143.4,207.0 143.4,207.2 144.1,207.2 144.1,206.6 144.7,206.6 144.7,207.2 145.4,207.2 145.4,208.0 146.1,208.0 146.1,207.6 146.8,207.6 146.8,207.9 147.4,207.9 147.4,207.5 148.1,207.5 148.1,205.6 148.8,205.6 148.8,208.0 149.5,208.0 149.5,209.7 150.2,209.7 150.2,207.9 150.8,207.9 150.8,207.6 151.5,207.6 151.5,208.5 152.2,208.5 152.2,207.9 152.9,207.9 152.9,210.4 153.5,210.4 153.5,206.7 154.2,206.7 154.2,207.7 154.9,207.7 154.9,209.2 155.6,209.2 155.6,206.8 156.2,206.8 156.2,209.3 156.9,209.3 156.9,208.0 157.6,208.0 157.6,208.0 158.3,208.0 158.3,207.9 158.9,207.9 158.9,208.2 159.6,208.2 159.6,207.9 160.3,207.9 160.3,207.0 161.0,207.0 161.0,208.8 161.6,208.8 161.6,208.0 162.3,208.0 162.3,208.0 163.0,208.0 163.0,209.2 163.7,209.2 163.7,206.7 164.3,206.7 164.3,206.7 165.0,206.7 165.0,208.5 165.7,208.5 165.7,208.9 166.4,208.9 166.4,210.1 167.1,210.1 167.1,206.4 167.7,206.4 167.7,209.4 168.4,209.4 168.4,210.1 169.1,210.1 169.1,207.6 169.8,207.6 169.8,209.5 170.4,209.5 170.4,208.7 171.1,208.7 171.1,211.1 171.8,211.1 171.8,210.1 172.5,210.1 172.5,211.7 173.1,211.7 173.1,208.8 173.8,208.8 173.8,209.2 174.5,209.2 174.5,207.7 175.2,207.7 175.2,208.1 175.8,208.1 175.8,206.4 176.5,206.4 176.5,206.7 177.2,206.7 177.2,207.3 177.9,207.3 177.9,207.8 178.5,207.8 178.5,208.7 179.2,208.7 179.2,210.1 179.9,210.1 179.9,210.0 180.6,210.0 180.6,206.9 181.3,206.9 181.3,209.0 181.9,209.0 181.9,208.7 182.6,208.7 182.6,209.1 183.3,209.1 183.3,208.6 184.0,208.6 184.0,208.9 184.6,208.9 184.6,207.3 185.3,207.3 185.3,208.9 186.0,208.9 186.0,209.2 186.7,209.2 186.7,207.3 187.3,207.3 187.3,210.5 188.0,210.5 188.0,207.5 188.7,207.5 188.7,207.9 189.4,207.9 189.4,209.4 190.0,209.4 190.0,207.5 190.7,207.5 190.7,209.0 191.4,209.0 191.4,207.7 192.1,207.7 192.1,209.4 192.7,209.4 192.7,207.7 193.4,207.7 193.4,210.1 194.1,210.1 194.1,208.7 194.8,208.7 194.8,208.7 195.5,208.7 195.5,211.1 196.1,211.1 196.1,208.8 196.8,208.8 196.8,210.9 197.5,210.9 197.5,209.5 198.2,209.5 198.2,210.4 198.8,210.4 198.8,210.2 199.5,210.2 199.5,208.8 200.2,208.8 200.2,210.4 200.9,210.4 200.9,211.6 201.5,211.6 201.5,211.5 202.2,211.5 202.2,209.5 202.9,209.5 202.9,209.4 203.6,209.4 203.6,209.2 204.2,209.2 204.2,208.8 204.9,208.8 204.9,210.0 205.6,210.0 205.6,209.1 206.3,209.1 206.3,208.0 206.9,208.0 206.9,209.3 207.6,209.3 207.6,208.1 208.3,208.1 208.3,209.0 209.0,209.0 209.0,211.5 209.7,211.5 209.7,210.6 210.3,210.6 210.3,210.5 211.0,210.5 211.0,210.0 211.7,210.0 211.7,210.2 212.4,210.2 212.4,208.7 213.0,208.7 213.0,209.0 213.7,209.0 213.7,208.9 214.4,208.9 214.4,210.0 215.1,210.0 215.1,211.7 215.7,211.7 215.7,210.1 216.4,210.1 216.4,209.1 217.1,209.1 217.1,208.8 217.8,208.8 217.8,209.1 218.4,209.1 218.4,206.9 219.1,206.9 219.1,205.9 219.8,205.9 219.8,208.6 220.5,208.6 220.5,206.1 221.1,206.1 221.1,207.0 221.8,207.0 221.8,206.5 222.5,206.5 222.5,204.8 223.2,204.8 223.2,206.3 223.8,206.3 223.8,206.7 224.5,206.7 224.5,207.1 225.2,207.1 225.2,206.4 225.9,206.4 225.9,138.8 226.6,138.8 226.6,140.7 227.2,140.7 227.2,140.3 227.9,140.3 227.9,141.1 228.6,141.1 228.6,143.1 229.3,143.1 229.3,140.7 229.9,140.7 229.9,140.2 230.6,140.2 230.6,141.7 231.3,141.7 231.3,143.4 232.0,143.4 232.0,143.0 232.6,143.0 232.6,141.0 233.3,141.0 233.3,140.4 234.0,140.4 234.0,142.0 234.7,142.0 234.7,141.8 235.3,141.8 235.3,138.4 236.0,138.4 236.0,134.8 236.7,134.8 236.7,137.0 237.4,137.0 237.4,133.2 238.0,133.2 238.0,132.9 238.7,132.9 238.7,133.2 239.4,133.2 239.4,132.6 240.1,132.6 240.1,127.0 240.8,127.0 240.8,124.4 241.4,124.4 241.4,126.3 242.1,126.3 242.1,123.9 242.8,123.9 242.8,126.7 243.5,126.7 243.5,128.5 244.1,128.5 244.1,124.5 244.8,124.5 244.8,124.2 245.5,124.2 245.5,124.9 246.2,124.9 246.2,124.8 246.8,124.8 246.8,125.1 247.5,125.1 247.5,127.3 248.2,127.3 248.2,124.2 248.9,124.2 248.9,125.1 249.5,125.1 249.5,127.0 250.2,127.0 250.2,125.2 250.9,125.2 250.9,127.1 251.6,127.1 251.6,125.0 252.2,125.0 252.2,127.1 252.9,127.1 252.9,128.9 253.6,128.9 253.6,129.4 254.3,129.4 254.3,126.9 255.0,126.9 255.0,127.4 255.6,127.4 255.6,127.0 256.3,127.0 256.3,127.4 257.0,127.4 257.0,125.8 257.7,125.8 257.7,125.7 258.3,125.7 258.3,126.6 259.0,126.6 259.0,125.1 259.7,125.1 259.7,127.2 260.4,127.2 260.4,129.2 261.0,129.2 261.0,126.0 261.7,126.0 261.7,126.5 262.4,126.5 262.4,125.5 263.1,125.5 263.1,125.2 263.7,125.2 263.7,127.9 264.4,127.9 264.4,128.3 265.1,128.3 265.1,125.0 265.8,125.0 265.8,125.9 266.4,125.9 266.4,125.5 267.1,125.5 267.1,126.4 267.8,126.4 267.8,125.6 268.5,125.6 268.5,125.0 269.1,125.0 269.1,128.7 269.8,128.7 269.8,124.8 270.5,124.8 270.5,126.1 271.2,126.1 271.2,125.9 271.9,125.9 271.9,125.2 272.5,125.2 272.5,126.3 273.2,126.3 273.2,125.5 273.9,125.5 273.9,125.8 274.6,125.8 274.6,126.0 275.2,126.0 275.2,125.6 275.9,125.6 275.9,128.4 276.6,128.4 276.6,127.3 277.3,127.3 277.3,128.8 277.9,128.8 277.9,123.9 278.6,123.9 278.6,125.4 279.3,125.4 279.3,126.9 280.0,126.9 280.0,125.9 280.6,125.9 280.6,124.8 281.3,124.8 281.3,125.2 282.0,125.2 282.0,125.2 282.7,125.2 282.7,124.9 283.3,124.9 283.3,126.6 284.0,126.6 284.0,127.5 284.7,127.5 284.7,125.1 285.4,125.1 285.4,124.0 286.1,124.0 286.1,123.7 286.7,123.7 286.7,126.7 287.4,126.7 287.4,124.2 288.1,124.2 288.1,124.3 288.8,124.3 288.8,124.6 289.4,124.6 289.4,125.3 290.1,125.3 290.1,124.0 290.8,124.0 290.8,124.5 291.5,124.5 291.5,124.4 292.1,124.4 292.1,124.4 292.8,124.4 292.8,124.1 293.5,124.1 293.5,124.7 294.2,124.7 294.2,124.5 294.8,124.5 294.8,124.9 295.5,124.9 295.5,123.9 296.2,123.9 296.2,125.0 296.9,125.0 296.9,123.9 297.5,123.9 297.5,124.7 298.2,124.7 298.2,124.8 298.9,124.8 298.9,124.4 299.6,124.4 299.6,124.8 300.3,124.8 300.3,124.9 300.9,124.9 300.9,124.5 301.6,124.5 301.6,125.2 302.3,125.2 302.3,124.4 303.0,124.4 303.0,125.4 303.6,125.4 303.6,124.5 304.3,124.5 304.3,123.9 305.0,123.9 305.0,125.4 305.7,125.4 305.7,126.5 306.3,126.5 306.3,127.0 307.0,127.0 307.0,126.3 307.7,126.3 307.7,125.0 308.4,125.0 308.4,125.4 309.0,125.4 309.0,125.1 309.7,125.1 309.7,127.0 310.4,127.0 310.4,128.6 311.1,128.6 311.1,125.8 311.7,125.8 311.7,125.8 312.4,125.8 312.4,126.5 313.1,126.5 313.1,125.9 313.8,125.9 313.8,124.9 314.4,124.9 314.4,129.0 315.1,129.0 315.1,124.9 315.8,124.9 315.8,127.0 316.5,127.0 316.5,126.2 317.2,126.2 317.2,127.4 317.8,127.4 317.8,125.4 318.5,125.4 318.5,124.8 319.2,124.8 319.2,129.3 319.9,129.3 319.9,127.0 320.5,127.0 320.5,126.9 321.2,126.9 321.2,127.3 321.9,127.3 321.9,125.8 322.6,125.8 322.6,124.6 323.2,124.6 323.2,125.2 323.9,125.2 323.9,126.4 324.6,126.4 324.6,124.9 325.3,124.9 325.3,123.8 325.9,123.8 325.9,127.1 326.6,127.1 326.6,124.3 327.3,124.3 327.3,125.0 328.0,125.0 328.0,126.7 328.6,126.7 328.6,126.7 329.3,126.7 329.3,124.8 330.0,124.8 330.0,125.2"/>
<circle class="nj-charts-json-dot" cx="225.9" cy="138.8" r="3.5"><title>#5828: 1.97&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="225.9" y1="54.0" x2="225.9" y2="133.8"/>
<circle class="nj-theme-dot" cx="225.9" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="225.9" y="50.0" text-anchor="middle">1</text>
<circle class="nj-charts-json-dot" cx="240.1" cy="127.0" r="3.5"><title>#5884: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="240.1" y1="36.0" x2="240.1" y2="122.0"/>
<circle class="nj-theme-dot" cx="240.1" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="240.1" y="32.0" text-anchor="middle">1</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-dump_canada nj-blog-tl-dump_canada-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-dump_canada">dump() canada.json: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-dump_canada-d">dump() canada.json: speedup over 3.12.0 at each of 424 commits, ending at 3.3x. Labeled steps, by theme: 6, 3.</desc>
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
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.0 45.4,208.0 45.4,207.2 46.0,207.2 46.0,207.9 46.7,207.9 46.7,206.7 47.4,206.7 47.4,207.5 48.1,207.5 48.1,207.7 48.7,207.7 48.7,207.3 49.4,207.3 49.4,207.9 50.1,207.9 50.1,206.6 50.8,206.6 50.8,207.5 51.4,207.5 51.4,208.0 52.1,208.0 52.1,207.6 52.8,207.6 52.8,207.2 53.5,207.2 53.5,207.5 54.1,207.5 54.1,206.6 54.8,206.6 54.8,207.1 55.5,207.1 55.5,207.1 56.2,207.1 56.2,207.2 56.8,207.2 56.8,206.6 57.5,206.6 57.5,207.5 58.2,207.5 58.2,207.6 58.9,207.6 58.9,207.7 59.6,207.7 59.6,207.2 60.2,207.2 60.2,206.5 60.9,206.5 60.9,206.8 61.6,206.8 61.6,207.1 62.3,207.1 62.3,207.0 62.9,207.0 62.9,207.1 63.6,207.1 63.6,206.7 64.3,206.7 64.3,208.2 65.0,208.2 65.0,207.5 65.6,207.5 65.6,206.6 66.3,206.6 66.3,206.7 67.0,206.7 67.0,206.3 67.7,206.3 67.7,208.4 68.3,208.4 68.3,207.3 69.0,207.3 69.0,206.8 69.7,206.8 69.7,208.0 70.4,208.0 70.4,207.8 71.0,207.8 71.0,207.1 71.7,207.1 71.7,207.5 72.4,207.5 72.4,207.9 73.1,207.9 73.1,206.3 73.7,206.3 73.7,206.8 74.4,206.8 74.4,207.5 75.1,207.5 75.1,208.1 75.8,208.1 75.8,206.6 76.5,206.6 76.5,207.2 77.1,207.2 77.1,207.2 77.8,207.2 77.8,207.4 78.5,207.4 78.5,207.0 79.2,207.0 79.2,206.7 79.8,206.7 79.8,206.5 80.5,206.5 80.5,207.6 81.2,207.6 81.2,207.4 81.9,207.4 81.9,207.2 82.5,207.2 82.5,207.5 83.2,207.5 83.2,207.6 83.9,207.6 83.9,208.0 84.6,208.0 84.6,208.2 85.2,208.2 85.2,206.7 85.9,206.7 85.9,207.4 86.6,207.4 86.6,206.7 87.3,206.7 87.3,206.6 87.9,206.6 87.9,208.0 88.6,208.0 88.6,208.0 89.3,208.0 89.3,206.3 90.0,206.3 90.0,208.3 90.7,208.3 90.7,207.8 91.3,207.8 91.3,207.4 92.0,207.4 92.0,206.3 92.7,206.3 92.7,208.1 93.4,208.1 93.4,207.5 94.0,207.5 94.0,207.4 94.7,207.4 94.7,207.5 95.4,207.5 95.4,207.7 96.1,207.7 96.1,208.0 96.7,208.0 96.7,207.0 97.4,207.0 97.4,207.5 98.1,207.5 98.1,207.2 98.8,207.2 98.8,207.7 99.4,207.7 99.4,207.3 100.1,207.3 100.1,208.0 100.8,208.0 100.8,206.7 101.5,206.7 101.5,206.6 102.1,206.6 102.1,207.2 102.8,207.2 102.8,208.1 103.5,208.1 103.5,208.1 104.2,208.1 104.2,206.7 104.9,206.7 104.9,207.8 105.5,207.8 105.5,207.6 106.2,207.6 106.2,207.4 106.9,207.4 106.9,207.1 107.6,207.1 107.6,207.5 108.2,207.5 108.2,208.8 108.9,208.8 108.9,209.2 109.6,209.2 109.6,208.4 110.3,208.4 110.3,208.3 110.9,208.3 110.9,208.0 111.6,208.0 111.6,209.0 112.3,209.0 112.3,208.5 113.0,208.5 113.0,209.1 113.6,209.1 113.6,209.2 114.3,209.2 114.3,208.6 115.0,208.6 115.0,207.7 115.7,207.7 115.7,207.7 116.3,207.7 116.3,207.5 117.0,207.5 117.0,202.2 117.7,202.2 117.7,202.3 118.4,202.3 118.4,201.7 119.0,201.7 119.0,202.3 119.7,202.3 119.7,201.9 120.4,201.9 120.4,201.2 121.1,201.2 121.1,202.1 121.8,202.1 121.8,202.6 122.4,202.6 122.4,201.5 123.1,201.5 123.1,202.3 123.8,202.3 123.8,202.3 124.5,202.3 124.5,201.7 125.1,201.7 125.1,201.3 125.8,201.3 125.8,202.5 126.5,202.5 126.5,201.1 127.2,201.1 127.2,202.9 127.8,202.9 127.8,202.2 128.5,202.2 128.5,201.7 129.2,201.7 129.2,201.7 129.9,201.7 129.9,201.6 130.5,201.6 130.5,203.0 131.2,203.0 131.2,202.7 131.9,202.7 131.9,202.4 132.6,202.4 132.6,202.8 133.2,202.8 133.2,202.1 133.9,202.1 133.9,203.1 134.6,203.1 134.6,202.3 135.3,202.3 135.3,202.3 136.0,202.3 136.0,201.8 136.6,201.8 136.6,203.1 137.3,203.1 137.3,201.8 138.0,201.8 138.0,202.6 138.7,202.6 138.7,202.6 139.3,202.6 139.3,202.9 140.0,202.9 140.0,202.3 140.7,202.3 140.7,202.3 141.4,202.3 141.4,201.6 142.0,201.6 142.0,201.5 142.7,201.5 142.7,202.4 143.4,202.4 143.4,201.7 144.1,201.7 144.1,201.2 144.7,201.2 144.7,202.2 145.4,202.2 145.4,201.6 146.1,201.6 146.1,201.6 146.8,201.6 146.8,201.8 147.4,201.8 147.4,202.1 148.1,202.1 148.1,201.7 148.8,201.7 148.8,201.4 149.5,201.4 149.5,202.2 150.2,202.2 150.2,202.7 150.8,202.7 150.8,202.4 151.5,202.4 151.5,201.7 152.2,201.7 152.2,201.7 152.9,201.7 152.9,202.3 153.5,202.3 153.5,201.6 154.2,201.6 154.2,201.7 154.9,201.7 154.9,202.2 155.6,202.2 155.6,202.2 156.2,202.2 156.2,202.4 156.9,202.4 156.9,201.7 157.6,201.7 157.6,202.1 158.3,202.1 158.3,201.6 158.9,201.6 158.9,202.2 159.6,202.2 159.6,201.9 160.3,201.9 160.3,201.9 161.0,201.9 161.0,202.5 161.6,202.5 161.6,201.6 162.3,201.6 162.3,202.1 163.0,202.1 163.0,202.3 163.7,202.3 163.7,201.8 164.3,201.8 164.3,201.5 165.0,201.5 165.0,202.3 165.7,202.3 165.7,202.2 166.4,202.2 166.4,202.9 167.1,202.9 167.1,201.3 167.7,201.3 167.7,202.2 168.4,202.2 168.4,203.6 169.1,203.6 169.1,201.9 169.8,201.9 169.8,202.4 170.4,202.4 170.4,201.7 171.1,201.7 171.1,202.7 171.8,202.7 171.8,202.3 172.5,202.3 172.5,202.5 173.1,202.5 173.1,202.1 173.8,202.1 173.8,203.4 174.5,203.4 174.5,202.1 175.2,202.1 175.2,202.3 175.8,202.3 175.8,201.9 176.5,201.9 176.5,202.3 177.2,202.3 177.2,201.7 177.9,201.7 177.9,202.4 178.5,202.4 178.5,202.3 179.2,202.3 179.2,202.9 179.9,202.9 179.9,202.9 180.6,202.9 180.6,202.2 181.3,202.2 181.3,202.4 181.9,202.4 181.9,202.2 182.6,202.2 182.6,202.7 183.3,202.7 183.3,202.5 184.0,202.5 184.0,202.5 184.6,202.5 184.6,201.5 185.3,201.5 185.3,203.1 186.0,203.1 186.0,203.2 186.7,203.2 186.7,201.5 187.3,201.5 187.3,203.3 188.0,203.3 188.0,202.4 188.7,202.4 188.7,201.8 189.4,201.8 189.4,202.5 190.0,202.5 190.0,201.7 190.7,201.7 190.7,202.1 191.4,202.1 191.4,202.0 192.1,202.0 192.1,202.9 192.7,202.9 192.7,202.1 193.4,202.1 193.4,202.6 194.1,202.6 194.1,202.3 194.8,202.3 194.8,202.4 195.5,202.4 195.5,202.9 196.1,202.9 196.1,201.9 196.8,201.9 196.8,203.4 197.5,203.4 197.5,202.3 198.2,202.3 198.2,202.3 198.8,202.3 198.8,202.7 199.5,202.7 199.5,202.5 200.2,202.5 200.2,202.3 200.9,202.3 200.9,203.8 201.5,203.8 201.5,202.7 202.2,202.7 202.2,202.1 202.9,202.1 202.9,202.0 203.6,202.0 203.6,202.7 204.2,202.7 204.2,201.9 204.9,201.9 204.9,202.0 205.6,202.0 205.6,202.3 206.3,202.3 206.3,202.7 206.9,202.7 206.9,201.6 207.6,201.6 207.6,202.1 208.3,202.1 208.3,202.3 209.0,202.3 209.0,203.0 209.7,203.0 209.7,202.7 210.3,202.7 210.3,202.9 211.0,202.9 211.0,203.1 211.7,203.1 211.7,202.6 212.4,202.6 212.4,130.7 213.0,130.7 213.0,130.0 213.7,130.0 213.7,130.6 214.4,130.6 214.4,130.9 215.1,130.9 215.1,130.9 215.7,130.9 215.7,130.8 216.4,130.8 216.4,130.5 217.1,130.5 217.1,130.8 217.8,130.8 217.8,130.7 218.4,130.7 218.4,130.7 219.1,130.7 219.1,130.3 219.8,130.3 219.8,131.1 220.5,131.1 220.5,131.0 221.1,131.0 221.1,130.7 221.8,130.7 221.8,131.0 222.5,131.0 222.5,130.1 223.2,130.1 223.2,129.5 223.8,129.5 223.8,130.8 224.5,130.8 224.5,131.1 225.2,131.1 225.2,130.2 225.9,130.2 225.9,130.0 226.6,130.0 226.6,129.9 227.2,129.9 227.2,130.1 227.9,130.1 227.9,129.9 228.6,129.9 228.6,129.6 229.3,129.6 229.3,129.9 229.9,129.9 229.9,130.5 230.6,130.5 230.6,130.5 231.3,130.5 231.3,130.7 232.0,130.7 232.0,130.0 232.6,130.0 232.6,130.0 233.3,130.0 233.3,130.3 234.0,130.3 234.0,130.4 234.7,130.4 234.7,131.1 235.3,131.1 235.3,130.5 236.0,130.5 236.0,130.5 236.7,130.5 236.7,131.4 237.4,131.4 237.4,129.8 238.0,129.8 238.0,131.0 238.7,131.0 238.7,130.3 239.4,130.3 239.4,130.5 240.1,130.5 240.1,131.1 240.8,131.1 240.8,130.3 241.4,130.3 241.4,126.5 242.1,126.5 242.1,127.2 242.8,127.2 242.8,127.8 243.5,127.8 243.5,127.4 244.1,127.4 244.1,126.5 244.8,126.5 244.8,127.2 245.5,127.2 245.5,126.4 246.2,126.4 246.2,126.7 246.8,126.7 246.8,126.9 247.5,126.9 247.5,127.0 248.2,127.0 248.2,126.5 248.9,126.5 248.9,126.9 249.5,126.9 249.5,126.8 250.2,126.8 250.2,126.0 250.9,126.0 250.9,127.6 251.6,127.6 251.6,126.7 252.2,126.7 252.2,126.6 252.9,126.6 252.9,127.3 253.6,127.3 253.6,127.3 254.3,127.3 254.3,127.2 255.0,127.2 255.0,127.4 255.6,127.4 255.6,127.5 256.3,127.5 256.3,127.2 257.0,127.2 257.0,127.6 257.7,127.6 257.7,126.6 258.3,126.6 258.3,127.3 259.0,127.3 259.0,127.1 259.7,127.1 259.7,127.8 260.4,127.8 260.4,128.4 261.0,128.4 261.0,127.6 261.7,127.6 261.7,126.7 262.4,126.7 262.4,127.2 263.1,127.2 263.1,127.0 263.7,127.0 263.7,127.7 264.4,127.7 264.4,128.4 265.1,128.4 265.1,126.9 265.8,126.9 265.8,127.1 266.4,127.1 266.4,127.4 267.1,127.4 267.1,127.4 267.8,127.4 267.8,127.0 268.5,127.0 268.5,126.7 269.1,126.7 269.1,127.7 269.8,127.7 269.8,126.9 270.5,126.9 270.5,127.4 271.2,127.4 271.2,127.2 271.9,127.2 271.9,126.9 272.5,126.9 272.5,127.0 273.2,127.0 273.2,127.4 273.9,127.4 273.9,127.3 274.6,127.3 274.6,127.4 275.2,127.4 275.2,127.5 275.9,127.5 275.9,128.1 276.6,128.1 276.6,127.3 277.3,127.3 277.3,127.7 277.9,127.7 277.9,126.9 278.6,126.9 278.6,127.0 279.3,127.0 279.3,128.6 280.0,128.6 280.0,127.0 280.6,127.0 280.6,128.3 281.3,128.3 281.3,127.8 282.0,127.8 282.0,126.8 282.7,126.8 282.7,127.6 283.3,127.6 283.3,127.5 284.0,127.5 284.0,127.9 284.7,127.9 284.7,127.5 285.4,127.5 285.4,127.8 286.1,127.8 286.1,127.5 286.7,127.5 286.7,127.5 287.4,127.5 287.4,127.3 288.1,127.3 288.1,127.4 288.8,127.4 288.8,127.4 289.4,127.4 289.4,127.3 290.1,127.3 290.1,127.2 290.8,127.2 290.8,127.4 291.5,127.4 291.5,127.5 292.1,127.5 292.1,127.3 292.8,127.3 292.8,127.5 293.5,127.5 293.5,127.1 294.2,127.1 294.2,127.3 294.8,127.3 294.8,127.5 295.5,127.5 295.5,127.2 296.2,127.2 296.2,127.5 296.9,127.5 296.9,127.2 297.5,127.2 297.5,127.4 298.2,127.4 298.2,127.4 298.9,127.4 298.9,127.5 299.6,127.5 299.6,127.7 300.3,127.7 300.3,127.5 300.9,127.5 300.9,127.3 301.6,127.3 301.6,128.0 302.3,128.0 302.3,127.5 303.0,127.5 303.0,127.8 303.6,127.8 303.6,127.8 304.3,127.8 304.3,127.3 305.0,127.3 305.0,127.5 305.7,127.5 305.7,127.8 306.3,127.8 306.3,126.2 307.0,126.2 307.0,125.7 307.7,125.7 307.7,126.0 308.4,126.0 308.4,126.0 309.0,126.0 309.0,126.1 309.7,126.1 309.7,125.4 310.4,125.4 310.4,126.4 311.1,126.4 311.1,126.5 311.7,126.5 311.7,126.2 312.4,126.2 312.4,125.3 313.1,125.3 313.1,125.9 313.8,125.9 313.8,125.6 314.4,125.6 314.4,126.4 315.1,126.4 315.1,124.1 315.8,124.1 315.8,125.8 316.5,125.8 316.5,125.8 317.2,125.8 317.2,126.1 317.8,126.1 317.8,125.9 318.5,125.9 318.5,126.0 319.2,126.0 319.2,126.1 319.9,126.1 319.9,125.7 320.5,125.7 320.5,124.7 321.2,124.7 321.2,125.8 321.9,125.8 321.9,125.9 322.6,125.9 322.6,125.7 323.2,125.7 323.2,125.0 323.9,125.0 323.9,125.4 324.6,125.4 324.6,125.3 325.3,125.3 325.3,125.3 325.9,125.3 325.9,125.9 326.6,125.9 326.6,124.9 327.3,124.9 327.3,125.4 328.0,125.4 328.0,126.2 328.6,126.2 328.6,124.4 329.3,124.4 329.3,125.3 330.0,125.3 330.0,125.5"/>
<circle class="nj-charts-json-dot" cx="117.0" cy="202.2" r="3.5"><title>#5285: 1.09&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="117.0" y1="54.0" x2="117.0" y2="197.2"/>
<circle class="nj-theme-dot" cx="117.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="117.0" y="50.0" text-anchor="middle">6</text>
<circle class="nj-charts-json-dot" cx="212.4" cy="130.7" r="3.5"><title>#5634: 3.1&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="212.4" y1="54.0" x2="212.4" y2="125.7"/>
<circle class="nj-theme-dot" cx="212.4" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="212.4" y="50.0" text-anchor="middle">3</text>
<line class="nj-charts-axis" x1="44" y1="208" x2="330" y2="208"/>
<text class="nj-charts-note" x="8" y="262">speedup over 3.12.0 (log scale), more is better</text>
</svg>

</div>
<div class="nj-fig-wrap" markdown>
<svg class="nj-fig nj-charts nj-charts--timeline" viewBox="0 0 340 270" role="img" aria-labelledby="nj-blog-tl-to_cbor_twitter nj-blog-tl-to_cbor_twitter-d" xmlns="http://www.w3.org/2000/svg">
<title id="nj-blog-tl-to_cbor_twitter">to_cbor() twitter: speedup over 3.12.0 by commit</title>
<desc id="nj-blog-tl-to_cbor_twitter-d">to_cbor() twitter: speedup over 3.12.0 at each of 424 commits, ending at 5.0x. Labeled steps, by theme: 4, 6, 6.</desc>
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
<line class="nj-charts-axis" x1="105.527" y1="208" x2="105.527" y2="212"/>
<text class="nj-charts-tick" x="105.527" y="225">Sep 2026</text>
<line class="nj-charts-axis" x1="172.463" y1="208" x2="172.463" y2="212"/>
<text class="nj-charts-tick" x="172.463" y="225">Oct</text>
<line class="nj-charts-axis" x1="263.064" y1="208" x2="263.064" y2="212"/>
<text class="nj-charts-tick" x="263.064" y="225">Nov</text>
<line class="nj-charts-axis" x1="305.66" y1="208" x2="305.66" y2="212"/>
<text class="nj-charts-tick" x="305.66" y="225">Dec</text>
<polyline class="nj-charts-json" points="44.0,208.0 44.7,208.0 44.7,208.0 45.4,208.0 45.4,204.9 46.0,204.9 46.0,205.2 46.7,205.2 46.7,204.7 47.4,204.7 47.4,205.2 48.1,205.2 48.1,205.0 48.7,205.0 48.7,204.9 49.4,204.9 49.4,205.0 50.1,205.0 50.1,205.0 50.8,205.0 50.8,205.1 51.4,205.1 51.4,205.4 52.1,205.4 52.1,205.0 52.8,205.0 52.8,205.2 53.5,205.2 53.5,211.6 54.1,211.6 54.1,206.8 54.8,206.8 54.8,204.2 55.5,204.2 55.5,207.6 56.2,207.6 56.2,204.1 56.8,204.1 56.8,203.8 57.5,203.8 57.5,204.2 58.2,204.2 58.2,205.1 58.9,205.1 58.9,204.4 59.6,204.4 59.6,204.3 60.2,204.3 60.2,204.0 60.9,204.0 60.9,202.7 61.6,202.7 61.6,204.2 62.3,204.2 62.3,204.2 62.9,204.2 62.9,204.2 63.6,204.2 63.6,204.4 64.3,204.4 64.3,206.2 65.0,206.2 65.0,204.3 65.6,204.3 65.6,204.1 66.3,204.1 66.3,204.3 67.0,204.3 67.0,204.3 67.7,204.3 67.7,204.3 68.3,204.3 68.3,204.3 69.0,204.3 69.0,204.4 69.7,204.4 69.7,204.8 70.4,204.8 70.4,208.4 71.0,208.4 71.0,203.5 71.7,203.5 71.7,206.2 72.4,206.2 72.4,204.4 73.1,204.4 73.1,203.2 73.7,203.2 73.7,204.1 74.4,204.1 74.4,204.2 75.1,204.2 75.1,203.7 75.8,203.7 75.8,204.2 76.5,204.2 76.5,203.2 77.1,203.2 77.1,204.2 77.8,204.2 77.8,204.4 78.5,204.4 78.5,203.8 79.2,203.8 79.2,204.4 79.8,204.4 79.8,204.7 80.5,204.7 80.5,204.6 81.2,204.6 81.2,208.7 81.9,208.7 81.9,205.2 82.5,205.2 82.5,205.5 83.2,205.5 83.2,205.2 83.9,205.2 83.9,205.3 84.6,205.3 84.6,206.8 85.2,206.8 85.2,204.6 85.9,204.6 85.9,205.5 86.6,205.5 86.6,205.1 87.3,205.1 87.3,204.7 87.9,204.7 87.9,205.7 88.6,205.7 88.6,205.0 89.3,205.0 89.3,204.9 90.0,204.9 90.0,206.5 90.7,206.5 90.7,205.6 91.3,205.6 91.3,205.0 92.0,205.0 92.0,209.2 92.7,209.2 92.7,205.9 93.4,205.9 93.4,206.5 94.0,206.5 94.0,205.5 94.7,205.5 94.7,205.3 95.4,205.3 95.4,205.3 96.1,205.3 96.1,205.1 96.7,205.1 96.7,204.4 97.4,204.4 97.4,204.6 98.1,204.6 98.1,204.8 98.8,204.8 98.8,204.2 99.4,204.2 99.4,203.8 100.1,203.8 100.1,204.4 100.8,204.4 100.8,202.8 101.5,202.8 101.5,203.5 102.1,203.5 102.1,204.0 102.8,204.0 102.8,204.3 103.5,204.3 103.5,202.9 104.2,202.9 104.2,203.3 104.9,203.3 104.9,204.4 105.5,204.4 105.5,204.5 106.2,204.5 106.2,204.1 106.9,204.1 106.9,208.3 107.6,208.3 107.6,203.8 108.2,203.8 108.2,207.0 108.9,207.0 108.9,205.9 109.6,205.9 109.6,205.4 110.3,205.4 110.3,205.3 110.9,205.3 110.9,205.8 111.6,205.8 111.6,205.4 112.3,205.4 112.3,205.6 113.0,205.6 113.0,206.3 113.6,206.3 113.6,205.5 114.3,205.5 114.3,204.8 115.0,204.8 115.0,204.6 115.7,204.6 115.7,206.1 116.3,206.1 116.3,204.6 117.0,204.6 117.0,204.1 117.7,204.1 117.7,204.3 118.4,204.3 118.4,205.6 119.0,205.6 119.0,203.9 119.7,203.9 119.7,204.0 120.4,204.0 120.4,203.9 121.1,203.9 121.1,204.6 121.8,204.6 121.8,204.1 122.4,204.1 122.4,203.9 123.1,203.9 123.1,204.8 123.8,204.8 123.8,203.2 124.5,203.2 124.5,203.3 125.1,203.3 125.1,204.7 125.8,204.7 125.8,208.3 126.5,208.3 126.5,204.3 127.2,204.3 127.2,207.4 127.8,207.4 127.8,204.4 128.5,204.4 128.5,208.2 129.2,208.2 129.2,205.0 129.9,205.0 129.9,204.9 130.5,204.9 130.5,208.8 131.2,208.8 131.2,207.9 131.9,207.9 131.9,206.2 132.6,206.2 132.6,204.2 133.2,204.2 133.2,204.1 133.9,204.1 133.9,204.2 134.6,204.2 134.6,202.2 135.3,202.2 135.3,205.6 136.0,205.6 136.0,203.0 136.6,203.0 136.6,203.4 137.3,203.4 137.3,202.7 138.0,202.7 138.0,203.6 138.7,203.6 138.7,203.3 139.3,203.3 139.3,203.2 140.0,203.2 140.0,204.9 140.7,204.9 140.7,202.9 141.4,202.9 141.4,202.2 142.0,202.2 142.0,202.5 142.7,202.5 142.7,202.9 143.4,202.9 143.4,202.9 144.1,202.9 144.1,202.3 144.7,202.3 144.7,202.9 145.4,202.9 145.4,203.7 146.1,203.7 146.1,204.1 146.8,204.1 146.8,203.9 147.4,203.9 147.4,203.7 148.1,203.7 148.1,203.3 148.8,203.3 148.8,203.8 149.5,203.8 149.5,205.0 150.2,205.0 150.2,208.0 150.8,208.0 150.8,205.1 151.5,205.1 151.5,206.5 152.2,206.5 152.2,205.4 152.9,205.4 152.9,205.4 153.5,205.4 153.5,207.0 154.2,207.0 154.2,204.9 154.9,204.9 154.9,205.4 155.6,205.4 155.6,203.6 156.2,203.6 156.2,205.7 156.9,205.7 156.9,204.5 157.6,204.5 157.6,205.0 158.3,205.0 158.3,205.2 158.9,205.2 158.9,204.9 159.6,204.9 159.6,204.5 160.3,204.5 160.3,204.9 161.0,204.9 161.0,205.3 161.6,205.3 161.6,203.9 162.3,203.9 162.3,204.8 163.0,204.8 163.0,204.8 163.7,204.8 163.7,203.6 164.3,203.6 164.3,203.4 165.0,203.4 165.0,203.8 165.7,203.8 165.7,205.1 166.4,205.1 166.4,205.5 167.1,205.5 167.1,204.0 167.7,204.0 167.7,204.9 168.4,204.9 168.4,205.0 169.1,205.0 169.1,206.4 169.8,206.4 169.8,205.1 170.4,205.1 170.4,204.5 171.1,204.5 171.1,204.8 171.8,204.8 171.8,205.2 172.5,205.2 172.5,205.0 173.1,205.0 173.1,204.6 173.8,204.6 173.8,203.9 174.5,203.9 174.5,203.5 175.2,203.5 175.2,203.6 175.8,203.6 175.8,204.2 176.5,204.2 176.5,205.9 177.2,205.9 177.2,205.2 177.9,205.2 177.9,204.8 178.5,204.8 178.5,207.3 179.2,207.3 179.2,205.2 179.9,205.2 179.9,208.6 180.6,208.6 180.6,204.3 181.3,204.3 181.3,203.9 181.9,203.9 181.9,203.2 182.6,203.2 182.6,203.9 183.3,203.9 183.3,205.9 184.0,205.9 184.0,204.8 184.6,204.8 184.6,204.7 185.3,204.7 185.3,203.6 186.0,203.6 186.0,203.7 186.7,203.7 186.7,208.2 187.3,208.2 187.3,208.4 188.0,208.4 188.0,208.2 188.7,208.2 188.7,208.1 189.4,208.1 189.4,208.5 190.0,208.5 190.0,209.0 190.7,209.0 190.7,208.3 191.4,208.3 191.4,208.6 192.1,208.6 192.1,205.4 192.7,205.4 192.7,205.3 193.4,205.3 193.4,206.0 194.1,206.0 194.1,206.2 194.8,206.2 194.8,205.9 195.5,205.9 195.5,206.3 196.1,206.3 196.1,208.4 196.8,208.4 196.8,209.0 197.5,209.0 197.5,208.9 198.2,208.9 198.2,209.3 198.8,209.3 198.8,210.4 199.5,210.4 199.5,207.9 200.2,207.9 200.2,208.1 200.9,208.1 200.9,208.2 201.5,208.2 201.5,208.8 202.2,208.8 202.2,208.6 202.9,208.6 202.9,153.7 203.6,153.7 203.6,153.8 204.2,153.8 204.2,153.8 204.9,153.8 204.9,153.3 205.6,153.3 205.6,153.6 206.3,153.6 206.3,156.0 206.9,156.0 206.9,156.0 207.6,156.0 207.6,155.9 208.3,155.9 208.3,156.0 209.0,156.0 209.0,156.3 209.7,156.3 209.7,154.1 210.3,154.1 210.3,154.0 211.0,154.0 211.0,153.8 211.7,153.8 211.7,156.1 212.4,156.1 212.4,155.8 213.0,155.8 213.0,154.2 213.7,154.2 213.7,154.1 214.4,154.1 214.4,154.3 215.1,154.3 215.1,154.2 215.7,154.2 215.7,154.2 216.4,154.2 216.4,154.1 217.1,154.1 217.1,153.7 217.8,153.7 217.8,153.9 218.4,153.9 218.4,154.4 219.1,154.4 219.1,156.0 219.8,156.0 219.8,156.5 220.5,156.5 220.5,156.8 221.1,156.8 221.1,156.3 221.8,156.3 221.8,156.1 222.5,156.1 222.5,155.6 223.2,155.6 223.2,156.0 223.8,156.0 223.8,156.4 224.5,156.4 224.5,156.2 225.2,156.2 225.2,155.8 225.9,155.8 225.9,155.1 226.6,155.1 226.6,156.8 227.2,156.8 227.2,155.4 227.9,155.4 227.9,155.9 228.6,155.9 228.6,155.9 229.3,155.9 229.3,155.9 229.9,155.9 229.9,155.3 230.6,155.3 230.6,155.8 231.3,155.8 231.3,156.0 232.0,156.0 232.0,123.4 232.6,123.4 232.6,123.3 233.3,123.3 233.3,123.1 234.0,123.1 234.0,125.9 234.7,125.9 234.7,125.8 235.3,125.8 235.3,125.4 236.0,125.4 236.0,123.0 236.7,123.0 236.7,123.6 237.4,123.6 237.4,123.0 238.0,123.0 238.0,123.0 238.7,123.0 238.7,122.4 239.4,122.4 239.4,123.2 240.1,123.2 240.1,123.4 240.8,123.4 240.8,123.2 241.4,123.2 241.4,123.1 242.1,123.1 242.1,96.9 242.8,96.9 242.8,97.9 243.5,97.9 243.5,98.3 244.1,98.3 244.1,97.5 244.8,97.5 244.8,97.6 245.5,97.6 245.5,97.3 246.2,97.3 246.2,97.6 246.8,97.6 246.8,97.7 247.5,97.7 247.5,97.5 248.2,97.5 248.2,97.2 248.9,97.2 248.9,97.3 249.5,97.3 249.5,97.2 250.2,97.2 250.2,97.4 250.9,97.4 250.9,98.2 251.6,98.2 251.6,97.5 252.2,97.5 252.2,97.3 252.9,97.3 252.9,98.5 253.6,98.5 253.6,98.0 254.3,98.0 254.3,97.7 255.0,97.7 255.0,97.9 255.6,97.9 255.6,97.8 256.3,97.8 256.3,97.6 257.0,97.6 257.0,97.7 257.7,97.7 257.7,97.8 258.3,97.8 258.3,98.4 259.0,98.4 259.0,97.5 259.7,97.5 259.7,98.2 260.4,98.2 260.4,98.2 261.0,98.2 261.0,97.8 261.7,97.8 261.7,97.3 262.4,97.3 262.4,97.8 263.1,97.8 263.1,97.6 263.7,97.6 263.7,97.8 264.4,97.8 264.4,97.9 265.1,97.9 265.1,97.8 265.8,97.8 265.8,97.4 266.4,97.4 266.4,97.2 267.1,97.2 267.1,98.0 267.8,98.0 267.8,98.3 268.5,98.3 268.5,97.9 269.1,97.9 269.1,98.1 269.8,98.1 269.8,97.7 270.5,97.7 270.5,98.0 271.2,98.0 271.2,97.9 271.9,97.9 271.9,97.7 272.5,97.7 272.5,97.6 273.2,97.6 273.2,97.9 273.9,97.9 273.9,98.0 274.6,98.0 274.6,98.0 275.2,98.0 275.2,97.5 275.9,97.5 275.9,97.9 276.6,97.9 276.6,98.6 277.3,98.6 277.3,97.7 277.9,97.7 277.9,97.5 278.6,97.5 278.6,97.5 279.3,97.5 279.3,98.1 280.0,98.1 280.0,98.2 280.6,98.2 280.6,98.3 281.3,98.3 281.3,98.3 282.0,98.3 282.0,98.3 282.7,98.3 282.7,97.8 283.3,97.8 283.3,97.7 284.0,97.7 284.0,98.4 284.7,98.4 284.7,97.9 285.4,97.9 285.4,98.0 286.1,98.0 286.1,98.2 286.7,98.2 286.7,97.5 287.4,97.5 287.4,97.5 288.1,97.5 288.1,97.5 288.8,97.5 288.8,97.2 289.4,97.2 289.4,97.4 290.1,97.4 290.1,97.9 290.8,97.9 290.8,97.3 291.5,97.3 291.5,97.7 292.1,97.7 292.1,97.4 292.8,97.4 292.8,97.5 293.5,97.5 293.5,97.3 294.2,97.3 294.2,97.4 294.8,97.4 294.8,98.5 295.5,98.5 295.5,97.4 296.2,97.4 296.2,97.3 296.9,97.3 296.9,97.8 297.5,97.8 297.5,97.9 298.2,97.9 298.2,97.5 298.9,97.5 298.9,97.2 299.6,97.2 299.6,97.4 300.3,97.4 300.3,97.0 300.9,97.0 300.9,97.1 301.6,97.1 301.6,96.8 302.3,96.8 302.3,97.6 303.0,97.6 303.0,97.3 303.6,97.3 303.6,97.5 304.3,97.5 304.3,97.1 305.0,97.1 305.0,97.8 305.7,97.8 305.7,97.9 306.3,97.9 306.3,98.8 307.0,98.8 307.0,98.0 307.7,98.0 307.7,97.4 308.4,97.4 308.4,98.0 309.0,98.0 309.0,97.6 309.7,97.6 309.7,97.9 310.4,97.9 310.4,97.8 311.1,97.8 311.1,98.4 311.7,98.4 311.7,97.1 312.4,97.1 312.4,97.2 313.1,97.2 313.1,97.7 313.8,97.7 313.8,97.7 314.4,97.7 314.4,97.7 315.1,97.7 315.1,97.3 315.8,97.3 315.8,97.5 316.5,97.5 316.5,97.7 317.2,97.7 317.2,97.7 317.8,97.7 317.8,98.1 318.5,98.1 318.5,98.0 319.2,98.0 319.2,97.8 319.9,97.8 319.9,98.0 320.5,98.0 320.5,98.4 321.2,98.4 321.2,97.9 321.9,97.9 321.9,97.5 322.6,97.5 322.6,97.7 323.2,97.7 323.2,97.3 323.9,97.3 323.9,97.6 324.6,97.6 324.6,97.9 325.3,97.9 325.3,98.1 325.9,98.1 325.9,98.3 326.6,98.3 326.6,97.9 327.3,97.9 327.3,97.7 328.0,97.7 328.0,98.6 328.6,98.6 328.6,98.2 329.3,98.2 329.3,97.0 330.0,97.0 330.0,98.3"/>
<circle class="nj-charts-json-dot" cx="202.9" cy="153.7" r="3.5"><title>#5328: 2.2&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="202.9" y1="54.0" x2="202.9" y2="148.7"/>
<circle class="nj-theme-dot" cx="202.9" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="202.9" y="50.0" text-anchor="middle">4</text>
<circle class="nj-charts-json-dot" cx="232.0" cy="123.4" r="3.5"><title>#5824: 3.5&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="232.0" y1="54.0" x2="232.0" y2="118.4"/>
<circle class="nj-theme-dot" cx="232.0" cy="46.0" r="7.5"/>
<text class="nj-theme-num" x="232.0" y="50.0" text-anchor="middle">6</text>
<circle class="nj-charts-json-dot" cx="242.1" cy="96.9" r="3.5"><title>#5885: 5.1&#215;</title></circle>
<line class="nj-charts-grid" stroke-dasharray="2 2" x1="242.1" y1="36.0" x2="242.1" y2="91.9"/>
<circle class="nj-theme-dot" cx="242.1" cy="28.0" r="7.5"/>
<text class="nj-theme-num" x="242.1" y="32.0" text-anchor="middle">6</text>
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
| `diff()` of an array of 64,000 numbers against an empty array | 4,166 ms | 11.1 ms | 376× | each `remove` was inserted at the front of the patch | [#5461][5461] |
| `diff()` of an array of 20,000 objects against every second one of them | 132 ms | 7.17 ms | 18× | the same | [#5461][5461] |
| `parse()` with a callback that rejects half of 32,000 objects | 830 ms | 7.95 ms | 104× | each rejected value was searched for from the start of its parent | [#5457][5457] |
| `<` on two equal values nested 24 levels deep (C++11 to C++17) | 54.5 ms | 0.004 ms | exponential | `std::vector`'s `<` asks `a < b` and `b < a`, and both recurse | [#5390][5390] |
| `<` on `citm_catalog.json` and a copy, 10× (C++11 to C++17) | 268 ms | 3.91 ms | 69× | the same | [#5390][5390] |
| `flatten()` of `citm_catalog.json` as `ordered_json` | 257 ms | 1.60 ms | 161× | every new key was looked up linearly | [#5834][5834] |
| `to_bson()` of a value nested 200 levels deep, 100× | 19.9 ms | 0.399 ms | 50× | each document's size was computed by walking everything below it again | [#5553][5553], [#5979][5979] |
| 100,000 × `push_back()` on an `ordered_json` with [`JSON_DIAGNOSTICS`](../../api/macros/json_diagnostics.md) | 1,525 ms | 0.938 ms | 1,625× | every insert re-pointed the parent pointers of all elements | [#5832][5832] |
| 10,000 × `at(i)` on an `ordered_json` array with `JSON_DIAGNOSTICS` | 30.7 ms | 0.0097 ms | 3,163× | the same | [#5832][5832] |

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
Between two runs, a C++ library's time relative to `json_document`'s moved by 0.3% at the median and 1.8% at the 95th
percentile on the Mac, and by 0.3–0.4% and 2.8–4.0% on x86-64. The x86-64 server is a whole machine rented by the hour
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
<desc id="nj-blog-uc-x86-clang-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.00; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.82 doing less, N); nlohmann/json json_document minify: 1.00 (0.84 doing less, N); nlohmann/json json_document write: 1.00 (0.74 doing less, N); simdjson validate: 1.48; simdjson sum: 1.13; simdjson select: 1.30 (0.47 doing less, P); simdjson edit: n/a; simdjson minify: 1.63 (0.12 doing less, P); simdjson write: 2.16; sonic-cpp validate: no fully validating way (2.01 doing less, U); sonic-cpp sum: no fully validating way (1.39 doing less, U); sonic-cpp select: no fully validating way (1.72 doing less, U); sonic-cpp edit: no fully validating way (1.35 doing less, U); sonic-cpp minify: no fully validating way (1.58 doing less, U); sonic-cpp write: 1.42; yyjson validate: 1.95; yyjson sum: 1.41; yyjson select: 1.63; yyjson edit: 1.69; yyjson minify: 1.49 (1.28 doing less, N); yyjson write: 1.33; sonic-rs (Rust) validate: 1.77; sonic-rs (Rust) sum: 1.25; sonic-rs (Rust) select: 1.53; sonic-rs (Rust) edit: 2.21; sonic-rs (Rust) minify: 1.93; sonic-rs (Rust) write: 2.07; Boost.J&#8203;SON validate: 2.00; Boost.J&#8203;SON sum: 1.52; Boost.J&#8203;SON select: 2.46; Boost.J&#8203;SON edit: 2.45; Boost.J&#8203;SON minify: 2.85; Boost.J&#8203;SON write: 2.44; nlohmann/json json validate: 1.41; nlohmann/json json sum: 1.14; nlohmann/json json select: 7.97; nlohmann/json json edit: 3.91; nlohmann/json json minify: 5.11; nlohmann/json json write: 2.38; simd-json (Rust) validate: 3.29; simd-json (Rust) sum: 2.18; simd-json (Rust) select: 3.23; simd-json (Rust) edit: 3.43; simd-json (Rust) minify: 4.02; simd-json (Rust) write: 2.61; serde_json (Rust) validate: 2.27 (1.90 doing less, U); serde_json (Rust) sum: 2.64; serde_json (Rust) select: 2.19 (1.99 doing less, U); serde_json (Rust) edit: 5.25; serde_json (Rust) minify: 5.69; serde_json (Rust) write: 2.72; Glaze validate: 2.01; Glaze sum: 4.53 (4.36 doing less, P); Glaze select: 1.64 (0.72 doing less, P); Glaze edit: 5.82; Glaze minify: 6.36 (0.84 doing less, P); Glaze write: 2.22; RapidJSON validate: 4.16 (3.16 doing less, U); RapidJSON sum: 3.38 (2.61 doing less, U); RapidJSON select: 4.93 (3.85 doing less, U); RapidJSON edit: 3.45 (2.93 doing less, U); RapidJSON minify: 3.78 (2.49 doing less, U N); RapidJSON write: 3.01.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 157 µs&#10;citm_catalog.json: 302 µs&#10;canada.json: 701 µs&#10;jeopardy.json: 22,783 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 206 µs&#10;citm_catalog.json: 493 µs&#10;canada.json: 1,912 µs&#10;jeopardy.json: 34,409 µs">
<rect class="nj-heat-0" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;twitter.json: 169 µs · parse&#10;citm_catalog.json: 385 µs · parse&#10;canada.json: 725 µs · structs (from_json)&#10;jeopardy.json: 35,844 µs · parse">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 277 µs&#10;citm_catalog.json: 612 µs&#10;canada.json: 2,986 µs&#10;jeopardy.json: 92,460 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.82× the time of the fastest fully validating library&#10;twitter.json: 277 µs · editable (validates fully)&#10;citm_catalog.json: 606 µs · editable (source numbers) (validates fully)&#10;canada.json: 1,383 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 92,361 µs · editable (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 253 µs&#10;citm_catalog.json: 538 µs&#10;canada.json: 2,712 µs&#10;jeopardy.json: 63,269 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.84× the time of the fastest fully validating library&#10;twitter.json: 253 µs · parse + dump (validates fully)&#10;citm_catalog.json: 536 µs · parse + dump (source numbers) (validates fully)&#10;canada.json: 1,341 µs · parse + dump (source numbers) (validates fully)&#10;jeopardy.json: 63,269 µs · parse + dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.84</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 76.9 µs&#10;citm_catalog.json: 165 µs&#10;canada.json: 1,980 µs&#10;jeopardy.json: 32,650 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.74× the time of the fastest fully validating library&#10;twitter.json: 76.9 µs · dump (validates fully)&#10;citm_catalog.json: 158 µs · dump (source numbers) (validates fully)&#10;canada.json: 608 µs · dump (source numbers) (validates fully)&#10;jeopardy.json: 32,650 µs · dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.74</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.48× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 127 µs&#10;citm_catalog.json: 344 µs&#10;canada.json: 1,708 µs&#10;jeopardy.json: 49,372 µs">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.13× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 174 µs&#10;citm_catalog.json: 485 µs&#10;canada.json: 2,186 µs&#10;jeopardy.json: 58,821 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.30× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 139 µs&#10;citm_catalog.json: 350 µs&#10;canada.json: 1,708 µs&#10;jeopardy.json: 57,216 µs">
<rect class="nj-heat-1" x="409" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="102" text-anchor="middle">1.30</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.47× the time of the fastest fully validating library&#10;twitter.json: 69.9 µs · On-Demand (key selectors)&#10;citm_catalog.json: 219 µs · On-Demand&#10;canada.json: 266 µs · On-Demand (key selectors)&#10;jeopardy.json: 19,582 µs · On-Demand&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="96" text-anchor="middle">0.47</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="102">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.63× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 338 µs&#10;citm_catalog.json: 713 µs&#10;canada.json: 4,914 µs&#10;jeopardy.json: 140,885 µs">
<rect class="nj-heat-2" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.12× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 25.7 µs&#10;citm_catalog.json: 67.8 µs&#10;canada.json: 142 µs&#10;jeopardy.json: 18,500 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">0.12</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.16× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 186 µs&#10;citm_catalog.json: 356 µs&#10;canada.json: 3,280 µs&#10;jeopardy.json: 82,628 µs">
<rect class="nj-heat-2" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">2.16</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.01× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 243 µs&#10;citm_catalog.json: 570 µs&#10;canada.json: 1,772 µs&#10;jeopardy.json: 51,127 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="132" text-anchor="middle">2.01</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="145" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.39× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 277 µs&#10;citm_catalog.json: 689 µs&#10;canada.json: 2,183 µs&#10;jeopardy.json: 59,542 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="132" text-anchor="middle">1.39</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="145" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;1.72× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 242 µs&#10;citm_catalog.json: 573 µs&#10;canada.json: 1,767 µs&#10;jeopardy.json: 59,643 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="132" text-anchor="middle">1.72</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="145" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.35× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 351 µs&#10;citm_catalog.json: 862 µs&#10;canada.json: 5,344 µs&#10;jeopardy.json: 96,906 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="132" text-anchor="middle">1.35</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="145" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;1.58× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 366 µs&#10;citm_catalog.json: 847 µs&#10;canada.json: 5,393 µs&#10;jeopardy.json: 86,943 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="132" text-anchor="middle">1.58</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="145" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.42× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 116 µs&#10;citm_catalog.json: 266 µs&#10;canada.json: 3,561 µs&#10;jeopardy.json: 30,544 µs">
<rect class="nj-heat-1" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">1.42</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.95× the time of the fastest library (fully validating)&#10;twitter.json: 204 µs · read&#10;citm_catalog.json: 532 µs · read&#10;canada.json: 1,450 µs · read (raw numbers)&#10;jeopardy.json: 69,607 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="174" text-anchor="middle">1.95</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.41× the time of the fastest library (fully validating)&#10;twitter.json: 244 µs · read&#10;citm_catalog.json: 654 µs · read&#10;canada.json: 2,177 µs · insitu (copy)&#10;jeopardy.json: 76,046 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="174" text-anchor="middle">1.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.63× the time of the fastest library (fully validating)&#10;twitter.json: 201 µs · insitu (copy)&#10;citm_catalog.json: 538 µs · insitu (copy)&#10;canada.json: 1,456 µs · read (raw numbers)&#10;jeopardy.json: 75,679 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="174" text-anchor="middle">1.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.69× the time of the fastest library (fully validating)&#10;twitter.json: 487 µs · mut copy&#10;citm_catalog.json: 1,025 µs · mut copy&#10;canada.json: 4,287 µs · mut copy&#10;jeopardy.json: 176,764 µs · insitu (copy) + mut copy&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="174" text-anchor="middle">1.69</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.49× the time of the fastest library (fully validating)&#10;twitter.json: 366 µs · read + write&#10;citm_catalog.json: 741 µs · read + write&#10;canada.json: 3,743 µs · read + write&#10;jeopardy.json: 113,613 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="153" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="174" text-anchor="middle">1.49</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.28× the time of the fastest fully validating library&#10;twitter.json: 366 µs · read + write (validates fully)&#10;citm_catalog.json: 741 µs · read + write (validates fully)&#10;canada.json: 2,011 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 113,613 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="153" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="168" text-anchor="middle">1.28</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="181" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.33× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 146 µs&#10;citm_catalog.json: 207 µs&#10;canada.json: 2,057 µs&#10;jeopardy.json: 41,747 µs">
<rect class="nj-heat-1" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">1.33</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.77× the time of the fastest library (fully validating)&#10;twitter.json: 285 µs · Value&#10;citm_catalog.json: 593 µs · IgnoredAny&#10;canada.json: 1,263 µs · IgnoredAny&#10;jeopardy.json: 34,643 µs · IgnoredAny">
<rect class="nj-heat-2" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="210" text-anchor="middle">1.77</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.25× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 303 µs&#10;citm_catalog.json: 621 µs&#10;canada.json: 2,675 µs&#10;jeopardy.json: 32,295 µs">
<rect class="nj-heat-1" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="210" text-anchor="middle">1.25</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.53× the time of the fastest library (fully validating)&#10;twitter.json: 295 µs · Value&#10;citm_catalog.json: 614 µs · structs&#10;canada.json: 1,263 µs · structs&#10;jeopardy.json: 40,564 µs · structs">
<rect class="nj-heat-2" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="210" text-anchor="middle">1.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.21× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 686 µs&#10;citm_catalog.json: 1,401 µs&#10;canada.json: 4,697 µs&#10;jeopardy.json: 245,456 µs">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="210" text-anchor="middle">2.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.93× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 522 µs&#10;citm_catalog.json: 1,175 µs&#10;canada.json: 4,640 µs&#10;jeopardy.json: 113,458 µs">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="210" text-anchor="middle">1.93</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.07× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 228 µs&#10;citm_catalog.json: 526 µs&#10;canada.json: 2,460 µs&#10;jeopardy.json: 51,314 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">2.07</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.00× the time of the fastest library (fully validating)&#10;way: S&#8203;AX (numbers: none)&#10;twitter.json: 395 µs&#10;citm_catalog.json: 672 µs&#10;canada.json: 1,145 µs&#10;jeopardy.json: 40,192 µs">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;1.52× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 392 µs&#10;citm_catalog.json: 674 µs&#10;canada.json: 3,408 µs&#10;jeopardy.json: 39,724 µs">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.52</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;2.46× the time of the fastest library (fully validating)&#10;twitter.json: 425 µs · parse_into structs&#10;citm_catalog.json: 712 µs · parse_into structs&#10;canada.json: 3,830 µs · parse&#10;jeopardy.json: 53,572 µs · parse_into structs">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.46</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;2.45× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 966 µs&#10;citm_catalog.json: 1,294 µs&#10;canada.json: 7,021 µs&#10;jeopardy.json: 192,844 µs">
<rect class="nj-heat-2" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;2.85× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 976 µs&#10;citm_catalog.json: 1,282 µs&#10;canada.json: 7,021 µs&#10;jeopardy.json: 175,054 µs">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">2.85</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;2.44× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 271 µs&#10;citm_catalog.json: 453 µs&#10;canada.json: 3,167 µs&#10;jeopardy.json: 74,904 µs">
<rect class="nj-heat-2" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">2.44</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.41× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 213 µs&#10;citm_catalog.json: 478 µs&#10;canada.json: 1,175 µs&#10;jeopardy.json: 24,995 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.14× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 248 µs&#10;citm_catalog.json: 608 µs&#10;canada.json: 2,133 µs&#10;jeopardy.json: 34,726 µs">
<rect class="nj-heat-0" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.14</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;7.97× the time of the fastest library (fully validating)&#10;twitter.json: 1,844 µs · structs (from_json)&#10;citm_catalog.json: 2,801 µs · structs (from_json)&#10;canada.json: 5,193 µs · parse&#10;jeopardy.json: 254,236 µs · structs (from_json)">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">7.97</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.91× the time of the fastest library (fully validating)&#10;twitter.json: 1,340 µs · ordered_json&#10;citm_catalog.json: 2,650 µs · ordered_json&#10;canada.json: 8,525 µs · parse&#10;jeopardy.json: 361,528 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.91</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;5.11× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 2,142 µs&#10;citm_catalog.json: 3,126 µs&#10;canada.json: 8,542 µs&#10;jeopardy.json: 278,882 µs">
<rect class="nj-heat-4" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">5.11</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.38× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 287 µs&#10;citm_catalog.json: 378 µs&#10;canada.json: 3,250 µs&#10;jeopardy.json: 74,772 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.38</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;3.29× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 336 µs&#10;citm_catalog.json: 911 µs&#10;canada.json: 2,688 µs&#10;jeopardy.json: 107,850 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">3.29</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;2.18× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 397 µs&#10;citm_catalog.json: 1,027 µs&#10;canada.json: 3,164 µs&#10;jeopardy.json: 117,681 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">2.18</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;3.23× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 400 µs&#10;citm_catalog.json: 1,119 µs&#10;canada.json: 3,106 µs&#10;jeopardy.json: 132,452 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="318" text-anchor="middle">3.23</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;3.43× the time of the fastest library (fully validating)&#10;twitter.json: 1,220 µs · borrowed (copy)&#10;citm_catalog.json: 2,646 µs · borrowed (copy)&#10;canada.json: 9,021 µs · owned (copy)&#10;jeopardy.json: 223,389 µs · borrowed (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">3.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;4.02× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,217 µs&#10;citm_catalog.json: 2,595 µs&#10;canada.json: 9,020 µs&#10;jeopardy.json: 215,386 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="318" text-anchor="middle">4.02</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;2.61× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 393 µs&#10;citm_catalog.json: 523 µs&#10;canada.json: 3,159 µs&#10;jeopardy.json: 59,009 µs">
<rect class="nj-heat-3" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.61</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.27× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 390 µs&#10;citm_catalog.json: 986 µs&#10;canada.json: 1,560 µs&#10;jeopardy.json: 33,730 µs">
<rect class="nj-heat-2" x="225" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="354" text-anchor="middle">2.27</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;1.90× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 263 µs&#10;citm_catalog.json: 839 µs&#10;canada.json: 1,434 µs&#10;jeopardy.json: 31,073 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="348" text-anchor="middle">1.90</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="361" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.64× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 776 µs&#10;citm_catalog.json: 1,232 µs&#10;canada.json: 4,779 µs&#10;jeopardy.json: 70,724 µs">
<rect class="nj-heat-3" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">2.64</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.19× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 433 µs&#10;citm_catalog.json: 1,058 µs&#10;canada.json: 1,562 µs&#10;jeopardy.json: 53,949 µs">
<rect class="nj-heat-2" x="409" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="354" text-anchor="middle">2.19</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;1.99× the time of the fastest fully validating library&#10;twitter.json: 368 µs · structs&#10;citm_catalog.json: 918 µs · structs&#10;canada.json: 1,444 µs · structs&#10;jeopardy.json: 53,949 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="348" text-anchor="middle">1.99</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="361" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.25× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,456 µs&#10;citm_catalog.json: 3,588 µs&#10;canada.json: 10,300 µs&#10;jeopardy.json: 390,884 µs">
<rect class="nj-heat-4" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">5.25</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.69× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,427 µs&#10;citm_catalog.json: 3,664 µs&#10;canada.json: 10,128 µs&#10;jeopardy.json: 272,783 µs">
<rect class="nj-heat-4" x="593" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="354" text-anchor="middle">5.69</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.72× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 408 µs&#10;citm_catalog.json: 610 µs&#10;canada.json: 2,435 µs&#10;jeopardy.json: 73,915 µs">
<rect class="nj-heat-3" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">2.72</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.01× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 334 µs&#10;citm_catalog.json: 748 µs&#10;canada.json: 1,109 µs&#10;jeopardy.json: 44,701 µs">
<rect class="nj-heat-2" x="225" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="390" text-anchor="middle">2.01</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;4.53× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 1,373 µs&#10;citm_catalog.json: 2,410 µs&#10;canada.json: 6,021 µs&#10;jeopardy.json: 141,329 µs">
<rect class="nj-heat-3" x="317" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="390" text-anchor="middle">4.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum, checking less&#10;4.36× the time of the fastest fully validating library&#10;twitter.json: 1,373 µs · generic (double, strict) (validates fully)&#10;citm_catalog.json: 2,386 µs · generic (double)&#10;canada.json: 6,021 µs · generic (double, strict) (validates fully)&#10;jeopardy.json: 122,351 µs · lazy_json&#10;accepts trailing garbage after the value: Glaze&#x27;s default (validate_trailing_whitespace checks it)&#10;reads lazily: lazy_json reads only what you ask for and steps over the rest">
<rect class="nj-heat-3" x="363" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="384" text-anchor="middle">4.36</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="397" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.64× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 303 µs&#10;citm_catalog.json: 774 µs&#10;canada.json: 1,103 µs&#10;jeopardy.json: 47,164 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">1.64</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.72× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 201 µs&#10;citm_catalog.json: 229 µs&#10;canada.json: 277 µs&#10;jeopardy.json: 35,721 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">0.72</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;5.82× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,237 µs&#10;citm_catalog.json: 4,175 µs&#10;canada.json: 15,227 µs&#10;jeopardy.json: 377,345 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.82</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;6.36× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,176 µs&#10;citm_catalog.json: 4,122 µs&#10;canada.json: 15,184 µs&#10;jeopardy.json: 281,151 µs">
<rect class="nj-heat-4" x="593" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="390" text-anchor="middle">6.36</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;0.84× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 235 µs&#10;citm_catalog.json: 670 µs&#10;canada.json: 1,517 µs&#10;jeopardy.json: 49,393 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="384" text-anchor="middle">0.84</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="397" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;2.22× the time of the fastest library (fully validating)&#10;twitter.json: 215 µs · generic&#10;citm_catalog.json: 401 µs · generic&#10;canada.json: 3,061 µs · generic (strict)&#10;jeopardy.json: 75,920 µs · generic">
<rect class="nj-heat-2" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.22</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;4.16× the time of the fastest library (fully validating)&#10;twitter.json: 976 µs · S&#8203;AX&#10;citm_catalog.json: 895 µs · S&#8203;AX (default precision)&#10;canada.json: 2,088 µs · S&#8203;AX (string stream, default precision)&#10;jeopardy.json: 124,651 µs · S&#8203;AX (raw numbers)">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">4.16</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;3.16× the time of the fastest fully validating library&#10;twitter.json: 578 µs · S&#8203;AX (default precision) (no encoding check)&#10;citm_catalog.json: 689 µs · S&#8203;AX (default precision) (no encoding check)&#10;canada.json: 2,061 µs · S&#8203;AX (string stream, default precision) (no encoding check)&#10;jeopardy.json: 92,751 µs · S&#8203;AX (string stream, default precision) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">3.16</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;3.38× the time of the fastest library (fully validating)&#10;twitter.json: 969 µs · S&#8203;AX&#10;citm_catalog.json: 1,038 µs · S&#8203;AX&#10;canada.json: 6,609 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 131,699 µs · S&#8203;AX">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">3.38</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.61× the time of the fastest fully validating library&#10;twitter.json: 634 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 774 µs · S&#8203;AX (no encoding check)&#10;canada.json: 6,593 µs · S&#8203;AX (string stream) (no encoding check)&#10;jeopardy.json: 95,769 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.61</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;4.93× the time of the fastest library (fully validating)&#10;twitter.json: 1,068 µs · Document (raw numbers)&#10;citm_catalog.json: 1,162 µs · Document&#10;canada.json: 5,227 µs · Document (raw numbers)&#10;jeopardy.json: 152,944 µs · Document">
<rect class="nj-heat-3" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">4.93</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.85× the time of the fastest fully validating library&#10;twitter.json: 700 µs · Document (no encoding check)&#10;citm_catalog.json: 906 µs · Document (no encoding check)&#10;canada.json: 5,195 µs · Document (raw numbers) (no encoding check)&#10;jeopardy.json: 112,638 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.85</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;3.45× the time of the fastest library (fully validating)&#10;twitter.json: 1,346 µs · Document&#10;citm_catalog.json: 1,614 µs · Document&#10;canada.json: 13,312 µs · Document (string stream)&#10;jeopardy.json: 229,832 µs · Document">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">3.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;2.93× the time of the fastest fully validating library&#10;twitter.json: 988 µs · Document (no encoding check)&#10;citm_catalog.json: 1,387 µs · Document (no encoding check)&#10;canada.json: 13,197 µs · Document (string stream) (no encoding check)&#10;jeopardy.json: 191,375 µs · Document (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">2.93</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;3.78× the time of the fastest library (fully validating)&#10;twitter.json: 1,193 µs · S&#8203;AX to Writer&#10;citm_catalog.json: 1,382 µs · S&#8203;AX to Writer&#10;canada.json: 13,210 µs · S&#8203;AX to Writer (string stream)&#10;jeopardy.json: 218,863 µs · S&#8203;AX to Writer">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">3.78</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;2.49× the time of the fastest fully validating library&#10;twitter.json: 846 µs · S&#8203;AX to Writer (no encoding check)&#10;citm_catalog.json: 1,093 µs · S&#8203;AX to Writer (no encoding check)&#10;canada.json: 6,204 µs · S&#8203;AX to Writer (raw numbers) (no encoding check)&#10;jeopardy.json: 155,663 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-2" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">2.49</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;3.01× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 324 µs&#10;citm_catalog.json: 440 µs&#10;canada.json: 6,458 µs&#10;jeopardy.json: 72,962 µs">
<rect class="nj-heat-3" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">3.01</text>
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
<desc id="nj-blog-uc-x86-gcc13-d">Table of relative times, libraries by use case. nlohmann/json json_document validate: 1.00; nlohmann/json json_document sum: 1.16; nlohmann/json json_document select: 1.00; nlohmann/json json_document edit: 1.00 (0.82 doing less, N); nlohmann/json json_document minify: 1.00 (0.81 doing less, N); nlohmann/json json_document write: 1.00 (0.70 doing less, N); simdjson validate: 1.42; simdjson sum: 1.00; simdjson select: 1.23 (0.47 doing less, P); simdjson edit: n/a; simdjson minify: 1.53 (0.12 doing less, P); simdjson write: 2.04; yyjson validate: 1.94; yyjson sum: 1.63; yyjson select: 1.60; yyjson edit: 1.71; yyjson minify: 1.44 (1.19 doing less, N); yyjson write: 1.17; sonic-cpp validate: no fully validating way (2.11 doing less, U); sonic-cpp sum: no fully validating way (1.65 doing less, U); sonic-cpp select: no fully validating way (1.78 doing less, U); sonic-cpp edit: no fully validating way (1.43 doing less, U); sonic-cpp minify: no fully validating way (1.62 doing less, U); sonic-cpp write: 1.50; sonic-rs (Rust) validate: 1.73; sonic-rs (Rust) sum: 1.40; sonic-rs (Rust) select: 1.48; sonic-rs (Rust) edit: 2.19; sonic-rs (Rust) minify: 1.87; sonic-rs (Rust) write: 2.06; Boost.J&#8203;SON validate: 2.06; Boost.J&#8203;SON sum: 1.78; Boost.J&#8203;SON select: 2.48; Boost.J&#8203;SON edit: 2.51; Boost.J&#8203;SON minify: 2.86; Boost.J&#8203;SON write: 2.54; nlohmann/json json validate: 1.35; nlohmann/json json sum: 1.23; nlohmann/json json select: 7.43; nlohmann/json json edit: 3.70; nlohmann/json json minify: 4.72; nlohmann/json json write: 2.10; simd-json (Rust) validate: 3.21; simd-json (Rust) sum: 2.45; simd-json (Rust) select: 3.13; simd-json (Rust) edit: 3.40; simd-json (Rust) minify: 3.91; simd-json (Rust) write: 2.59; Glaze validate: 2.21; Glaze sum: 5.01; Glaze select: 1.68 (0.68 doing less, P); Glaze edit: 5.06; Glaze minify: 5.41 (0.92 doing less, P); Glaze write: 1.99; serde_json (Rust) validate: 2.22 (1.85 doing less, U); serde_json (Rust) sum: 2.96; serde_json (Rust) select: 2.12 (1.93 doing less, U); serde_json (Rust) edit: 5.20; serde_json (Rust) minify: 5.53; serde_json (Rust) write: 2.70; RapidJSON validate: 3.58 (3.23 doing less, U); RapidJSON sum: 3.33 (2.90 doing less, U); RapidJSON select: 3.75 (3.58 doing less, U); RapidJSON edit: 3.10 (2.99 doing less, U); RapidJSON minify: 3.77 (2.51 doing less, U N); RapidJSON write: 3.25.</desc>
<text class="nj-charts-tick" x="270" y="34">validate</text>
<text class="nj-charts-tick" x="362" y="34">sum</text>
<text class="nj-charts-tick" x="454" y="34">select</text>
<text class="nj-charts-tick" x="546" y="34">edit</text>
<text class="nj-charts-tick" x="638" y="34">minify</text>
<text class="nj-charts-tick" x="730" y="34">write</text>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="66" text-anchor="end">nlohmann/json json_document</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · validate&#10;1.00× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 164 µs&#10;citm_catalog.json: 320 µs&#10;canada.json: 701 µs&#10;jeopardy.json: 22,729 µs">
<rect class="nj-heat-0" x="225" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · sum&#10;1.16× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 215 µs&#10;citm_catalog.json: 526 µs&#10;canada.json: 1,940 µs&#10;jeopardy.json: 34,668 µs">
<rect class="nj-heat-1" x="317" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="66" text-anchor="middle">1.16</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · select&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 175 µs&#10;citm_catalog.json: 413 µs&#10;canada.json: 728 µs&#10;jeopardy.json: 36,435 µs">
<rect class="nj-heat-0" x="409" y="45" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit&#10;1.00× the time of the fastest library (fully validating)&#10;way: editable&#10;twitter.json: 284 µs&#10;citm_catalog.json: 614 µs&#10;canada.json: 3,027 µs&#10;jeopardy.json: 92,146 µs">
<rect class="nj-heat-0" x="501" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · edit, checking less&#10;0.82× the time of the fastest fully validating library&#10;twitter.json: 284 µs · editable (validates fully)&#10;citm_catalog.json: 614 µs · editable (validates fully)&#10;canada.json: 1,356 µs · editable (source numbers) (validates fully)&#10;jeopardy.json: 92,146 µs · editable (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="547" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="60" text-anchor="middle">0.82</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify&#10;1.00× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 256 µs&#10;citm_catalog.json: 563 µs&#10;canada.json: 2,856 µs&#10;jeopardy.json: 63,980 µs">
<rect class="nj-heat-0" x="593" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · minify, checking less&#10;0.81× the time of the fastest fully validating library&#10;twitter.json: 256 µs · parse + dump (validates fully)&#10;citm_catalog.json: 559 µs · parse + dump (source numbers) (validates fully)&#10;canada.json: 1,246 µs · parse + dump (source numbers) (validates fully)&#10;jeopardy.json: 63,980 µs · parse + dump (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="639" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="60" text-anchor="middle">0.81</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="73" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write&#10;1.00× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 79.9 µs&#10;citm_catalog.json: 152 µs&#10;canada.json: 2,121 µs&#10;jeopardy.json: 32,964 µs">
<rect class="nj-heat-0" x="685" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="707.5" y="66" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json_document · write, checking less&#10;0.70× the time of the fastest fully validating library&#10;twitter.json: 78.8 µs · dump (source numbers) (validates fully)&#10;citm_catalog.json: 152 µs · dump (validates fully)&#10;canada.json: 508 µs · dump (source numbers) (validates fully)&#10;jeopardy.json: 32,839 µs · dump (source numbers) (validates fully)&#10;copies each number&#x27;s text instead of formatting it (number_format::source)">
<rect class="nj-heat-0" x="731" y="45" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="752.5" y="60" text-anchor="middle">0.70</text>
<text class="nj-charts-cell nj-charts-cell--small" x="752.5" y="73" text-anchor="middle">N</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="102" text-anchor="end">simdjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · validate&#10;1.42× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 130 µs&#10;citm_catalog.json: 336 µs&#10;canada.json: 1,617 µs&#10;jeopardy.json: 48,471 µs">
<rect class="nj-heat-1" x="225" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="102" text-anchor="middle">1.42</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · sum&#10;1.00× the time of the fastest library (fully validating)&#10;way: On-Demand&#10;twitter.json: 164 µs&#10;citm_catalog.json: 374 µs&#10;canada.json: 1,678 µs&#10;jeopardy.json: 40,872 µs">
<rect class="nj-heat-0" x="317" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="102" text-anchor="middle">1.00</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select&#10;1.23× the time of the fastest library (fully validating)&#10;way: D&#8203;OM&#10;twitter.json: 140 µs&#10;citm_catalog.json: 343 µs&#10;canada.json: 1,618 µs&#10;jeopardy.json: 56,522 µs">
<rect class="nj-heat-1" x="409" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="102" text-anchor="middle">1.23</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · select, checking less&#10;0.47× the time of the fastest fully validating library&#10;way: On-Demand&#10;twitter.json: 73.6 µs&#10;citm_catalog.json: 229 µs&#10;canada.json: 283 µs&#10;jeopardy.json: 19,712 µs&#10;reads lazily: On-Demand reads only what you ask for and steps over the rest by matching brackets">
<rect class="nj-heat-0" x="455" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="96" text-anchor="middle">0.47</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · edit&#10;simdjson&#x27;s documents are read-only: it has no A&#8203;PI to change a value and write the result">
<rect class="nj-heat-na" x="501" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-tick" x="546" y="102">n/a</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify&#10;1.53× the time of the fastest library (fully validating)&#10;way: D&#8203;OM + to_string&#10;twitter.json: 320 µs&#10;citm_catalog.json: 672 µs&#10;canada.json: 4,878 µs&#10;jeopardy.json: 138,735 µs">
<rect class="nj-heat-2" x="593" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="102" text-anchor="middle">1.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · minify, checking less&#10;0.12× the time of the fastest fully validating library&#10;way: minify&#10;twitter.json: 28.7 µs&#10;citm_catalog.json: 73.7 µs&#10;canada.json: 142 µs&#10;jeopardy.json: 18,326 µs&#10;simdjson::minify() only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="81" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="96" text-anchor="middle">0.12</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="109" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simdjson · write&#10;2.04× the time of the fastest library (fully validating)&#10;way: to_string&#10;twitter.json: 169 µs&#10;citm_catalog.json: 324 µs&#10;canada.json: 3,324 µs&#10;jeopardy.json: 81,153 µs">
<rect class="nj-heat-2" x="685" y="81" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="102" text-anchor="middle">2.04</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="138" text-anchor="end">yyjson</text>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · validate&#10;1.94× the time of the fastest library (fully validating)&#10;twitter.json: 212 µs · read&#10;citm_catalog.json: 554 µs · insitu (copy)&#10;canada.json: 1,471 µs · read (raw numbers)&#10;jeopardy.json: 67,859 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="225" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="138" text-anchor="middle">1.94</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · sum&#10;1.63× the time of the fastest library (fully validating)&#10;way: insitu (copy)&#10;twitter.json: 249 µs&#10;citm_catalog.json: 662 µs&#10;canada.json: 2,428 µs&#10;jeopardy.json: 74,248 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="138" text-anchor="middle">1.63</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · select&#10;1.60× the time of the fastest library (fully validating)&#10;twitter.json: 210 µs · insitu (copy)&#10;citm_catalog.json: 557 µs · insitu (copy)&#10;canada.json: 1,469 µs · read (raw numbers)&#10;jeopardy.json: 73,810 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="409" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="138" text-anchor="middle">1.60</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · edit&#10;1.71× the time of the fastest library (fully validating)&#10;twitter.json: 500 µs · mut copy&#10;citm_catalog.json: 1,035 µs · mut copy&#10;canada.json: 4,704 µs · insitu (copy) + mut copy&#10;jeopardy.json: 171,425 µs · mut copy&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="501" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="138" text-anchor="middle">1.71</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify&#10;1.44× the time of the fastest library (fully validating)&#10;twitter.json: 340 µs · read + write&#10;citm_catalog.json: 727 µs · insitu (copy) + write&#10;canada.json: 4,210 µs · read + write&#10;jeopardy.json: 108,976 µs · insitu (copy) + write&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="593" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="138" text-anchor="middle">1.44</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · minify, checking less&#10;1.19× the time of the fastest fully validating library&#10;twitter.json: 340 µs · read + write (validates fully)&#10;citm_catalog.json: 727 µs · insitu (copy) + write (validates fully)&#10;canada.json: 1,933 µs · read (raw numbers) + write (validates fully)&#10;jeopardy.json: 108,976 µs · insitu (copy) + write (validates fully)&#10;copies each number&#x27;s text instead of formatting it (YYJSON_READ_NUMBER_AS_RAW)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-1" x="639" y="117" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="132" text-anchor="middle">1.19</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="145" text-anchor="middle">N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="yyjson · write&#10;1.17× the time of the fastest library (fully validating)&#10;way: write&#10;twitter.json: 111 µs&#10;citm_catalog.json: 169 µs&#10;canada.json: 2,181 µs&#10;jeopardy.json: 38,928 µs">
<rect class="nj-heat-1" x="685" y="117" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="138" text-anchor="middle">1.17</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="174" text-anchor="end">sonic-cpp</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · validate, checking less&#10;2.11× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 259 µs&#10;citm_catalog.json: 639 µs&#10;canada.json: 1,974 µs&#10;jeopardy.json: 50,667 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="225" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="168" text-anchor="middle">2.11</text>
<text class="nj-charts-cell nj-charts-cell--small" x="270" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · sum, checking less&#10;1.65× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 293 µs&#10;citm_catalog.json: 760 µs&#10;canada.json: 2,373 µs&#10;jeopardy.json: 58,809 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="317" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="168" text-anchor="middle">1.65</text>
<text class="nj-charts-cell nj-charts-cell--small" x="362" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · select, checking less&#10;1.78× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 256 µs&#10;citm_catalog.json: 639 µs&#10;canada.json: 1,982 µs&#10;jeopardy.json: 59,094 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="409" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="168" text-anchor="middle">1.78</text>
<text class="nj-charts-cell nj-charts-cell--small" x="454" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · edit, checking less&#10;1.43× the time of the fastest fully validating library&#10;way: Document&#10;twitter.json: 386 µs&#10;citm_catalog.json: 959 µs&#10;canada.json: 5,427 µs&#10;jeopardy.json: 100,152 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-1" x="501" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="168" text-anchor="middle">1.43</text>
<text class="nj-charts-cell nj-charts-cell--small" x="546" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · minify, checking less&#10;1.62× the time of the fastest fully validating library&#10;way: Document + Serialize&#10;twitter.json: 391 µs&#10;citm_catalog.json: 962 µs&#10;canada.json: 5,459 µs&#10;jeopardy.json: 88,669 µs&#10;trusts U&#8203;TF-8: sonic-cpp 1.0.2 doesn&#x27;t check it">
<rect class="nj-heat-2" x="593" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="168" text-anchor="middle">1.62</text>
<text class="nj-charts-cell nj-charts-cell--small" x="638" y="181" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-cpp · write&#10;1.50× the time of the fastest library (fully validating)&#10;way: Serialize&#10;twitter.json: 129 µs&#10;citm_catalog.json: 300 µs&#10;canada.json: 3,431 µs&#10;jeopardy.json: 32,664 µs">
<rect class="nj-heat-2" x="685" y="153" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="174" text-anchor="middle">1.50</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="210" text-anchor="end">sonic-rs (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · validate&#10;1.73× the time of the fastest library (fully validating)&#10;twitter.json: 285 µs · Value&#10;citm_catalog.json: 593 µs · IgnoredAny&#10;canada.json: 1,263 µs · IgnoredAny&#10;jeopardy.json: 34,643 µs · IgnoredAny">
<rect class="nj-heat-2" x="225" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="210" text-anchor="middle">1.73</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · sum&#10;1.40× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 303 µs&#10;citm_catalog.json: 621 µs&#10;canada.json: 2,675 µs&#10;jeopardy.json: 32,295 µs">
<rect class="nj-heat-1" x="317" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="210" text-anchor="middle">1.40</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · select&#10;1.48× the time of the fastest library (fully validating)&#10;twitter.json: 295 µs · Value&#10;citm_catalog.json: 614 µs · structs&#10;canada.json: 1,263 µs · structs&#10;jeopardy.json: 40,564 µs · structs">
<rect class="nj-heat-1" x="409" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="210" text-anchor="middle">1.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · edit&#10;2.19× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 686 µs&#10;citm_catalog.json: 1,401 µs&#10;canada.json: 4,697 µs&#10;jeopardy.json: 245,456 µs">
<rect class="nj-heat-2" x="501" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="210" text-anchor="middle">2.19</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · minify&#10;1.87× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 522 µs&#10;citm_catalog.json: 1,175 µs&#10;canada.json: 4,640 µs&#10;jeopardy.json: 113,458 µs">
<rect class="nj-heat-2" x="593" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="210" text-anchor="middle">1.87</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="sonic-rs (Rust) · write&#10;2.06× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 228 µs&#10;citm_catalog.json: 526 µs&#10;canada.json: 2,460 µs&#10;jeopardy.json: 51,314 µs">
<rect class="nj-heat-2" x="685" y="189" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="210" text-anchor="middle">2.06</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="246" text-anchor="end">Boost.J&#8203;SON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · validate&#10;2.06× the time of the fastest library (fully validating)&#10;way: S&#8203;AX (numbers: none)&#10;twitter.json: 470 µs&#10;citm_catalog.json: 679 µs&#10;canada.json: 1,114 µs&#10;jeopardy.json: 42,093 µs">
<rect class="nj-heat-2" x="225" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="246" text-anchor="middle">2.06</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · sum&#10;1.78× the time of the fastest library (fully validating)&#10;way: S&#8203;AX&#10;twitter.json: 472 µs&#10;citm_catalog.json: 687 µs&#10;canada.json: 3,029 µs&#10;jeopardy.json: 42,686 µs">
<rect class="nj-heat-2" x="317" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="246" text-anchor="middle">1.78</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · select&#10;2.48× the time of the fastest library (fully validating)&#10;twitter.json: 501 µs · parse_into structs&#10;citm_catalog.json: 740 µs · parse_into structs&#10;canada.json: 3,520 µs · parse&#10;jeopardy.json: 55,075 µs · parse_into structs">
<rect class="nj-heat-2" x="409" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="246" text-anchor="middle">2.48</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · edit&#10;2.51× the time of the fastest library (fully validating)&#10;way: parse&#10;twitter.json: 1,033 µs&#10;citm_catalog.json: 1,416 µs&#10;canada.json: 6,833 µs&#10;jeopardy.json: 192,402 µs">
<rect class="nj-heat-3" x="501" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="246" text-anchor="middle">2.51</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · minify&#10;2.86× the time of the fastest library (fully validating)&#10;way: parse + serialize&#10;twitter.json: 1,042 µs&#10;citm_catalog.json: 1,406 µs&#10;canada.json: 6,832 µs&#10;jeopardy.json: 175,142 µs">
<rect class="nj-heat-3" x="593" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="246" text-anchor="middle">2.86</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Boost.J&#8203;SON · write&#10;2.54× the time of the fastest library (fully validating)&#10;way: serialize&#10;twitter.json: 269 µs&#10;citm_catalog.json: 542 µs&#10;canada.json: 3,296 µs&#10;jeopardy.json: 73,614 µs">
<rect class="nj-heat-3" x="685" y="225" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="246" text-anchor="middle">2.54</text>
</g>
<text class="nj-charts-rowlabel nj-charts-name-json" x="216" y="282" text-anchor="end">nlohmann/json json</text>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · validate&#10;1.35× the time of the fastest library (fully validating)&#10;way: accept&#10;twitter.json: 205 µs&#10;citm_catalog.json: 421 µs&#10;canada.json: 1,350 µs&#10;jeopardy.json: 23,900 µs">
<rect class="nj-heat-1" x="225" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="282" text-anchor="middle">1.35</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · sum&#10;1.23× the time of the fastest library (fully validating)&#10;way: sax&#10;twitter.json: 237 µs&#10;citm_catalog.json: 546 µs&#10;canada.json: 2,142 µs&#10;jeopardy.json: 34,221 µs">
<rect class="nj-heat-1" x="317" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="282" text-anchor="middle">1.23</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · select&#10;7.43× the time of the fastest library (fully validating)&#10;twitter.json: 1,739 µs · structs (from_json)&#10;citm_catalog.json: 2,709 µs · parse&#10;canada.json: 5,237 µs · structs (from_json)&#10;jeopardy.json: 236,774 µs · parse">
<rect class="nj-heat-4" x="409" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="282" text-anchor="middle">7.43</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · edit&#10;3.70× the time of the fastest library (fully validating)&#10;twitter.json: 1,362 µs · ordered_json&#10;citm_catalog.json: 2,495 µs · ordered_json&#10;canada.json: 7,565 µs · parse&#10;jeopardy.json: 352,976 µs · ordered_json">
<rect class="nj-heat-3" x="501" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="282" text-anchor="middle">3.70</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · minify&#10;4.72× the time of the fastest library (fully validating)&#10;way: parse + dump&#10;twitter.json: 2,056 µs&#10;citm_catalog.json: 3,061 µs&#10;canada.json: 7,531 µs&#10;jeopardy.json: 274,445 µs">
<rect class="nj-heat-3" x="593" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="282" text-anchor="middle">4.72</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="nlohmann/json json · write&#10;2.10× the time of the fastest library (fully validating)&#10;way: dump&#10;twitter.json: 267 µs&#10;citm_catalog.json: 366 µs&#10;canada.json: 2,324 µs&#10;jeopardy.json: 72,647 µs">
<rect class="nj-heat-2" x="685" y="261" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="282" text-anchor="middle">2.10</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="318" text-anchor="end">simd-json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · validate&#10;3.21× the time of the fastest library (fully validating)&#10;way: tape (copy)&#10;twitter.json: 336 µs&#10;citm_catalog.json: 911 µs&#10;canada.json: 2,688 µs&#10;jeopardy.json: 107,850 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="318" text-anchor="middle">3.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · sum&#10;2.45× the time of the fastest library (fully validating)&#10;way: visitor (copy)&#10;twitter.json: 397 µs&#10;citm_catalog.json: 1,027 µs&#10;canada.json: 3,164 µs&#10;jeopardy.json: 117,681 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-2" x="317" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="318" text-anchor="middle">2.45</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · select&#10;3.13× the time of the fastest library (fully validating)&#10;way: structs (copy)&#10;twitter.json: 400 µs&#10;citm_catalog.json: 1,119 µs&#10;canada.json: 3,106 µs&#10;jeopardy.json: 132,452 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="454" y="318" text-anchor="middle">3.13</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · edit&#10;3.40× the time of the fastest library (fully validating)&#10;twitter.json: 1,220 µs · borrowed (copy)&#10;citm_catalog.json: 2,646 µs · borrowed (copy)&#10;canada.json: 9,021 µs · owned (copy)&#10;jeopardy.json: 223,389 µs · borrowed (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="318" text-anchor="middle">3.40</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · minify&#10;3.91× the time of the fastest library (fully validating)&#10;way: borrowed (copy)&#10;twitter.json: 1,217 µs&#10;citm_catalog.json: 2,595 µs&#10;canada.json: 9,020 µs&#10;jeopardy.json: 215,386 µs&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="593" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="318" text-anchor="middle">3.91</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="simd-json (Rust) · write&#10;2.59× the time of the fastest library (fully validating)&#10;way: borrowed&#10;twitter.json: 393 µs&#10;citm_catalog.json: 523 µs&#10;canada.json: 3,159 µs&#10;jeopardy.json: 59,009 µs">
<rect class="nj-heat-3" x="685" y="297" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="318" text-anchor="middle">2.59</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="354" text-anchor="end">Glaze</text>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · validate&#10;2.21× the time of the fastest library (fully validating)&#10;way: validate_json&#10;twitter.json: 362 µs&#10;citm_catalog.json: 946 µs&#10;canada.json: 1,226 µs&#10;jeopardy.json: 47,242 µs">
<rect class="nj-heat-2" x="225" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="270" y="354" text-anchor="middle">2.21</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · sum&#10;5.01× the time of the fastest library (fully validating)&#10;way: generic (double, strict)&#10;twitter.json: 1,344 µs&#10;citm_catalog.json: 2,415 µs&#10;canada.json: 5,798 µs&#10;jeopardy.json: 141,616 µs">
<rect class="nj-heat-4" x="317" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="354" text-anchor="middle">5.01</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select&#10;1.68× the time of the fastest library (fully validating)&#10;way: structs (validate_skipped)&#10;twitter.json: 306 µs&#10;citm_catalog.json: 839 µs&#10;canada.json: 1,255 µs&#10;jeopardy.json: 47,341 µs">
<rect class="nj-heat-2" x="409" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="354" text-anchor="middle">1.68</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · select, checking less&#10;0.68× the time of the fastest fully validating library&#10;way: structs&#10;twitter.json: 207 µs&#10;citm_catalog.json: 224 µs&#10;canada.json: 263 µs&#10;jeopardy.json: 34,701 µs&#10;reads into structs and steps over fields it doesn&#x27;t know without checking them (validate_skipped checks them too)">
<rect class="nj-heat-0" x="455" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="348" text-anchor="middle">0.68</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · edit&#10;5.06× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 2,004 µs&#10;citm_catalog.json: 3,548 µs&#10;canada.json: 12,692 µs&#10;jeopardy.json: 354,108 µs">
<rect class="nj-heat-4" x="501" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="354" text-anchor="middle">5.06</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify&#10;5.41× the time of the fastest library (fully validating)&#10;way: generic (strict)&#10;twitter.json: 1,950 µs&#10;citm_catalog.json: 3,490 µs&#10;canada.json: 12,645 µs&#10;jeopardy.json: 261,812 µs">
<rect class="nj-heat-4" x="593" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="354" text-anchor="middle">5.41</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · minify, checking less&#10;0.92× the time of the fastest fully validating library&#10;way: minify_json&#10;twitter.json: 284 µs&#10;citm_catalog.json: 830 µs&#10;canada.json: 1,503 µs&#10;jeopardy.json: 53,674 µs&#10;minify_json only removes whitespace, without parsing the values">
<rect class="nj-heat-0" x="639" y="333" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="348" text-anchor="middle">0.92</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="361" text-anchor="middle">P</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="Glaze · write&#10;1.99× the time of the fastest library (fully validating)&#10;way: generic&#10;twitter.json: 197 µs&#10;citm_catalog.json: 394 µs&#10;canada.json: 2,355 µs&#10;jeopardy.json: 73,061 µs">
<rect class="nj-heat-2" x="685" y="333" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="354" text-anchor="middle">1.99</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="390" text-anchor="end">serde_json (Rust)</text>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate&#10;2.22× the time of the fastest library (fully validating)&#10;way: from_utf8 + IgnoredAny&#10;twitter.json: 390 µs&#10;citm_catalog.json: 986 µs&#10;canada.json: 1,560 µs&#10;jeopardy.json: 33,730 µs">
<rect class="nj-heat-2" x="225" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="390" text-anchor="middle">2.22</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · validate, checking less&#10;1.85× the time of the fastest fully validating library&#10;way: IgnoredAny&#10;twitter.json: 263 µs&#10;citm_catalog.json: 839 µs&#10;canada.json: 1,434 µs&#10;jeopardy.json: 31,073 µs&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="271" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="384" text-anchor="middle">1.85</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · sum&#10;2.96× the time of the fastest library (fully validating)&#10;way: visitor&#10;twitter.json: 776 µs&#10;citm_catalog.json: 1,232 µs&#10;canada.json: 4,779 µs&#10;jeopardy.json: 70,724 µs">
<rect class="nj-heat-3" x="317" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="362" y="390" text-anchor="middle">2.96</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select&#10;2.12× the time of the fastest library (fully validating)&#10;way: from_utf8 + structs&#10;twitter.json: 433 µs&#10;citm_catalog.json: 1,058 µs&#10;canada.json: 1,562 µs&#10;jeopardy.json: 53,949 µs">
<rect class="nj-heat-2" x="409" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="390" text-anchor="middle">2.12</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · select, checking less&#10;1.93× the time of the fastest fully validating library&#10;twitter.json: 368 µs · structs&#10;citm_catalog.json: 918 µs · structs&#10;canada.json: 1,444 µs · structs&#10;jeopardy.json: 53,949 µs · from_utf8 + structs (validates fully)&#10;trusts U&#8203;TF-8 in the strings it skips (from_slice); strings it reads are checked">
<rect class="nj-heat-2" x="455" y="369" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="384" text-anchor="middle">1.93</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="397" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · edit&#10;5.20× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,456 µs&#10;citm_catalog.json: 3,588 µs&#10;canada.json: 10,300 µs&#10;jeopardy.json: 390,884 µs">
<rect class="nj-heat-4" x="501" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="546" y="390" text-anchor="middle">5.20</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · minify&#10;5.53× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 2,427 µs&#10;citm_catalog.json: 3,664 µs&#10;canada.json: 10,128 µs&#10;jeopardy.json: 272,783 µs">
<rect class="nj-heat-4" x="593" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="638" y="390" text-anchor="middle">5.53</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="serde_json (Rust) · write&#10;2.70× the time of the fastest library (fully validating)&#10;way: Value&#10;twitter.json: 408 µs&#10;citm_catalog.json: 610 µs&#10;canada.json: 2,435 µs&#10;jeopardy.json: 73,915 µs">
<rect class="nj-heat-3" x="685" y="369" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="390" text-anchor="middle">2.70</text>
</g>
<text class="nj-charts-rowlabel " x="216" y="426" text-anchor="end">RapidJSON</text>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate&#10;3.58× the time of the fastest library (fully validating)&#10;twitter.json: 731 µs · insitu (copy)&#10;citm_catalog.json: 972 µs · insitu (copy)&#10;canada.json: 2,322 µs · S&#8203;AX (default precision)&#10;jeopardy.json: 83,445 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="225" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="247.5" y="426" text-anchor="middle">3.58</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · validate, checking less&#10;3.23× the time of the fastest fully validating library&#10;twitter.json: 616 µs · S&#8203;AX (default precision) (no encoding check)&#10;citm_catalog.json: 805 µs · S&#8203;AX (default precision) (no encoding check)&#10;canada.json: 2,322 µs · S&#8203;AX (default precision) (validates fully)&#10;jeopardy.json: 79,113 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="271" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="292.5" y="420" text-anchor="middle">3.23</text>
<text class="nj-charts-cell nj-charts-cell--small" x="292.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum&#10;3.33× the time of the fastest library (fully validating)&#10;twitter.json: 769 µs · insitu (copy)&#10;citm_catalog.json: 1,085 µs · insitu (copy)&#10;canada.json: 6,914 µs · S&#8203;AX (string stream)&#10;jeopardy.json: 89,579 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="317" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="339.5" y="426" text-anchor="middle">3.33</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · sum, checking less&#10;2.90× the time of the fastest fully validating library&#10;twitter.json: 614 µs · S&#8203;AX (no encoding check)&#10;citm_catalog.json: 840 µs · S&#8203;AX (no encoding check)&#10;canada.json: 6,900 µs · S&#8203;AX (string stream) (no encoding check)&#10;jeopardy.json: 83,507 µs · S&#8203;AX (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)">
<rect class="nj-heat-3" x="363" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="384.5" y="420" text-anchor="middle">2.90</text>
<text class="nj-charts-cell nj-charts-cell--small" x="384.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select&#10;3.75× the time of the fastest library (fully validating)&#10;twitter.json: 731 µs · insitu (copy)&#10;citm_catalog.json: 981 µs · insitu (copy)&#10;canada.json: 5,811 µs · Document (raw numbers)&#10;jeopardy.json: 90,534 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="409" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="431.5" y="426" text-anchor="middle">3.75</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · select, checking less&#10;3.58× the time of the fastest fully validating library&#10;twitter.json: 682 µs · insitu (copy) (no encoding check)&#10;citm_catalog.json: 981 µs · insitu (copy) (validates fully)&#10;canada.json: 5,386 µs · Document (raw numbers) (no encoding check)&#10;jeopardy.json: 86,922 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="455" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="476.5" y="420" text-anchor="middle">3.58</text>
<text class="nj-charts-cell nj-charts-cell--small" x="476.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit&#10;3.10× the time of the fastest library (fully validating)&#10;twitter.json: 1,237 µs · insitu (copy)&#10;citm_catalog.json: 1,497 µs · insitu (copy)&#10;canada.json: 13,755 µs · Document (string stream)&#10;jeopardy.json: 177,104 µs · insitu (copy)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="501" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="523.5" y="426" text-anchor="middle">3.10</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · edit, checking less&#10;2.99× the time of the fastest fully validating library&#10;twitter.json: 1,112 µs · Document (no encoding check)&#10;citm_catalog.json: 1,478 µs · Document (no encoding check)&#10;canada.json: 13,724 µs · Document (string stream) (no encoding check)&#10;jeopardy.json: 173,114 µs · insitu (copy) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;(copy): parses in place, on a copy of the input that is part of the time">
<rect class="nj-heat-3" x="547" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="568.5" y="420" text-anchor="middle">2.99</text>
<text class="nj-charts-cell nj-charts-cell--small" x="568.5" y="433" text-anchor="middle">U</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify&#10;3.77× the time of the fastest library (fully validating)&#10;twitter.json: 1,330 µs · S&#8203;AX to Writer&#10;citm_catalog.json: 1,459 µs · S&#8203;AX to Writer&#10;canada.json: 13,221 µs · S&#8203;AX to Writer (string stream)&#10;jeopardy.json: 206,105 µs · S&#8203;AX to Writer (string stream)">
<rect class="nj-heat-3" x="593" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="615.5" y="426" text-anchor="middle">3.77</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · minify, checking less&#10;2.51× the time of the fastest fully validating library&#10;twitter.json: 931 µs · S&#8203;AX to Writer (no encoding check)&#10;citm_catalog.json: 1,203 µs · S&#8203;AX to Writer (no encoding check)&#10;canada.json: 6,153 µs · S&#8203;AX to Writer (raw numbers) (validates fully)&#10;jeopardy.json: 152,201 µs · S&#8203;AX to Writer (string stream) (no encoding check)&#10;trusts U&#8203;TF-8: RapidJSON&#x27;s default (kParseValidateEncodingFlag checks it)&#10;copies each number&#x27;s text instead of formatting it (kParseNumbersAsStringsFlag)">
<rect class="nj-heat-3" x="639" y="405" width="44" height="34" rx="3"/>
<text class="nj-charts-cell" x="660.5" y="420" text-anchor="middle">2.51</text>
<text class="nj-charts-cell nj-charts-cell--small" x="660.5" y="433" text-anchor="middle">U N</text>
</g>
<g class="nj-heat-cell" tabindex="0" data-tip="RapidJSON · write&#10;3.25× the time of the fastest library (fully validating)&#10;way: Writer&#10;twitter.json: 369 µs&#10;citm_catalog.json: 490 µs&#10;canada.json: 6,612 µs&#10;jeopardy.json: 79,360 µs">
<rect class="nj-heat-3" x="685" y="405" width="90" height="34" rx="3"/>
<text class="nj-charts-cell" x="730" y="426" text-anchor="middle">3.25</text>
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
    | **nlohmann/json `json_document`** | accept | 172 | 318 | 882 | 21,057 | 0.9 |
    | nlohmann/json `json` | accept | 235 | 460 | 1,262 | 27,188 | 1.0 |
    | yyjson | insitu (copy), read | 184 | 486 | 1,511 | 31,241 | 0.9 |
    | simdjson | DOM | 215 | 469 | 1,919 | 28,942 | 1.1 |
    | sonic-rs (Rust) | Value | 331 | 694 | 1,972 | 31,600 | 1.4 |
    | Glaze | validate_json | 337 | 870 | 1,327 | 45,868 | 1.4 |
    | simd-json (Rust) | tape (copy) | 295 | 710 | 2,325 | 38,896 | 1.7 |
    | sonic-cpp | Document [U] | – (U 387) | – (U 1,001) | – (U 2,626) | – (U 41,613) | – (U 1.6) |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 462 (U 355) | 1,125 (U 1,067) | 1,552 (U 1,479) | 47,509 (U 45,753) | 2.1 (U 1.7) |
    | Boost.JSON | SAX, SAX (numbers: none) | 545 | 1,005 | 1,476 | 54,907 | 2.3 |
    | RapidJSON | SAX (default precision), SAX (string stream), SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy) (no encoding check) [U] | 1,323 (U 701) | 1,413 (U 1,039) | 2,007 | 135,847 (U 64,883) | 6.1 (U 2.7) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 223 | 493 | 1,847 | 29,284 | 1.2 |
    | yyjson | insitu (copy), read | 234 | 580 | 1,877 | 38,159 | 1.1 |
    | simdjson | DOM, On-Demand | 251 | 578 | 2,415 | 35,238 | 1.3 |
    | nlohmann/json `json` | sax | 304 | 602 | 2,365 | 44,747 | 1.6 |
    | sonic-rs (Rust) | visitor | 372 | 794 | 2,751 | 42,122 | 1.7 |
    | simd-json (Rust) | visitor (copy) | 360 | 876 | 2,770 | 48,207 | 2.1 |
    | sonic-cpp | Document [U] | – (U 435) | – (U 1,104) | – (U 3,016) | – (U 48,800) | – (U 1.9) |
    | Boost.JSON | SAX | 548 | 1,023 | 3,105 | 55,450 | 2.3 |
    | serde_json (Rust) | visitor | 680 | 1,269 | 4,868 | 68,714 | 2.6 |
    | Glaze | generic (double, strict), lazy_json [P] | 994 | 2,103 | 6,373 | 100,106 | 4.9 (P 3.4) |
    | RapidJSON | SAX, SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) (no encoding check) [U] | 1,343 (U 747) | 1,480 (U 1,176) | 6,558 | 136,110 (U 71,342) | 6.2 (U 2.9) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 183 | 369 | 954 | 24,767 | 1.0 |
    | yyjson | insitu (copy), read (raw numbers) | 193 | 488 | 1,512 | 32,734 | 1.1 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P] | 197 (P 132) | 455 (P 360) | 1,886 (P 565) | 30,761 (P 19,656) | 1.2 (P 0.8) |
    | Glaze | structs (validate_skipped), structs [P] | 315 (P 243) | 864 (P 258) | 1,304 (P 311) | 46,874 (P 36,868) | 1.4 (P 1.2) |
    | sonic-rs (Rust) | Value | 339 | 706 | 1,970 | 41,209 | 1.7 |
    | sonic-cpp | Document [U] | – (U 392) | – (U 1,007) | – (U 2,610) | – (U 46,240) | – (U 1.7) |
    | simd-json (Rust) | structs (copy) | 371 | 927 | 2,697 | 57,872 | 2.1 |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 488 (U 420) | 1,146 (U 1,105) | 1,554 (U 1,482) | 63,806 | 2.3 (U 2.0) |
    | Boost.JSON | parse, parse_into structs | 628 | 1,228 | 3,701 | 67,820 | 2.7 |
    | nlohmann/json `json` | parse, structs (from_json) | 1,220 | 2,186 | 5,058 | 167,393 | 6.5 |
    | RapidJSON | Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,338 (U 702) | 1,590 (U 1,163) | 6,847 | 145,730 (U 67,785) | 6.6 (U 2.7) |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 289 | 559 | 2,751 (N 1,458) | 57,782 | 1.9 |
    | yyjson | insitu (copy) + mut copy | 442 | 919 | 3,697 | 84,704 | 2.5 |
    | sonic-cpp | Document [U] | – (U 493) | – (U 1,238) | – (U 5,638) | – (U 63,424) | – (U 2.6) |
    | sonic-rs (Rust) | Value | 644 | 1,278 | 4,483 | 144,174 | 3.9 |
    | simd-json (Rust) | borrowed (copy), owned (copy) | 957 | 2,138 | 7,802 | 110,563 | 5.5 |
    | nlohmann/json `json` | ordered_json, parse | 1,049 | 2,011 | 7,230 | 159,190 | 5.8 |
    | Boost.JSON | parse | 1,384 | 2,031 | 6,633 | 158,522 | 6.6 |
    | Glaze | generic (strict), generic [P] | 1,567 | 3,308 | 11,120 | 179,741 | 8.4 |
    | RapidJSON | Document, Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,950 (U 1,376) | 2,417 (U 1,989) | 13,753 | 224,154 (U 148,747) | 10.5 (U 6.6) |
    | serde_json (Rust) | Value | 2,051 | 3,368 | 9,773 | 274,716 | 9.6 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 264 (N 253) | 492 | 2,574 (N 1,317) | 37,755 | 1.5 (N 1.4) |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 296 | 652 | 3,223 (N 2,518) | 50,923 | 1.6 |
    | simdjson | DOM + to_string, minify [P] | 431 (P 62.6) | 882 (P 171) | 5,126 (P 227) | 61,068 (P 5,755) | 2.4 (P 0.3) |
    | sonic-cpp | Document + Serialize [U] | – (U 500) | – (U 1,234) | – (U 5,637) | – (U 60,934) | – (U 2.5) |
    | sonic-rs (Rust) | Value | 555 | 1,152 | 4,460 | 66,079 | 3.0 |
    | simd-json (Rust) | borrowed (copy) | 976 | 2,123 | 7,795 | 109,062 | 5.6 |
    | Boost.JSON | parse + serialize | 1,412 | 2,022 | 6,629 | 154,606 | 6.8 |
    | nlohmann/json `json` | parse + dump | 1,461 | 2,421 | 7,249 | 184,056 | 7.7 |
    | RapidJSON | Document + Writer, SAX to Writer, SAX to Writer (raw numbers) (no encoding check) [U N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,508 (U 1,057) | 1,843 (U 1,518) | 14,338 (U N 10,866) | 173,800 (U 124,050) | 8.1 (U 5.1) |
    | Glaze | generic (strict), minify_json [P] | 1,541 (P 286) | 3,276 (P 740) | 11,114 (P 1,705) | 170,224 (P 39,894) | 8.1 (P 1.4) |
    | serde_json (Rust) | Value | 2,042 | 3,304 | 9,772 | 234,722 | 9.6 |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 77.5 | 130 (N 124) | 1,648 (N 371) | 14,768 | 0.5 |
    | yyjson | write | 103 | 167 | 1,748 | 19,999 | 0.7 |
    | sonic-cpp | Serialize | 107 | 225 | 3,104 | 19,753 | 0.8 |
    | nlohmann/json `json` | dump | 207 | 276 | 2,201 | 30,522 | 1.1 |
    | Glaze | generic | 214 | 468 | 1,730 | 33,750 | 1.3 |
    | simdjson | to_string | 198 | 387 | 3,277 | 32,090 | 1.3 |
    | sonic-rs (Rust) | Value | 220 | 459 | 2,445 | 34,876 | 1.5 |
    | simd-json (Rust) | borrowed | 368 | 492 | 2,759 | 48,934 | 1.8 |
    | serde_json (Rust) | Value | 334 | 483 | 2,266 | 52,392 | 2.1 |
    | Boost.JSON | serialize | 507 | 506 | 2,929 | 63,157 | 2.9 |
    | RapidJSON | Writer | 604 | 822 | 7,004 | 81,714 | 3.9 |

??? info "Times in µs on x86-64 with GCC 16.2"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 163 | 312 | 663 | 22,947 | 0.8 |
    | nlohmann/json `json` | accept | 220 | 497 | 1,270 | 24,370 | 0.8 |
    | simdjson | DOM | 123 | 318 | 1,623 | 47,971 | 0.7 |
    | sonic-rs (Rust) | IgnoredAny, Value | 285 | 593 | 1,263 | 34,643 | 1.2 |
    | yyjson | insitu (copy), read, read (raw numbers) | 201 | 571 | 1,474 | 65,726 | 0.7 |
    | sonic-cpp | Document [U] | – (U 250) | – (U 608) | – (U 1,905) | – (U 49,259) | – (U 0.9) |
    | Boost.JSON | SAX, SAX (numbers: none) | 453 | 673 | 1,102 | 40,826 | 1.6 |
    | Glaze | validate_json | 364 | 813 | 1,374 | 45,568 | 1.4 |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 390 (U 263) | 986 (U 839) | 1,560 (U 1,434) | 33,730 (U 31,073) | 1.4 (U 1.1) |
    | simd-json (Rust) | tape (copy) | 336 | 911 | 2,688 | 107,850 | 1.7 |
    | RapidJSON | SAX (default precision) (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], SAX (string stream, default precision), insitu (copy) | 733 (U 538) | 834 (U 670) | 2,115 | 73,987 (U 62,416) | 2.6 (U 1.8) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | simdjson | On-Demand | 159 | 409 | 1,846 | 40,771 | 0.9 |
    | **nlohmann/json `json_document`** | parse | 212 | 532 | 1,880 | 34,645 | 1.2 |
    | nlohmann/json `json` | sax | 269 | 595 | 2,165 | 38,198 | 1.2 |
    | sonic-rs (Rust) | visitor | 303 | 621 | 2,675 | 32,295 | 1.3 |
    | yyjson | insitu (copy), read | 242 | 678 | 2,269 | 71,667 | 1.0 |
    | sonic-cpp | Document [U] | – (U 288) | – (U 742) | – (U 2,259) | – (U 57,667) | – (U 1.2) |
    | Boost.JSON | SAX | 454 | 683 | 2,992 | 40,898 | 1.6 |
    | simd-json (Rust) | visitor (copy) | 397 | 1,027 | 3,164 | 117,681 | 2.1 |
    | serde_json (Rust) | visitor | 776 | 1,232 | 4,779 | 70,724 | 2.5 |
    | RapidJSON | SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 763 (U 534) | 868 (U 751) | 6,142 | 77,754 (U 67,048) | 2.9 (U 2.0) |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 1,333 | 2,220 | 5,293 | 131,617 | 4.8 (P 3.5) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse, structs (from_json) | 174 | 395 | 689 | 36,502 | 1.0 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P] | 130 (P 72.2) | 325 (P 229) | 1,624 (P 280) | 56,438 (P 19,577) | 0.9 (P 0.5) |
    | sonic-rs (Rust) | Value, structs | 295 | 614 | 1,263 | 40,564 | 1.2 |
    | yyjson | insitu (copy), read (raw numbers) | 202 | 574 | 1,487 | 71,477 | 0.8 |
    | sonic-cpp | Document [U] | – (U 254) | – (U 616) | – (U 1,899) | – (U 57,676) | – (U 1.0) |
    | Glaze | structs (validate_skipped), structs [P] | 328 (P 207) | 845 (P 214) | 1,372 (P 263) | 46,615 (P 34,360) | 1.2 (P 0.9) |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 433 (U 368) | 1,058 (U 918) | 1,562 (U 1,444) | 53,949 | 1.7 |
    | Boost.JSON | parse, parse_into structs | 508 | 725 | 3,375 | 53,834 | 2.1 |
    | simd-json (Rust) | structs (copy) | 400 | 1,119 | 3,106 | 132,452 | 2.1 |
    | RapidJSON | Document (no encoding check) [U], Document (raw numbers), Document (raw numbers) (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 733 (U 647) | 989 (U 953) | 5,198 | 86,590 (U 83,219) | 2.9 (U 2.1) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,726 | 2,654 | 4,948 | 234,195 | 8.2 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 284 | 602 | 2,915 (N 1,200) | 92,746 | 1.8 |
    | sonic-cpp | Document [U] | – (U 363) | – (U 915) | – (U 5,185) | – (U 97,416) | – (U 1.7) |
    | yyjson | insitu (copy) + mut copy, mut copy | 475 | 1,045 | 4,382 | 170,392 | 2.1 |
    | sonic-rs (Rust) | Value | 686 | 1,401 | 4,697 | 245,456 | 4.2 |
    | Boost.JSON | parse | 966 | 1,251 | 6,572 | 184,560 | 4.2 |
    | RapidJSON | Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,292 (U 1,118) | 1,565 | 13,244 | 175,163 | 5.0 (U 4.2) |
    | simd-json (Rust) | borrowed (copy), owned (copy) | 1,220 | 2,646 | 9,021 | 223,389 | 5.7 |
    | nlohmann/json `json` | ordered_json | 1,311 | 2,480 | 7,062 | 350,036 | 5.8 |
    | Glaze | generic (strict), generic [P] | 2,019 | 3,572 | 11,990 | 351,612 | 8.6 |
    | serde_json (Rust) | Value | 2,456 | 3,588 | 10,300 | 390,884 | 9.6 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 254 | 548 | 2,761 (N 1,267) | 64,556 | 1.5 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 350 | 781 | 3,886 (N 2,002) | 107,934 | 1.6 |
    | sonic-cpp | Document + Serialize [U] | – (U 377) | – (U 916) | – (U 5,234) | – (U 86,261) | – (U 1.7) |
    | simdjson | DOM + to_string, minify [P] | 317 (P 28.4) | 654 (P 73.8) | 5,275 (P 142) | 139,391 (P 18,488) | 1.8 (P 0.1) |
    | sonic-rs (Rust) | Value | 522 | 1,175 | 4,640 | 113,458 | 2.9 |
    | Boost.JSON | parse + serialize | 979 | 1,232 | 6,566 | 166,601 | 4.3 |
    | RapidJSON | SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,023 (U 815) | 1,175 (U 1,109) | 12,689 (N 5,981) | 143,316 (U 131,232) | 4.3 (U 3.5) |
    | simd-json (Rust) | borrowed (copy) | 1,217 | 2,595 | 9,020 | 215,386 | 5.7 |
    | nlohmann/json `json` | parse + dump | 2,059 | 2,976 | 7,193 | 272,648 | 9.7 |
    | Glaze | generic (strict), minify_json [P] | 1,964 (P 265) | 3,506 (P 754) | 11,979 (P 1,645) | 258,721 (P 52,236) | 8.3 (P 1.3) |
    | serde_json (Rust) | Value | 2,427 | 3,664 | 10,128 | 272,783 | 9.6 |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 80.8 | 154 | 2,056 (N 562) | 33,315 | 0.5 |
    | yyjson | write | 131 | 199 | 2,022 | 39,589 | 0.8 |
    | sonic-cpp | Serialize | 124 | 290 | 3,267 | 31,746 | 0.7 |
    | simdjson | to_string | 171 | 322 | 3,715 | 82,494 | 0.9 |
    | nlohmann/json `json` | dump | 277 | 358 | 2,240 | 73,159 | 1.0 |
    | sonic-rs (Rust) | Value | 228 | 526 | 2,460 | 51,314 | 1.3 |
    | Boost.JSON | serialize | 242 | 416 | 3,182 | 71,435 | 1.3 |
    | Glaze | generic, generic (strict) | 265 | 428 | 2,403 | 72,007 | 1.4 |
    | simd-json (Rust) | borrowed | 393 | 523 | 3,159 | 59,009 | 1.5 |
    | serde_json (Rust) | Value | 408 | 610 | 2,435 | 73,915 | 2.1 |
    | RapidJSON | Writer | 439 | 479 | 6,593 | 85,816 | 2.5 |

??? info "Times in µs on x86-64 with GCC 13.4"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 164 | 320 | 701 | 22,729 | 0.8 |
    | nlohmann/json `json` | accept | 205 | 421 | 1,350 | 23,900 | 0.8 |
    | simdjson | DOM | 130 | 336 | 1,617 | 48,471 | 0.8 |
    | sonic-rs (Rust) | IgnoredAny, Value | 285 | 593 | 1,263 | 34,643 | 1.2 |
    | yyjson | insitu (copy), read, read (raw numbers) | 212 | 554 | 1,471 | 67,859 | 0.9 |
    | sonic-cpp | Document [U] | – (U 259) | – (U 639) | – (U 1,974) | – (U 50,667) | – (U 1.0) |
    | Boost.JSON | SAX, SAX (numbers: none) | 470 | 679 | 1,114 | 42,093 | 1.7 |
    | Glaze | validate_json | 362 | 946 | 1,226 | 47,242 | 1.4 |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 390 (U 263) | 986 (U 839) | 1,560 (U 1,434) | 33,730 (U 31,073) | 1.4 (U 1.1) |
    | simd-json (Rust) | tape (copy) | 336 | 911 | 2,688 | 107,850 | 1.7 |
    | RapidJSON | SAX (default precision), SAX (default precision) (no encoding check) [U], SAX (string stream, default precision) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 731 (U 616) | 972 (U 805) | 2,322 | 83,445 (U 79,113) | 2.5 (U 2.1) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | simdjson | On-Demand | 164 | 374 | 1,678 | 40,872 | 0.9 |
    | **nlohmann/json `json_document`** | parse | 215 | 526 | 1,940 | 34,668 | 1.2 |
    | nlohmann/json `json` | sax | 237 | 546 | 2,142 | 34,221 | 1.2 |
    | sonic-rs (Rust) | visitor | 303 | 621 | 2,675 | 32,295 | 1.3 |
    | sonic-cpp | Document [U] | – (U 293) | – (U 760) | – (U 2,373) | – (U 58,809) | – (U 1.1) |
    | yyjson | insitu (copy), read | 249 | 662 | 2,428 | 74,248 | 1.1 |
    | Boost.JSON | SAX | 472 | 687 | 3,029 | 42,686 | 1.7 |
    | simd-json (Rust) | visitor (copy) | 397 | 1,027 | 3,164 | 117,681 | 2.1 |
    | serde_json (Rust) | visitor | 776 | 1,232 | 4,779 | 70,724 | 2.5 |
    | RapidJSON | SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 769 (U 614) | 1,085 (U 840) | 6,914 | 89,579 (U 83,507) | 2.7 (U 2.3) |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 1,344 | 2,415 | 5,798 (P 5,498) | 141,616 | 4.8 (P 3.6) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 175 | 413 | 728 | 36,435 | 1.0 |
    | simdjson | DOM, On-Demand [P] | 140 (P 73.6) | 343 (P 229) | 1,618 (P 283) | 56,522 (P 19,712) | 0.9 (P 0.5) |
    | sonic-rs (Rust) | Value, structs | 295 | 614 | 1,263 | 40,564 | 1.2 |
    | yyjson | insitu (copy), read (raw numbers) | 210 | 557 | 1,469 | 73,810 | 1.0 |
    | Glaze | structs (validate_skipped), structs [P] | 306 (P 207) | 839 (P 224) | 1,255 (P 263) | 47,341 (P 34,701) | 1.2 (P 0.9) |
    | sonic-cpp | Document [U] | – (U 256) | – (U 639) | – (U 1,982) | – (U 59,094) | – (U 1.0) |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 433 (U 368) | 1,058 (U 918) | 1,562 (U 1,444) | 53,949 | 1.7 |
    | Boost.JSON | parse, parse_into structs | 501 | 740 | 3,520 | 55,075 | 2.3 |
    | simd-json (Rust) | structs (copy) | 400 | 1,119 | 3,106 | 132,452 | 2.1 |
    | RapidJSON | Document (raw numbers), Document (raw numbers) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 731 (U 682) | 981 | 5,811 (U 5,386) | 90,534 (U 86,922) | 2.6 (U 2.2) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,739 | 2,709 | 5,237 | 236,774 | 8.4 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 284 | 614 | 3,027 (N 1,356) | 92,146 | 1.8 |
    | sonic-cpp | Document [U] | – (U 386) | – (U 959) | – (U 5,427) | – (U 100,152) | – (U 1.8) |
    | yyjson | insitu (copy) + mut copy, mut copy | 500 | 1,035 | 4,704 | 171,425 | 2.3 |
    | sonic-rs (Rust) | Value | 686 | 1,401 | 4,697 | 245,456 | 4.2 |
    | Boost.JSON | parse | 1,033 | 1,416 | 6,833 | 192,402 | 4.7 |
    | RapidJSON | Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,237 (U 1,112) | 1,497 | 13,755 | 177,104 | 4.7 (U 4.3) |
    | simd-json (Rust) | borrowed (copy), owned (copy) | 1,220 | 2,646 | 9,021 | 223,389 | 5.7 |
    | nlohmann/json `json` | ordered_json, parse | 1,362 | 2,495 | 7,565 | 352,976 | 6.2 |
    | Glaze | generic (strict), generic [P] | 2,004 | 3,548 | 12,692 | 354,108 | 8.4 |
    | serde_json (Rust) | Value | 2,456 | 3,588 | 10,300 | 390,884 | 9.6 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 256 | 563 | 2,856 (N 1,246) | 63,980 | 1.5 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 340 | 727 | 4,210 (N 1,933) | 108,976 | 1.7 |
    | simdjson | DOM + to_string, minify [P] | 320 (P 28.7) | 672 (P 73.7) | 4,878 (P 142) | 138,735 (P 18,326) | 1.8 (P 0.1) |
    | sonic-cpp | Document + Serialize [U] | – (U 391) | – (U 962) | – (U 5,459) | – (U 88,669) | – (U 1.8) |
    | sonic-rs (Rust) | Value | 522 | 1,175 | 4,640 | 113,458 | 2.9 |
    | Boost.JSON | parse + serialize | 1,042 | 1,406 | 6,832 | 175,142 | 4.9 |
    | simd-json (Rust) | borrowed (copy) | 1,217 | 2,595 | 9,020 | 215,386 | 5.7 |
    | RapidJSON | SAX to Writer, SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) [N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,330 (U 931) | 1,459 (U 1,203) | 13,221 (N 6,153) | 206,105 (U 152,201) | 7.2 (U 4.2) |
    | nlohmann/json `json` | parse + dump | 2,056 | 3,061 | 7,531 | 274,445 | 9.9 |
    | Glaze | generic (strict), minify_json [P] | 1,950 (P 284) | 3,490 (P 830) | 12,645 (P 1,503) | 261,812 (P 53,674) | 7.9 (P 1.3) |
    | serde_json (Rust) | Value | 2,427 | 3,664 | 10,128 | 272,783 | 9.6 |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 79.9 | 152 | 2,121 (N 508) | 32,964 | 0.5 |
    | yyjson | write | 111 | 169 | 2,181 | 38,928 | 0.7 |
    | sonic-cpp | Serialize | 129 | 300 | 3,431 | 32,664 | 0.7 |
    | simdjson | to_string | 169 | 324 | 3,324 | 81,153 | 0.9 |
    | Glaze | generic | 197 | 394 | 2,355 | 73,061 | 0.9 |
    | nlohmann/json `json` | dump | 267 | 366 | 2,324 | 72,647 | 1.0 |
    | sonic-rs (Rust) | Value | 228 | 526 | 2,460 | 51,314 | 1.3 |
    | Boost.JSON | serialize | 269 | 542 | 3,296 | 73,614 | 1.5 |
    | simd-json (Rust) | borrowed | 393 | 523 | 3,159 | 59,009 | 1.5 |
    | serde_json (Rust) | Value | 408 | 610 | 2,435 | 73,915 | 2.1 |
    | RapidJSON | Writer | 369 | 490 | 6,612 | 79,360 | 2.2 |

??? info "Times in µs on x86-64 with Clang 23"

    **validate**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | accept | 157 | 302 | 701 | 22,783 | 0.8 |
    | nlohmann/json `json` | accept | 213 | 478 | 1,175 | 24,995 | 0.9 |
    | simdjson | DOM | 127 | 344 | 1,708 | 49,372 | 0.8 |
    | sonic-rs (Rust) | IgnoredAny, Value | 285 | 593 | 1,263 | 34,643 | 1.2 |
    | yyjson | insitu (copy), read, read (raw numbers) | 204 | 532 | 1,450 | 69,607 | 0.9 |
    | sonic-cpp | Document [U] | – (U 243) | – (U 570) | – (U 1,772) | – (U 51,127) | – (U 1.0) |
    | Boost.JSON | SAX, SAX (numbers: none) | 395 | 672 | 1,145 | 40,192 | 1.3 |
    | Glaze | validate_json | 334 | 748 | 1,109 | 44,701 | 1.4 |
    | serde_json (Rust) | IgnoredAny [U], from_utf8 + IgnoredAny | 390 (U 263) | 986 (U 839) | 1,560 (U 1,434) | 33,730 (U 31,073) | 1.4 (U 1.1) |
    | simd-json (Rust) | tape (copy) | 336 | 911 | 2,688 | 107,850 | 1.7 |
    | RapidJSON | SAX, SAX (default precision), SAX (default precision) (no encoding check) [U], SAX (raw numbers), SAX (string stream, default precision), SAX (string stream, default precision) (no encoding check) [U], insitu (copy) | 976 (U 578) | 895 (U 689) | 2,088 | 124,651 (U 92,751) | 4.3 (U 2.3) |

    **sum**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse | 206 | 493 | 1,912 | 34,409 | 1.1 |
    | nlohmann/json `json` | sax | 248 | 608 | 2,133 | 34,726 | 1.2 |
    | simdjson | DOM | 174 | 485 | 2,186 | 58,821 | 1.1 |
    | sonic-rs (Rust) | visitor | 303 | 621 | 2,675 | 32,295 | 1.3 |
    | sonic-cpp | Document [U] | – (U 277) | – (U 689) | – (U 2,183) | – (U 59,542) | – (U 1.3) |
    | yyjson | insitu (copy), read | 244 | 654 | 2,177 | 76,046 | 1.2 |
    | Boost.JSON | SAX | 392 | 674 | 3,408 | 39,724 | 1.3 |
    | simd-json (Rust) | visitor (copy) | 397 | 1,027 | 3,164 | 117,681 | 2.1 |
    | serde_json (Rust) | visitor | 776 | 1,232 | 4,779 | 70,724 | 2.5 |
    | RapidJSON | SAX, SAX (no encoding check) [U], SAX (string stream), SAX (string stream) (no encoding check) [U], insitu (copy) | 969 (U 634) | 1,038 (U 774) | 6,609 | 131,699 (U 95,769) | 4.7 (U 2.5) |
    | Glaze | generic (double) [P], generic (double, strict), lazy_json [P] | 1,373 | 2,410 | 6,021 | 141,329 (P 122,351) | 5.1 (P 3.2) |

    **select**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse, structs (from_json) | 169 | 385 | 725 | 35,844 | 1.0 |
    | simdjson | DOM, On-Demand (key selectors) [P], On-Demand [P] | 139 (P 69.9) | 350 (P 219) | 1,708 (P 266) | 57,216 (P 19,582) | 0.9 (P 0.5) |
    | sonic-rs (Rust) | Value, structs | 295 | 614 | 1,263 | 40,564 | 1.2 |
    | yyjson | insitu (copy), read (raw numbers) | 201 | 538 | 1,456 | 75,679 | 1.0 |
    | Glaze | structs (validate_skipped), structs [P] | 303 (P 201) | 774 (P 229) | 1,103 (P 277) | 47,164 (P 35,721) | 1.2 (P 0.9) |
    | sonic-cpp | Document [U] | – (U 242) | – (U 573) | – (U 1,767) | – (U 59,643) | – (U 1.0) |
    | serde_json (Rust) | from_utf8 + structs, structs [U] | 433 (U 368) | 1,058 (U 918) | 1,562 (U 1,444) | 53,949 | 1.7 |
    | Boost.JSON | parse, parse_into structs | 425 | 712 | 3,830 | 53,572 | 1.8 |
    | simd-json (Rust) | structs (copy) | 400 | 1,119 | 3,106 | 132,452 | 2.1 |
    | RapidJSON | Document, Document (no encoding check) [U], Document (raw numbers), Document (raw numbers) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,068 (U 700) | 1,162 (U 906) | 5,227 | 152,944 (U 112,638) | 4.4 (U 2.8) |
    | nlohmann/json `json` | parse, structs (from_json) | 1,844 | 2,801 | 5,193 | 254,236 | 9.3 |

    **edit**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | editable, editable (source numbers) [N] | 277 | 612 | 2,986 (N 1,383) | 92,460 | 1.8 (N 1.7) |
    | sonic-cpp | Document [U] | – (U 351) | – (U 862) | – (U 5,344) | – (U 96,906) | – (U 1.7) |
    | yyjson | insitu (copy) + mut copy, mut copy | 487 | 1,025 | 4,287 | 176,764 | 2.4 |
    | sonic-rs (Rust) | Value | 686 | 1,401 | 4,697 | 245,456 | 4.2 |
    | Boost.JSON | parse | 966 | 1,294 | 7,021 | 192,844 | 4.4 |
    | simd-json (Rust) | borrowed (copy), owned (copy) | 1,220 | 2,646 | 9,021 | 223,389 | 5.7 |
    | RapidJSON | Document, Document (no encoding check) [U], Document (string stream), Document (string stream) (no encoding check) [U], insitu (copy), insitu (copy) (no encoding check) [U] | 1,346 (U 988) | 1,614 (U 1,387) | 13,312 | 229,832 (U 191,375) | 6.7 (U 4.6) |
    | nlohmann/json `json` | ordered_json, parse | 1,340 | 2,650 | 8,525 | 361,528 | 6.0 |
    | serde_json (Rust) | Value | 2,456 | 3,588 | 10,300 | 390,884 | 9.6 |
    | Glaze | generic (strict), generic [P] | 2,237 | 4,175 | 15,227 | 377,345 | 9.9 |

    **minify**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | parse + dump, parse + dump (source numbers) [N] | 253 | 538 | 2,712 (N 1,341) | 63,269 | 1.4 |
    | yyjson | insitu (copy) + write, read (raw numbers) + write [N], read + write | 366 | 741 | 3,743 (N 2,011) | 113,613 | 1.9 |
    | sonic-cpp | Document + Serialize [U] | – (U 366) | – (U 847) | – (U 5,393) | – (U 86,943) | – (U 1.7) |
    | simdjson | DOM + to_string, minify [P] | 338 (P 25.7) | 713 (P 67.8) | 4,914 (P 142) | 140,885 (P 18,500) | 2.0 (P 0.1) |
    | sonic-rs (Rust) | Value | 522 | 1,175 | 4,640 | 113,458 | 2.9 |
    | Boost.JSON | parse + serialize | 976 | 1,282 | 7,021 | 175,054 | 4.5 |
    | simd-json (Rust) | borrowed (copy) | 1,217 | 2,595 | 9,020 | 215,386 | 5.7 |
    | RapidJSON | SAX to Writer, SAX to Writer (no encoding check) [U], SAX to Writer (raw numbers) (no encoding check) [U N], SAX to Writer (string stream), SAX to Writer (string stream) (no encoding check) [U] | 1,193 (U 846) | 1,382 (U 1,093) | 13,210 (U N 6,204) | 218,863 (U 155,663) | 7.3 (U 5.0) |
    | nlohmann/json `json` | parse + dump | 2,142 | 3,126 | 8,542 | 278,882 | 10.9 |
    | serde_json (Rust) | Value | 2,427 | 3,664 | 10,128 | 272,783 | 9.6 |
    | Glaze | generic (strict), minify_json [P] | 2,176 (P 235) | 4,122 (P 670) | 15,184 (P 1,517) | 281,151 (P 49,393) | 9.6 (P 1.1) |

    **write**

    | library | variant | `twitter.json` | `citm_catalog.json` | `canada.json` | `jeopardy.json` | one status (2.5 KB) |
    | --- | --- | --: | --: | --: | --: | --: |
    | **nlohmann/json `json_document`** | dump, dump (source numbers) [N] | 76.9 | 165 (N 158) | 1,980 (N 608) | 32,650 | 0.5 |
    | sonic-cpp | Serialize | 116 | 266 | 3,561 | 30,544 | 0.6 |
    | yyjson | write | 146 | 207 | 2,057 | 41,747 | 0.9 |
    | simdjson | to_string | 186 | 356 | 3,280 | 82,628 | 1.1 |
    | Glaze | generic, generic (strict) | 215 | 401 | 3,061 | 75,920 | 1.0 |
    | sonic-rs (Rust) | Value | 228 | 526 | 2,460 | 51,314 | 1.3 |
    | nlohmann/json `json` | dump | 287 | 378 | 3,250 | 74,772 | 1.1 |
    | Boost.JSON | serialize | 271 | 453 | 3,167 | 74,904 | 1.5 |
    | simd-json (Rust) | borrowed | 393 | 523 | 3,159 | 59,009 | 1.5 |
    | RapidJSON | Writer | 324 | 440 | 6,458 | 72,962 | 1.7 |
    | serde_json (Rust) | Value | 408 | 610 | 2,435 | 73,915 | 2.1 |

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
| suite | 3 rounds × 4 repetitions per version, random interleaving, each round of a version started only when the load average was below 5 and repeated when it rose above 8 while running (macOS's indexing kept the load up; two rounds were repeated, and the kept ones peaked at 4.5–6.8); every round was within 0.8% of its version's median; the median of all 12 |
| noise | the coefficient of variation was 3% or less for 177 of the 184 rows with 3.12.0 and 173 with 3.13.0, and at most 4.9% and 6.1% |
| inputs | the files of [Appendix A](#a-test-files), and number-heavy files |
| Intel check | the suite again on a MacBook Pro (15-inch, 2016) with an Intel Core i7-6920HQ (Skylake, 4 cores), macOS 12.0.1, Apple clang 13, the same flags with C++11; 4 rounds × 4 repetitions per version, started below a load of 3, repeated above 4; the first round of each version dropped (3.13.0's was 4.0% slower than the others); the coefficient of variation was 3% or less for 171 rows with 3.12.0 and 168 of 184 with 3.13.0, so single rows are less reliable than on the M1 Max; geometric mean 3.35×, and three rows below 1× in every round: `==` of `citm_catalog.json` and a copy (0.98×) and copying `citm_catalog.json` (0.94×) or `canada.json` (0.97×) without destroying the copy; copying `twitter.json` that way is within noise of 1× |

<p class="nj-table-caption" markdown>Setup of the Google Benchmark comparison of 3.12.0 and 3.13.0.</p>

**The other measurements.** The timeline is
[`tests/benchmarks/history`](https://github.com/nlohmann/json/tree/develop/tests/benchmarks/history): one program,
compiled against `single_include` of 3.12.0 and of each of the 423 commits on `develop` up to 3.13.0 that changed
`json.hpp` or `json_view.hpp` since (C++17, `-O3`, no LTO), 4 rounds in random order, median of the rounds (the mean of
the two middle ones). Two commits that don't compile on their own are left out. The commits up to October 27 were run on
October 27, those up to November 2 on November 3, those up to November 7 on November 7, those up to November 23 on
November 23, and the later ones on December 17, each time together with 12–14 of the earlier commits as a check: per
workload, their median moved by 1.5% or less (3% for `json_view`'s parse of `canada.json`, which only three of them
have). The algorithmic fixes come from small extra programs (C++17, `-O3`, median of 9 interleaved runs). The comparison
with other libraries is described in [Appendix E](#e-comparison-with-other-libraries).

**Compile times.** The two programs of [The price](#the-price), each compiled as one translation unit with `-std=c++20`
(modules need it) and `-O0` or `-O2`, with Apple clang 21 and Homebrew GCC 16.2 on the M1 Max. The time is the CPU time
(user plus system) of the compiler process, the mean of the medians of two runs of 5 rounds each. In each round, the 8
builds of the precompiled headers and modules ran first and the 32 compilations of the programs after them, each group
in a random order. The slowest of the 10 rounds was within 19% of the fastest for every program and every build of the
precompiled header or the module. Every variant was also linked and run once, with the same output from all of them.

| build | program | 3.12.0 | 3.13.0 | 3.13.0, PCH | 3.13.0, module |
| --- | --- | --: | --: | --: | --: |
| Apple clang `-O0` | `count_numbers` | 826 | 1,154 | 603 | 784 |
|  | `server_config` | 941 | 1,276 | 740 | 948 |
| Apple clang `-O2` | `count_numbers` | 1,236 | 1,853 | 1,289 | 1,454 |
|  | `server_config` | 1,516 | 2,184 | 1,690 | 1,920 |
| GCC 16 `-O0` | `count_numbers` | 1,278 | 2,200 | 1,386 | 1,402 |
|  | `server_config` | 1,655 | 2,518 | 1,832 | 1,878 |
| GCC 16 `-O2` | `count_numbers` | 2,108 | 3,419 | 2,654 | 2,620 |
|  | `server_config` | 2,775 | 4,302 | 3,583 | 3,677 |

<p class="nj-table-caption" markdown>Compile time in milliseconds of the two programs in [The price](#the-price) (CPU
time of the compiler, mean of the medians of two runs of 5 rounds). Building the precompiled header took 876 and 882 ms
with Apple clang (`-O0`, `-O2`) and 2,296 and 2,312 ms with GCC; building the module took 1,434 and 1,447 ms or 2,378
and 2,406 ms.</p>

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
  [#5283][5283]; streams and `FILE*` [#5828][5828], [#5884][5884]; the buffer of a `FILE` [#6030][6030]; iterator pairs
  [#6029][6029]; one loop for parser and lexer [#6031][6031]; binary strings in bulk [#5233][5233]; sized sentinels
  [#5268][5268]; `json_document` reading files and streams in one block [#6164][6164].
- <a class="nj-theme" href="#theme-2" title="theme 2">2</a> **Work on words, not bytes:** word-at-a-time strings, UTF-8
  runs, and digits [#5283][5283], [#5738][5738], [#5851][5851]; indentation [#5810][5810]; `dump()` runs [#5285][5285];
  SSE2 and NEON [#5853][5853], [#5628][5628]; `json_document` with `ensure_ascii` [#5879][5879]; short strings
  [#5878][5878], [#5883][5883]; escape table [#5822][5822]; loop shape [#5490][5490]; fraction digits [#5971][5971];
  BSON keys [#5968][5968]; UTF-8 checks of binary strings [#5982][5982]; one SIMD macro set [#5921][5921]; fewer
  operations per word and vector [#6033][6033], [#6099][6099]; UTF-8 checks with a shift-based DFA, with AVX2, and with
  an ASCII skip [#6180][6180], [#6165][6165], [#6163][6163]; digits and indentation in `json_view` [#6208][6208],
  [#6211][6211]; escapes [#6227][6227].
- <a class="nj-theme" href="#theme-3" title="theme 3">3</a> **Own the number conversions:** Eisel-Lemire [#5617][5617];
  long numbers [#5738][5738]; one pass over the digits [#5851][5851]; Żmij [#5634][5634]; long integers in `dump()`
  [#5964][5964]; MSVC intrinsics for the 128-bit multiplication [#5782][5782]; Żmij for `float` [#6166][6166].
- <a class="nj-theme" href="#theme-4" title="theme 4">4</a> **Don't do unnecessary work:** float token text
  [#5852][5852]; token buffer [#5234][5234], [#5828][5828]; positions on error [#5809][5809]; binary readers' copy
  [#5501][5501]; `ordered_json` growth [#5609][5609]; arrays at their final size [#5882][5882]; moving keys
  [#5458][5458], [#5855][5855]; separator check [#5592][5592]; CBOR keys [#5328][5328]; `accept()` without copies
  [#5978][5978]; runs of scalars in binary arrays [#5975][5975], [#5980][5980], [#5981][5981], [#6008][6008]; BJData
  marker list [#5555][5555]; `from_json()` into containers [#5833][5833]; binary strings without a zero fill
  [#6028][6028]; `dump()`'s output reserved in big steps [#6175][6175]; `ordered_json` members collected on the stack
  [#6174][6174]; strings without escapes constructed in place [#6206][6206]; string storage and JSON Pointer tokens
  reused [#6183][6183], [#6184][6184]; map buckets reserved [#6217][6217].
- <a class="nj-theme" href="#theme-5" title="theme 5">5</a> **Read the assembly:** stack canary [#5854][5854];
  exceptions and inlining [#5838][5838], [#5840][5840], [#5839][5839], [#5836][5836]; aliasing [#5633][5633]; forced
  inlining [#5878][5878]; branch-free selections [#5908][5908]; code size [#5902][5902]; the order of the iterator's
  type tests [#6039][6039]; forced inlining only when optimizing [#6117][6117]; no `rep movsq` for short strings with
  GCC [#6167][6167].
- <a class="nj-theme" href="#theme-6" title="theme 6">6</a> **Write through a cursor:** write buffer [#5285][5285];
  adapter on the stack [#5449][5449]; binary sinks [#5286][5286]; cursor and runs of numbers [#5824][5824],
  [#5885][5885]; `to_bson()` in one pass [#5979][5979]; a window instead of zeroing the whole capacity [#6020][6020].
- <a class="nj-theme" href="#theme-7" title="theme 7">7</a> **Fix the algorithm first:** `diff()` [#5461][5461]; parse
  callbacks [#5457][5457]; `operator<` [#5390][5390]; `flatten()` [#5834][5834]; `unflatten()` [#5793][5793]; JSON
  Pointer and Patch [#5861][5861], [#5886][5886]; `to_bson()` [#5553][5553]; `JSON_DIAGNOSTICS` [#5832][5832]; bounded
  recursion [#5285][5285], [#5389][5389], [#5547][5547], [#6081][6081]; destructor [#5762][5762], [#5835][5835]; long
  keys and paths [#6076][6076], [#6077][6077]; large `ordered_json` objects from binary formats [#6148][6148]; `count()`
  and `back()` of views [#6221][6221], [#6219][6219].
- <a class="nj-theme" href="#theme-8" title="theme 8">8</a> **Build a different data structure:** `json_document`
  [#5620][5620], [#5627][5627], [#5628][5628], [#5622][5622], [#5908][5908], [#5879][5879]; `accept()` without an index
  [#5970][5970]; reading and indexing [#5888][5888], [#5915][5915], [#5889][5889], [#5890][5890]; editing [#5630][5630],
  [#5919][5919], [#5926][5926], [#6226][6226]; transparent huge pages on Linux [#6160][6160]; an arena that isn't zeroed
  first [#6207][6207]; no room check per comma [#6210][6210]; values materialized without a SAX replay [#6209][6209].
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
[6099]: https://github.com/nlohmann/json/pull/6099
[6117]: https://github.com/nlohmann/json/pull/6117
[6148]: https://github.com/nlohmann/json/pull/6148
[6160]: https://github.com/nlohmann/json/pull/6160
[6163]: https://github.com/nlohmann/json/pull/6163
[6164]: https://github.com/nlohmann/json/pull/6164
[6165]: https://github.com/nlohmann/json/pull/6165
[6166]: https://github.com/nlohmann/json/pull/6166
[6167]: https://github.com/nlohmann/json/pull/6167
[6174]: https://github.com/nlohmann/json/pull/6174
[6175]: https://github.com/nlohmann/json/pull/6175
[6180]: https://github.com/nlohmann/json/pull/6180
[6183]: https://github.com/nlohmann/json/pull/6183
[6184]: https://github.com/nlohmann/json/pull/6184
[6206]: https://github.com/nlohmann/json/pull/6206
[6207]: https://github.com/nlohmann/json/pull/6207
[6208]: https://github.com/nlohmann/json/pull/6208
[6209]: https://github.com/nlohmann/json/pull/6209
[6210]: https://github.com/nlohmann/json/pull/6210
[6211]: https://github.com/nlohmann/json/pull/6211
[6217]: https://github.com/nlohmann/json/pull/6217
[6219]: https://github.com/nlohmann/json/pull/6219
[6221]: https://github.com/nlohmann/json/pull/6221
[6226]: https://github.com/nlohmann/json/pull/6226
[6227]: https://github.com/nlohmann/json/pull/6227
