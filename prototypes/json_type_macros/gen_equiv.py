# SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
# SPDX-License-Identifier: MIT

# generates equiv.cpp (next to this script): every NLOHMANN_DEFINE_*TYPE* variant next to its NLOHMANN_JSON_TYPE spelling
import itertools, os
SMALL = os.environ.get('SMALL') == '1'
VIEW_LINE = '' if SMALL else 'if (view) { const nlohmann::json_document d = nlohmann::json_document::parse(in); d.root().get_to(t); } else '
out = ['''#include <nlohmann/json_view.hpp>
#include "define_type.hpp"
#include <cstdio>
#include <string>
#include <type_traits>
#include <vector>
// -DEQUIV_ORDERED runs every check on ordered_json; old and new spellings must then also
// agree on the key order. norm() sorts the keys for the comparisons with fixed strings.
#ifdef EQUIV_ORDERED
using json = nlohmann::ordered_json;
#else
using json = nlohmann::json;
#endif
static std::string norm(const std::string& s) { return s.compare(0, 4, "EXC ") == 0 ? s : nlohmann::json::parse(s).dump(); }
static int g_failures = 0, g_checks = 0;
#define CHECK_EQ(a, b, what) do { ++g_checks; if (!((a) == (b))) { ++g_failures; std::printf("FAIL %s: %s\\n  old: %s\\n  new: %s\\n", name, what, std::string(a).c_str(), std::string(b).c_str()); } } while (0)
struct Base { int base_val = 5; };
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(Base, base_val)
template<typename T> std::string decode(const std::string& in, bool view)
{
    T t;
    try
    {
        %%VIEW%%{ (void)view; json::parse(in).get_to(t); }
        return json(t).dump();
    }
    catch (const std::exception& e) { return std::string("EXC ") + e.what(); }
}
template<typename T> using has_from = nlohmann::detail::has_from_json<json, T>;
''']
out[0] = out[0].replace('%%VIEW%%', VIEW_LINE)
inputs = ['{"base_val":3,"%a":2,"%b":"y","%c":[7]}', '{"base_val":3,"%a":2,"%c":[7]}', 'null', '{}',
          '{"zz":0,"base_val":3,"%a":2,"%b":"y","%c":[7],"yy":1}', '{"base_val":3,"%a":2,"%b":1,"%c":[7]}',
          '[1,2]', '{"%a":2,"%b":"y","%c":[7]}', '{"base_val":3,"%a":null,"%b":"y","%c":[7]}', '"str"']
checks = []
if SMALL:
    inputs = inputs[:3]
n = 0
for intr, base, kind, names, empty in itertools.product([0, 1], [0, 1], ['plain', 'default', 'only'], [0, 1], [0, 1]):
    if empty and names:
        continue
    n += 1
    old = 'NLOHMANN_DEFINE_' + ('DERIVED_' if base else '') + 'TYPE_' + ('INTRUSIVE' if intr else 'NON_INTRUSIVE') \
        + {'plain': '', 'default': '_WITH_DEFAULT', 'only': '_ONLY_SERIALIZE'}[kind] + ('_WITH_NAMES' if names else '')
    new = 'NLOHMANN_JSON_TYPE'
    keys = ['A', 'B', 'C'] if names else ['a', 'b', 'c']
    if empty:
        old_members, new_members = '', ''
    elif names:
        old_members = ', "A", a, "B", b, "C", c'
        new_members = ', (a, "A"), (b, "B"), (c, "C")'
    else:
        old_members = new_members = ', a, b, c'
    opts = (['intrusive'] if intr else []) + (['base(Base)'] if base else []) + {'plain': [], 'default': ['defaults'], 'only': ['only_serialize']}[kind]
    opts_s = ('options(' + ', '.join(opts) + ')') if opts else ''
    for which, macro, args in [('Old', old, ('Old%d' % n) + (', Base' if base else '') + old_members),
                               ('New', new, ('New%d' % n) + (', ' + opts_s if opts_s else '') + new_members)]:
        t = '%s%d' % (which, n)
        body = '' if empty else ' int a = 1; std::string b = "x"; std::vector<int> c{1, 2};'
        if intr:
            out.append('struct %s%s {%s %s(%s) };' % (t, ' : Base' if base else '', body, macro, args))
        else:
            out.append('struct %s%s {%s };\n%s(%s)' % (t, ' : Base' if base else '', body, macro, args))
    label = '%s%s vs %s%s' % (old, '(empty)' if empty else '', new, opts_s)
    c = ['    { const char* name = "%s";' % label,
         '      CHECK_EQ(json(Old%d{}).dump(), json(New%d{}).dump(), "to_json");' % (n, n),
         '      CHECK_EQ(std::to_string(has_from<Old%d>::value), std::to_string(has_from<New%d>::value), "has from_json");' % (n, n)]
    if kind != 'only':
        if empty:
            c.append('      CHECK_EQ(std::to_string(noexcept(from_json(std::declval<const json&>(), std::declval<Old%d&>()))), std::to_string(noexcept(from_json(std::declval<const json&>(), std::declval<New%d&>()))), "noexcept");' % (n, n))
        for i, inp in enumerate(inputs):
            s = inp.replace('%a', keys[0]).replace('%b', keys[1]).replace('%c', keys[2])
            lit = 'R"(' + s + ')"'
            c.append('      CHECK_EQ(decode<Old%d>(%s, false), decode<New%d>(%s, false), "json input %d");' % (n, lit, n, lit, i))
            if not SMALL:
                c.append('      CHECK_EQ(decode<Old%d>(%s, true), decode<New%d>(%s, true), "view input %d");' % (n, lit, n, lit, i))
    c.append('    }')
    checks += c
# features the old macros cannot express
out.append('''struct Mixed { int a = 1; std::string b = "x"; NLOHMANN_JSON_TYPE(Mixed, options(defaults, intrusive), a, (b, "Bee")) };
struct OptionsNamed { int options = 1; int options_count = 2; int m_options = 3; };
NLOHMANN_JSON_TYPE(OptionsNamed, options, options_count, m_options)
struct OptionsNamedFirst { int options_count = 2; int options = 1; };
NLOHMANN_JSON_TYPE(OptionsNamedFirst, options_count, options)
struct NamedFirst { int a = 1; int b = 2; };
NLOHMANN_JSON_TYPE(NamedFirst, (a, "A"), b)
struct OptsOnly : Base {};
NLOHMANN_JSON_TYPE(OptsOnly, options(base(Base)))
template<typename A, typename B> struct Pair { A first{}; B second{}; };
using IntPair = Pair<int, int>; // the old macros cannot take a type with a comma
NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(IntPair, first, second)
struct FromTemplateBase : Pair<int, int> { int extra = 0; };
NLOHMANN_JSON_TYPE(FromTemplateBase, options(base(Pair<int, int>)), extra)
class Private { int secret = 3; public: int get() const { return secret; } NLOHMANN_JSON_TYPE(Private, options(intrusive), secret) };''')
# the most members each form takes: 64, with or without options; 63 is the largest count
# that goes through NLOHMANN_JSON_PASTE alone, 64 the first that needs the split in front of it
import json as pyjson
wide_checks = []
for count in [63, 64]:
    for w, opts in enumerate([[], ['defaults'], ['only_serialize'], ['intrusive'], ['base(Base)'],
                              ['intrusive', 'defaults', 'base(Base)', 'only_serialize'], ['nlohmann_json_options:defaults', 'intrusive']]):
        t = 'Wide%d_%d' % (count, w)
        long_form = opts and opts[0].startswith('nlohmann_json_options:')
        opts = [o.split(':')[-1] for o in opts]
        opts_s = (('nlohmann_json_options(' if long_form else 'options(') + ', '.join(opts) + '), ') if opts else ''
        # every third member renamed, so plain and named members are mixed
        members = ', '.join(('(m%d, "K%d")' % (i, i)) if i % 3 == 1 else ('m%d' % i) for i in range(count))
        fields = ' '.join('int m%d = %d;' % (i, i) for i in range(count))
        macro = 'NLOHMANN_JSON_TYPE(%s, %s%s)' % (t, opts_s, members)
        base = ' : Base' if 'base(Base)' in opts else ''
        if 'intrusive' in opts:
            out.append('struct %s%s { %s %s };' % (t, base, fields, macro))
        else:
            out.append('struct %s%s { %s };\n%s' % (t, base, fields, macro))
        key = lambda i: ('K%d' % i) if i % 3 == 1 else ('m%d' % i)
        dflt = {key(i): i for i in range(count)}
        changed = {key(i): i + 100 for i in range(count)}
        if base:
            dflt['base_val'] = 5
            changed['base_val'] = 105
        dump = lambda d: pyjson.dumps(d, sort_keys=True, separators=(',', ':'))
        lit = lambda d: 'R"(' + dump(d) + ')"'
        # only_serialize with a base: Base's from_json still accepts the derived type, as with
        # NLOHMANN_DEFINE_DERIVED_TYPE_*_ONLY_SERIALIZE
        c = ['    { const char* name = "%s";' % macro[:60].replace('"', "'"),
             '      CHECK_EQ(norm(json(%s{}).dump()), std::string(%s), "to_json, %d members");' % (t, lit(dflt), count),
             '      CHECK_EQ(std::to_string(has_from<%s>::value), std::string("%d"), "has from_json");' % (t, 0 if 'only_serialize' in opts and not base else 1)]
        if 'only_serialize' not in opts:
            for view in (['false'] if SMALL else ['false', 'true']):
                c.append('      CHECK_EQ(norm(decode<%s>(%s, %s)), std::string(%s), "from_json, %d members");' % (t, lit(changed), view, lit(changed), count))
            if 'defaults' in opts:
                c.append('      CHECK_EQ(norm(decode<%s>("{}", false)), std::string(%s), "defaults");' % (t, lit(dflt)))
            else:
                c.append('      CHECK_EQ(decode<%s>("{}", false).substr(0, 4), std::string("EXC "), "missing key");' % t)
        c.append('    }')
        wide_checks += c
# enums with 64 pairs
for strict in [0, 1]:
    e = 'WideEnum%d' % strict
    out.append('enum class %s { %s };' % (e, ', '.join('e%d' % i for i in range(64))))
    out.append('NLOHMANN_JSON_ENUM(%s, %s%s)' % (e, 'options(strict), ' if strict else '', ', '.join('(%s::e%d, "e%d")' % (e, i, i) for i in range(64))))
    wide_checks += ['    { const char* name = "%s";' % e,
                    '      CHECK_EQ(json(%s::e63).dump(), std::string(R"("e63")"), "to_json of the 64th pair");' % e,
                    '      CHECK_EQ(std::to_string(static_cast<int>(json("e63").get<%s>())), std::string("63"), "from_json of the 64th pair");' % e,
                    '    }']
out.append('int main()\n{')
out += checks
out.append('''    { const char* name = "extras";
      CHECK_EQ(norm(json(Mixed{}).dump()), std::string(R"({"Bee":"x","a":1})"), "mixed plain and named");
      CHECK_EQ(std::to_string(json::parse(R"({"a":7})").get<Mixed>().a), std::string("7"), "mixed with defaults");
      CHECK_EQ(norm(json(FromTemplateBase{}).dump()), std::string(R"({"extra":0,"first":0,"second":0})"), "base with a comma");
      CHECK_EQ(std::to_string(json::parse(R"({"secret":9})").get<Private>().get()), std::string("9"), "private member");
      CHECK_EQ(norm(json(OptionsNamed{}).dump()), std::string(R"({"m_options":3,"options":1,"options_count":2})"), "members called options*");
      CHECK_EQ(norm(json(OptionsNamedFirst{}).dump()), std::string(R"({"options":1,"options_count":2})"), "options_count first");
      CHECK_EQ(norm(json(NamedFirst{}).dump()), std::string(R"({"A":1,"b":2})"), "a named member first");
      CHECK_EQ(norm(json(OptsOnly{}).dump()), std::string(R"({"base_val":5})"), "options without members");
      CHECK_EQ(std::to_string(json::parse(R"({"base_val":8})").get<OptsOnly>().base_val), std::string("8"), "options without members, from_json");
    }''')
out += wide_checks
out.append('    std::printf("%s: ", std::is_same<json, nlohmann::ordered_json>::value ? "ordered_json" : "json");\n    std::printf("%d variant pairs, %d checks, %d failures\\n", ' + str(n) + ', g_checks, g_failures);\n    return g_failures != 0;\n}')
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'equiv_small.cpp' if SMALL else 'equiv.cpp'), 'w').write('\n'.join(out) + '\n')
print(n, 'variant pairs')
