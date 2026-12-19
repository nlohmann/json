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
#include <vector>
using nlohmann::json;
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
out.append('int main()\n{')
out += checks
out.append('''    { const char* name = "extras";
      CHECK_EQ(json(Mixed{}).dump(), std::string(R"({"Bee":"x","a":1})"), "mixed plain and named");
      CHECK_EQ(std::to_string(json::parse(R"({"a":7})").get<Mixed>().a), std::string("7"), "mixed with defaults");
      CHECK_EQ(json(FromTemplateBase{}).dump(), std::string(R"({"extra":0,"first":0,"second":0})"), "base with a comma");
      CHECK_EQ(std::to_string(json::parse(R"({"secret":9})").get<Private>().get()), std::string("9"), "private member");
      CHECK_EQ(json(OptionsNamed{}).dump(), std::string(R"({"m_options":3,"options":1,"options_count":2})"), "members called options*");
      CHECK_EQ(json(OptionsNamedFirst{}).dump(), std::string(R"({"options":1,"options_count":2})"), "options_count first");
      CHECK_EQ(json(NamedFirst{}).dump(), std::string(R"({"A":1,"b":2})"), "a named member first");
      CHECK_EQ(json(OptsOnly{}).dump(), std::string(R"({"base_val":5})"), "options without members");
      CHECK_EQ(std::to_string(json::parse(R"({"base_val":8})").get<OptsOnly>().base_val), std::string("8"), "options without members, from_json");
    }''')
out.append('    std::printf("%d variant pairs, %d checks, %d failures\\n", ' + str(n) + ', g_checks, g_failures);\n    return g_failures != 0;\n}')
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'equiv_small.cpp' if SMALL else 'equiv.cpp'), 'w').write('\n'.join(out) + '\n')
print(n, 'variant pairs')
