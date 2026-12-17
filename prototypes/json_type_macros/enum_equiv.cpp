// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// NLOHMANN_JSON_ENUM vs NLOHMANN_JSON_SERIALIZE_ENUM(_STRICT): same results and exception messages
#include <nlohmann/json_view.hpp>
#include "define_type.hpp"
#include <cstdio>
#include <string>
#include <vector>
using nlohmann::json;
static int g_failures = 0, g_checks = 0;

// each case twice, old macro in namespace o, new in namespace n, so #ENUM_TYPE matches
#define CASES(OLD, OLD_STRICT, NEW) \
    enum Color { red, green, blue }; \
    OLD(Color, { {red, "red"}, {green, "green"}, {blue, "blue"} }) \
    enum class Mixed { unknown, one, nothing, flag, list }; \
    OLD(Mixed, { {Mixed::unknown, "?"}, {Mixed::one, 1}, {Mixed::nothing, nullptr}, {Mixed::flag, true}, {Mixed::list, json::array({1, 2})} }) \
    enum class SColor { red, green, blue }; \
    OLD_STRICT(SColor, { {SColor::red, "red"}, {SColor::green, "green"} }) \
    enum class SMixed { one, nothing }; \
    OLD_STRICT(SMixed, { {SMixed::one, 1}, {SMixed::nothing, nullptr} })

namespace o {
#define O_(E, ...) NLOHMANN_JSON_SERIALIZE_ENUM(E, __VA_ARGS__)
#define OS_(E, ...) NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(E, __VA_ARGS__)
CASES(O_, OS_, x)
}
namespace n {
enum Color { red, green, blue };
NLOHMANN_JSON_ENUM(Color, (red, "red"), (green, "green"), (blue, "blue"))
enum class Mixed { unknown, one, nothing, flag, list };
NLOHMANN_JSON_ENUM(Mixed, (Mixed::unknown, "?"), (Mixed::one, 1), (Mixed::nothing, nullptr), (Mixed::flag, true), (Mixed::list, json::array({1, 2})))
enum class SColor { red, green, blue };
NLOHMANN_JSON_ENUM(SColor, options(strict), (SColor::red, "red"), (SColor::green, "green"))
enum class SMixed { one, nothing };
NLOHMANN_JSON_ENUM(SMixed, options(strict), (SMixed::one, 1), (SMixed::nothing, nullptr))
}

template<typename J, typename E> std::string to(int v)
{
    try { J j = static_cast<E>(v); return j.dump(); }
    catch (const std::exception& e) { return std::string("EXC ") + e.what(); }
}
template<typename E> std::string from(const std::string& in, int mode)
{
    try
    {
        E e{};
        if (mode == 0) { json::parse(in).get_to(e); }
        else if (mode == 1) { nlohmann::ordered_json::parse(in).get_to(e); }
        else { const nlohmann::json_document d = nlohmann::json_document::parse(in); d.root().get_to(e); }
        return std::to_string(static_cast<int>(e));
    }
    catch (const std::exception& ex) { return std::string("EXC ") + ex.what(); }
}
template<typename O, typename N> void compare(const char* name)
{
    const std::vector<std::string> inputs = {"\"red\"", "\"green\"", "\"blue\"", "\"?\"", "1", "null", "true", "[1,2]", "\"zz\"", "42", "{}", "false"};
    auto check = [&](const std::string& a, const std::string& b, const std::string& what)
    {
        ++g_checks;
        if (a != b) { ++g_failures; std::printf("FAIL %s %s\n  old: %s\n  new: %s\n", name, what.c_str(), a.c_str(), b.c_str()); }
    };
    for (int v : {0, 1, 2, 3, 4, 99})
    {
        check(to<json, O>(v), to<json, N>(v), "to_json " + std::to_string(v));
        check(to<nlohmann::ordered_json, O>(v), to<nlohmann::ordered_json, N>(v), "to ordered_json " + std::to_string(v));
    }
    for (const auto& in : inputs)
        for (int mode : {0, 1, 2})
            check(from<O>(in, mode), from<N>(in, mode), "from_json " + in + " mode " + std::to_string(mode));
}
int main()
{
    compare<o::Color, n::Color>("Color");
    compare<o::Mixed, n::Mixed>("Mixed");
    compare<o::SColor, n::SColor>("SColor");
    compare<o::SMixed, n::SMixed>("SMixed");
    std::printf("4 enum pairs, %d checks, %d failures\n", g_checks, g_failures);
    return g_failures != 0;
}
