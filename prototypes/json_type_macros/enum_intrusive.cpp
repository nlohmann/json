// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// NLOHMANN_JSON_ENUM(E, options(intrusive), ...) inside the class that declares E:
// - a public member enum behaves like NLOHMANN_JSON_SERIALIZE_ENUM(Outer::E, ...) at namespace scope
// - a private member enum, which the namespace-scope macros cannot name
// - a member enum of a class template, which they cannot handle either (Box<T>::Kind is not deducible)
// - an unscoped member enum, strict, and the long nlohmann_json_options spelling
#include <nlohmann/json_view.hpp>
#include "define_type.hpp"
#include <cstdio>
#include <string>

using nlohmann::json;
using nlohmann::ordered_json;
static int g_failures = 0, g_checks = 0;
#define CHECK_EQ(a, b, what) do { ++g_checks; if (!((a) == (b))) { ++g_failures; std::printf("FAIL %s\n  got:      %s\n  expected: %s\n", what, std::string(a).c_str(), std::string(b).c_str()); } } while (0)

// public member enums: new macro inside the class, old macro at namespace scope
struct NewOuter
{
    enum class Color { red, green, blue, unmapped };
    NLOHMANN_JSON_ENUM(Color, options(intrusive), (Color::red, "red"), (Color::green, "green"), (Color::blue, nullptr))
    enum class Strict { a, b, unmapped };
    NLOHMANN_JSON_ENUM(Strict, options(strict, intrusive), (Strict::a, "a"), (Strict::b, 2))
    enum Plain { p_x, p_y, p_unmapped };
    NLOHMANN_JSON_ENUM(Plain, nlohmann_json_options(intrusive), (p_x, "x"), (p_y, true))
};
struct OldOuter
{
    enum class Color { red, green, blue, unmapped };
    enum class Strict { a, b, unmapped };
    enum Plain { p_x, p_y, p_unmapped };
};
NLOHMANN_JSON_SERIALIZE_ENUM(OldOuter::Color, {{OldOuter::Color::red, "red"}, {OldOuter::Color::green, "green"}, {OldOuter::Color::blue, nullptr}})
NLOHMANN_JSON_SERIALIZE_ENUM_STRICT(OldOuter::Strict, {{OldOuter::Strict::a, "a"}, {OldOuter::Strict::b, 2}})
NLOHMANN_JSON_SERIALIZE_ENUM(OldOuter::Plain, {{OldOuter::p_x, "x"}, {OldOuter::p_y, true}})

// a private member enum, serialized as part of its class
class Holder
{
    enum class Mode { off, on };
    NLOHMANN_JSON_ENUM(Mode, options(intrusive), (Mode::off, "off"), (Mode::on, "on"))
    Mode mode = Mode::on;
    NLOHMANN_JSON_TYPE(Holder, options(intrusive), mode)
  public:
    bool on() const { return mode == Mode::on; }
};

// a member enum of a class template
template<typename T> struct Box
{
    enum class Kind { small, large };
    NLOHMANN_JSON_ENUM(Kind, options(intrusive), (Kind::small, "small"), (Kind::large, "large"))
    Kind kind = Kind::large;
    T value{};
    NLOHMANN_JSON_TYPE(Box, options(intrusive), kind, value)
};

// "EXC " + message, or the dump of the converted value
template<typename E, typename J> std::string to(E e)
{
    try { return J(e).dump(); }
    catch (const std::exception& ex) { return std::string("EXC ") + ex.what(); }
}
template<typename E, typename J> std::string from(const std::string& in)
{
    try { return std::to_string(static_cast<int>(J::parse(in).template get<E>())); }
    catch (const std::exception& ex) { return std::string("EXC ") + ex.what(); }
}
template<typename E> std::string from_view(const std::string& in)
{
    try { E e{}; const nlohmann::json_document d = nlohmann::json_document::parse(in); d.root().get_to(e); return std::to_string(static_cast<int>(e)); }
    catch (const std::exception& ex) { return std::string("EXC ") + ex.what(); }
}

// the same checks for one old/new pair
template<typename New, typename Old> void compare(const char* name, int values, const char* const* inputs, int n_inputs)
{
    const auto strip = [](std::string s)
    {
        // the strict messages name the enum as written: Strict inside the class, OldOuter::Strict outside
        for (const char* t : {"NewOuter::", "OldOuter::"}) { for (auto p = s.find(t); p != std::string::npos; p = s.find(t)) { s.erase(p, 10); } }
        return s;
    };
    for (int v = 0; v < values; ++v)
    {
        CHECK_EQ(strip(to<New, json>(static_cast<New>(v))), strip(to<Old, json>(static_cast<Old>(v))), name);
        CHECK_EQ(strip(to<New, ordered_json>(static_cast<New>(v))), strip(to<Old, ordered_json>(static_cast<Old>(v))), name);
    }
    for (int i = 0; i < n_inputs; ++i)
    {
        CHECK_EQ(strip(from<New, json>(inputs[i])), strip(from<Old, json>(inputs[i])), name);
        CHECK_EQ(strip(from<New, ordered_json>(inputs[i])), strip(from<Old, ordered_json>(inputs[i])), name);
        CHECK_EQ(strip(from_view<New>(inputs[i])), strip(from_view<Old>(inputs[i])), name);
    }
}

int main()
{
    const char* const inputs[] = {R"("red")", R"("green")", "null", R"("a")", "2", R"("x")", "true", R"("purple")", "17", "[1]"};
    const int n = static_cast<int>(sizeof(inputs) / sizeof(inputs[0]));
    compare<NewOuter::Color, OldOuter::Color>("Color", 4, inputs, n);
    compare<NewOuter::Strict, OldOuter::Strict>("Strict", 3, inputs, n);
    compare<NewOuter::Plain, OldOuter::Plain>("Plain", 3, inputs, n);

    CHECK_EQ(json(Holder{}).dump(), std::string(R"({"mode":"on"})"), "private enum, to_json");
    CHECK_EQ(std::to_string(json::parse(R"({"mode":"off"})").get<Holder>().on()), std::string("0"), "private enum, from_json");

    CHECK_EQ(json(Box<int> {}).dump(), std::string(R"({"kind":"large","value":0})"), "class template, to_json");
    const auto b = json::parse(R"({"kind":"small","value":"s"})").get<Box<std::string>>();
    CHECK_EQ(json(b).dump(), std::string(R"({"kind":"small","value":"s"})"), "class template, from_json");
    CHECK_EQ(json(Box<int>::Kind::small).dump(), std::string(R"("small")"), "class template, enum alone");

    std::printf("enum intrusive: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures != 0;
}
