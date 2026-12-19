// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// bit-field members with options(defaults); the old *_WITH_DEFAULT macros accept them too
#include "define_type.hpp"
struct NewB { unsigned a : 3; int b = 2; NewB() : a(1) {} };
NLOHMANN_JSON_TYPE(NewB, options(defaults), a, (b, "B"))
struct NewC { unsigned a : 3; NewC() : a(1) {} };
NLOHMANN_JSON_TYPE(NewC, options(only_serialize, defaults), a)
struct NewD { unsigned a : 3; NewD() : a(1) {} NLOHMANN_JSON_TYPE(NewD, options(intrusive, defaults), a) };
#include <cassert>
int main() {
  auto n = nlohmann::json::parse("{}").get<NewB>(); assert(n.a == 1 && n.b == 2);
  n = nlohmann::json::parse(R"({"a":5,"B":7})").get<NewB>(); assert(n.a == 5 && n.b == 7);
  assert(nlohmann::json(NewC()).dump() == R"({"a":1})");
  auto d = nlohmann::json::parse(R"({"a":6})").get<NewD>(); assert(d.a == 6);
  return 0; }
