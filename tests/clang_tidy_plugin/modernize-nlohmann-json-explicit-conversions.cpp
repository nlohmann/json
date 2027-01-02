// SPDX-FileCopyrightText: 2025-2026 Mike Crowe
// SPDX-License-Identifier: MIT

#include <nlohmann/json.hpp>
#include <optional>

using nlohmann::json;

namespace
{
    struct MyStruct
    {
        int i1;
        int i2;
    };

    void from_json(const json &j, MyStruct &ms)
    {
        j.at("i1").get_to(ms.i1);
        j.at("i2").get_to(ms.i2);
    }
}

namespace my_namespace
{
    struct MyStruct
    {
        int i1;
        int i2;
    };

    void from_json(const json &j, MyStruct &ms)
    {
        j.at("i1").get_to(ms.i1);
        j.at("i2").get_to(ms.i2);
    }
}

struct MyGlobalStruct
{
    int i1;
    int i2;
};

void from_json(const json &j, MyGlobalStruct &ms)
{
    j.at("i1").get_to(ms.i1);
    j.at("i2").get_to(ms.i2);
}

int get_int(json& j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

int get_int_cpp_cast(json& j)
{
    return static_cast<int>(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

int get_int_c_cast(json& j)
{
    return (int)j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

int get_int_functional_cast(json& j)
{
    return int(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

int get_int_functional_cast_expression(json& j)
{
    return int(j) + 1;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>() + 1;
}

int get_int_constructor_cast(json& j)
{
    return int{j};
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

int get_int_const_cast_type(json& j)
{
    return static_cast<const int>(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

typedef int MyInt;

MyInt get_int_typedef_cast(json& j)
{
    return (MyInt)j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

std::string get_string_cpp_cast(json& j)
{
    return static_cast<std::string>(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::string>();
}

std::string get_string_c_cast(json& j)
{
    return (std::string)j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::string>();
}

std::string get_string_functional_cast(json& j)
{
    return std::string(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::string>();
}

std::string get_string_constructor_cast(json& j)
{
    return std::string{j};
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::string>();
}

int get_int_ptr_cast(json* j)
{
    return (int)*j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j->get<int>();
}

int get_int_iterator_cast(json::iterator i)
{
    return static_cast<int>(*i);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return i->get<int>();
}

int get_int_at(json j)
{
    return j.at("value");
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.at("value").get<int>();
}

int get_int_property(json j)
{
    return j["value"];
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j["value"].get<int>();
}

int get_int_find(json j)
{
    return *j.find("value");
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.find("value")->get<int>();
}

// A cast to a different type that is constructed from the result of the
// conversion is still required, so only the conversion is fixed.
struct FromInt
{
    explicit FromInt(int) {}
};

FromInt get_from_int_cpp_cast(json& j)
{
    return static_cast<FromInt>(j);
    // CHECK-MESSAGES: [[@LINE-1]]:33: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return static_cast<FromInt>(j.get<int>());
}

FromInt get_from_int_functional_cast(json& j)
{
    return FromInt(j);
    // CHECK-MESSAGES: [[@LINE-1]]:20: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return FromInt(j.get<int>());
}

FromInt get_from_int_c_cast(json& j)
{
    return (FromInt)j;
    // CHECK-MESSAGES: [[@LINE-1]]:21: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (FromInt)j.get<int>();
}

FromInt get_from_int_constructor_cast(json& j)
{
    return FromInt{j};
    // CHECK-MESSAGES: [[@LINE-1]]:20: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return FromInt{j.get<int>()};
}

struct OneInt
{
    int i;
};

OneInt get_one_int_aggregate(json& j)
{
    return OneInt{j};
    // CHECK-MESSAGES: [[@LINE-1]]:19: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return OneInt{j.get<int>()};
}

OneInt get_one_int_aggregate_compound_literal(json& j)
{
    return (OneInt){j};
    // CHECK-MESSAGES: [[@LINE-1]]:21: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (OneInt){j.get<int>()};
}

std::string get_string(json& j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::string>();
}

std::vector<std::string> get_string_vector(json& j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::vector<std::string> should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::vector<std::string>>();
}

std::vector<std::string> get_string_vector_cast(json* j)
{
    return static_cast<std::vector<std::string>>(*j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::vector<std::string> should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j->get<std::vector<std::string>>();
}

MyStruct get_anonymous_namespace_struct(json& j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to MyStruct should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<MyStruct>();
}

my_namespace::MyStruct get_named_namespace_struct(json& j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to my_namespace::MyStruct should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<my_namespace::MyStruct>();
}

MyGlobalStruct get_global_namespace_struct(json& j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to MyGlobalStruct should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<MyGlobalStruct>();
}

int get_int_ptr(json* j)
{
    return *j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j->get<int>();
}

int get_int_ptr_expr(json* j)
{
    return *(j + 1);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (j + 1)->get<int>();
}

int get_int_ptr_parentheses(json* j)
{
    return (*j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j->get<int>();
}

int get_int_ptr_ptr(json** j)
{
    return **j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (*j)->get<int>();
}

int get_int_deref_cast(void* j)
{
    return *(json*)j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return ((json*)j)->get<int>();
}

int get_int_deref_new()
{
    // No sensible code should ever do this, but we might as well make sure that it is fixed correctly.
    return *new json(42);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (new json(42))->get<int>();
}

int get_int_iterator_parentheses(json::iterator i)
{
    return (*i);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return i->get<int>();
}

int get_int_iterator(json::iterator i)
{
    return *i;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return i->get<int>();
}

int get_int_fn()
{
    extern json get_json();
    return get_json();
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return get_json().get<int>();
}

double get_double_fn_ref()
{
    extern nlohmann::json& get_json_ref();
    return get_json_ref();
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to double should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return get_json_ref().get<double>();
}

std::string get_string_fn_ptr()
{
    extern json* get_json_ptr();
    return *get_json_ptr();
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return get_json_ptr()->get<std::string>();
}

bool call_other_member(nlohmann::json& j)
{
    return j.is_array();
}

bool call_other_member_ptr(nlohmann::json* j)
{
    return j->is_array();
}

bool call_other_member_iterator(json::iterator i)
{
    return i->is_array();
}

int implicit_bool(json &j)
{
    if (j)
    // CHECK-MESSAGES: [[@LINE-1]]:9: warning: implicit nlohmann::json conversion to bool should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: if (j.get<bool>())
        return 1;
    else
        return 0;
}

int assignment(json &j)
{
    json k;
    return k = j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (k = j).get<int>();
}

int conditional_deref(bool cond, json *j1, json *j2)
{
    return cond ? *j1 : *j2;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (cond ? *j1 : *j2).get<int>();
}

int conditional_at(bool cond, json &j1, json &j2)
{
    return cond ? j1.at("value") : j2.at("value");
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (cond ? j1.at("value") : j2.at("value")).get<int>();
}

int conditional_property(bool cond, json &j1, json &j2)
{
    return cond ? j1["value"] : j2["value"];
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (cond ? j1["value"] : j2["value"]).get<int>();
}

int conditional_nested(bool c1, bool c2, json &j1, json *j2, json &j3)
{
    return c1 ? j1 : (c2 ? *j2 : j3);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (c1 ? j1 : (c2 ? *j2 : j3)).get<int>();
}

int conditional_cast(bool cond, json &j1, json &j2)
{
    return static_cast<int>(cond ? j1 : j2);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (cond ? j1 : j2).get<int>();
}

int conditional_throw(bool cond, json *j)
{
    return cond ? *j : throw 42;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (cond ? *j : throw 42).get<int>();
}

int parenthesised_conditional(bool cond, json &j1, json &j2)
{
    return (cond ? j1 : j2);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (cond ? j1 : j2).get<int>();
}

json operator*(const MyStruct &a, const MyStruct &b)
{
    return {a.i1};
}

int overloaded_multiply_operator()
{
    return MyStruct{}*MyStruct{};
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return (MyStruct{}*MyStruct{}).get<int>();
}

int ordered_json_conversion(const nlohmann::ordered_json &j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<int>();
}

int ordered_json_at(const nlohmann::ordered_json &j)
{
    return j.at("value");
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.at("value").get<int>();
}

int json_literal()
{
    using namespace nlohmann::literals;
    return "42"_json;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return "42"_json.get<int>();
}

// Typedefs within the library are seen through, which yields an ugly, but
// correct, type.
json::object_t get_object_t(const json &j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to std::map<std::string, nlohmann::basic_json<>, std::less<void>> should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<std::map<std::string, nlohmann::basic_json<>, std::less<void>>>();
}

bool logical_not(const json &j)
{
    return !j;
    // CHECK-MESSAGES: [[@LINE-1]]:13: warning: implicit nlohmann::json conversion to bool should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return !j.get<bool>();
}

bool logical_and(const json &j, const json &k)
{
    return j && k;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to bool should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-MESSAGES: [[@LINE-2]]:17: warning: implicit nlohmann::json conversion to bool should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<bool>() && k.get<bool>();
}

int assign_to_existing_variable(const json &j)
{
    int i;
    i = j;
    // CHECK-MESSAGES: [[@LINE-1]]:9: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: i = j.get<int>();
    return i;
}

int direct_initialisation(const json &j)
{
    int i(j);
    // CHECK-MESSAGES: [[@LINE-1]]:11: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: int i(j.get<int>());
    return i;
}

int brace_initialisation(const json &j)
{
    int i{j};
    // CHECK-MESSAGES: [[@LINE-1]]:11: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: int i{j.get<int>()};
    return i;
}

struct HasJsonMember
{
    int i;
    json m;

    HasJsonMember(const json &j) : i(j) {}
    // CHECK-MESSAGES: [[@LINE-1]]:38: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: HasJsonMember(const json &j) : i(j.get<int>()) {}
    int implicit_member() const { return m; }
    // CHECK-MESSAGES: [[@LINE-1]]:42: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: int implicit_member() const { return m.get<int>(); }
};

int member_access(const HasJsonMember &s)
{
    return s.m;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return s.m.get<int>();
}

int member_access_ptr(const HasJsonMember *p)
{
    return p->m;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return p->m.get<int>();
}

int pointer_subscript(const json *p)
{
    return p[1];
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return p[1].get<int>();
}

void take_int_argument(int);

void function_argument(const json &j)
{
    take_int_argument(j);
    // CHECK-MESSAGES: [[@LINE-1]]:23: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: take_int_argument(j.get<int>());
}


void default_argument(int i = json(1));
// CHECK-MESSAGES: [[@LINE-1]]:31: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
// CHECK-FIXES: void default_argument(int i = json(1).get<int>());

struct DerivedFromJson : json
{
    int self() const { return *this; }
    // CHECK-MESSAGES: [[@LINE-1]]:31: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: int self() const { return this->get<int>(); }
};

int derived_from_json(const DerivedFromJson &d)
{
    return d;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return d.get<int>();
}

enum class Colour
{
    red,
    green
};

NLOHMANN_JSON_SERIALIZE_ENUM(Colour, {{Colour::red, "red"}, {Colour::green, "green"}})

Colour get_enum(const json &j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to Colour should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<Colour>();
}

struct Outer
{
    struct Inner
    {
        int i;
    };
};

void from_json(const json &j, Outer::Inner &inner)
{
    j.at("i").get_to(inner.i);
}

Outer::Inner get_nested_struct(const json &j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to Outer::Inner should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return j.get<Outer::Inner>();
}

// The cast to a reference type is still required.
std::string cast_to_reference(const json &j)
{
    return static_cast<const std::string &>(j);
    // CHECK-MESSAGES: [[@LINE-1]]:45: warning: implicit nlohmann::json conversion to std::string should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return static_cast<const std::string &>(j.get<std::string>());
}

// A conversion of an element inside the body of a range-based for loop is
// fixed as normal.
int range_for_body(const json &j)
{
    int sum = 0;
    for (const auto &element : j)
        sum += static_cast<int>(element);
        // CHECK-MESSAGES: [[@LINE-1]]:16: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
        // CHECK-FIXES: sum += element.get<int>();
    return sum;
}

// A conversion when initialising the variable of a range-based for loop is
// diagnosed (at the colon, which is where Clang locates the implicit
// dereference of the iterator), but can't be fixed since there's nowhere to put
// the get<>() call, so it won't compile when we set
// JSON_USE_IMPLICIT_CONVERSIONS=0.
#if !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0
int range_for_variable_not_fixed(const json &j)
{
    int sum = 0;
    for (int i : j)
    // CHECK-MESSAGES: [[@LINE-1]]:16: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: {{^}}    for (int i : j){{$}}
        sum += i;
    return sum;
}

int range_for_variable_expression_not_fixed(const json *j)
{
    int sum = 0;
    for (const int &i : (*j)["values"])
    // CHECK-MESSAGES: [[@LINE-1]]:23: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: {{^}}    for (const int &i : (*j)["values"]){{$}}
        sum += i;
    return sum;
}
#endif

// The conversion to value_t is not affected by JSON_USE_IMPLICIT_CONVERSIONS,
// so it is left alone.
json::value_t value_t_variable(const json &j)
{
    json::value_t t = j;
    return t;
}

json::value_t value_t_return(const json &j)
{
    return j;
}

json::value_t value_t_cast(const json &j)
{
    return static_cast<json::value_t>(j);
}

void take_value_t(json::value_t);

void value_t_argument(const json &j)
{
    take_value_t(j);
}

// Conversions in templates that don't depend on the template parameters are
// fixed, but only diagnosed once.
template <typename T>
int templated_not_dependent(json &j)
{
    int i = j;
    // CHECK-MESSAGES: [[@LINE-1]]:13: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: int i = j.get<int>();
    return i;
}

int templated_not_dependent_test(json &j)
{
    return templated_not_dependent<double>(j) + templated_not_dependent<int>(j);
}

// Conversions in templates that depend on the template parameters are
// diagnosed for each instantiation but not fixed since a fix for one
// instantiation would break the others. The unfixed code can't be
// compiled once implicit conversions are disabled.
#if !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0
template <typename T>
T templated_once(json &j)
{
    T t = j;
    // CHECK-MESSAGES: [[@LINE-1]]:11: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
    return t;
}

int templated_once_test(json &j)
{
    return templated_once<int>(j);
}

template <typename T>
T templated_multiple(json &j)
{
    T t = j;
    // CHECK-MESSAGES: [[@LINE-1]]:11: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
    return t;
}

double templated_double_test(json &j)
{
    return templated_multiple<double>(j);
}

int templated_int_test(json &j)
{
    return templated_multiple<int>(j);
}

// Conversions in templates where the object being converted depends on the
// template parameters are diagnosed but not fixed, even though the destination
// type is known, since the object may not be json in other instantiations.
template <typename Json>
int templated_dependent_object(const Json &j)
{
    return j;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
}

int templated_dependent_object_test(const json &j)
{
    return templated_dependent_object(j);
}

int generic_lambda_dependent_object(const json &j)
{
    return [](const auto &k) -> int { return k; }(j);
    // CHECK-MESSAGES: [[@LINE-1]]:46: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
}

template <typename Json>
struct HoldsJson
{
    Json j;
    int get_int() const { return j; }
    // CHECK-MESSAGES: [[@LINE-1]]:34: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
};

int class_template_dependent_object()
{
    HoldsJson<json> h;
    return h.get_int();
}

#endif

#define CONVERSION_OUTSIDE_MACRO(j) j["value"]

int conversion_outside_macro(json &j)
{
    return CONVERSION_OUTSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:37: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return CONVERSION_OUTSIDE_MACRO(j).get<int>();
}

#define CONVERSION_INSIDE_MACRO(j) static_cast<int>(j)

// The conversion is diagnosed, but not fixed since that would require changing
// the macro definition.
int conversion_inside_macro_not_fixed(json &j)
{
    return CONVERSION_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return CONVERSION_INSIDE_MACRO(j);
}

json global_json;

// An implicit conversion inside a macro definition is diagnosed, but not fixed, so it won't compile when we set JSON_USE_IMPLICIT_CONVERSIONS=0
#if !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0
#define IMPLICIT_CONVERSION_INSIDE_MACRO(j) const int value = j["value"]

int implicit_conversion_inside_macro_not_fixed(json &j)
{
    IMPLICIT_CONVERSION_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:38: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: IMPLICIT_CONVERSION_INSIDE_MACRO(j);
    return value;
}

#define DECLARE_FROM_GLOBAL_JSON int d = global_json;

int implicit_conversion_of_global_inside_macro_not_fixed()
{
    DECLARE_FROM_GLOBAL_JSON
    // CHECK-MESSAGES: [[@LINE-1]]:5: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: {{^}}    DECLARE_FROM_GLOBAL_JSON{{$}}
    return d;
}
#endif //  !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0

void take_int(int);

#define CALL_TAKE_INT(x) take_int(x)

void conversion_of_macro_argument(json &j)
{
    CALL_TAKE_INT(j);
    // CHECK-MESSAGES: [[@LINE-1]]:19: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: CALL_TAKE_INT(j.get<int>());
}

#define GLOBAL_JSON global_json

int conversion_of_object_like_macro()
{
    int i = GLOBAL_JSON;
    // CHECK-MESSAGES: [[@LINE-1]]:13: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: int i = GLOBAL_JSON.get<int>();
    return i;
}

int cast_of_object_like_macro()
{
    return static_cast<int>(GLOBAL_JSON);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return GLOBAL_JSON.get<int>();
}

#define C_CAST_INSIDE_MACRO(x) (int)(x)

int c_cast_inside_macro_not_fixed(json &j)
{
    return C_CAST_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return C_CAST_INSIDE_MACRO(j);
}

#define CAST_OF_GLOBAL_INSIDE_MACRO static_cast<int>(global_json)

int cast_of_global_inside_macro_not_fixed()
{
    return CAST_OF_GLOBAL_INSIDE_MACRO;
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return CAST_OF_GLOBAL_INSIDE_MACRO;
}

#define CAST_PLUS_ONE_INSIDE_MACRO(x) static_cast<int>(x) + 1

int cast_inside_larger_macro_not_fixed(json &j)
{
    return CAST_PLUS_ONE_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return CAST_PLUS_ONE_INSIDE_MACRO(j);
}

// A conversion inside a macro used in a template is only diagnosed once,
// rather than again for each instantiation.
template <typename T>
int templated_conversion_inside_macro_not_fixed(json &j)
{
    return CONVERSION_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return CONVERSION_INSIDE_MACRO(j);
}

#define CAST_TO_T_INSIDE_MACRO(x) static_cast<T>(x)

template <typename T>
T templated_dependent_conversion_inside_macro_not_fixed(json &j)
{
    return CAST_TO_T_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:12: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return CAST_TO_T_INSIDE_MACRO(j);
}

double templated_conversion_inside_macro_test(json &j)
{
    return templated_conversion_inside_macro_not_fixed<int>(j) +
           templated_conversion_inside_macro_not_fixed<double>(j) +
           templated_dependent_conversion_inside_macro_not_fixed<int>(j) +
           templated_dependent_conversion_inside_macro_not_fixed<double>(j);
}


#if !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0
#define IMPLICIT_RETURN_INSIDE_MACRO(x) return x["value"]

int implicit_return_inside_macro_not_fixed(json &j)
{
    IMPLICIT_RETURN_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:34: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: {{^}}    IMPLICIT_RETURN_INSIDE_MACRO(j);{{$}}
}

int add_one(int);

#define IMPLICIT_ADD_ONE_PLUS_ONE_INSIDE_MACRO(x) add_one(x["value"]) + 1

int implicit_conversion_inside_larger_macro_not_fixed(json &j)
{
    return IMPLICIT_ADD_ONE_PLUS_ONE_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:51: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: return IMPLICIT_ADD_ONE_PLUS_ONE_INSIDE_MACRO(j);
}

template <typename T>
int templated_implicit_conversion_inside_macro_not_fixed(json &j)
{
    IMPLICIT_RETURN_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:34: warning: implicit nlohmann::json conversion to int should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: {{^}}    IMPLICIT_RETURN_INSIDE_MACRO(j);{{$}}
}

#define IMPLICIT_DECLARE_T_INSIDE_MACRO(x) T t = x["value"]

template <typename T>
T templated_dependent_implicit_conversion_inside_macro_not_fixed(json &j)
{
    IMPLICIT_DECLARE_T_INSIDE_MACRO(j);
    // CHECK-MESSAGES: [[@LINE-1]]:37: warning: implicit nlohmann::json conversion that depends on a template parameter should be explicit [modernize-nlohmann-json-explicit-conversions]
    // CHECK-FIXES: {{^}}    IMPLICIT_DECLARE_T_INSIDE_MACRO(j);{{$}}
    return t;
}

double templated_implicit_conversion_inside_macro_test(json &j)
{
    return templated_implicit_conversion_inside_macro_not_fixed<int>(j) +
           templated_implicit_conversion_inside_macro_not_fixed<double>(j) +
           templated_dependent_implicit_conversion_inside_macro_not_fixed<int>(j) +
           templated_dependent_implicit_conversion_inside_macro_not_fixed<double>(j);
}
#endif // !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0

#if !defined(JSON_USE_IMPLICIT_CONVERSIONS) || JSON_USE_IMPLICIT_CONVERSIONS != 0
// This is not fixed because the conversion happens inside a system header.
std::optional<int> optional_test(const nlohmann::json &j)
{
  const auto &it = j.find("value");
  if (it != j.end())
      return *it;
  else
      return std::nullopt;
}
#endif
