#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;
using namespace nlohmann::literals;

namespace ns
{
struct person
{
    std::string name = "unknown";
    std::string address = "unknown";
    int age = -1;
};

NLOHMANN_JSON_TYPE(person, options(defaults), name, (address, "Address"), age)
} // namespace ns

int main()
{
    // keys "Address" and "age" are missing
    json j = R"({"name": "Moe"})"_json;
    auto p = j.get<ns::person>();

    std::cout << json(p) << '\n';
}
