#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace ns
{
struct person
{
    std::string name;
    int age = 0;
};
NLOHMANN_JSON_TYPE(person, name, age)

struct student : person
{
    std::string school;
};

// the base class is serialized first; the type is written only, never read back
NLOHMANN_JSON_TYPE(student, options(base(person), only_serialize), school)
} // namespace ns

int main()
{
    ns::student s;
    s.name = "Bart Simpson";
    s.age = 10;
    s.school = "Springfield Elementary";

    std::cout << json(s) << '\n';
}
