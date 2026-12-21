#include <iostream>
#include <map>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

using json = nlohmann::json;
using ordered_json = nlohmann::ordered_json;

namespace ns
{
struct address
{
    std::string street;
    int number;
};
NLOHMANN_JSON_TYPE(address, street, number)

struct person
{
    std::string name;
    std::vector<address> addresses;
    std::map<std::string, double> scores;
};
NLOHMANN_JSON_TYPE(person, name, addresses, scores)
} // namespace ns

int main()
{
    const ns::person p{"Ned Flanders", {{"Evergreen Terrace", 744}}, {{"math", 1.5}, {"art", 2.0}}};

    // members in declaration order
    std::cout << json::write(p) << '\n';

    // the same text as dump() for ordered_json
    std::cout << std::boolalpha << (ordered_json::write(p) == ordered_json(p).dump()) << '\n';

    // json::dump() sorts the keys
    std::cout << json(p).dump() << '\n';

    // append to a string
    std::string out = "person: ";
    json::write(p, out);
    std::cout << out << '\n';
}
