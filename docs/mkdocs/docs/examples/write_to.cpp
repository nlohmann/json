#include <iostream>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace ns
{
struct point
{
    int x;
    int y;
};
NLOHMANN_JSON_TYPE(point, x, y)
} // namespace ns

int main()
{
    const std::vector<ns::point> points = {{1, 2}, {3, 4}};

    // write one JSON value per line into the same string
    std::string out;
    for (const auto& p : points)
    {
        json::write_to(out, p);
        out += '\n';
    }

    std::cout << out;
}
