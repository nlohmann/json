#include <iostream>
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

    // write the values to the stream, without a string that holds all of the text
    json::write_to(std::cout, points);
    std::cout << '\n';
}
