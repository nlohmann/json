#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace ns
{
enum class Color
{
    red,
    green,
    blue,
    unknown // not mapped
};

NLOHMANN_JSON_ENUM(Color, options(strict),
                   (Color::red, "red"),
                   (Color::green, "green"),
                   (Color::blue, "blue"))
} // namespace ns

int main()
{
    // invalid serialization
    try
    {
        json j = ns::Color::unknown;
    }
    catch (const json::exception& e)
    {
        std::cout << "serialization failed: " << e.what() << '\n';
    }

    // invalid deserialization
    try
    {
        auto c = json("what").get<ns::Color>();
    }
    catch (const json::exception& e)
    {
        std::cout << "deserialization failed: " << e.what() << '\n';
    }
}
