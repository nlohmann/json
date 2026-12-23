#include <iomanip>
#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

void print_hex(const char* label, const std::vector<std::uint8_t>& v)
{
    std::cout << label << ':';
    for (auto b : v)
    {
        std::cout << ' ' << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    std::cout << std::dec << std::setfill(' ') << '\n';
}

int main()
{
    // an object with a key longer than the other, and a floating-point number
    json j = {{"aa", 1}, {"b", 1.5}};

    // standard (the default) writes the keys in the order of std::map and 1.5
    // in single precision
    auto standard = json::to_cbor(j);
    print_hex("standard", standard);

    // deterministic writes the shorter key first and 1.5 in half precision
    auto deterministic = json::to_cbor(j, json::error_handler_t::keep, json::cbor_serialization_t::deterministic);
    print_hex("deterministic", deterministic);

    // both are read as the same value
    std::cout << std::boolalpha << (json::from_cbor(standard) == json::from_cbor(deterministic)) << '\n';
}
