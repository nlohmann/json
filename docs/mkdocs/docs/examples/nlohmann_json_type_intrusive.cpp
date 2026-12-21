#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace ns
{
class address
{
  private:
    std::string street;
    int housenumber = 0;
    int postcode = 0;

  public:
    address() = default;
    address(std::string street_, int housenumber_, int postcode_)
        : street(std::move(street_)), housenumber(housenumber_), postcode(postcode_)
    {}

    // inside the class: options(intrusive) gives access to the private members
    NLOHMANN_JSON_TYPE(address, options(intrusive), street, housenumber, postcode)

    friend std::ostream& operator<<(std::ostream& os, const address& a)
    {
        return os << a.street << " " << a.housenumber << ", " << a.postcode;
    }
};
} // namespace ns

int main()
{
    ns::address a{"Evergreen Terrace", 742, 12345};

    json j = a;
    std::cout << j << '\n';

    auto a2 = j.get<ns::address>();
    std::cout << a2 << '\n';
}
