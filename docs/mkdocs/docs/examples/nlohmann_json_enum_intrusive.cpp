#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace ns
{
class lamp
{
  private:
    // a private enum declared inside the class
    enum class mode
    {
        off,
        on
    };

    // inside the class that declares the enum: options(intrusive)
    NLOHMANN_JSON_ENUM(mode, options(intrusive),
                       (mode::off, "off"),
                       (mode::on, "on"))

  public:
    json to_json_value() const
    {
        return json(state);
    }

    void switch_on()
    {
        state = mode::on;
    }

  private:
    mode state = mode::off;
};
} // namespace ns

int main()
{
    ns::lamp l;
    std::cout << l.to_json_value() << '\n';
    l.switch_on();
    std::cout << l.to_json_value() << '\n';
}
