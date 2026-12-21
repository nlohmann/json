#include <iostream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace ns
{
enum class TaskState
{
    invalid,
    stopped,
    running,
    completed
};

NLOHMANN_JSON_ENUM(TaskState,
                   (TaskState::invalid, nullptr),
                   (TaskState::stopped, "stopped"),
                   (TaskState::running, "running"),
                   (TaskState::completed, "completed"))
} // namespace ns

int main()
{
    // serialization
    json j = ns::TaskState::running;
    std::cout << j << '\n';

    // deserialization
    auto s = json("completed").get<ns::TaskState>();
    std::cout << json(s) << '\n';

    // an unmapped value yields the first pair
    auto u = json("what").get<ns::TaskState>();
    std::cout << json(u) << '\n';
}
