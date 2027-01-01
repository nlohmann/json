//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <utility>

// The test needs a comparison that calls operator== of the object type. Without
// thread_local or with a recursion limit of 0, the library visits the members of
// all objects itself, and compares those of an ordered_map in sequence.
#if !defined(JSON_NO_THREAD_LOCAL) && JSON_RECURSION_DEPTH_LIMIT > 0

namespace
{
// keeps the insertion order as ordered_map, but ignores it for comparisons
template<class Key, class T, class Compare, class Allocator>
class unordered_equality_map : public nlohmann::ordered_map<Key, T, Compare, Allocator>
{
  public:
    using base = nlohmann::ordered_map<Key, T, Compare, Allocator>;
    using base::base;

    friend bool operator==(const unordered_equality_map& lhs, const unordered_equality_map& rhs)
    {
        return lhs.size() == rhs.size() && std::all_of(lhs.begin(), lhs.end(), [&rhs](const typename base::value_type & member)
        {
            const auto it = rhs.find(member.first);
            return it != rhs.end() && it->second == member.second;
        });
    }
};

using unordered_equality_json = nlohmann::basic_json<unordered_equality_map>;
} // namespace

TEST_CASE("diff of equal objects whose members are in a different order")
{
    unordered_equality_json source;
    source["a"] = 1;
    source["b"] = 2;
    unordered_equality_json target;
    target["b"] = 2;
    target["a"] = 1;
    CHECK((source == target));
    CHECK(unordered_equality_json::diff(source, target).empty());

    // below the recursion limit, arrays and objects are not compared before
    // their members are visited
    source = unordered_equality_json::array({source, 1});
    target = unordered_equality_json::array({target, 2});
    std::string path = "/1";
    for (std::size_t i = 0; i < nlohmann::detail::recursion_depth_limit(); ++i)
    {
        source = unordered_equality_json::array({std::move(source)});
        target = unordered_equality_json::array({std::move(target)});
        path.insert(0, "/0");
    }
    const unordered_equality_json patch = unordered_equality_json::diff(source, target);
    REQUIRE(patch.size() == 1);
    CHECK(patch[0]["op"] == "replace");
    CHECK(patch[0]["path"] == path);
    CHECK(patch[0]["value"] == 2);
}

#endif
