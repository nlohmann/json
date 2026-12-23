//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

// object types shared by the unit-object_member_order*.cpp files, which are split
// to keep every object file small enough for the MinGW assembler ("file too big":
// the names of its sections must not take more than 10 MB)

#include <nlohmann/json.hpp>

#include <algorithm> // all_of, lexicographical_compare
#include <cctype> // tolower
#include <cstddef> // size_t
#include <map> // map
#include <memory> // allocator_traits
#include <string> // string
#include <utility> // move, pair

// The object types below are sorted by key, but are not the std::map that
// nlohmann::json uses: the JSON Patch "test" operation, equality beyond the
// recursion depth limit, diff() and json_view comparisons must tell them apart
// from object types that keep insertion order (ordered_json) or have no order.

namespace object_member_order_test
{
// a stateless comparator, so every object orders its members the same way;
// it orders in reverse and ignores case, so equivalent keys need not be equal
struct reverse_case_less
{
    bool operator()(const std::string& lhs, const std::string& rhs) const
    {
        return std::lexicographical_compare(rhs.begin(), rhs.end(), lhs.begin(), lhs.end(),
                                            [](const unsigned char a, const unsigned char b)
        {
            return std::tolower(a) < std::tolower(b);
        });
    }
};

template<class Value, class Allocator>
using sorted_alloc = typename std::allocator_traits<Allocator>::template rebind_alloc<std::pair<const std::string, Value>>;

// a std::map with its own comparator
template<class Key, class Value, class Compare, class Allocator>
class sorted_object_type : public std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>
{
  public:
    using base_type = std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>;
    using base_type::base_type;
};

// stands in for a vector-backed map sorted by key, such as
// boost::container::flat_map: it has key_comp() as well as capacity(), which
// is all the library looks at to classify it
template<class Key, class Value, class Compare, class Allocator>
class flat_sorted_object_type : public std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>
{
  public:
    using base_type = std::map<std::string, Value, reverse_case_less, sorted_alloc<Value, Allocator>>;
    using base_type::base_type;

    typename base_type::size_type capacity() const noexcept
    {
        return this->size();
    }
};

using sorted_json = nlohmann::json::with_object_t<sorted_object_type>;
using flat_json = nlohmann::json::with_object_t<flat_sorted_object_type>;

// orders keys ascending or descending, as chosen when a map is created
class directed_less
{
  public:
    directed_less() = default;

    explicit directed_less(const bool descending) noexcept
        : m_descending(descending)
    {}

    bool operator()(const std::string& lhs, const std::string& rhs) const
    {
        return m_descending ? rhs < lhs : lhs < rhs;
    }

  private:
    bool m_descending = false;
};

// stands in for a hash map with capacity(), such as absl::flat_hash_map: two
// equal objects may enumerate their members in different orders (here
// ascending or descending, as chosen when the map is created), and operator==
// does not depend on that order
template<class Key, class Value, class Compare, class Allocator>
class hash_like_object_type : public std::map<std::string, Value, directed_less, sorted_alloc<Value, Allocator>>
{
  public:
    using base_type = std::map<std::string, Value, directed_less, sorted_alloc<Value, Allocator>>;
    using base_type::base_type;

    typename base_type::size_type capacity() const noexcept
    {
        return this->size();
    }

    friend bool operator==(const hash_like_object_type& lhs, const hash_like_object_type& rhs)
    {
        return lhs.size() == rhs.size() && std::all_of(lhs.begin(), lhs.end(), [&rhs](const typename base_type::value_type & entry)
        {
            const auto it = rhs.find(entry.first);
            return it != rhs.end() && it->second == entry.second;
        });
    }

    friend bool operator!=(const hash_like_object_type& lhs, const hash_like_object_type& rhs)
    {
        return !(lhs == rhs);
    }
};

using hash_like_json = nlohmann::json::with_object_t<hash_like_object_type>;

// the members "a" to "e", enumerated in ascending or descending order
inline hash_like_json make_hash_like_object(const bool descending)
{
    hash_like_json j = hash_like_json::object_t(directed_less(descending));
    for (const char* key :
            {"a", "b", "c", "d", "e"
            })
    {
        j[key] = key;
    }
    return j;
}

template<class Json>
Json make_test_patch(Json value)
{
    Json operation = Json::object();
    operation["op"] = "test";
    operation["path"] = "";
    operation["value"] = std::move(value);
    Json patch = Json::array();
    patch.push_back(std::move(operation));
    return patch;
}

template<class Json>
Json wrap_in_arrays(Json value, const std::size_t depth)
{
    for (std::size_t i = 0; i < depth; ++i)
    {
        Json array = Json::array();
        array.push_back(std::move(value));
        value = std::move(array);
    }
    return value;
}
} // namespace object_member_order_test
