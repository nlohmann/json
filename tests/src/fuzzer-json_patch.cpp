//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

/*
This file implements a test for JSON Pointer, JSON Patch, JSON Merge Patch, and
flatten/unflatten suitable for fuzz testing. The input is split at the first two
NUL bytes into up to three texts:

- a: a JSON text (inputs with an invalid a are ignored)
- b: a JSON text (null if missing or invalid)
- c: any text, used as JSON Pointer and, if it is valid JSON, as JSON Patch

It then checks for json and ordered_json:

- every key of flatten(a) is a JSON Pointer that leads to its value in a
- unflatten(flatten(a)) == a, apart from the documented exceptions
- patch(a, diff(a, b)) == b, also after serializing and parsing the patch
- after merging b into a, the members of b are set or (if null) removed, and
  merging b again changes nothing
- contains(c) tells whether at(c) succeeds
- patch(a, c) and patch_inplace(a, c) agree, and patch() does not change a

All functions may reject their input only with a json::exception.

The provided function `LLVMFuzzerTestOneInput` can be used in different fuzzer
drivers.
*/

#include "fuzzer_common.hpp"

#include <algorithm> // find

using nlohmann::ordered_json;

namespace
{
// whether a value can be restored from its flattened form: this is documented
// not to work for empty arrays and objects, and for objects with a key "0"
template<typename Json>
bool can_be_unflattened(const Json& j)
{
    std::vector<const Json*> stack{&j};
    while (!stack.empty())
    {
        const Json& current = *stack.back();
        stack.pop_back();
        if (current.is_structured() && current.empty())
        {
            return false;
        }
        if (current.is_object() && current.contains("0"))
        {
            return false;
        }
        if (current.is_structured())
        {
            for (const auto& element : current)
            {
                stack.push_back(&element);
            }
        }
    }
    return true;
}

// whether the array indices in the keys of a value are small: unflatten() is
// documented to fill arrays with null up to an index, so a short key with a
// large index allocates gigabytes. The sum is limited rather than each index,
// as a key can contain many of them. Every run of digits counts as an index.
template<typename Json>
bool has_small_indices(const Json& j)
{
    constexpr std::size_t limit = 100000;
    std::size_t sum = 0;
    for (const auto& element : j.items())
    {
        std::size_t index = 0;
        for (const char c : element.key())
        {
            if (c >= '0' && c <= '9')
            {
                index = (index * 10) + static_cast<std::size_t>(c - '0');
                if (index > limit)
                {
                    return false;
                }
            }
            else
            {
                sum += index;
                index = 0;
            }
        }
        sum += index;
        if (sum > limit)
        {
            return false;
        }
    }
    return true;
}

template<typename Json>
void check_flatten(const Json& a, const Json& b)
{
    const Json flat = a.flatten();
    assert(flat.is_object());
    for (const auto& element : flat.items())
    {
        const typename Json::json_pointer ptr(element.key());
        assert(ptr.to_string() == element.key());
        assert(a.contains(ptr));
        const Json& value = a.at(ptr);
        // empty arrays and objects are flattened to null
        assert(value.is_structured() ? (value.empty() && element.value().is_null()) : value == element.value());
    }

    if (can_be_unflattened(a))
    {
        assert(flat.unflatten() == a);
    }

    if (!b.is_object() || has_small_indices(b))
    {
        try
        {
            // most values are not a flattened value and are rejected
            static_cast<void>(b.unflatten());
        }
        catch (const typename Json::exception&) {} // NOLINT(bugprone-empty-catch)
    }
}

template<typename Json>
void check_diff(const Json& a, const Json& b)
{
    const Json patch = Json::diff(a, b);
    assert(a.patch(patch) == b);
    assert(a.patch(Json::parse(patch.dump())) == b);
    assert(Json::diff(a, a).empty());
}

template<typename Json>
void check_merge_patch(const Json& a, const Json& b)
{
    Json once = a;
    once.merge_patch(b);
    if (b.is_object())
    {
        assert(once.is_object());
        for (const auto& element : b.items())
        {
            const Json& value = element.value();
            assert(once.contains(element.key()) != value.is_null());
            // objects are merged rather than replaced
            assert(value.is_null() || value.is_object() || once.at(element.key()) == value);
        }
    }
    else
    {
        assert(once == b);
    }

    Json twice = once;
    twice.merge_patch(b);
    assert(once == twice);
}

template<typename Json>
void check_pointer(const Json& a, const std::string& c)
{
    typename Json::json_pointer ptr;
    try
    {
        ptr = typename Json::json_pointer(c);
    }
    catch (const typename Json::parse_error&)
    {
        return;
    }
    assert(ptr.to_string() == c);

    bool found = true;
    try
    {
        static_cast<void>(a.at(ptr));
    }
    catch (const typename Json::exception&)
    {
        found = false;
    }
    assert(a.contains(ptr) == found);
}

template<typename Json>
void check_patch(const Json& a, const std::string& c)
{
    const Json patch = Json::parse(c, nullptr, false);
    if (patch.is_discarded())
    {
        return;
    }

    const Json before = a;
    Json result;
    int id = 0;
    try
    {
        result = a.patch(patch);
    }
    catch (const typename Json::exception& e)
    {
        id = e.id;
    }
    assert(a == before);

    Json inplace = a;
    int id_inplace = 0;
    try
    {
        inplace.patch_inplace(patch);
    }
    catch (const typename Json::exception& e)
    {
        id_inplace = e.id;
    }
    assert(id == id_inplace);
    assert(id != 0 || inplace == result);
}

template<typename Json>
void check_all(const std::string& text_a, const std::string& text_b, const std::string& c)
{
    const Json a = Json::parse(text_a, nullptr, false);
    if (a.is_discarded())
    {
        return;
    }
    Json b = Json::parse(text_b, nullptr, false);
    if (b.is_discarded())
    {
        b = nullptr;
    }

    check_flatten(a, b);
    check_diff(a, b);
    check_merge_patch(a, b);
    check_pointer(a, c);
    check_patch(a, c);
}
} // namespace

// see http://llvm.org/docs/LibFuzzer.html
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const uint8_t* const end = data + size;
    const uint8_t* const end_a = std::find(data, end, std::uint8_t{0});
    const uint8_t* const begin_b = end_a == end ? end : end_a + 1;
    const uint8_t* const end_b = std::find(begin_b, end, std::uint8_t{0});
    const uint8_t* const begin_c = end_b == end ? end : end_b + 1;

    const std::string a(data, end_a);
    const std::string b(begin_b, end_b);
    const std::string c(begin_c, end);

    check_all<json>(a, b, c);
    check_all<ordered_json>(a, b, c);

    // return 0 - non-zero return values are reserved for future use
    return 0;
}
