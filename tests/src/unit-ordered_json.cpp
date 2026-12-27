//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>
using nlohmann::json;
using nlohmann::ordered_json;

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

TEST_CASE("ordered_json")
{
    json j;
    ordered_json oj;

    j["element3"] = 3;
    j["element1"] = 1;
    j["element2"] = 2;

    oj["element3"] = 3;
    oj["element1"] = 1;
    oj["element2"] = 2;

    CHECK(j.dump() == "{\"element1\":1,\"element2\":2,\"element3\":3}");
    CHECK(oj.dump() == "{\"element3\":3,\"element1\":1,\"element2\":2}");

    CHECK(j == json(oj));
    CHECK(ordered_json(json(oj)) == ordered_json(j));

    j.erase("element1");
    oj.erase("element1");

    CHECK(j.dump() == "{\"element2\":2,\"element3\":3}");
    CHECK(oj.dump() == "{\"element3\":3,\"element2\":2}");

    // remove again and nothing changes
    j.erase("element1");
    oj.erase("element1");

    CHECK(j.dump() == "{\"element2\":2,\"element3\":3}");
    CHECK(oj.dump() == "{\"element3\":3,\"element2\":2}");

    // There are no dup keys cause constructor calls emplace...
    json const multi {{"z", 1}, {"m", 2}, {"m", 3}, {"y", 4}, {"m", 5}};
    CHECK(multi.size() == 3);
    CHECK(multi.dump() == "{\"m\":2,\"y\":4,\"z\":1}");

    ordered_json multi_ordered {{"z", 1}, {"m", 2}, {"m", 3}, {"y", 4}, {"m", 5}};
    CHECK(multi_ordered.size() == 3);
    CHECK(multi_ordered.dump() == "{\"z\":1,\"m\":2,\"y\":4}");
    CHECK(multi_ordered.erase("m") == 1);
    CHECK(multi_ordered.dump() == "{\"z\":1,\"y\":4}");

    // Ranged insert test.
    // It seems that values shouldn't be overwritten. Only new values are added
    json j1 {{"c", 1}, {"b", 2}, {"a", 3}};
    const json j2 {{"c", 77}, {"d", 42}, {"a", 4}};
    j1.insert( j2.cbegin(), j2.cend() );
    CHECK(j1.size() == 4);
    CHECK(j1.dump() == "{\"a\":3,\"b\":2,\"c\":1,\"d\":42}");

    ordered_json oj1 {{"c", 1}, {"b", 2}, {"a", 3}};
    const ordered_json oj2 {{"c", 77}, {"d", 42}, {"a", 4}};
    oj1.insert( oj2.cbegin(), oj2.cend() );
    CHECK(oj1.size() == 4);
    CHECK(oj1.dump() == "{\"c\":1,\"b\":2,\"a\":3,\"d\":42}");
}

TEST_CASE("regression test for issue #3732 - iteration_proxy_value<iter_impl<ordered_json>>")
{
    // Naming the proxy type in a function-parameter position forces eager
    // instantiation of basic_json<ordered_map>; previously this hit an
    // incomplete-type error in set_parents().
    auto fn = [](nlohmann::detail::iteration_proxy_value<nlohmann::detail::iter_impl<nlohmann::ordered_json>> const & val)
    {
        return val.value();
    };
    static_cast<void>(fn);
}

TEST_CASE("copying an ordered_json with nested values")
{
    // ordered_map is backed by a vector, so copying an object that has
    // structured values takes a different route than copying a std::map-backed
    // one; see https://github.com/nlohmann/json/issues/5387
    ordered_json oj;
    oj["z"] = 1;
    oj["a"]["y"] = 2;
    oj["a"]["b"]["x"] = 3;
    oj["m"] = {1, 2, {{"w", 4}}};

    const ordered_json copy(oj);

    SECTION("the copy is equal to the original")
    {
        CHECK(copy == oj);
        CHECK(copy.dump() == oj.dump());
    }

    SECTION("the key order is preserved at every level")
    {
        CHECK(copy.dump() == R"({"z":1,"a":{"y":2,"b":{"x":3}},"m":[1,2,{"w":4}]})");
    }

    SECTION("the copy is independent of the original")
    {
        ordered_json mutated(oj);
        mutated["a"]["b"]["x"] = 99;

        CHECK(oj["a"]["b"]["x"] == 3);
        CHECK(mutated["a"]["b"]["x"] == 99);
    }
}

TEST_CASE("regression test - diff() must account for ordered_json member order")
{
    SECTION("pure reorder, no value changes")
    {
        ordered_json a = {{"a", 1}, {"b", 2}};
        ordered_json b = {{"b", 2}, {"a", 1}};
        CHECK(a != b); // order-sensitive equality
        CHECK(a.patch(ordered_json::diff(a, b)) == b);
    }

    SECTION("new key must land at the front")
    {
        ordered_json c = {{"b", 2}};
        ordered_json e = {{"a", 1}, {"b", 2}};
        CHECK(c.patch(ordered_json::diff(c, e)) == e);
    }

    SECTION("reorder plus a value change on one of the reordered keys")
    {
        ordered_json a = {{"a", 1}, {"b", 2}};
        ordered_json b = {{"b", 20}, {"a", 1}};
        CHECK(a != b);
        CHECK(a.patch(ordered_json::diff(a, b)) == b);
    }

    SECTION("reorder plus a deleted key")
    {
        ordered_json a = {{"a", 1}, {"b", 2}, {"c", 3}};
        ordered_json b = {{"b", 2}, {"a", 1}};
        CHECK(a != b);
        CHECK(a.patch(ordered_json::diff(a, b)) == b);
    }

    SECTION("reorder plus a nested value that itself needs a recursive diff")
    {
        ordered_json a = {{"a", {{"x", 1}, {"y", 2}}}, {"b", 2}};
        ordered_json b = {{"b", 2}, {"a", {{"x", 1}, {"y", 99}}}};
        CHECK(a != b);
        CHECK(a.patch(ordered_json::diff(a, b)) == b);
    }

    SECTION("three or more keys shuffled into a different order")
    {
        ordered_json a = {{"a", 1}, {"b", 2}, {"c", 3}, {"d", 4}};
        ordered_json b = {{"d", 4}, {"b", 2}, {"a", 1}, {"c", 3}};
        CHECK(a != b);
        CHECK(a.patch(ordered_json::diff(a, b)) == b);
    }

    SECTION("matching order still produces a minimal patch (fast path unaffected)")
    {
        ordered_json a = {{"a", 1}, {"b", 2}, {"c", 3}};
        ordered_json b = {{"a", 1}, {"b", 20}, {"c", 3}};
        auto p = ordered_json::diff(a, b);
        // only the changed value should be touched, not a wholesale remove+add
        CHECK(p.size() == 1);
        CHECK(p[0]["op"] == "replace");
        CHECK(p[0]["path"] == "/b");
        CHECK(a.patch(p) == b);
    }

    SECTION("plain json (std::map-backed) is unaffected by same-key-different-insertion-order")
    {
        json a;
        a["b"] = 2;
        a["a"] = 1;

        json b;
        b["a"] = 1;
        b["b"] = 2;

        // std::map iteration is always sorted by key, so a == b regardless of
        // insertion order, and diff() must still produce the same minimal
        // (empty) result as before this fix
        CHECK(a == b);
        auto p = json::diff(a, b);
        CHECK(p.empty());
        CHECK(a.patch(p) == b);
    }
}

TEST_CASE("regression test for issue #5673 - ordered_json::emplace with a non-rvalue value")
{
    SECTION("lvalue value")
    {
        ordered_json oj = ordered_json::object();
        ordered_json value = 1;
        auto res = oj.emplace("a", value);
        CHECK(res.second == true);
        CHECK(oj.dump() == "{\"a\":1}");
    }

    SECTION("const lvalue value")
    {
        ordered_json oj = ordered_json::object();
        const ordered_json value = 1;
        auto res = oj.emplace("a", value);
        CHECK(res.second == true);
        CHECK(oj.dump() == "{\"a\":1}");
    }

    SECTION("rvalue value")
    {
        ordered_json oj = ordered_json::object();
        auto res = oj.emplace("a", ordered_json(1));
        CHECK(res.second == true);
        CHECK(oj.dump() == "{\"a\":1}");
    }

    SECTION("existing key is not overwritten (std::map-compatible semantics)")
    {
        ordered_json oj = ordered_json::object();
        ordered_json value = 1;
        oj.emplace("a", value);

        ordered_json other_value = 2;
        auto res = oj.emplace("a", other_value);
        CHECK(res.second == false);
        CHECK(oj.dump() == "{\"a\":1}");
    }
}

namespace
{
// the sizes around which the DOM parser changes how it stores the elements of
// an array (16) and the members of an object in a vector (64, which is also
// where the key index starts)
const std::array<std::size_t, 17> container_sizes = {{0, 1, 2, 3, 15, 16, 17, 18, 31, 32, 33, 34, 63, 64, 65, 66, 200}};

template<typename Json>
std::string array_text(const std::size_t n, const std::size_t depth)
{
    std::string text = "[";
    for (std::size_t i = 0; i < n; ++i)
    {
        text += (i == 0 ? "" : ",");
        // alternate scalars, empty containers and nested containers
        switch (i % 4)
        {
            case 0:
                text += std::to_string(i);
                break;
            case 1:
                text += "\"s" + std::to_string(i) + "\"";
                break;
            case 2:
                text += depth == 0 ? "[]" : array_text<Json>(n / 2, depth - 1);
                break;
            default:
                text += depth == 0 ? "{}" : "{\"a\":" + array_text<Json>(n / 3, depth - 1) + ",\"b\":null}";
                break;
        }
    }
    return text + "]";
}

template<typename Json>
std::string object_text(const std::size_t n, const std::size_t depth, const bool duplicates)
{
    std::string text = "{";
    for (std::size_t i = 0; i < n; ++i)
    {
        text += (i == 0 ? "" : ",");
        text += "\"key" + std::to_string(i) + "\":";
        switch (i % 4)
        {
            case 0:
                text += std::to_string(i);
                break;
            case 1:
                text += depth == 0 ? "[]" : array_text<Json>(n / 2, depth - 1);
                break;
            case 2:
                text += depth == 0 ? "{}" : object_text<Json>(n / 2, depth - 1, duplicates);
                break;
            default:
                text += "\"value\"";
                break;
        }
    }
    if (duplicates)
    {
        // keys that are there already, the first and the last one, with other values
        text += n == 0 ? "" : ",";
        text += R"("key0":[1,2],"key)";
        text += std::to_string(n - 1);
        text += R"(":{"again":true})";
    }
    return text + "}";
}

template<typename Json>
void check_same_dump(const std::string& text)
{
    // the text is what dump() writes for the parsed value, and the value
    // survives a second round trip: arrays keep their elements in order, an
    // ordered_json keeps its members in order of appearance
    const Json parsed = Json::parse(text);
    const Json again = Json::parse(parsed.dump());
    CHECK(parsed == again);
    CHECK(parsed.dump() == again.dump());
    CHECK(Json::accept(text));
}
} // namespace

TEST_CASE("parsing containers of sizes around the limits of the DOM parser")
{
    SECTION("arrays")
    {
        for (const std::size_t n : container_sizes)
        {
            const std::string text = array_text<json>(n, 2);
            INFO("size ", n);

            const json parsed = json::parse(text);
            CHECK(parsed.is_array());
            CHECK(parsed.size() == n);
            for (std::size_t i = 0; i < n; i += 4)
            {
                CHECK(parsed[i] == i);
            }
            check_same_dump<json>(text);
            check_same_dump<ordered_json>(text);
            CHECK(ordered_json::parse(text).dump() == parsed.dump());
        }
    }

    SECTION("objects")
    {
        for (const bool duplicates :
                {
                    false, true
                })
        {
            for (const std::size_t n : container_sizes)
            {
                const std::string text = object_text<json>(n, 2, duplicates);
                INFO("size ", n, " duplicates ", duplicates);

                const json parsed = json::parse(text);
                const ordered_json ordered = ordered_json::parse(text);
                CHECK(parsed.is_object());
                CHECK(ordered.is_object());
                CHECK(parsed.size() == ordered.size());
                // the same members, in the order of their first appearance
                std::size_t i = 0;
                for (auto it = ordered.begin(); it != ordered.end(); ++it, ++i)
                {
                    if (i < n)
                    {
                        CHECK(it.key() == "key" + std::to_string(i));
                    }
                    CHECK(parsed.at(it.key()) == json(it.value()));
                }
                if (duplicates && n > 1)
                {
                    // the later value replaced the earlier one in its place
                    CHECK(ordered.at("key0") == ordered_json::parse("[1,2]"));
                    CHECK(ordered.at("key" + std::to_string(n - 1)) == ordered_json::parse("{\"again\":true}"));
                    CHECK(ordered.begin().key() == "key0");
                    CHECK(ordered.size() == n);
                }
                check_same_dump<json>(text);
                check_same_dump<ordered_json>(text);
            }
        }
    }

    SECTION("objects with many different and repeated keys")
    {
        // 300 members of which a third repeat an earlier key
        std::string text = "{";
        for (std::size_t i = 0; i < 300; ++i)
        {
            text += (i == 0 ? "" : ",");
            text += "\"k" + std::to_string(i % 200) + "\":" + std::to_string(i);
        }
        text += '}';

        const ordered_json ordered = ordered_json::parse(text);
        const json parsed = json::parse(text);
        CHECK(ordered.size() == 200);
        CHECK(parsed.size() == 200);
        std::size_t i = 0;
        for (auto it = ordered.begin(); it != ordered.end(); ++it, ++i)
        {
            CHECK(it.key() == "k" + std::to_string(i));
            // the last value written
            CHECK(it.value() == (i < 100 ? i + 200 : i));
            CHECK(parsed.at(it.key()) == json(it.value()));
        }
    }
}

namespace
{
// a deterministic source of structure for parsing tests: builds a JSON text
// and, at the same time, the value it has to parse to
class tree_generator
{
  public:
    explicit tree_generator(std::uint32_t seed) : state(seed) {}

    template<typename Json>
    Json make(std::string& text, const std::size_t depth)
    {
        switch (next(depth == 0 ? 5 : 9))
        {
            case 0:
                text += "null";
                return Json(nullptr);
            case 1:
                text += "true";
                return Json(true);
            case 2:
            {
                const int n = static_cast<int>(next(2000)) - 1000;
                text += std::to_string(n);
                return Json(n);
            }
            case 3:
                text += "\"text\"";
                return Json("text");
            case 4:
                text += "2.5";
                return Json(2.5);
            case 5:
            case 6:
            case 7:
            {
                Json array = Json::array();
                text += '[';
                const std::size_t n = size();
                for (std::size_t i = 0; i < n; ++i)
                {
                    text += (i == 0 ? "" : ",");
                    array.push_back(make<Json>(text, depth - 1));
                }
                text += ']';
                return array;
            }
            default:
            {
                Json object = Json::object();
                text += '{';
                const std::size_t n = size();
                for (std::size_t i = 0; i < n; ++i)
                {
                    const std::string key = "k" + std::to_string(i);
                    text += (i == 0 ? "\"" : ",\"") + key + "\":";
                    object[key] = make<Json>(text, depth - 1);
                }
                text += '}';
                return object;
            }
        }
    }

  private:
    std::uint32_t next(const std::uint32_t bound)
    {
        state = (state * 1664525U) + 1013904223U;
        return (state >> 8) % bound;
    }

    std::size_t size()
    {
        return container_sizes[next(static_cast<std::uint32_t>(container_sizes.size()))];
    }

    std::uint32_t state;
};
} // namespace

TEST_CASE("parsing random trees of arrays and objects")
{
    for (std::uint32_t seed = 1; seed <= 150; ++seed)
    {
        INFO("seed ", seed);

        std::string text;
        std::string ordered_text;
        const json expected = tree_generator(seed).make<json>(text, 3);
        const auto ordered_expected = tree_generator(seed).make<ordered_json>(ordered_text, 3);
        CHECK(text == ordered_text);

        CHECK(json::parse(text) == expected);
        CHECK(json::accept(text));
        const ordered_json ordered = ordered_json::parse(text);
        CHECK(ordered == ordered_expected);
        CHECK(ordered.dump() == ordered_expected.dump());
        CHECK(json::parse(text).dump() == expected.dump());
    }
}

TEST_CASE("object_key_index")
{
    // the hash table of the DOM parser finds the position of a key in an
    // ordered_json object; the parser creates it for exactly 64 elements, but
    // it is correct for any number of elements it is given
    using nlohmann::detail::object_key_index;
    const std::size_t not_found = object_key_index::npos;

    for (const std::size_t initial :
            {
                std::size_t{0}, std::size_t{10}, std::size_t{64}, std::size_t{65}, std::size_t{300}
            })
    {
        CAPTURE(initial)

        // the hashes are not distinct on purpose: elements with the same
        // hash are told apart by the caller
        const auto hash_of = [](std::size_t position) -> std::size_t
        {
            // truncated to 32 bits where std::size_t is that small
            return static_cast<std::size_t>((position % 50) * 0x9E3779B97F4A7C15ull);
        };

        std::vector<std::size_t> hashes;
        hashes.reserve(initial);
        for (std::size_t i = 0; i < initial; ++i)
        {
            hashes.push_back(hash_of(i));
        }
        object_key_index index(std::move(hashes));

        // the elements that are there
        for (std::size_t i = 0; i < initial; ++i)
        {
            CHECK(index.find(hash_of(i), [i](std::size_t position)
            {
                return position == i;
            }) == i);
        }
        CHECK(index.find(hash_of(1), [](std::size_t /*position*/)
        {
            return false;
        }) == not_found);

        // elements that are added later, until the table grows
        for (std::size_t i = initial; i < initial + 600; ++i)
        {
            index.add(hash_of(i));
            CHECK(index.find(hash_of(i), [i](std::size_t position)
            {
                return position == i;
            }) == i);
        }
        CHECK(index.find(hash_of(initial), [initial](std::size_t position)
        {
            return position == initial;
        }) == initial);
    }
}

TEST_CASE("ordered_json from binary formats with many keys")
{
    // more keys than key_index_threshold (64) of the DOM parser
    ordered_json j = ordered_json::object();
    for (int i = 0; i < 200; ++i)
    {
        j["k" + std::to_string(199 - i)] = i;
    }
    CHECK(ordered_json::from_cbor(ordered_json::to_cbor(j)) == j);
    CHECK(ordered_json::from_msgpack(ordered_json::to_msgpack(j)) == j);
    CHECK(ordered_json::from_ubjson(ordered_json::to_ubjson(j)) == j);
    CHECK(ordered_json::from_bjdata(ordered_json::to_bjdata(j)) == j);
    CHECK(ordered_json::from_bson(ordered_json::to_bson(j)) == j);
    CHECK(ordered_json::from_bon8(ordered_json::to_bon8(j)) == j);
    CHECK(ordered_json::from_cbor(ordered_json::to_cbor(j)).begin().key() == "k199");

    // a map of 66 entries whose last key repeats the first
    std::vector<std::uint8_t> cbor = {0xB8, 66};
    for (int i = 0; i < 66; ++i)
    {
        const std::string key = "k" + std::to_string(i == 65 ? 0 : i);
        cbor.push_back(static_cast<std::uint8_t>(0x60 + key.size()));
        cbor.insert(cbor.end(), key.begin(), key.end());
        cbor.push_back(static_cast<std::uint8_t>(i < 24 ? i : 0x17));
    }
    const ordered_json r = ordered_json::from_cbor(cbor);
    CHECK(r.size() == 65);
    CHECK(r.begin().key() == "k0");
    CHECK(r["k0"] == 23);

    // a large object nested in a large object: every open object gets its own
    // key index, which is released when the object is closed
    ordered_json nested = ordered_json::object();
    for (int i = 0; i < 150; ++i)
    {
        ordered_json member = i + 1;
        if (i == 10 || i == 120)
        {
            member = ordered_json::object();
            for (int k = 0; k < 120; ++k)
            {
                member["i" + std::to_string(k)] = k;
            }
        }
        nested["k" + std::to_string(i)] = member;
    }
    CHECK(ordered_json::from_cbor(ordered_json::to_cbor(nested)) == nested);
    CHECK(ordered_json::from_msgpack(ordered_json::to_msgpack(nested)) == nested);
    CHECK(ordered_json::from_ubjson(ordered_json::to_ubjson(nested)) == nested);
    CHECK(ordered_json::from_bjdata(ordered_json::to_bjdata(nested)) == nested);
    CHECK(ordered_json::from_bson(ordered_json::to_bson(nested)) == nested);
    CHECK(ordered_json::from_bon8(ordered_json::to_bon8(nested)) == nested);

    // an indefinite-length map (0xBF) with more than 64 keys, one repeated
    std::vector<std::uint8_t> indefinite_cbor = {0xBF};
    ordered_json expected = ordered_json::object();
    for (int i = 0; i < 90; ++i)
    {
        const std::string key = "k" + std::to_string(i == 80 ? 0 : i);
        indefinite_cbor.push_back(static_cast<std::uint8_t>(0x60 + key.size()));
        indefinite_cbor.insert(indefinite_cbor.end(), key.begin(), key.end());
        if (i < 24)
        {
            indefinite_cbor.push_back(static_cast<std::uint8_t>(i));
        }
        else
        {
            indefinite_cbor.push_back(0x18);
            indefinite_cbor.push_back(static_cast<std::uint8_t>(i));
        }
        expected[key] = i;
    }
    indefinite_cbor.push_back(0xFF);
    CHECK(ordered_json::from_cbor(indefinite_cbor) == expected);
    CHECK(ordered_json::from_cbor(indefinite_cbor).size() == 89);

    // a non-optimized UBJSON object (no $/# count and type) with more than 64
    // keys, one repeated
    std::vector<std::uint8_t> ubjson = {'{'};
    ordered_json expected_ubjson = ordered_json::object();
    for (int i = 0; i < 90; ++i)
    {
        const std::string key = "k" + std::to_string(i == 80 ? 0 : i);
        ubjson.push_back('i');
        ubjson.push_back(static_cast<std::uint8_t>(key.size()));
        ubjson.insert(ubjson.end(), key.begin(), key.end());
        ubjson.push_back('i');
        ubjson.push_back(static_cast<std::uint8_t>(i));
        expected_ubjson[key] = i;
    }
    ubjson.push_back('}');
    CHECK(ordered_json::from_ubjson(ubjson) == expected_ubjson);

    // the binary readers use the same DOM parser for all object types; it
    // carries a key index only for objects kept in a vector
    using cbor_adapter = decltype(nlohmann::detail::input_adapter(cbor));
    static_assert(nlohmann::detail::json_sax_dom_binary_parser<ordered_json, cbor_adapter>::uses_key_index(),
                  "ordered_json objects get a key index");
    static_assert(!nlohmann::detail::json_sax_dom_binary_parser<json, cbor_adapter>::uses_key_index(),
                  "json keeps the plain binary parser");
}

TEST_CASE("ordered_json from binary formats with objects of announced sizes")
{
    SECTION("the value does not depend on the size")
    {
        // sizes around the number of members from which on keys are looked up
        // in an index (64) and the number for which memory is reserved at once
        for (const int size :
                {
                    0, 1, 2, 3, 23, 24, 63, 64, 65, 255, 256, 5461, 5462
                })
        {
            CAPTURE(size)
            ordered_json object = ordered_json::object();
            for (int i = 0; i < size; ++i)
            {
                object.push_back({"k" + std::to_string((i * 7919) % 100003), i});
            }
            // objects in an object, one behind the other
            const ordered_json j = {{"z", object}, {"a", {1, object, ordered_json::object()}}, {"b", {{"c", object}}}};
            const std::string expected = j.dump();
            CHECK(ordered_json::from_cbor(ordered_json::to_cbor(j)).dump() == expected);
            CHECK(ordered_json::from_msgpack(ordered_json::to_msgpack(j)).dump() == expected);
            CHECK(ordered_json::from_ubjson(ordered_json::to_ubjson(j, true)).dump() == expected);
            CHECK(ordered_json::from_ubjson(ordered_json::to_ubjson(j)).dump() == expected);
            CHECK(ordered_json::from_bjdata(ordered_json::to_bjdata(j, true)).dump() == expected);
        }
    }

#if !defined(JSON_NOEXCEPTION)
    SECTION("sizes that are larger than the input")
    {
        const std::vector<std::vector<std::uint8_t>> headers =
        {
            {0xA2}, {0xB8, 0xFF}, {0xB9, 0xFF, 0xFF}, {0xBA, 0x00, 0xFF, 0xFF, 0xFF}, {0xBA, 0xFF, 0xFF, 0xFF, 0xFF},
            {0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00}, {0xBB, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
            {0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
        };
        const auto message = [](const std::function<void()>& read)
        {
            try
            {
                read();
            }
            catch (const nlohmann::detail::exception& e)
            {
                return std::string(e.what()); // NOLINT(modernize-return-braced-init-list)
            }
            return std::string("no exception"); // NOLINT(modernize-return-braced-init-list)
        };
        for (const auto& header : headers)
        {
            CAPTURE(header)
            // a map in a map, with one member each
            std::vector<std::uint8_t> input = header;
            input.insert(input.end(), {0x61, 'a'});
            input.insert(input.end(), header.begin(), header.end());
            input.insert(input.end(), {0x61, 'b', 0x01});

            const std::string expected = message([&]()
            {
                const auto value = nlohmann::json::from_cbor(input);
                static_cast<void>(value);
            });
            CHECK(expected != "no exception");
            CHECK(message([&]()
            {
                const auto value = ordered_json::from_cbor(input);
                static_cast<void>(value);
            }) == expected);
            CHECK(ordered_json::from_cbor(input, true, false).is_discarded());
        }
    }
#endif

    SECTION("many open objects that announce many members")
    {
        // memory for all announced members would be several gigabytes
        std::vector<std::uint8_t> input;
        for (int i = 0; i < 20000; ++i)
        {
            input.insert(input.end(), {0xB9, 0x3F, 0xFF, 0x61, 'a'});
        }
        CHECK(ordered_json::from_cbor(input, true, false).is_discarded());
    }

    SECTION("fewer members than announced, because keys repeat")
    {
        const std::vector<std::uint8_t> input = {0xA5, 0x61, 'b', 0x01, 0x61, 'a', 0x02, 0x61, 'b', 0x03, 0x61, 'c', 0x04, 0x61, 'a', 0x05};
        ordered_json j = ordered_json::from_cbor(input);
        CHECK(j.dump() == R"({"b":3,"a":5,"c":4})");
        j["d"] = 6;
        CHECK(j.dump() == R"({"b":3,"a":5,"c":4,"d":6})");
    }
}

TEST_CASE("JSON pointers on ordered_json")
{
    using pointer = ordered_json::json_pointer;

    SECTION("operator[] inserts a missing key at the end")
    {
        ordered_json j = {{"z", 1}, {"x", {{"y", 2}}}};

        j[pointer("/a")] = 3;
        j[pointer("/x/b")] = 4;
        j[pointer("/x/nested/leaf")] = 5;
        j[pointer("/deep/0/val")] = 6;

        CHECK(j == ordered_json({{"z", 1}, {"x", {{"y", 2}, {"b", 4}, {"nested", {{"leaf", 5}}}}}, {"a", 3}, {"deep", {{{"val", 6}}}}}));
        CHECK(j.dump() == R"({"z":1,"x":{"y":2,"b":4,"nested":{"leaf":5}},"a":3,"deep":[{"val":6}]})");

        // pointer write into an existing nested object preserves existing members and avoids duplicates
        ordered_json k = {{"a", {{"existing", 1}}}};
        k[pointer("/a/existing")] = 99;
        CHECK(k["a"].size() == 1);
        CHECK(k.dump() == R"({"a":{"existing":99}})");
        k[pointer("/a/new_leaf")] = 2;
        CHECK(k["a"].size() == 2);
        CHECK(k.dump() == R"({"a":{"existing":99,"new_leaf":2}})");
        k[pointer("/a/new_branch/leaf")] = 3;
        CHECK(k["a"].size() == 3);
        CHECK(k.dump() == R"({"a":{"existing":99,"new_leaf":2,"new_branch":{"leaf":3}}})");

        // growth & rollback preserve existing keys and parent links (JSON_DIAGNOSTICS)
        for (int i = 0; i < 32; ++i)
        {
            j[pointer("/k" + std::to_string(i))] = i;
        }
        CHECK(j.at(pointer("/k31")) == 31);
#if JSON_DIAGNOSTICS
        CHECK_THROWS_WITH_AS(j.find("k0")->get<std::string>(),
                             "[json.exception.type_error.302] (/k0) type must be string, but is number",
                             ordered_json::type_error&);
        CHECK_THROWS_WITH_AS(j.find("k31")->get<std::string>(),
                             "[json.exception.type_error.302] (/k31) type must be string, but is number",
                             ordered_json::type_error&);
#endif
        CHECK_THROWS_AS(j[pointer("/rollback_key/9999999999999999999999")] = 7, ordered_json::out_of_range&);
        CHECK_FALSE(j.contains("rollback_key"));
    }

    SECTION("unflatten of a flattened object whose keys are not sorted")
    {
        // the prefixes /a and /c denote arrays; a key of /a follows one of /c
        const ordered_json flat = {{"/a/0/p", 1}, {"/c/0/x", 2}, {"/a/0/q", 3}, {"/a/1/p", 4}};
        const ordered_json expected = {{"a", {{{"p", 1}, {"q", 3}}, {{"p", 4}}}}, {"c", {{{"x", 2}}}}};

        CHECK(flat.unflatten() == expected);
        CHECK(expected.flatten().unflatten() == expected);

        // existing shared object prefix and capacity growth keep order and diagnostics intact
        ordered_json flat_obj = ordered_json::object();
        for (int i = 0; i < 32; ++i)
        {
            flat_obj["/shared/member_" + std::to_string(i)] = i;
        }
        const ordered_json unflattened = flat_obj.unflatten();
        CHECK(unflattened.at("shared").size() == 32);
        CHECK(unflattened.at("shared").at("member_0") == 0);
        CHECK(unflattened.at("shared").at("member_31") == 31);
#if JSON_DIAGNOSTICS
        CHECK_THROWS_WITH_AS(unflattened.find("shared")->find("member_0")->get<std::string>(),
                             "[json.exception.type_error.302] (/shared/member_0) type must be string, but is number",
                             ordered_json::type_error&);
        CHECK_THROWS_WITH_AS(unflattened.find("shared")->find("member_31")->get<std::string>(),
                             "[json.exception.type_error.302] (/shared/member_31) type must be string, but is number",
                             ordered_json::type_error&);
#endif
    }
}

namespace
{
// counts of calls the JSON pointer functions make into counting_map
struct counting_map_calls
{
    // emplace() on an object that is not empty, which searches its members
    static std::size_t searching_emplace;
    // find() on an object
    static std::size_t find;

    static void reset()
    {
        searching_emplace = 0;
        find = 0;
    }
};

std::size_t counting_map_calls::searching_emplace = 0;
std::size_t counting_map_calls::find = 0;

// an ordered_map that counts its searches; inserting a key known to be
// missing must not search for it a second time (#6242). The output is the
// same either way, so the number of searches is the only observable
// difference.
template<class Key, class T, class IgnoredLess = std::less<Key>,
         class Allocator = std::allocator<std::pair<const Key, T>>>
             struct counting_map : nlohmann::ordered_map<Key, T, IgnoredLess, Allocator>
{
    using base_type = nlohmann::ordered_map<Key, T, IgnoredLess, Allocator>;
    using iterator = typename base_type::iterator;
    using base_type::base_type;

    template<typename... Args>
    std::pair<iterator, bool> emplace(Args&& ... args)
    {
        if (!this->empty())
        {
            ++counting_map_calls::searching_emplace;
        }
        return base_type::emplace(std::forward<Args>(args)...);
    }

    template<typename... Args>
    auto find(Args&& ... args) -> decltype(std::declval<base_type&>().find(std::forward<Args>(args)...))
    {
        ++counting_map_calls::find;
        return base_type::find(std::forward<Args>(args)...);
    }

    template<typename... Args>
    auto find(Args&& ... args) const -> decltype(std::declval<const base_type&>().find(std::forward<Args>(args)...))
    {
        ++counting_map_calls::find;
        return base_type::find(std::forward<Args>(args)...);
    }
};

using counting_json = nlohmann::basic_json<counting_map>;
} // namespace

TEST_CASE("JSON pointers insert missing keys into ordered_map without searching twice")
{
    using pointer = counting_json::json_pointer;

    SECTION("operator[] with one reference token")
    {
        counting_json j = {{"z", 1}, {"x", 2}};
        counting_map_calls::reset();
        for (int i = 0; i < 32; ++i)
        {
            j[pointer("/k" + std::to_string(i))] = i;
        }
        // one search per key, in get_unchecked
        CHECK(counting_map_calls::find == 32);
        CHECK(counting_map_calls::searching_emplace == 0);
        CHECK(j.size() == 34);
        CHECK(j.items().begin().key() == "z");
        CHECK(j.at("k31") == 31);
    }

    SECTION("operator[] with more than one reference token")
    {
        counting_json j = {{"z", 1}};
        counting_map_calls::reset();
        for (int i = 0; i < 32; ++i)
        {
            j[pointer("/b" + std::to_string(i) + "/leaf/x")] = i;
        }
        // one search per key, in get_unchecked; the objects below are new
        CHECK(counting_map_calls::find == 32);
        CHECK(counting_map_calls::searching_emplace == 0);
        CHECK(j.size() == 33);
        CHECK(j.dump().find(R"("b31":{"leaf":{"x":31}})") != std::string::npos);
    }

    SECTION("operator[] with more than one reference token into a non-empty nested object")
    {
        counting_json j = {{"z", 1}, {"a", {{"p", 1}}}};
        counting_map_calls::reset();
        for (int i = 0; i < 32; ++i)
        {
            j[pointer("/a/k" + std::to_string(i) + "/x")] = i;
        }
        // two searches per key in get_unchecked: "a" in the root, the key in "a"
        CHECK(counting_map_calls::find == 64);
        CHECK(counting_map_calls::searching_emplace == 0);
        CHECK(j["a"].size() == 33);
        CHECK(j["a"].items().begin().key() == "p");
        CHECK(j.dump().find(R"("k31":{"x":31})") != std::string::npos);
    }

    SECTION("unflatten")
    {
        counting_json flat = counting_json::object();
        counting_json expected = counting_json::object();
        for (int i = 0; i < 32; ++i)
        {
            flat["/container/k" + std::to_string(i)] = i;
            expected["container"]["k" + std::to_string(i)] = i;
        }
        counting_map_calls::reset();
        const counting_json unflattened = flat.unflatten();
        // the first key creates both objects; each later key is searched
        // once in "container", which unflatten remembers from the previous key
        CHECK(counting_map_calls::find == 31);
        CHECK(counting_map_calls::searching_emplace == 0);
        CHECK(unflattened == expected);
        CHECK(unflattened.dump() == expected.dump());
    }
}
