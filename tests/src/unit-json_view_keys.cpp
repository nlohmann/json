//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json_view.hpp>
using nlohmann::json;
using nlohmann::json_document;
using nlohmann::json_editable_document;

#include <cstddef>
#include <string>

TEST_CASE("json_view finds keys of every length")
{
    // short and long keys are searched by different functions, large objects with an index
    for (const std::size_t others :
            {
                static_cast<std::size_t>(0), static_cast<std::size_t>(200)
            })
    {
        CAPTURE(others)
        for (std::size_t n = 0; n <= 70; ++n)
        {
            CAPTURE(n)
            const std::string key(n, 'k');
            json j = json::object();
            for (std::size_t i = 0; i < others; ++i)
            {
                j["other" + std::to_string(i)] = {1, {{"in", 2}}};
            }
            // keys of the same length that differ in the first, a middle or the last byte
            for (const std::size_t p :
                    {
                        static_cast<std::size_t>(0), n / 2, n - 1
                    })
            {
                if (p < n)
                {
                    std::string similar = key;
                    similar[p] = 'x';
                    j[similar] = p;
                }
            }

            const auto without = json_document::parse(j.dump());
            CHECK_FALSE(without.root().contains(key));
            CHECK(without.root().count(key) == 0);
            CHECK(without.root().value(key, -1) == -1);

            j[key] = 4711;
            const auto with = json_document::parse(j.dump());
            CHECK(with.root().contains(key));
            CHECK(with.root()[key].get<int>() == 4711);
            CHECK(with.root().at(key).get<int>() == 4711);
            CHECK_FALSE(with.root().contains(key + "k"));
            for (const std::size_t p :
                    {
                        static_cast<std::size_t>(0), n / 2, n - 1
                    })
            {
                if (p < n)
                {
                    std::string similar = key;
                    similar[p] = 'x';
                    CHECK(with.root()[similar].get<std::size_t>() == p);
                }
            }

            // the same in a document that is edited
            auto edited = json_editable_document::parse(j.dump());
            CHECK(edited.root()[key].get<int>() == 4711);
            edited.set(json::json_pointer("/new"), 1);
            CHECK(edited.root()[key].get<int>() == 4711);
            json::json_pointer pointer;
            pointer.push_back(key);
            edited.set(pointer, 12);
            CHECK(edited.root()[key].get<int>() == 12);
            CHECK(edited.root()["new"].get<int>() == 1);
            CHECK_FALSE(edited.root().contains(key + "k"));

            // the first of several equal keys
            const auto repeated = json_document::parse(R"({"a":0,")" + key + "\":1,\"" + key + "\":2}"); // NOLINT(performance-inefficient-string-concatenation)
            CHECK(repeated.root()[key].get<int>() == 1);
            CHECK(repeated.root().count(key) == 2);
        }
    }

    // keys known at compile time
    const auto document = json_document::parse(R"({"exactly 16 bytes": 1, "exactly 17 bytes!": 2, "": 3})");
    CHECK(document.root()["exactly 16 bytes"].get<int>() == 1);
    CHECK(document.root()["exactly 17 bytes!"].get<int>() == 2);
    CHECK(document.root()[""].get<int>() == 3);
}
