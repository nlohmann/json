//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json_view.hpp>

// These cases guard the correctness of the indexed path, not its speed.
// The before/after benchmark in issue #6218 measures the traversal cost.
TEST_CASE_TEMPLATE("issue #6218 - back on parsed arrays and objects", Document,
                   nlohmann::json_document, nlohmann::ordered_json_document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    using json_type = typename Document::view_type::basic_json_type;
    for (const char* text :
            {"true", "13", R"("text")", "[1,2,3]", "[[1],2,[3,4]]", R"({"a":[1],"b":{"k":2}})"
            })
    {
        CAPTURE(text)
        const Document d = Document::parse(text);
        const json_type expected = json_type::parse(text);
        CHECK(d.root().back().materialize() == expected.back());
    }
}

TEST_CASE_TEMPLATE("issue #6218 - back follows editable array links", Document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    using json_type = typename Document::view_type::basic_json_type;
    for (const char* text :
            {"[1,2]", "[[1],[2]]", R"([{"k":1},{"k":2}])"
            })
    {
        for (const bool copy :
                {
                    false, true
                })
        {
            CAPTURE(text)
            CAPTURE(copy)
            const Document source = Document::parse(text);
            Document d = Document::parse(copy ? "null" : text);
            if (copy)
            {
                d.set(d.root(), source.root());
            }
            const auto array = d.root();
            json_type expected = json_type::parse(text);
            const auto retained = array.back();
            const json_type original_last = expected.back();
            CHECK(retained.materialize() == original_last);

            // Nested values occupy more than one node, while their entries in
            // the growable block are single links. Cross several block sizes.
            for (int i = 0; i < 97; ++i)
            {
                const json_type value = {{"i", i}};
                const auto inserted = d.push_back(array, value);
                expected.push_back(value);
                CHECK(array.back() == inserted);
                CHECK(array.back().materialize() == expected.back());
            }
            CHECK(retained.materialize() == original_last);

            d.insert(array, 0, -1);
            expected.insert(expected.begin(), -1);
            CHECK(array.back().materialize() == expected.back());
            d.insert(array, array.size(), json_type::array({7, 8}));
            expected.push_back(json_type::array({7, 8}));
            CHECK(array.back().materialize() == expected.back());
            d.set(array.back(), 9);
            expected.back() = 9;
            CHECK(array.back().materialize() == expected.back());

            while (array.size() > 1)
            {
                d.erase(array, array.size() - 1);
                expected.erase(expected.size() - 1);
                CHECK(array.back().materialize() == expected.back());
            }
            d.erase(array, 0);
            CHECK(array.empty());
            d.push_back(array, json_type::array({10}));
            CHECK(array.back()[0].template get<int>() == 10);
        }
    }
}
