//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json_view.hpp>

#include <cstddef>
#include <string>

// These cases check indexed counting semantics; timings live in issue #6220.
namespace
{
std::string indexed_count_text(std::size_t fillers)
{
    std::string text = R"({"first":[0,{"nested":[1]}],"dup":1,"a long key with more than sixteen bytes":0,"":0,"nul\u0000key":0,"escaped\u006bey":0)";
    for (std::size_t i = 0; i < fillers; ++i)
    {
        text += R"(,"field)" + std::to_string(i) + R"(":[{"nested":true}])";
    }
    return text + R"(,"dup":{"child":[1,2]},"escapedkey":1,"a long key with more than sixteen bytes":2,"last":null})";
}

template<typename View>
void check_indexed_counts(const View& view, std::size_t fillers)
{
    CHECK(view.size() == fillers + 10);
    CHECK(view.count("first") == 1);
    CHECK(view.count("dup") == 2);
    CHECK(view.count("a long key with more than sixteen bytes") == 2);
    CHECK(view.count("a long missing key with more than sixteen bytes") == 0);
    CHECK(view.count("") == 1);
    CHECK(view.count(std::string("nul\0key", 7)) == 1);
    CHECK(view.count("nul") == 0);
    CHECK(view.count(typename View::string_view_t("escapedkey")) == 2);
    CHECK(view.count("last") == 1);
    CHECK(view.count("missing") == 0);
    for (std::size_t i = 0; i < fillers; ++i)
    {
        CHECK(view.count("field" + std::to_string(i)) == 1);
    }
}
} // namespace

TEST_CASE_TEMPLATE("issue #6220 - indexed object counts retain duplicate-key semantics", Document,
                   nlohmann::json_document, nlohmann::ordered_json_document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    // Include both sides of the 128-member indexing threshold.
    for (const std::size_t fillers :
            {
                0u, 117u, 118u, 119u, 256u
            })
    {
        const std::string text = indexed_count_text(fillers);
        const auto document = Document::parse(text);
        check_indexed_counts(document.root(), fillers);
    }
}

TEST_CASE_TEMPLATE("issue #6220 - counts after edits and subtree copies", Document,
                   nlohmann::json_editable_document, nlohmann::ordered_json_editable_document)
{
    using json_type = typename Document::view_type::basic_json_type;
    const std::size_t fillers = 256;
    const std::string text = indexed_count_text(fillers);
    auto document = Document::parse(text);
    const auto view = document.root();
    check_indexed_counts(view, fillers);

    // Replacing a value can leave the object's member index usable.
    document.set(view["first"], json_type::object({{"replacement", json_type::array({1, 2})}}));
    check_indexed_counts(view, fillers);

    // Appending moves the member sequence and invalidates the parsed index.
    document.set(view, "added", 1);
    CHECK(view.count("added") == 1);
    CHECK(view.count("dup") == 2);
    CHECK(view.count("last") == 1);
    CHECK(view.count("missing") == 0);
    document.set(view, "dup", 3);
    CHECK(view.count("dup") == 1);
    CHECK(document.erase(view, "a long key with more than sixteen bytes") == 2);
    CHECK(view.count("a long key with more than sixteen bytes") == 0);

    // Copied subtrees and growable member blocks have no parsed hash index.
    const auto source = Document::parse(text);
    auto copy = Document::parse("null");
    copy.set(copy.root(), source.root());
    check_indexed_counts(copy.root(), fillers);
    copy.set(copy.root(), "added", 4);
    CHECK(copy.root().count("added") == 1);
    CHECK(copy.root().count("dup") == 2);
    CHECK(copy.root().count("missing") == 0);
}

#if (defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) || defined(_MSC_VER)
TEST_CASE("issue #6220 - counts in loaded documents")
{
    const std::string text = indexed_count_text(256);
    const auto document = nlohmann::json_document::parse(text);
    const auto image = document.save();
    const auto loaded = nlohmann::json_document::load(image);
    check_indexed_counts(loaded.root(), 256);
}
#endif
