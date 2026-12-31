//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#include "doctest_compatibility.h"

#include <nlohmann/json.hpp>

#if JSON_HAS_REFLECTION
#include <optional>
#include <string>
#include <vector>

using nlohmann::json;

// The sample user types below are plain data holders. -Weffc++ wants every
// member listed in a member-initializer list even when a default member
// initializer or the implicit default constructor is exactly what is intended;
// that rule is noise for these aggregates, so it is suppressed around them.
DOCTEST_GCC_SUPPRESS_WARNING_PUSH
DOCTEST_GCC_SUPPRESS_WARNING("-Weffc++")

namespace
{

enum class Element
{
    FIRE,
    WATER,
    EARTH,
    WIND,
};

struct Spell
{
    std::string name;
    int cost = 0;
    Element element = Element::FIRE;
};

struct Player
{
    [[ = nlohmann::rename("full_name")]] std::string name;
    int bombs = 3;
    std::optional<int> graze;
    std::vector<Spell> spells;
    [[ = nlohmann::transient]] std::string password;
};

struct Metadata
{
    std::string author;
    int version = 1;
};

struct Document
{
    std::string title;
    [[ = nlohmann::flatten]] Metadata info;
};

// A flattened member whose key collides with a sibling key.
struct TitledMetadata
{
    std::string title;
    int version = 1;
};

struct CollidingDocument
{
    std::string title; // collides with the flattened "title"
    [[ = nlohmann::flatten]] TitledMetadata info;
};

struct EmptyKeyChild
{
    [[ = nlohmann::rename("")]] std::string value;
};

struct EmptyKeyCollidingDocument
{
    [[ = nlohmann::rename("")]] std::string value; // collides with the flattened ""
    [[ = nlohmann::flatten]] EmptyKeyChild child;
};

struct EmptyKeyUniqueDocument
{
    [[ = nlohmann::rename("")]] std::string value; // the only "" key, so no collision
    int other = 0;
};

// Check at compile time with internals that colliding fields are rejected
static_assert(nlohmann::detail::serde::has_no_serde_key_collision<Document>,
              "Document has distinct keys and must not be flagged as colliding");
static_assert(!nlohmann::detail::serde::has_no_serde_key_collision<CollidingDocument>,
              "CollidingDocument flattens a duplicate 'title' and must be flagged");
static_assert(nlohmann::detail::serde::first_duplicate_serde_key<CollidingDocument>().has_value()
              && nlohmann::detail::serde::first_duplicate_serde_key<CollidingDocument>().value() == "title",
              "the reported colliding key should be 'title'");

// Regression: an empty colliding key must not be mistaken for "no collision".
static_assert(!nlohmann::detail::serde::has_no_serde_key_collision<EmptyKeyCollidingDocument>,
              "a duplicate empty key must be flagged, not treated as no collision");
static_assert(nlohmann::detail::serde::first_duplicate_serde_key<EmptyKeyCollidingDocument>().has_value()
              && nlohmann::detail::serde::first_duplicate_serde_key<EmptyKeyCollidingDocument>().value().empty(),
              "the reported colliding key should be the empty string");
static_assert(nlohmann::detail::serde::has_no_serde_key_collision<EmptyKeyUniqueDocument>,
              "a single empty key is not a collision");

// --- base classes are rejected (inherited members are not reflected) ---------
// A plain struct with no base, used as a positive control.
struct NoBase
{
    int id = 1;
};

struct BaseOfDerived
{
    int id = 1;
};

// Inherits a data member that nonstatic_data_members_of does not report.
struct Derived : BaseOfDerived
{
    int extra = 2;
};

static_assert(nlohmann::detail::serde::has_no_base_classes<NoBase>,
              "a struct without base classes must not be flagged as having one");
static_assert(!nlohmann::detail::serde::has_no_base_classes<Derived>,
              "a struct that inherits from a base must be flagged, since inherited "
              "members are not reflected and would be dropped");

// The adl fallback concept must reject a base-class type so that implicit
// conversion does not silently pick the reflection path and lose the base data,
// while still claiming an ordinary baseless struct.
static_assert(nlohmann::detail::serde::serde_fallback_struct<NoBase>,
              "a baseless serde struct must be claimed by the reflection fallback");
static_assert(!nlohmann::detail::serde::serde_fallback_struct<Derived>,
              "a type with a base class must not be claimed by the reflection fallback");

// --- a member may carry at most one rename annotation ------------------------
struct SingleRename
{
    [[ = nlohmann::rename("id")]] int value = 0;
};

struct DoubleRename
{
    [[ = nlohmann::rename("first")]] [[ = nlohmann::rename("second")]] int value = 0;
};

// member_key() over the single-rename member is well-formed and yields the key;
// counting the annotations is what the static_assert inside member_key() guards.
static_assert(nlohmann::detail::serde::rename_annotation_count <
              ^^SingleRename::value > () == 1,
              "one rename annotation should be counted as one");
static_assert(nlohmann::detail::serde::rename_annotation_count <
              ^^DoubleRename::value > () == 2,
              "two rename annotations should be counted as two so member_key() "
              "can reject the ambiguous member");

class [[ = nlohmann::reflectable]] Account
{
  private:
    std::string owner;
    long balance = 0;

  public:
    Account() = default;
    Account(std::string owner_, long balance_):
        owner{std::move(owner_)}, balance{balance_} {}

    [[nodiscard]]
    const std::string& who() const noexcept
    {
        return owner;
    }

    [[nodiscard]]
    long amount() const noexcept
    {
        return balance;
    }
};

// Like Account, but deliberately NOT annotated reflectable: it stands in for a
// third-party type whose definition we cannot touch.
class Stranger
{
  private:
    std::string codename;
    int clearance = 0;

  public:
    Stranger() = default;
    Stranger(std::string codename_, int clearance_):
        codename{std::move(codename_)}, clearance{clearance_} {}

    [[nodiscard]]
    const std::string& name() const noexcept
    {
        return codename;
    }

    [[nodiscard]]
    int level() const noexcept
    {
        return clearance;
    }
};

}  // namespace

TEST_CASE("reflection serde")
{
    SECTION("serialize a plain struct")
    {
        const Player reimu =
        {
            .name = "Reimu Hakurei",
            .bombs = 5,
            .graze = 30,
            .spells = {
                Spell {.name = "Fantasy Seal", .cost = 50, .element = Element::WIND},
                Spell {.name = "Evil-Sealing Circle", .cost = 20, .element = Element::FIRE},
            },
            .password = "never persist me",
        };

        const json j = json::serialize(reimu);

        CHECK(j.is_object());
        CHECK(j.contains("full_name")); // rename
        CHECK_FALSE(j.contains("name")); // original name unused
        CHECK_FALSE(j.contains("password")); // transient omitted
        CHECK(j.at("full_name") == "Reimu Hakurei");
        CHECK(j.at("bombs") == 5);
        CHECK(j.at("graze") == 30);
        CHECK(j.at("spells").size() == 2);
        CHECK(j.at("spells").at(0).at("element") == "WIND"); // enum by name
    }

    SECTION("round-trip a plain struct")
    {
        const Player reimu =
        {
            .name = "Reimu Hakurei",
            .bombs = 5,
            .graze = 30,
            .spells = { Spell {.name = "Fantasy Seal", .cost = 50, .element = Element::WIND} },
            .password = "secret",
        };

        const Player back = json::serialize(reimu).deserialize<Player>();

        CHECK(back.name == "Reimu Hakurei"); // renamed key read back
        CHECK(back.bombs == 5);
        REQUIRE(back.graze.has_value());
        CHECK(*back.graze == 30);
        REQUIRE(back.spells.size() == 1);
        CHECK(back.spells[0].element == Element::WIND);
        CHECK(back.password.empty()); // transient stays default
    }

    SECTION("optional members")
    {
        // graze has no initializer, so a default-constructed Player leaves it empty
        Player marisa;
        marisa.name = "Marisa Kirisame";

        // empty optional serializes to null
        CHECK(json::serialize(marisa).at("graze").is_null());

        // a missing key leaves the optional empty, not an error
        const Player none = json::parse(R"({"full_name":"Marisa Kirisame","bombs":2})").deserialize<Player>();
        CHECK(none.name == "Marisa Kirisame");
        CHECK(none.bombs == 2);
        CHECK_FALSE(none.graze.has_value());
        CHECK(none.spells.empty());

        // an explicit null also yields an empty optional
        const Player null_mana = json::parse(R"({"full_name":"Alice Margatroid","bombs":4,"graze":null})").deserialize<Player>();
        CHECK_FALSE(null_mana.graze.has_value());
    }

    SECTION("flatten inlines a nested struct")
    {
        const Document doc =
        {
            .title = "The Grimore of Marisa",
            .info = Metadata {
                .author = "Marisa Kirisame",
                .version = 3,
            }
        };
        const json j = json::serialize(doc);

        CHECK(j.contains("title"));
        CHECK(j.contains("author")); // inlined
        CHECK(j.contains("version")); // inlined
        CHECK_FALSE(j.contains("info")); // no nesting key

        const Document back = j.deserialize<Document>();
        CHECK(back.title == "The Grimore of Marisa");
        CHECK(back.info.author == "Marisa Kirisame");
        CHECK(back.info.version == 3);
    }

    SECTION("reflectable reaches private members")
    {
        const Account acc("Sakuya Izayoi", 100);
        const json j = json::serialize(acc);

        CHECK(j.at("owner") == "Sakuya Izayoi");
        CHECK(j.at("balance") == 100);

        const Account back = j.deserialize<Account>();
        CHECK(back.who() == "Sakuya Izayoi");
        CHECK(back.amount() == 100);
    }

    SECTION("AllowPrivate reaches private members of an unannotated type")
    {
        const Stranger agent("Mamizou Futatsuiwa", 7);

        // Without the opt-in, the unannotated type exposes no members: the
        // object is empty and the private state does not round-trip.
        const json plain = json::serialize(agent);
        CHECK(plain.is_object());
        CHECK(plain.empty());

        // With AllowPrivate=true, the private members are serialized and read
        // back. serialize deduces T from the argument, so AllowPrivate comes
        // first; deserialize has no argument to deduce from, so T stays first.
        const json j = json::serialize<true>(agent);
        CHECK(j.at("codename") == "Mamizou Futatsuiwa");
        CHECK(j.at("clearance") == 7);

        const Stranger back = j.deserialize<Stranger, /*AllowPrivate*/ true>();
        CHECK(back.name() == "Mamizou Futatsuiwa");
        CHECK(back.level() == 7);
    }

    SECTION("a baseless struct still serializes after the base-class guard")
    {
        // positive control: the base-class rejection must not disturb an
        // ordinary struct with no base
        const NoBase n {.id = 42};
        const json j = json::serialize(n);
        CHECK(j.at("id") == 42);
        CHECK(j.deserialize<NoBase>().id == 42);
    }

    SECTION("unknown enumerator name throws deserialization_error")
    {
        const json j = json::parse(R"({"name":"x","cost":1,"element":"PLASMA"})");
        CHECK_THROWS_AS([&] -> const Spell { const Spell s = j.deserialize<Spell>(); return s; }(),
                        json::exception);
    }
}

DOCTEST_GCC_SUPPRESS_WARNING_POP

#else

TEST_CASE("reflection serde is unavailable on this toolchain")
{
    CHECK(JSON_HAS_REFLECTION == 0);
}

#endif
