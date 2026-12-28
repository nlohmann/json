#include <cassert>
#include <fmt/format.h>
#include <limits>
#include <nlohmann/json.hpp>

// A fmt::formatter<nlohmann::json> specialization mirroring std::formatter<basic_json>
// (see docs/mkdocs/docs/api/basic_json/std_formatter.md), for use with fmt versions that
// no longer pick up format_as() (fmt >= 11.1.0), or to get the same "{:#}"/width/
// fill-and-align spec support with any fmt version.
// --8<-- [start:formatter_recipe]
template <>
struct fmt::formatter<nlohmann::json>
{
    // -1 means compact output (dump()); any value >= 0 means pretty-printed
    // output with that many spaces (or indent_char) per level.
    int indent = -1;
    char indent_char = ' ';

    constexpr auto parse(format_parse_context& ctx) -> format_parse_context::iterator
    {
        auto it = ctx.begin();
        const auto end = ctx.end();
        constexpr auto is_align = [](char c)
        {
            return c == '<' || c == '>' || c == '^';
        };

        // [[fill] align] - repurposed here to pick a custom indent character. A
        // brace is not a fill character: with an empty spec, *it is the '}' that
        // ends the replacement field, and what follows it is literal text of
        // the format string ("<{}>"), not an alignment.
        if (it != end && *it != '{' && *it != '}' && it + 1 != end && is_align(it[1]))
        {
            indent_char = *it;
            it += 2;
        }
        else if (it != end && is_align(*it))
        {
            ++it;
        }

        // ['#'] - "alternate form", used here to request pretty-printing with a
        // default indent of 4 (overridden by an explicit width below, if given)
        if (it != end && *it == '#')
        {
            indent = 4;
            ++it;
        }

        // [width] - repurposed here to pick the indent size; a width without '#'
        // implies pretty-printing since an indent otherwise has no meaning;
        // a width that does not fit in int is rejected like other invalid specs (needs <limits>)
        if (it != end && *it >= '1' && *it <= '9')
        {
            indent = 0;
            while (it != end && *it >= '0' && *it <= '9')
            {
                const int digit = *it - '0';
                // check before multiplying, so the check itself cannot overflow
                if (indent > ((std::numeric_limits<int>::max)() - digit) / 10)
                {
                    throw fmt::format_error("invalid format args for nlohmann::json");
                }
                indent = (indent * 10) + digit;
                ++it;
            }
        }

        if (it != end && *it != '}')
        {
            throw fmt::format_error("invalid format args for nlohmann::json");
        }

        return it;
    }

    auto format(const nlohmann::json& j, format_context& ctx) const
    {
        const auto dumped = j.dump(indent, indent_char);
        return fmt::format_to(ctx.out(), "{}", dumped);
    }
};
// --8<-- [end:formatter_recipe]

int main()
{
    const nlohmann::json j = {{"foo", 1}, {"bar", {1, 2, 3}}};

    assert(fmt::format("{}", j) == j.dump());
    assert(fmt::format("{:#}", j) == j.dump(4));
    assert(fmt::format("{:2}", j) == j.dump(2));
    assert(fmt::format("{:#2}", j) == j.dump(2));
    assert(fmt::format("{:.>#}", j) == j.dump(4, '.'));

    // an alignment character behind the replacement field is literal text
    assert(fmt::format("<{}>", j) == "<" + j.dump() + ">");
    assert(fmt::format("{}>", j) == j.dump() + ">");
    assert(fmt::format("{:#}^", j) == j.dump(4) + "^");

    bool threw = false;
    try
    {
        (void)fmt::vformat("{:x}", fmt::make_format_args(j));
    }
    catch (const fmt::format_error&)
    {
        threw = true;
    }
    assert(threw);

    // a width that does not fit in int is rejected, too (#6265); INT_MAX itself is accepted
    assert(fmt::format("{:2147483647}", nlohmann::json(1)) == "1");
    threw = false;
    try
    {
        (void)fmt::vformat("{:2147483648}", fmt::make_format_args(j));
    }
    catch (const fmt::format_error&)
    {
        threw = true;
    }
    assert(threw);
}
