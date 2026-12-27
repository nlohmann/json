//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm> // is_sorted, sort, stable_sort
#include <array> // array
#include <cstddef> // size_t
#include <cstdint> // int64_t, uint32_t, uint64_t
#include <cstring> // memcpy
#include <functional> // equal_to, less
#include <iterator> // iterator_traits
#include <map> // map
#include <string> // char_traits, basic_string, string
#include <type_traits> // false_type, integral_constant, is_same, true_type
#include <utility> // move, pair, swap
#include <vector> // vector

#include <nlohmann/json.hpp>
#include <nlohmann/detail/view/document_data.hpp>
#include <nlohmann/detail/view/macro_scope.hpp>
#include <nlohmann/detail/view/node.hpp>
#include <nlohmann/detail/view/number.hpp>
#include <nlohmann/detail/view/string_ref.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{
namespace view
{

// Equality of views, and of views with basic_json values, with the semantics
// of basic_json's operator== applied to the values parse() would produce:
// numbers compare by value across their types, an object is compared by its
// members with duplicate keys resolved as parse() resolves them (the last
// value, at the position of the first occurrence), and in document order if
// the object type keeps an order (ordered_json), by key otherwise.

/// whether n bytes are equal; the short texts of JSON (keys, numbers, most
/// strings) are compared by two overlapping loads instead of a library call
NLOHMANN_VIEW_ALWAYS_INLINE bool bytes_equal(const char* x, const char* y, std::size_t n) noexcept
{
    const auto load8 = [](const char* p)
    {
        std::uint64_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    };
    const auto load4 = [](const char* p)
    {
        std::uint32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    };
    if (n >= 8)
    {
        for (std::size_t i = 0; i + 8 < n; i += 8)
        {
            if (load8(x + i) != load8(y + i))
            {
                return false;
            }
        }
        return load8(x + n - 8) == load8(y + n - 8);
    }
    if (n >= 4)
    {
        return load4(x) == load4(y) && load4(x + n - 4) == load4(y + n - 4);
    }
    for (std::size_t i = 0; i < n; ++i)
    {
        if (x[i] != y[i])
        {
            return false;
        }
    }
    return true;
}

/// whether a float node holds the text nan, which an edit writes for a NaN (and records without a digit layout, so
/// that a parsed float is told apart by one comparison of what the walk has loaded anyway): equal tokens are an
/// equal value, except for this one
NLOHMANN_VIEW_ALWAYS_INLINE bool float_token_is_nan(const node& n, const char* s) noexcept
{
    return NLOHMANN_VIEW_UNLIKELY(n.extra == 0xFFFFu) && n.len == 3 && s[0] == 'n';
}

/// whether the n1 bytes at x are before the n2 bytes at y (memcmp() order, then the shorter first);
/// the first difference is found eight bytes at a time
NLOHMANN_VIEW_ALWAYS_INLINE bool bytes_less(const char* x, std::size_t n1, const char* y, std::size_t n2) noexcept
{
    const std::size_t n = n1 < n2 ? n1 : n2;
    std::size_t i = 0;
    for (; i + 8 <= n; i += 8)
    {
        const std::uint64_t u = read_eight_bytes(x + i);
        const std::uint64_t v = read_eight_bytes(y + i);
        if (u != v)
        {
            const auto shift = static_cast<unsigned>(count_trailing_zeros(u ^ v)) & ~7u; // (the first byte that differs)
            return ((u >> shift) & 0xFFu) < ((v >> shift) & 0xFFu);
        }
    }
    for (; i < n; ++i)
    {
        if (x[i] != y[i])
        {
            return static_cast<unsigned char>(x[i]) < static_cast<unsigned char>(y[i]);
        }
    }
    return n1 < n2;
}

/// whether the key a is before the key b
template<typename Key>
NLOHMANN_VIEW_ALWAYS_INLINE bool key_less(const Key& a, const Key& b) noexcept
{
    return bytes_less(a.data(), a.size(), b.data(), b.size());
}

/// sorts the indices order[0..n) of the members m by key; equal keys stay in
/// document order (small objects with an insertion sort, which needs no memory)
template<typename Entry>
void sort_by_key(std::uint32_t* order, std::size_t n, const Entry* m)
{
    for (std::size_t i = 0; i < n; ++i)
    {
        order[i] = static_cast<std::uint32_t>(i);
    }
    if (n <= 16)
    {
        for (std::size_t i = 1; i < n; ++i)
        {
            const std::uint32_t x = order[i];
            std::size_t j = i;
            for (; j > 0 && key_less(m[x].first, m[order[j - 1]].first); --j)
            {
                order[j] = order[j - 1];
            }
            order[j] = x;
        }
    }
    else
    {
        std::stable_sort(order, order + n, [m](std::uint32_t x, std::uint32_t y)
        {
            return key_less(m[x].first, m[y].first);
        });
    }
}

/// The members of an object as parse() keeps them: one per key, the last
/// value at the position of the first occurrence, in the order of the
/// comparison (sorted by key, or, if the object type keeps the order, the order
/// of first occurrence). The members m[0..n) are in document order; this
/// appends to out the indices of the member of each key that has its value
/// (its last one), in the order of the comparison. Most objects have unique
/// keys. scratch is working memory, kept by the caller so that its capacity
/// is reused.
template<typename Entry>
void resolve_indices(const Entry* m, std::size_t n, bool ordered, std::vector<std::uint32_t>& out, std::vector<std::uint32_t>& scratch)
{
    const std::size_t start = out.size();
    out.resize(start + n);
    std::uint32_t* const order = out.data() + start;
    sort_by_key(order, n, m);
    if (!ordered)
    {
        // the last of each run of equal keys
        std::size_t w = 0;
        for (std::size_t i = 0; i < n;)
        {
            std::size_t last = i;
            while (last + 1 < n && m[order[last + 1]].first == m[order[i]].first)
            {
                ++last;
            }
            order[w++] = order[last];
            i = last + 1;
        }
        out.resize(start + w);
        return;
    }
    // (document order) the value of the last occurrence at the first occurrence of each key
    constexpr std::uint32_t none = 0xFFFFFFFFu;
    bool any = false;
    for (std::size_t i = 0; i < n;)
    {
        std::size_t last = i;
        while (last + 1 < n && m[order[last + 1]].first == m[order[i]].first)
        {
            ++last;
        }
        if (last != i)
        {
            if (!any)
            {
                scratch.assign(n, none);
                for (std::size_t k = 0; k < i; ++k)
                {
                    scratch[order[k]] = order[k];
                }
                any = true;
            }
            scratch[order[i]] = order[last]; // (stable: order[i] is the first occurrence)
        }
        else if (any)
        {
            scratch[order[i]] = order[i];
        }
        i = last + 1;
    }
    if (!any)
    {
        // unique keys: document order
        for (std::size_t i = 0; i < n; ++i)
        {
            order[i] = static_cast<std::uint32_t>(i);
        }
        return;
    }
    std::size_t w = 0;
    for (std::size_t i = 0; i < n; ++i)
    {
        if (scratch[i] != none)
        {
            order[w++] = scratch[i];
        }
    }
    out.resize(start + w);
}

/// whether the keys of n members are the same, in the same order
template<typename EntryA, typename EntryB>
bool same_keys(const EntryA* a, const EntryB* b, std::size_t n)
{
    for (std::size_t i = 0; i < n; ++i)
    {
        if (!(a[i].first == b[i].first))
        {
            return false;
        }
    }
    return true;
}

/// The members of an object as parse() keeps them (one per key: the last
/// value at the position of the first occurrence), sorted by key or, if the
/// object type keeps the order, in the order of first occurrence. The
/// members are given in document order, at the end of m (from the position
/// base on); most objects have unique keys, in which case they are only sorted
/// (for small objects with an insertion sort, which keeps equal keys in order
/// and needs no memory). scratch is working memory, kept by the caller.
template<typename Side, typename StringView>
void resolve_members(std::vector<std::pair<StringView, Side>>& m, std::size_t base, bool ordered, std::vector<std::uint32_t>& scratch)
{
    using entry = std::pair<StringView, Side>;
    const std::size_t n = m.size() - base;
    entry* const first = m.data() + base;
    if (ordered)
    {
        // (document order) later values of a key go to its first occurrence;
        // scratch holds the order by key, then whether a member is dropped
        constexpr std::uint32_t dropped = 1;
        scratch.assign(2 * n, 0);
        std::uint32_t* const order = scratch.data();
        std::uint32_t* const drop = order + n;
        sort_by_key(order, n, first);
        bool any = false;
        for (std::size_t i = 0; i < n;)
        {
            std::size_t last = i;
            while (last + 1 < n && first[order[last + 1]].first == first[order[i]].first)
            {
                ++last;
            }
            if (last != i)
            {
                first[order[i]].second = first[order[last]].second;
                for (std::size_t k = i + 1; k <= last; ++k)
                {
                    drop[order[k]] = dropped;
                }
                any = true;
            }
            i = last + 1;
        }
        if (any)
        {
            std::size_t w = 0;
            for (std::size_t i = 0; i < n; ++i)
            {
                if (drop[i] != dropped)
                {
                    if (w != i)
                    {
                        first[w] = std::move(first[i]);
                    }
                    ++w;
                }
            }
            m.erase(m.begin() + static_cast<std::ptrdiff_t>(base + w), m.end());
        }
        return;
    }
    // sorted by key; equal keys stay in document order
    if (n <= 16)
    {
        for (std::size_t i = 1; i < n; ++i)
        {
            entry x = std::move(first[i]);
            std::size_t j = i;
            for (; j > 0 && key_less(x.first, first[j - 1].first); --j)
            {
                first[j] = std::move(first[j - 1]);
            }
            first[j] = std::move(x);
        }
    }
    else
    {
        std::stable_sort(first, first + n, [](const entry & x, const entry & y)
        {
            return key_less(x.first, y.first);
        });
    }
    // the first key of a run with the last value
    std::size_t w = 0;
    for (std::size_t i = 0; i < n;)
    {
        std::size_t last = i;
        while (last + 1 < n && first[last + 1].first == first[i].first)
        {
            ++last;
        }
        if (w != i || last != i)
        {
            first[w] = entry(first[i].first, std::move(first[last].second));
        }
        ++w;
        i = last + 1;
    }
    m.erase(m.begin() + static_cast<std::ptrdiff_t>(base + w), m.end());
}

/// room for k more entries, growing geometrically (reserve(size() + k) alone would
/// reallocate for each object nested in another)
template<typename T>
void reserve_more(std::vector<T>& v, std::size_t k)
{
    const std::size_t needed = v.size() + k;
    if (needed > v.capacity())
    {
        v.reserve((std::max)(needed, 2 * v.capacity()));
    }
}

/// one side of a comparison: a view
template<typename BasicJsonType, typename View>
class view_side
{
  public:
    using string_view_t = typename View::string_view_t;
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    using number_float_t = typename BasicJsonType::number_float_t;
    using nav = navigation<View::is_editable>;

    /// the position in the elements of an array
    struct cursor
    {
        const node* pos = nullptr;
    };

    view_side() noexcept
        : m_view()
    {}

    explicit view_side(const View& v) noexcept
        : m_view(v)
    {}

    /// the document and the node of the view (nullptr: a discarded view)
    const document_data& document() const noexcept
    {
        return *m_view.m_doc;
    }

    const node* value_node() const noexcept
    {
        return m_view.m_node;
    }

    static constexpr bool is_editable = View::is_editable;

    value_t type() const noexcept
    {
        return m_view.type();
    }

    std::size_t size() const noexcept
    {
        return m_view.size();
    }

    string_view_t string() const noexcept
    {
        return {m_view.m_doc->str(*m_view.m_node), m_view.m_node->len};
    }

    bool boolean() const noexcept
    {
        return (m_view.m_node->flags & node_flags::is_true) != 0;
    }

    number_integer_t integer() const noexcept
    {
        return static_cast<number_integer_t>(static_cast<std::int64_t>(integer_bits(*m_view.m_node)));
    }

    number_unsigned_t unsigned_integer() const noexcept
    {
        return static_cast<number_unsigned_t>(integer_bits(*m_view.m_node));
    }

    number_float_t floating() const
    {
        return float_value<number_float_t>(*m_view.m_doc, *m_view.m_node);
    }

    /// the token of a float
    string_view_t float_token() const noexcept
    {
        return string_view_t(m_view.m_doc->str(*m_view.m_node), m_view.m_node->len);
    }

    /// a number as a basic_json value (no allocation); only called for numbers
    BasicJsonType scalar() const
    {
        const value_t t = m_view.type();
        if (t == value_t::number_integer)
        {
            return BasicJsonType(m_view.template get<typename BasicJsonType::number_integer_t>());
        }
        if (t == value_t::number_unsigned)
        {
            return BasicJsonType(m_view.template get<typename BasicJsonType::number_unsigned_t>());
        }
        return BasicJsonType(m_view.template get<typename BasicJsonType::number_float_t>());
    }

    /// start at the first element of this array
    void enter(cursor& c) const noexcept
    {
        c.pos = nav::first(*m_view.m_doc, m_view.m_node);
    }

    /// the element at c (and advance)
    view_side take(cursor& c) const noexcept
    {
        const node* const v = nav::value(c.pos);
        c.pos = document_data::after(c.pos);
        return view_side(View(m_view.m_doc, v));
    }

    /// the keys of the first n members of this object (n <= its size), in document order
    void first_keys(string_view_t* out, std::size_t n) const noexcept
    {
        const node* pos = nav::first(*m_view.m_doc, m_view.m_node);
        for (std::size_t i = 0; i < n; ++i)
        {
            out[i] = string_view_t(m_view.m_doc->str(*pos), pos->len);
            pos = document_data::after(pos + 1);
        }
    }

    /// append the members to out, in document order; whether their keys ascend
    /// (then they are unique, and in the order of the comparison of a std::map)
    bool members(std::vector<std::pair<string_view_t, view_side>>& out, bool /*ordered*/) const
    {
        const std::size_t base = out.size();
        reserve_more(out, m_view.m_node->len);
        bool sorted = true;
        const node* pos = nav::first(*m_view.m_doc, m_view.m_node);
        for (std::size_t i = m_view.m_node->len; i != 0; --i)
        {
            const string_view_t key(m_view.m_doc->str(*pos), pos->len);
            sorted = sorted && (out.size() == base || key_less(out.back().first, key));
            out.emplace_back(key, view_side(View(m_view.m_doc, nav::value(pos + 1))));
            pos = document_data::after(pos + 1);
        }
        return sorted;
    }

  private:
    View m_view;
};

/// whether the members of an object type are in the order of key_less() already: a std::map of standard strings
/// with the default comparator
template<typename ObjectType>
struct is_sorted_by_bytes : std::false_type {};

template<typename CharAlloc, typename V, typename Compare, typename A>
struct is_sorted_by_bytes<std::map<std::basic_string<char, std::char_traits<char>, CharAlloc>, V, Compare, A>>
    : std::integral_constant < bool, std::is_same<Compare, std::less<void>>::value || std::is_same<Compare, std::less<std::basic_string<char, std::char_traits<char>, CharAlloc>>>::value > {}; // NOLINT(modernize-use-transparent-functors): names the comparator to detect

/// sort the members from first on by key, if they are not sorted yet
template<typename Iterator>
void sort_members(Iterator first, Iterator last, std::false_type /*sorted by bytes*/)
{
    using entry = typename std::iterator_traits<Iterator>::value_type;
    const auto less = [](const entry & a, const entry & b)
    {
        return key_less(a.first, b.first);
    };
    if (!std::is_sorted(first, last, less))
    {
        std::sort(first, last, less);
    }
}

template<typename Iterator>
void sort_members(Iterator /*first*/, Iterator /*last*/, std::true_type /*sorted by bytes*/) noexcept
{}

/// the other side of a comparison: a basic_json value
template<typename BasicJsonType, typename StringView>
class json_side
{
  public:
    using string_view_t = StringView;
    using number_integer_t = typename BasicJsonType::number_integer_t;
    using number_unsigned_t = typename BasicJsonType::number_unsigned_t;
    using number_float_t = typename BasicJsonType::number_float_t;

    /// the position in the elements of an array
    struct cursor
    {
        typename BasicJsonType::const_iterator it{};
    };

    json_side() noexcept = default;

    explicit json_side(const BasicJsonType& j) noexcept
        : m_json(&j)
    {}

    value_t type() const noexcept
    {
        return m_json->type();
    }

    std::size_t size() const noexcept
    {
        return m_json->size();
    }

    string_view_t string() const noexcept
    {
        const auto& s = *m_json->template get_ptr<const typename BasicJsonType::string_t*>();
        return string_view_t(s.data(), s.size());
    }

    bool boolean() const noexcept
    {
        return *m_json->template get_ptr<const bool*>();
    }

    number_integer_t integer() const noexcept
    {
        return *m_json->template get_ptr<const number_integer_t*>();
    }

    number_unsigned_t unsigned_integer() const noexcept
    {
        return *m_json->template get_ptr<const number_unsigned_t*>();
    }

    number_float_t floating() const noexcept
    {
        return *m_json->template get_ptr<const number_float_t*>();
    }

    BasicJsonType scalar() const
    {
        return *m_json;
    }

    void enter(cursor& c) const
    {
        c.it = m_json->cbegin();
    }

    json_side take(cursor& c) const
    {
        const json_side r(*c.it);
        ++c.it;
        return r;
    }

    /// the keys of the first n members of this object (n <= its size), in document order
    void first_keys(string_view_t* out, std::size_t n) const
    {
        auto it = m_json->cbegin();
        for (std::size_t i = 0; i < n; ++i, ++it)
        {
            out[i] = string_view_t(it.key().data(), it.key().size());
        }
    }

    /// append the members to out, in the order of the comparison (the keys of a
    /// basic_json are unique); true
    bool members(std::vector<std::pair<string_view_t, json_side>>& out, bool ordered) const
    {
        const std::size_t base = out.size();
        reserve_more(out, m_json->size());
        for (auto it = m_json->cbegin(); it != m_json->cend(); ++it)
        {
            out.emplace_back(string_view_t(it.key().data(), it.key().size()), json_side(it.value()));
        }
        if (!ordered)
        {
            sort_members(out.begin() + static_cast<std::ptrdiff_t>(base), out.end(), is_sorted_by_bytes<typename BasicJsonType::object_t> {});
        }
        return true;
    }

  private:
    const BasicJsonType* m_json = nullptr;
};

/*!
@brief the values at two nodes, found equal by walking both documents in the
same order

Two values are equal if they have the same type, the same number token or
string, the same elements, and the same members with the same keys in the same
order: a value that matches this way is equal under the rules above whatever
the object type and duplicate keys (the last value of a key then wins on
both sides, and their order of first occurrence is the same). The walk does
not find every equal pair (numbers spelled differently, members in another
order, duplicate keys with other values), only the ones that are the same
text; it stops at the first difference and then says nothing. Containers
nested deeper than the budget are not walked.

The walk goes through the document in its order, the comparison that follows
goes through the members of an object by key. So that the walk never reaches
a difference later than the comparison would, and never costs more than it,
it enters an object only if the two orders agree (the keys ascend, or the
object type keeps the order) or if the walk is cheaper than preparing the
comparison of the object (all values are scalars).
*/
/// the containers that lockstep found different, from the outermost to the
/// innermost: the comparison that goes on from there does not walk them again
struct lockstep_path
{
    /// the nesting depth up to which lockstep walks (the recursion is bounded)
    static constexpr unsigned budget() noexcept
    {
        return 48;
    }

    /// a pair of containers that differ; for arrays, the elements where the walk stopped
    /// (the ones before are equal)
    struct entry
    {
        const node* a;
        const node* b;
        const node* element_a;
        const node* element_b;
        std::uint32_t index;
    };

    /// the number of entries that a path can hold (a container deeper than the
    /// budget of the walk is not entered)
    static constexpr std::size_t levels() noexcept
    {
        return 50;
    }

    explicit lockstep_path(entry* storage) noexcept
        : nodes(storage)
    {}

    entry* nodes; ///< levels() entries, written before they are read
    unsigned length = 0; ///< pairs recorded by the last walk
    unsigned next = 0;   ///< the pair that the comparison enters next
    const entry* resume = nullptr; ///< the entry of the pair that was just looked at, if it is in the path
};

template<bool EA, bool EB>
class lockstep
{
  public:
    lockstep(const document_data& a, const document_data& b, lockstep_path& path, bool ordered) noexcept
        : m_a(a), m_b(b), m_path(path), m_ordered(ordered)
    {}

    /// whether the values at a and b are the same (the nodes of the values,
    /// not entries of a sequence)
    bool same(const node* a, const node* b, unsigned budget) noexcept
    {
        if (a->kind != b->kind)
        {
            return false;
        }
        switch (static_cast<value_t>(a->kind))
        {
            case value_t::null:
                return true;
            case value_t::boolean:
                return ((a->flags ^ b->flags) & node_flags::is_true) == 0;
            case value_t::string:
                return a->len == b->len && bytes_equal(m_a.str(*a), m_b.str(*b), a->len);
            case value_t::number_float: // (the token, and the digit layout that the value is read with: they only differ in a damaged image)
                return same_float(a, b, std::integral_constant<bool, EA> {});
            case value_t::number_integer:
            case value_t::number_unsigned:
                return integer_bits(*a) == integer_bits(*b);
            case value_t::array:
                if (budget == 0 || a->len != b->len)
                {
                    return false;
                }
                {
                    lockstep_path::entry stop{a, b, nullptr, nullptr, 0};
                    if (elements(a, b, budget - 1, stop))
                    {
                        return true;
                    }
                    record(stop, budget);
                    return false;
                }
            case value_t::object:
                if (budget == 0 || a->len != b->len)
                {
                    return false;
                }
                if (!visits_in_order(a) || !members(a, b, budget - 1))
                {
                    record(lockstep_path::entry{a, b, nullptr, nullptr, 0}, budget);
                    return false;
                }
                return true;
            case value_t::binary:    // LCOV_EXCL_LINE (not in a document)
            case value_t::discarded: // LCOV_EXCL_LINE
            default:                 // LCOV_EXCL_LINE
                return false;        // LCOV_EXCL_LINE
        }
    }

  private:
    using nav_a = navigation<EA>;
    using nav_b = navigation<EB>;

    /// note the containers a and b (at the nesting level that budget stands
    /// for) as different
    NLOHMANN_VIEW_NOINLINE void record(const lockstep_path::entry& stop, unsigned budget) const noexcept
    {
        const unsigned level = lockstep_path::budget() - budget;
        m_path.nodes[level] = stop;
        if (m_path.length == 0)
        {
            m_path.length = level + 1; // (the innermost container is the first to be left)
        }
    }

    /// whether the object @a a of a document that cannot be edited has scalar values only
    static bool scalar_values_only(const node* a, std::false_type /*editable*/) noexcept
    {
        return a->next == 1 + (2 * static_cast<std::size_t>(a->len));
    }

    /// (the nodes of an editable document can be elsewhere: not decided)
    static bool scalar_values_only(const node* /*a*/, std::true_type /*editable*/) noexcept
    {
        return false;
    }

    /// Whether the comparison that follows visits the members of the object a in the
    /// order of the document: if the object type keeps the order, if the keys
    /// ascend (it sorts by key), or if all values are scalars (then the walk costs
    /// less than collecting and sorting the members, whichever member differs).
    /// Otherwise a difference could be found by the walk later than by the
    /// comparison, which is not worth the walk.
    bool visits_in_order(const node* a) const noexcept
    {
        if (m_ordered || a->len < 2)
        {
            return true;
        }
        if (scalar_values_only(a, std::integral_constant<bool, EA> {}))
        {
            return true;
        }
        const node* k = nav_a::first(m_a, a);
        string_ref previous(m_a.str(*k), k->len);
        for (std::uint32_t i = a->len - 1; i != 0; --i)
        {
            k = document_data::after(k + 1);
            const string_ref key(m_a.str(*k), k->len);
            if (!key_less(previous, key))
            {
                return false;
            }
            previous = key;
        }
        return true;
    }

    /// (a read-only document holds no NaN)
    bool same_float(const node* a, const node* b, std::false_type /*editable*/) const noexcept
    {
        return a->extra == b->extra && a->len == b->len && bytes_equal(m_a.str(*a), m_b.str(*b), a->len);
    }

    bool same_float(const node* a, const node* b, std::true_type /*editable*/) const noexcept
    {
        return a->extra == b->extra && a->len == b->len && bytes_equal(m_a.str(*a), m_b.str(*b), a->len) && !float_token_is_nan(*a, m_a.str(*a));
    }

    bool elements(const node* a, const node* b, unsigned budget, lockstep_path::entry& stop) noexcept
    {
        const node* pa = nav_a::first(m_a, a);
        const node* pb = nav_b::first(m_b, b);
        for (std::uint32_t i = a->len; i != 0; --i)
        {
            if (!same(nav_a::value(pa), nav_b::value(pb), budget))
            {
                stop.element_a = pa;
                stop.element_b = pb;
                stop.index = a->len - i;
                return false;
            }
            pa = document_data::after(pa);
            pb = document_data::after(pb);
        }
        return true;
    }

    bool members(const node* a, const node* b, unsigned budget) noexcept
    {
        const node* pa = nav_a::first(m_a, a);
        const node* pb = nav_b::first(m_b, b);
        for (std::uint32_t i = a->len; i != 0; --i)
        {
            if (pa->len != pb->len || !bytes_equal(m_a.str(*pa), m_b.str(*pb), pa->len))
            {
                return false;
            }
            if (!same(nav_a::value(pa + 1), nav_b::value(pb + 1), budget))
            {
                return false;
            }
            pa = document_data::after(pa + 1);
            pb = document_data::after(pb + 1);
        }
        return true;
    }

    const document_data& m_a;
    const document_data& m_b;
    lockstep_path& m_path;
    bool m_ordered; ///< the object type keeps the order of the members
};

/// whether two views certainly have equal values (see lockstep); if not, the
/// path says where they differ
template<typename BasicJsonType, typename ViewA, typename ViewB>
bool certainly_equal(const view_side<BasicJsonType, ViewA>& a, const view_side<BasicJsonType, ViewB>& b, lockstep_path& path, bool ordered) noexcept
{
    const node* const na = a.value_node();
    const node* const nb = b.value_node();
    if (na == nullptr || nb == nullptr)
    {
        return false;
    }
    if (na == nb && (!view_side<BasicJsonType, ViewA>::nav::editable() || a.document().edits == nullptr))
    {
        return true; // (the same node of the same document: documents have distinct nodes; a document with edits is walked, as an edit can have written a NaN, which is not equal to itself)
    }
    path.resume = nullptr;
    if (path.next < path.length && path.nodes[path.next].a == na && path.nodes[path.next].b == nb)
    {
        path.resume = &path.nodes[path.next];
        ++path.next; // (the walk found these different already)
        return false;
    }
    path.length = 0;
    const bool equal = lockstep<view_side<BasicJsonType, ViewA>::is_editable, view_side<BasicJsonType, ViewB>::is_editable>(a.document(), b.document(), path, ordered).same(na, nb, lockstep_path::budget());
    path.next = path.length != 0 ? 1 : 0; // (this pair is the first in the path)
    path.resume = path.length != 0 ? &path.nodes[0] : nullptr;
    return equal;
}

/// (a view and a basic_json value: no walk)
template<typename A, typename B>
bool certainly_equal(const A& /*a*/, const B& /*b*/, lockstep_path& /*path*/, bool /*ordered*/) noexcept
{
    return false;
}

/// (arrays of two views) the elements where the walk stopped are the next pair: the ones before are equal
template<typename BasicJsonType, typename ViewA, typename ViewB>
void resume_array(const lockstep_path& path, const view_side<BasicJsonType, ViewA>& a, const view_side<BasicJsonType, ViewB>& b,
                  typename view_side<BasicJsonType, ViewA>::cursor& cursor_a, typename view_side<BasicJsonType, ViewB>::cursor& cursor_b, std::size_t& next) noexcept
{
    if (path.resume != nullptr && path.resume->element_a != nullptr && path.resume->a == a.value_node() && path.resume->b == b.value_node())
    {
        cursor_a.pos = path.resume->element_a;
        cursor_b.pos = path.resume->element_b;
        next = path.resume->index;
    }
}

template<typename A, typename B, typename CursorA, typename CursorB>
void resume_array(const lockstep_path& /*path*/, const A& /*a*/, const B& /*b*/, CursorA& /*cursor_a*/, CursorB& /*cursor_b*/, std::size_t& /*next*/) noexcept
{}

/// whether two floats are equal (the tokens of two views: equal text and digit layout is an equal value; they
/// only differ in a damaged image)
template<typename BasicJsonType, typename ViewA, typename ViewB>
bool floats_equal(const view_side<BasicJsonType, ViewA>& a, const view_side<BasicJsonType, ViewB>& b)
{
    // float_token_is_nan() reads at most the node length of the token, which is not null terminated
    // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
    return (a.value_node()->extra == b.value_node()->extra && a.float_token() == b.float_token() && !(view_side<BasicJsonType, ViewA>::nav::editable() && float_token_is_nan(*a.value_node(), a.float_token().data()))) || std::equal_to<typename BasicJsonType::number_float_t>()(a.floating(), b.floating());
}

template<typename A, typename B>
bool floats_equal(const A& a, const B& b)
{
    return std::equal_to<typename A::number_float_t>()(a.floating(), b.floating());
}

/// Whether two objects of a type that keeps the order are different because of the keys of
/// their first members, found without the preparation of the comparison: the comparison goes
/// through the members in the order of the first occurrence of their keys, so if the first
/// members have the same distinct keys and then one pair of keys differs, where neither is
/// one of the keys before it, the objects are different. (The keys that are the same as an
/// earlier key are the duplicates that the comparison drops, so those are not decided here.)
template<typename SideA, typename SideB>
bool keys_differ_early(const SideA& a, const SideB& b)
{
    using string_view_t = typename SideA::string_view_t;
    constexpr std::size_t limit = 4;
    const std::size_t n = (std::min)((std::min)(a.size(), b.size()), limit);
    std::array<string_view_t, limit> ka{};
    std::array<string_view_t, limit> kb{};
    a.first_keys(ka.data(), n);
    b.first_keys(kb.data(), n);
    for (std::size_t i = 0; i < n; ++i)
    {
        if (ka[i] != kb[i])
        {
            for (std::size_t k = 0; k < i; ++k)
            {
                if (ka[i] == ka[k] || kb[i] == ka[k])
                {
                    return false; // (a duplicate: not decided)
                }
            }
            return true;
        }
    }
    return false;
}

/// keys_differ_early() for a type that keeps the order of the members
template<typename SideA, typename SideB>
bool keys_differ_early(const SideA& a, const SideB& b, std::true_type /*ordered*/)
{
    return keys_differ_early(a, b);
}

/// (a type that sorts the members by key: not decided early)
template<typename SideA, typename SideB>
bool keys_differ_early(const SideA& /*a*/, const SideB& /*b*/, std::false_type /*ordered*/) noexcept
{
    return false;
}

inline bool is_number(value_t t) noexcept
{
    return t == value_t::number_integer || t == value_t::number_unsigned || t == value_t::number_float;
}

/// the index_a/index_b of a frame of equal() whose members are compared in document order
constexpr std::size_t document_order = static_cast<std::size_t>(-1);

/// whether two sides are equal; iterative, so that the nesting depth is
/// limited by memory only
template<typename BasicJsonType, typename A, typename B>
bool equal(const A& a0, const B& b0)
{
    using string_view_t = typename A::string_view_t;
    const bool ordered = is_ordered_map<typename BasicJsonType::object_t>::value;

    struct frame
    {
        A array_a{};
        B array_b{};
        typename A::cursor cursor_a{};
        typename B::cursor cursor_b{};
        std::size_t base_a = 0; ///< the members of an object: from this position in members_a
        std::size_t base_b = 0;
        std::size_t index_a = document_order; ///< their order in the comparison: from this position in indices (document_order: as they are)
        std::size_t index_b = document_order;
        std::size_t index_mark = 0; ///< the size of indices before this frame
        bool object = false;
        std::size_t next = 0;
        std::size_t count = 0;
    };
    std::vector<frame> stack;
    std::vector<std::uint32_t> indices; // the order of the members of the open objects, where it is not their order in the document
    std::vector<std::uint32_t> scratch; // working memory of resolve_indices() and resolve_members()
    // the members of the open objects (the ones of an object follow those of the objects around it)
    std::vector<std::pair<string_view_t, A>> members_a;
    std::vector<std::pair<string_view_t, B>> members_b;
    std::array<lockstep_path::entry, lockstep_path::levels()> path_storage; // NOLINT(cppcoreguidelines-pro-type-member-init,hicpp-member-init): written before read
    lockstep_path path(path_storage.data());
    {
        // (values that differ in type or in the size of an array need no walk)
        const value_t first = a0.type();
        const value_t second = b0.type();
        if (first != second && !(is_number(first) && is_number(second)) && first != value_t::discarded && second != value_t::discarded)
        {
            return false;
        }
        if (first == value_t::array && second == value_t::array && a0.size() != b0.size())
        {
            return false;
        }
    }
    A a = a0;
    B b = b0;
    // (pairs of views that are certainly equal need no further look)
    if (certainly_equal(a, b, path, ordered))
    {
        return true;
    }
    for (;;)
    {
        const value_t ta = a.type();
        const value_t tb = b.type();
        const bool numbers = is_number(ta) && is_number(tb);
        if (ta == value_t::discarded || tb == value_t::discarded)
        {
            // basic_json decides (JSON_USE_LEGACY_DISCARDED_VALUE_COMPARISON)
            if (ta != tb || !(BasicJsonType(value_t::discarded) == BasicJsonType(value_t::discarded)))
            {
                return false;
            }
        }
        else
        {
            if (ta != tb && !numbers) // numbers of different types can be equal
            {
                return false;
            }
            if (ta == value_t::string)
            {
                if (a.string() != b.string())
                {
                    return false;
                }
            }
            else if (ta == value_t::array || ta == value_t::object)
            {
                if (a.size() != b.size() && ta == value_t::array)
                {
                    return false;
                }
                if (ta == value_t::object && keys_differ_early(a, b, std::integral_constant<bool, is_ordered_map<typename BasicJsonType::object_t>::value> {}))
                {
                    return false;
                }
                stack.emplace_back();
                frame& f = stack.back();
                f.object = ta == value_t::object;
                if (f.object)
                {
                    f.base_a = members_a.size();
                    f.base_b = members_b.size();
                    f.index_mark = indices.size();
                    const bool sorted_a = a.members(members_a, ordered);
                    const bool sorted_b = b.members(members_b, ordered);
                    const std::size_t size_a = members_a.size() - f.base_a;
                    const std::size_t size_b = members_b.size() - f.base_b;
                    std::size_t count_a = size_a;
                    std::size_t count_b = size_b;
                    if (!sorted_a && !sorted_b && size_a == size_b && same_keys(members_a.data() + f.base_a, members_b.data() + f.base_b, size_a))
                    {
                        // the same keys in the same order: one order of the comparison for both
                        f.index_a = indices.size();
                        f.index_b = f.index_a;
                        resolve_indices(members_a.data() + f.base_a, size_a, ordered, indices, scratch);
                        count_a = indices.size() - f.index_a;
                        count_b = count_a;
                    }
                    else
                    {
                        if (!sorted_a)
                        {
                            resolve_members(members_a, f.base_a, ordered, scratch);
                            count_a = members_a.size() - f.base_a;
                        }
                        if (!sorted_b)
                        {
                            resolve_members(members_b, f.base_b, ordered, scratch);
                            count_b = members_b.size() - f.base_b;
                        }
                    }
                    f.count = count_a;
                    if (count_a != count_b)
                    {
                        return false;
                    }
                }
                else
                {
                    f.array_a = a;
                    f.array_b = b;
                    a.enter(f.cursor_a);
                    b.enter(f.cursor_b);
                    f.count = a.size();
                    resume_array(path, a, b, f.cursor_a, f.cursor_b, f.next);
                }
            }
            else if (ta == value_t::boolean)
            {
                if (a.boolean() != b.boolean())
                {
                    return false;
                }
            }
            else if (numbers && ta == tb)
            {
                // numbers of one type: as basic_json compares them
                bool differ = false;
                if (ta == value_t::number_integer)
                {
                    differ = a.integer() != b.integer();
                }
                else if (ta == value_t::number_unsigned)
                {
                    differ = a.unsigned_integer() != b.unsigned_integer();
                }
                else
                {
                    differ = !floats_equal(a, b);
                }
                if (differ)
                {
                    return false;
                }
            }
            else if (numbers && !(a.scalar() == b.scalar())) // numbers of different types
            {
                return false;
            }
            // (null equals null)
        }

        // the next pair of values that is not certainly equal
        for (;;)
        {
            if (stack.empty())
            {
                return true;
            }
            frame& f = stack.back();
            if (f.next == f.count)
            {
                if (f.object)
                {
                    members_a.erase(members_a.begin() + static_cast<std::ptrdiff_t>(f.base_a), members_a.end());
                    members_b.erase(members_b.begin() + static_cast<std::ptrdiff_t>(f.base_b), members_b.end());
                    indices.resize(f.index_mark);
                }
                stack.pop_back(); // (f dangles now, and is bound again after continue)
                continue;
            }
            if (f.object)
            {
                const auto& member_a = members_a[f.base_a + (f.index_a == document_order ? f.next : indices[f.index_a + f.next])];
                const auto& member_b = members_b[f.base_b + (f.index_b == document_order ? f.next : indices[f.index_b + f.next])];
                if (!(member_a.first == member_b.first))
                {
                    return false;
                }
                a = member_a.second;
                b = member_b.second;
            }
            else
            {
                a = f.array_a.take(f.cursor_a);
                b = f.array_b.take(f.cursor_b);
            }
            ++f.next;
            if (!certainly_equal(a, b, path, ordered))
            {
                break;
            }
        }
    }
}

}  // namespace view
}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
