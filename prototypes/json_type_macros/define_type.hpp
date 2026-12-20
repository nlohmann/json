// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

// Prototype for https://github.com/nlohmann/json/discussions/6246: two macros with options that
// cover the 24 NLOHMANN_DEFINE_*TYPE* macros and the two NLOHMANN_JSON_SERIALIZE_ENUM macros.
//
//   NLOHMANN_JSON_TYPE(Type, [options(opts...),] members...)
//       options(...) is optional; its options, in any order:
//       intrusive         use inside the class: friend functions that see private members
//                         (was NLOHMANN_DEFINE_TYPE_INTRUSIVE); without it, use at namespace scope
//       defaults          a missing key keeps the member's default (was *_WITH_DEFAULT)
//       only_serialize    to_json() only (was *_ONLY_SERIALIZE)
//       base(BaseType)    serialize the base class first (was NLOHMANN_DEFINE_DERIVED_TYPE_*);
//                         the base may contain commas (base(pair_like<int, int>))
//       members: a member name, or (member, "json key") (was *_WITH_NAMES); both may be mixed.
//
//   NLOHMANN_JSON_ENUM(Enum, [options(opts...),] (Enum::a, "a"), (Enum::b, "b"), ...)
//       strict            throw on values without a mapping (was NLOHMANN_JSON_SERIALIZE_ENUM_STRICT)
//       intrusive         use inside the class that declares the enum: friend functions, so the
//                         enum may be private or a member of a class template (new)
//
// nlohmann_json_options(...) is the same as options(...) and works even where a user macro
// named options exists (that macro would be expanded before the detection sees it). Likewise,
// every option has a spelling with the nlohmann_json_ prefix (nlohmann_json_defaults,
// nlohmann_json_base(B), ...) for code that has a macro named like the short one.
//
// The generated code is the code of the macros it replaces, statement by statement:
// defaults is detected by the preprocessor and emits today's assignment (so bit-fields
// work); the other options select helpers at compile time (tag dispatch).
// C++11, no new dependencies; uses NLOHMANN_JSON_PASTE and NLOHMANN_JSON_EXPAND of
// macro_scope.hpp. Every form takes up to 64 members (enums: 64 pairs).
#pragma once
#include <nlohmann/json.hpp>
#include <type_traits>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{
// ---- options -------------------------------------------------------------
struct define_type_opt_none {};
struct define_type_opt_defaults {};
struct define_type_opt_only_serialize {};
struct define_type_opt_strict {};
struct define_type_opt_intrusive {};  // read by the preprocessor (friend or inline), no flag
// named by a using-declaration in the non-intrusive forms: fine at namespace scope, an error
// inside a class, so a forgotten options(intrusive) fails at the macro. Without it, an enum
// would silently be written as its underlying integer, and a type would fail only at its
// first conversion.
// The hint is a namespace so that Clang, GCC and MSVC all print it; the struct's name is what
// the using-declaration brings into the user's namespace, so it must not be a common word,
// and differs between the two so that a type and an enum in one namespace don't clash.
namespace NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive
{
struct nlohmann_json_type_scope_check {};
}  // namespace NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive
namespace NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive
{
struct nlohmann_json_enum_scope_check {};
}  // namespace NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive
template<typename Base> struct define_type_opt_base
{
    using type = Base;
};

// the flags are named opt_*, not after the option words: the generated code names them in
// the user's translation unit, where a user macro named defaults, strict or base would
// otherwise break every use of the macros, with or without options
template<typename... Opts> struct define_type_options;
template<> struct define_type_options<>
{
    static constexpr bool opt_defaults = false;
    static constexpr bool opt_only_serialize = false;
    static constexpr bool opt_strict = false;
    using opt_base = void;
};
template<typename Opt, typename... Rest> struct define_type_options<Opt, Rest...> : define_type_options<Rest...> {};
template<typename... Rest> struct define_type_options<define_type_opt_defaults, Rest...> : define_type_options<Rest...>
{
    static constexpr bool opt_defaults = true;
};
template<typename... Rest> struct define_type_options<define_type_opt_only_serialize, Rest...> : define_type_options<Rest...>
{
    static constexpr bool opt_only_serialize = true;
};
template<typename... Rest> struct define_type_options<define_type_opt_strict, Rest...> : define_type_options<Rest...>
{
    static constexpr bool opt_strict = true;
};
template<typename Base, typename... Rest> struct define_type_options<define_type_opt_base<Base>, Rest...> : define_type_options<Rest...>
{
    static_assert(std::is_void<typename define_type_options<Rest...>::opt_base>::value, "base() given twice");
    using opt_base = Base;
};
// the first parameter absorbs the leading comma of the expanded option list
template<typename Ignored, typename... Opts> struct define_type_options_of
{
    using type = define_type_options<Opts...>;
};

// ---- base class ------------------------------------------------------------
// with members: today's derived macros call the base's to_json(), plain ones do nothing
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base(std::true_type /*has base*/, BasicJsonType& j, const T& t)
{
    nlohmann::to_json(j, static_cast<const Base&>(t));
}
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base(std::false_type /*no base*/, BasicJsonType& /*unused*/, const T& /*unused*/) noexcept {}

// without members: plain macros set an empty object
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base_empty(std::true_type /*has base*/, BasicJsonType& j, const T& t)
{
    nlohmann::to_json(j, static_cast<const Base&>(t));
}
template<typename Base, typename BasicJsonType, typename T>
void define_type_to_base_empty(std::false_type /*no base*/, BasicJsonType& j, const T& /*unused*/)
{
    j = BasicJsonType::object();
}

template<typename Base, typename BasicJsonType, typename T>
void define_type_from_base(std::true_type /*has base*/, const BasicJsonType& j, T& t)
{
    ::nlohmann::detail::from_json_base(j, static_cast<Base&>(t));
}
template<typename Base, typename BasicJsonType, typename T>
void define_type_from_base(std::false_type /*no base*/, const BasicJsonType& /*unused*/, T& /*unused*/) noexcept {}

template<typename Options>
using define_type_has_base = std::integral_constant < bool, !std::is_void<typename Options::opt_base>::value >;

// ---- defaults ------------------------------------------------------------------
// with defaults: today's "const Type nlohmann_json_default_obj{};"; without, an alias
// of the target that is never read, so no default object is constructed
template<bool Defaults, typename T> struct define_type_default_object
{
    explicit define_type_default_object(const T& t) noexcept : obj(t) {}
    const T& obj;
};
template<typename T> struct define_type_default_object<true, T>
{
    explicit define_type_default_object(const T& /*unused*/) {}
    const T obj{};
};

// ---- enums ----------------------------------------------------------------------
// a value without a mapping: today's NLOHMANN_JSON_SERIALIZE_ENUM takes the first pair,
// NLOHMANN_JSON_SERIALIZE_ENUM_STRICT throws (same exceptions, same messages)
template<typename BasicJsonType>
void define_enum_to_unknown(std::false_type /*strict*/, BasicJsonType& j, const BasicJsonType& first, const char* /*unused*/)
{
    j = first;
}
template<typename BasicJsonType>
void define_enum_to_unknown(std::true_type /*strict*/, BasicJsonType& /*unused*/, const BasicJsonType& /*unused*/, const char* name)
{
    templated_json_throw<out_of_range>(out_of_range::create(exception_id::value_out_of_range, concat("enum value out of range for ", name), nullptr));
}
template<typename BasicJsonType, typename Enum>
void define_enum_from_unknown(std::false_type /*strict*/, const BasicJsonType& /*unused*/, Enum& e, const Enum& first, const char* /*unused*/)
{
    e = first;
}
template<typename BasicJsonType, typename Enum>
void define_enum_from_unknown(std::true_type /*strict*/, const BasicJsonType& j, Enum& /*unused*/, const Enum& /*unused*/, const char* name)
{
    templated_json_throw<out_of_range>(out_of_range::create(exception_id::value_out_of_range, concat(exception_prefix(j), "enum value out of range for ", name, ": ", from_json_dump(j)), exception_context(j)));
}
template<typename Options>
struct define_enum_check_options
{
    static_assert(!Options::opt_defaults && !Options::opt_only_serialize && std::is_void<typename Options::opt_base>::value,
                  "NLOHMANN_JSON_ENUM takes only the options strict and intrusive");
};
template<typename Options>
struct define_type_check_options
{
    static_assert(!Options::opt_strict, "strict is reserved for types (rejecting unknown keys) and not implemented yet; for now it is an option of NLOHMANN_JSON_ENUM only");
};
}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END

// ---- preprocessor ------------------------------------------------------------
// options: each token is pasted onto NLOHMANN_JSON_OPT_, which names a type. A misspelled
// option stays an undeclared identifier (NLOHMANN_JSON_OPT_defalts) in the error message,
// and "options()" yields one that says what to do instead. "nlohmann_json_no_options" is
// internal: it is what the entry dispatch below passes when there is no options(...); it
// carries the library prefix so that no user macro can expand it.
#define NLOHMANN_JSON_OPT_ NLOHMANN_JSON_options_with_empty_parens_is_an_error_just_leave_it_out
#define NLOHMANN_JSON_OPT_nlohmann_json_no_options ::nlohmann::detail::define_type_opt_none
#define NLOHMANN_JSON_OPT_defaults ::nlohmann::detail::define_type_opt_defaults
#define NLOHMANN_JSON_OPT_only_serialize ::nlohmann::detail::define_type_opt_only_serialize
#define NLOHMANN_JSON_OPT_strict ::nlohmann::detail::define_type_opt_strict
#define NLOHMANN_JSON_OPT_intrusive ::nlohmann::detail::define_type_opt_intrusive
#define NLOHMANN_JSON_OPT_base(...) ::nlohmann::detail::define_type_opt_base<__VA_ARGS__>
// the same options with the nlohmann_json_ prefix, which no user macro can take
#define NLOHMANN_JSON_OPT_nlohmann_json_defaults ::nlohmann::detail::define_type_opt_defaults
#define NLOHMANN_JSON_OPT_nlohmann_json_only_serialize ::nlohmann::detail::define_type_opt_only_serialize
#define NLOHMANN_JSON_OPT_nlohmann_json_strict ::nlohmann::detail::define_type_opt_strict
#define NLOHMANN_JSON_OPT_nlohmann_json_intrusive ::nlohmann::detail::define_type_opt_intrusive
#define NLOHMANN_JSON_OPT_nlohmann_json_base(...) ::nlohmann::detail::define_type_opt_base<__VA_ARGS__>
#define NLOHMANN_JSON_DT_OPTION(o) , NLOHMANN_JSON_OPT_ ## o
#define NLOHMANN_JSON_DT_OPTIONS(...) ::nlohmann::detail::define_type_options_of<void NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_PASTE(NLOHMANN_JSON_DT_OPTION, __VA_ARGS__))>::type

// ---- counting: up to 64 members, with or without options ---------------------------
// NLOHMANN_JSON_PASTE of macro_scope.hpp takes 63 arguments and NLOHMANN_JSON_TYPE_BODY
// counts 64, which leaves 63 members, or 62 after options(...). These helpers count up to
// 70 arguments, so every form takes 64 members: Type, options(...) and 64 members are 66.
#define NLOHMANN_JSON_DT_NTH(_1, _2, _3, _4, _5, _6, _7, _8, \
        _9, _10, _11, _12, _13, _14, _15, _16, \
        _17, _18, _19, _20, _21, _22, _23, _24, \
        _25, _26, _27, _28, _29, _30, _31, _32, \
        _33, _34, _35, _36, _37, _38, _39, _40, \
        _41, _42, _43, _44, _45, _46, _47, _48, \
        _49, _50, _51, _52, _53, _54, _55, _56, \
        _57, _58, _59, _60, _61, _62, _63, _64, \
        _65, _66, _67, _68, _69, _70, \
        NAME, ...) NAME
// Prefix ## EMPTY for one argument, Prefix ## MEMBERS for more (pasted in the table, as in
// NLOHMANN_JSON_TYPE_BODY, so user macros named EMPTY or MEMBERS don't interfere)
#define NLOHMANN_JSON_DT_BODY(Prefix, ...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_NTH(__VA_ARGS__, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, \
        Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## MEMBERS, Prefix ## EMPTY, ~))
// func(x) for each argument: NLOHMANN_JSON_PASTE up to 63, one more in front of it for 64
#define NLOHMANN_JSON_DT_PASTE(func, ...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_NTH(__VA_ARGS__, \
        NLOHMANN_JSON_DT_PASTE_TOO_MANY, NLOHMANN_JSON_DT_PASTE_TOO_MANY, NLOHMANN_JSON_DT_PASTE_TOO_MANY, NLOHMANN_JSON_DT_PASTE_TOO_MANY, \
        NLOHMANN_JSON_DT_PASTE_TOO_MANY, NLOHMANN_JSON_DT_PASTE_TOO_MANY, NLOHMANN_JSON_DT_PASTE_64, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, \
        NLOHMANN_JSON_PASTE, NLOHMANN_JSON_PASTE, ~)(func, __VA_ARGS__))
#define NLOHMANN_JSON_DT_PASTE_64(func, v1, ...) func(v1) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_PASTE(func, __VA_ARGS__))
#define NLOHMANN_JSON_DT_PASTE_TOO_MANY(func, ...) NLOHMANN_JSON_at_most_64_members_or_enum_pairs

// members: m or (m, "key"), told apart by whether the argument is parenthesized
#define NLOHMANN_JSON_DT_CAT(a, b) NLOHMANN_JSON_DT_CAT_(a, b)
#define NLOHMANN_JSON_DT_CAT_(a, b) a ## b
#define NLOHMANN_JSON_DT_SECOND(a, b, ...) b
#define NLOHMANN_JSON_DT_CHECK(...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_SECOND(__VA_ARGS__, 0, ~))
#define NLOHMANN_JSON_DT_PROBE(...) ~, 1
#define NLOHMANN_JSON_DT_IS_PAREN(x) NLOHMANN_JSON_DT_CHECK(NLOHMANN_JSON_DT_PROBE x)

// the options as a type; Options is always "(opts...)" here (see the entry dispatch)
#define NLOHMANN_JSON_DT_OPTS(Options) NLOHMANN_JSON_DT_OPTIONS Options

#define NLOHMANN_JSON_DT_TO_0(m) nlohmann_json_j[#m] = nlohmann_json_t.m;
#define NLOHMANN_JSON_DT_TO_1(km) NLOHMANN_JSON_DT_TO_NAMED km
#define NLOHMANN_JSON_DT_TO_NAMED(m, key) nlohmann_json_j[key] = nlohmann_json_t.m;
#define NLOHMANN_JSON_DT_TO(x) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_TO_, NLOHMANN_JSON_DT_IS_PAREN(x))(x)

// from_json, one member: today's NLOHMANN_JSON_FROM(_WITH_NAME), or with defaults
// NLOHMANN_JSON_FROM_WITH_DEFAULT(_WITH_NAME), token for token. The member is assigned
// or passed to get_to() directly, never bound to a helper's reference, so bit-fields
// work with defaults as they do today.
#define NLOHMANN_JSON_DT_FROM_00(m) nlohmann_json_j.at(#m).get_to(nlohmann_json_t.m);
#define NLOHMANN_JSON_DT_FROM_01(km) NLOHMANN_JSON_DT_FROM_NAMED km
#define NLOHMANN_JSON_DT_FROM_NAMED(m, key) nlohmann_json_j.at(key).get_to(nlohmann_json_t.m);
#define NLOHMANN_JSON_DT_FROM_10(m) nlohmann_json_t.m = !nlohmann_json_j.is_null() ? nlohmann_json_j.value(#m, nlohmann_json_default_obj.obj.m) : nlohmann_json_default_obj.obj.m;
#define NLOHMANN_JSON_DT_FROM_11(km) NLOHMANN_JSON_DT_FROM_DEFAULT_NAMED km
#define NLOHMANN_JSON_DT_FROM_DEFAULT_NAMED(m, key) nlohmann_json_t.m = !nlohmann_json_j.is_null() ? nlohmann_json_j.value(key, nlohmann_json_default_obj.obj.m) : nlohmann_json_default_obj.obj.m;
#define NLOHMANN_JSON_DT_FROM_0(x) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_FROM_0, NLOHMANN_JSON_DT_IS_PAREN(x))(x)
#define NLOHMANN_JSON_DT_FROM_1(x) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_FROM_1, NLOHMANN_JSON_DT_IS_PAREN(x))(x)

// is "defaults" among the options? Each option is pasted onto NLOHMANN_JSON_DT_DEF_;
// only defaults yields "~, 1,", everything else (incl. a misspelled option, which fails
// later in NLOHMANN_JSON_DT_OPTIONS) yields nothing or an identifier, so CHECK sees 0.
#define NLOHMANN_JSON_DT_DEF_defaults ~, 1,
#define NLOHMANN_JSON_DT_DEF_nlohmann_json_defaults ~, 1,
#define NLOHMANN_JSON_DT_DEF_nlohmann_json_only_serialize
#define NLOHMANN_JSON_DT_DEF_nlohmann_json_strict
#define NLOHMANN_JSON_DT_DEF_nlohmann_json_intrusive
#define NLOHMANN_JSON_DT_DEF_nlohmann_json_base(...)
#define NLOHMANN_JSON_DT_DEF_nlohmann_json_no_options
#define NLOHMANN_JSON_DT_DEF_only_serialize
#define NLOHMANN_JSON_DT_DEF_strict
#define NLOHMANN_JSON_DT_DEF_intrusive
#define NLOHMANN_JSON_DT_DEF_base(...)
#define NLOHMANN_JSON_DT_DEF_
#define NLOHMANN_JSON_DT_DEF(o) NLOHMANN_JSON_DT_DEF_ ## o
#define NLOHMANN_JSON_DT_HAS_DEFAULTS_(...) NLOHMANN_JSON_DT_CHECK(NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_PASTE(NLOHMANN_JSON_DT_DEF, __VA_ARGS__)))
#define NLOHMANN_JSON_DT_HAS_DEFAULTS(Options) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_HAS_DEFAULTS_ Options)
// the selected per-member macro is computed before NLOHMANN_JSON_DT_PASTE runs: MSVC's
// traditional preprocessor miscounts a PASTE nested in PASTE's arguments
#define NLOHMANN_JSON_DT_FROM_ALL(Sel, ...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_PASTE(Sel, __VA_ARGS__))
#define NLOHMANN_JSON_DT_FROM_SEL(Options) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_FROM_, NLOHMANN_JSON_DT_HAS_DEFAULTS(Options))

// is "intrusive" among the options? The same detection as for defaults. It must be the
// preprocessor: inside the class the functions are friends, at namespace scope inline.
#define NLOHMANN_JSON_DT_INTR_intrusive ~, 1,
#define NLOHMANN_JSON_DT_INTR_nlohmann_json_intrusive ~, 1,
#define NLOHMANN_JSON_DT_INTR_nlohmann_json_defaults
#define NLOHMANN_JSON_DT_INTR_nlohmann_json_only_serialize
#define NLOHMANN_JSON_DT_INTR_nlohmann_json_strict
#define NLOHMANN_JSON_DT_INTR_nlohmann_json_base(...)
#define NLOHMANN_JSON_DT_INTR_nlohmann_json_no_options
#define NLOHMANN_JSON_DT_INTR_defaults
#define NLOHMANN_JSON_DT_INTR_only_serialize
#define NLOHMANN_JSON_DT_INTR_strict
#define NLOHMANN_JSON_DT_INTR_base(...)
#define NLOHMANN_JSON_DT_INTR_
#define NLOHMANN_JSON_DT_INTR(o) NLOHMANN_JSON_DT_INTR_ ## o
#define NLOHMANN_JSON_DT_HAS_INTRUSIVE_(...) NLOHMANN_JSON_DT_CHECK(NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_PASTE(NLOHMANN_JSON_DT_INTR, __VA_ARGS__)))
#define NLOHMANN_JSON_DT_HAS_INTRUSIVE(Options) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_HAS_INTRUSIVE_ Options)
#define NLOHMANN_JSON_DT_FRIEND_0 inline
#define NLOHMANN_JSON_DT_FRIEND_1 friend
#define NLOHMANN_JSON_DT_FRIEND(Options) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_FRIEND_, NLOHMANN_JSON_DT_HAS_INTRUSIVE(Options))
// the scope check: nothing with intrusive, the using-declaration without (the full name is
// passed, not TYPE or ENUM, which could be user macros)
#define NLOHMANN_JSON_DT_SCOPE_0(Check, Name) using ::nlohmann::detail::Check::Name;
#define NLOHMANN_JSON_DT_SCOPE_1(Check, Name)
#define NLOHMANN_JSON_DT_SCOPE(Check, Name, Options) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_SCOPE_, NLOHMANN_JSON_DT_HAS_INTRUSIVE(Options))(Check, Name)

#define NLOHMANN_JSON_DT_TO_TEMPLATE template<typename BasicJsonType, ::nlohmann::detail::enable_if_t<::nlohmann::detail::is_basic_json<BasicJsonType>::value, int> = 0>
#define NLOHMANN_JSON_DT_FROM_TEMPLATE(Options) template<typename BasicJsonType, ::nlohmann::detail::enable_if_t<::nlohmann::detail::is_basic_json_or_view<BasicJsonType>::value && !NLOHMANN_JSON_DT_OPTS(Options)::opt_only_serialize, int> = 0>

#define NLOHMANN_JSON_DT_MEMBERS(Friend, Type, Options, ...) \
    NLOHMANN_JSON_DT_SCOPE(NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive, nlohmann_json_type_scope_check, Options) \
    NLOHMANN_JSON_DT_TO_TEMPLATE Friend void to_json(BasicJsonType& nlohmann_json_j, const Type& nlohmann_json_t) \
    { \
        using nlohmann_json_options = NLOHMANN_JSON_DT_OPTS(Options); \
        static_cast<void>(sizeof(::nlohmann::detail::define_type_check_options<nlohmann_json_options>)); \
        ::nlohmann::detail::define_type_to_base<typename nlohmann_json_options::opt_base>(::nlohmann::detail::define_type_has_base<nlohmann_json_options> {}, nlohmann_json_j, nlohmann_json_t); \
        NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_PASTE(NLOHMANN_JSON_DT_TO, __VA_ARGS__)) \
    } \
    NLOHMANN_JSON_DT_FROM_TEMPLATE(Options) Friend void from_json(const BasicJsonType& nlohmann_json_j, Type& nlohmann_json_t) \
    { \
        using nlohmann_json_options = NLOHMANN_JSON_DT_OPTS(Options); \
        static_cast<void>(sizeof(::nlohmann::detail::define_type_check_options<nlohmann_json_options>)); \
        ::nlohmann::detail::define_type_from_base<typename nlohmann_json_options::opt_base>(::nlohmann::detail::define_type_has_base<nlohmann_json_options> {}, nlohmann_json_j, nlohmann_json_t); \
        const ::nlohmann::detail::define_type_default_object<nlohmann_json_options::opt_defaults, Type> nlohmann_json_default_obj(nlohmann_json_t); \
        NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_FROM_ALL(NLOHMANN_JSON_DT_FROM_SEL(Options), __VA_ARGS__)) \
    }

// no members: today's *_EMPTY forms (an empty object, or the base alone; a no-op
// noexcept from_json() unless there is a base)
#define NLOHMANN_JSON_DT_EMPTY(Friend, Type, Options) \
    NLOHMANN_JSON_DT_SCOPE(NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive, nlohmann_json_type_scope_check, Options) \
    NLOHMANN_JSON_DT_TO_TEMPLATE Friend void to_json(BasicJsonType& nlohmann_json_j, const Type& nlohmann_json_t) \
    { \
        using nlohmann_json_options = NLOHMANN_JSON_DT_OPTS(Options); \
        static_cast<void>(sizeof(::nlohmann::detail::define_type_check_options<nlohmann_json_options>)); \
        ::nlohmann::detail::define_type_to_base_empty<typename nlohmann_json_options::opt_base>(::nlohmann::detail::define_type_has_base<nlohmann_json_options> {}, nlohmann_json_j, nlohmann_json_t); \
    } \
    NLOHMANN_JSON_DT_FROM_TEMPLATE(Options) Friend void from_json(const BasicJsonType& nlohmann_json_j, Type& nlohmann_json_t) noexcept(std::is_void<typename NLOHMANN_JSON_DT_OPTS(Options)::opt_base>::value) \
    { \
        using nlohmann_json_options = NLOHMANN_JSON_DT_OPTS(Options); \
        static_cast<void>(sizeof(::nlohmann::detail::define_type_check_options<nlohmann_json_options>)); \
        ::nlohmann::detail::define_type_from_base<typename nlohmann_json_options::opt_base>(::nlohmann::detail::define_type_has_base<nlohmann_json_options> {}, nlohmann_json_j, nlohmann_json_t); \
    }

// (Friend, Type, Options, members...) -> NLOHMANN_JSON_DT_MEMBERS or NLOHMANN_JSON_DT_EMPTY;
// NLOHMANN_JSON_DT_SKIP_TYPE_BODY skips Type and counts Options and what follows it
#define NLOHMANN_JSON_DT_SKIP_TYPE_BODY_(Prefix, Type, ...) NLOHMANN_JSON_DT_BODY(Prefix, __VA_ARGS__)
#define NLOHMANN_JSON_DT_SKIP_TYPE_BODY(Prefix, ...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_SKIP_TYPE_BODY_(Prefix, __VA_ARGS__))
#define NLOHMANN_JSON_DT_DISPATCH(Friend, ...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_SKIP_TYPE_BODY(NLOHMANN_JSON_DT_, __VA_ARGS__)(Friend, __VA_ARGS__))

// ---- entry: is the argument after Type options(...)? ---------------------------
// A parenthesized argument is a (member, "key"). Any other argument is pasted onto
// NLOHMANN_JSON_DT_IS_OPTS_; only "options(...)" then names the probe macro below, so
// members called options, options_count or m_options stay members. (The detour through
// NLOHMANN_JSON_DT_IS_OPTS_CHECK lets MSVC's traditional preprocessor expand the pasted
// probe before it is checked.)
#define NLOHMANN_JSON_DT_IS_OPTS_options(...) ~, 1
#define NLOHMANN_JSON_DT_IS_OPTS_nlohmann_json_options(...) ~, 1
#define NLOHMANN_JSON_DT_IS_OPTS_0(x) NLOHMANN_JSON_DT_IS_OPTS_CHECK(NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_IS_OPTS_, x))
#define NLOHMANN_JSON_DT_IS_OPTS_CHECK(p) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_CHECK(p))
#define NLOHMANN_JSON_DT_IS_OPTS_1(x) 0
#define NLOHMANN_JSON_DT_IS_OPTS(x) NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_IS_OPTS_, NLOHMANN_JSON_DT_IS_PAREN(x))(x)
// options(a, b) or nlohmann_json_options(a, b) -> (a, b)
#define NLOHMANN_JSON_DT_STRIP_options(...) (__VA_ARGS__)
#define NLOHMANN_JSON_DT_STRIP_nlohmann_json_options(...) (__VA_ARGS__)
// the argument after Type (a trailing ~ so that "..." is never empty)
#define NLOHMANN_JSON_DT_SECOND_ARG(...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_SECOND(__VA_ARGS__, ~))

// Type alone: no members, no options, so not intrusive
#define NLOHMANN_JSON_DT_ENTRY_EMPTY(Type) NLOHMANN_JSON_DT_EMPTY(inline, Type, (nlohmann_json_no_options))
// Type and more: options(...) first, or members only
#define NLOHMANN_JSON_DT_ENTRY_MEMBERS(...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_DT_ENTRY_OPTS_, NLOHMANN_JSON_DT_IS_OPTS(NLOHMANN_JSON_DT_SECOND_ARG(__VA_ARGS__)))(__VA_ARGS__))
#define NLOHMANN_JSON_DT_ENTRY_OPTS_0(Type, ...) NLOHMANN_JSON_DT_DISPATCH(inline, Type, (nlohmann_json_no_options), __VA_ARGS__)
#define NLOHMANN_JSON_DT_ENTRY_OPTS_1(Type, ...) NLOHMANN_JSON_DT_ENTRY_STRIPPED(Type, NLOHMANN_JSON_DT_STRIP_ ## __VA_ARGS__)
// (Type, (opts...), members...): friend or inline from the options
#define NLOHMANN_JSON_DT_ENTRY_STRIPPED(...) NLOHMANN_JSON_DT_DISPATCH(NLOHMANN_JSON_DT_FRIEND(NLOHMANN_JSON_DT_SECOND_ARG(__VA_ARGS__)), __VA_ARGS__)

// (Type, ...) -> NLOHMANN_JSON_DT_ENTRY_EMPTY or NLOHMANN_JSON_DT_ENTRY_MEMBERS
#define NLOHMANN_JSON_TYPE(...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_BODY(NLOHMANN_JSON_DT_ENTRY_, __VA_ARGS__)(__VA_ARGS__))

// ---- enums: NLOHMANN_JSON_ENUM(E, [options(strict, intrusive),] (E::a, "a"), (E::b, "b"), ...) ----
// Each pair is parenthesized like a (member, "key"), C++ name first; the generated functions are those of
// NLOHMANN_JSON_SERIALIZE_ENUM, or with strict NLOHMANN_JSON_SERIALIZE_ENUM_STRICT. With intrusive
// they are friends of the enclosing class, which ADL searches for a member enum.
#define NLOHMANN_JSON_EN_PAIR_(e, ...) {e, __VA_ARGS__},
#define NLOHMANN_JSON_EN_PAIR(p) NLOHMANN_JSON_EN_PAIR_ p
#define NLOHMANN_JSON_EN_TABLE(...) { NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_PASTE(NLOHMANN_JSON_EN_PAIR, __VA_ARGS__)) }

#define NLOHMANN_JSON_EN_BODY(Friend, ENUM_TYPE, Options, ...) \
    NLOHMANN_JSON_DT_SCOPE(NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive, nlohmann_json_enum_scope_check, Options) \
    template<typename BasicJsonType> \
    Friend void to_json(BasicJsonType& j, const ENUM_TYPE& e) \
    { \
        /* NOLINTNEXTLINE(modernize-type-traits) we use C++11 */ \
        static_assert(std::is_enum<ENUM_TYPE>::value, #ENUM_TYPE " must be an enum!"); \
        using nlohmann_json_options = NLOHMANN_JSON_DT_OPTS(Options); \
        static_cast<void>(sizeof(::nlohmann::detail::define_enum_check_options<nlohmann_json_options>)); \
        /* NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays) we don't want to depend on <array> */ \
        static const std::pair<ENUM_TYPE, BasicJsonType> m[] = NLOHMANN_JSON_EN_TABLE(__VA_ARGS__); \
        /* a loop, not find_if with a lambda: GCC 4.8 rejects a lambda in a friend of a class template */ \
        for (const auto& ej_pair : m) { if (ej_pair.first == e) { j = ej_pair.second; return; } } \
        { ::nlohmann::detail::define_enum_to_unknown(std::integral_constant<bool, nlohmann_json_options::opt_strict> {}, j, std::begin(m)->second, #ENUM_TYPE); } \
    } \
    template<typename BasicJsonType, ::nlohmann::detail::enable_if_t<::nlohmann::detail::is_basic_json_or_view<BasicJsonType>::value, int> = 0> \
    Friend void from_json(const BasicJsonType& j, ENUM_TYPE& e) \
    { \
        /* NOLINTNEXTLINE(modernize-type-traits) we use C++11 */ \
        static_assert(std::is_enum<ENUM_TYPE>::value, #ENUM_TYPE " must be an enum!"); \
        using nlohmann_json_options = NLOHMANN_JSON_DT_OPTS(Options); \
        static_cast<void>(sizeof(::nlohmann::detail::define_enum_check_options<nlohmann_json_options>)); \
        using nlohmann_json_value_t = ::nlohmann::detail::json_type_of_t<BasicJsonType>; \
        /* NOLINTNEXTLINE(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays) we don't want to depend on <array> */ \
        static const std::pair<ENUM_TYPE, nlohmann_json_value_t> m[] = NLOHMANN_JSON_EN_TABLE(__VA_ARGS__); \
        for (const auto& ej_pair : m) { if (ej_pair.second == j) { e = ej_pair.first; return; } } \
        { ::nlohmann::detail::define_enum_from_unknown(std::integral_constant<bool, nlohmann_json_options::opt_strict> {}, j, e, std::begin(m)->first, #ENUM_TYPE); } \
    }

#define NLOHMANN_JSON_EN_ENTRY_0(ENUM_TYPE, ...) NLOHMANN_JSON_EN_BODY(inline, ENUM_TYPE, (nlohmann_json_no_options), __VA_ARGS__)
#define NLOHMANN_JSON_EN_ENTRY_1(ENUM_TYPE, ...) NLOHMANN_JSON_EN_STRIPPED(ENUM_TYPE, NLOHMANN_JSON_DT_STRIP_ ## __VA_ARGS__)
// (Enum, (opts...), pairs...): friend or inline from the options, as for types
#define NLOHMANN_JSON_EN_STRIPPED(...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_EN_BODY(NLOHMANN_JSON_DT_FRIEND(NLOHMANN_JSON_DT_SECOND_ARG(__VA_ARGS__)), __VA_ARGS__))
#define NLOHMANN_JSON_ENUM(...) NLOHMANN_JSON_EXPAND(NLOHMANN_JSON_DT_CAT(NLOHMANN_JSON_EN_ENTRY_, NLOHMANN_JSON_DT_IS_OPTS(NLOHMANN_JSON_DT_SECOND_ARG(__VA_ARGS__)))(__VA_ARGS__))
