//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

// Macros of json_view.hpp and its detail headers. json.hpp undefines its own
// macros at its end (macro_unscope.hpp), so the view defines the few it needs
// under its own prefix; json_view.hpp undefines them all at its end
// (detail/view/macro_unscope.hpp). Configuration that json.hpp undefines is
// read from detail::abi_config instead.

#if (defined(__cplusplus) && __cplusplus >= 201703L) || (defined(_MSVC_LANG) && _MSVC_LANG >= 201703L)
    #define NLOHMANN_VIEW_HAS_CPP_17 1
#else
    #define NLOHMANN_VIEW_HAS_CPP_17 0
#endif

#if defined(__GNUC__) || defined(__clang__)
    #define NLOHMANN_VIEW_LIKELY(x) __builtin_expect(!!(x), 1)
    #define NLOHMANN_VIEW_UNLIKELY(x) __builtin_expect(!!(x), 0)
    #define NLOHMANN_VIEW_ALWAYS_INLINE inline __attribute__((always_inline))
    #define NLOHMANN_VIEW_NOINLINE __attribute__((noinline))
#elif defined(_MSC_VER)
    #define NLOHMANN_VIEW_LIKELY(x) (x)
    #define NLOHMANN_VIEW_UNLIKELY(x) (x)
    // plain inline: __forceinline makes MSVC report C4714 (not inlined) for
    // function templates it cannot inline, which is an error under /WX; the
    // forced inlining is only a performance hint
    #define NLOHMANN_VIEW_ALWAYS_INLINE inline
    #define NLOHMANN_VIEW_NOINLINE __declspec(noinline)
#else
    #define NLOHMANN_VIEW_LIKELY(x) (x)
    #define NLOHMANN_VIEW_UNLIKELY(x) (x)
    #define NLOHMANN_VIEW_ALWAYS_INLINE inline
    #define NLOHMANN_VIEW_NOINLINE
#endif

// GCC: a function compiled as written, without the clones in which interprocedural
// constant propagation drops an argument that every caller passes as the same constant
// (calling such a clone changes the code GCC generates for the parse loop that calls it)
#if defined(__GNUC__) && !defined(__clang__)
    #define NLOHMANN_VIEW_NOCLONE __attribute__((noclone))
#else
    #define NLOHMANN_VIEW_NOCLONE
#endif

#if defined(__GNUC__) || defined(__clang__)
    #define NLOHMANN_VIEW_NODISCARD __attribute__((warn_unused_result))
#elif defined(_MSC_VER)
    #define NLOHMANN_VIEW_NODISCARD _Check_return_
#else
    #define NLOHMANN_VIEW_NODISCARD
#endif

// exceptions as in json.hpp (JSON_NOEXCEPTION, JSON_THROW_USER)
#if (defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)) && !defined(JSON_NOEXCEPTION)
    #define NLOHMANN_VIEW_THROW(exception) throw exception
#else
    #include <cstdlib>
    // (the exception is built first, so that the arguments of the throwing
    // helpers count as used; the program ends anyway)
    #define NLOHMANN_VIEW_THROW(exception) (static_cast<void>(exception), std::abort())
#endif
#if defined(JSON_THROW_USER)
    #undef NLOHMANN_VIEW_THROW
    #define NLOHMANN_VIEW_THROW JSON_THROW_USER
#endif

// debug checks of preconditions (assert(), off with NDEBUG): JSON_ASSERT is
// one of the macros that json.hpp undefines at its end
#include <cassert> // assert
#define NLOHMANN_VIEW_ASSERT(x) assert(x)

// (in a block of its own, as cpplint forgets the includes of a branch that is
// followed by #else)
#if defined(JSON_TEST_CHECK_CONDITIONS)
    #include <csignal> // raise, SIGABRT
    #include <cstdio> // fflush, puts
#endif

// conditions that cannot fail unless there is a bug in this library: they are
// always (never) true, but are still evaluated to be on the safe side; the test
// suite and the fuzzers check them (not with std::abort(), as MSVC would warn
// about unreachable code)
#if defined(JSON_TEST_CHECK_CONDITIONS)
    #define NLOHMANN_VIEW_ALWAYS(x) ((x) || (static_cast<void>(std::puts("error: not always true: " #x)), static_cast<void>(std::fflush(nullptr)), static_cast<void>(std::raise(SIGABRT)), false))
    #define NLOHMANN_VIEW_NEVER(x) ((x) && (static_cast<void>(std::puts("error: not always false: " #x)), static_cast<void>(std::fflush(nullptr)), static_cast<void>(std::raise(SIGABRT)), true))
#else
    #define NLOHMANN_VIEW_ALWAYS(x) (x)
    #define NLOHMANN_VIEW_NEVER(x) (x)
#endif

#if defined(__clang__)
    #define NLOHMANN_VIEW_FALL_THROUGH [[clang::fallthrough]]
#elif defined(__GNUC__) && __GNUC__ >= 7
    #define NLOHMANN_VIEW_FALL_THROUGH __attribute__((__fallthrough__))
#else
    #define NLOHMANN_VIEW_FALL_THROUGH static_cast<void>(0)
#endif

// case labels that are never reached unless there is a bug in this library: they
// are listed for -Wswitch-enum and fall through to the next label; the argument
// is the reason
#if defined(JSON_TEST_CHECK_CONDITIONS)
    #define NLOHMANN_VIEW_NEVER_CASE(reason) static_cast<void>(std::puts("error: reached a case that is never reached: " reason)), static_cast<void>(std::fflush(nullptr)), static_cast<void>(std::raise(SIGABRT)); NLOHMANN_VIEW_FALL_THROUGH
#else
    #define NLOHMANN_VIEW_NEVER_CASE(reason) NLOHMANN_VIEW_FALL_THROUGH
#endif

// allow accessing some private functions (needed by the test suite), as
// JSON_PRIVATE_UNLESS_TESTED, which json.hpp undefines at its end
#if defined(JSON_TESTS_PRIVATE)
    #define NLOHMANN_VIEW_PRIVATE_UNLESS_TESTED public
#else
    #define NLOHMANN_VIEW_PRIVATE_UNLESS_TESTED private
#endif

// the parser stores a node's first word at once where the layout of `node` is
// known to be little-endian (MSVC targets are); elsewhere field by field
#if (defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) || defined(_MSC_VER)
    #define NLOHMANN_VIEW_LITTLE_ENDIAN 1
#else
    #define NLOHMANN_VIEW_LITTLE_ENDIAN 0
#endif

/// eight checks at fixed offsets 0..7
#define NLOHMANN_VIEW_REPEAT_FIRST_8(X) X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7)

/// eight checks at fixed offsets 8..15
#define NLOHMANN_VIEW_REPEAT_SECOND_8(X) X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)

/// sixteen checks at fixed offsets 0..15
#define NLOHMANN_VIEW_REPEAT16(X) NLOHMANN_VIEW_REPEAT_FIRST_8(X) NLOHMANN_VIEW_REPEAT_SECOND_8(X)
