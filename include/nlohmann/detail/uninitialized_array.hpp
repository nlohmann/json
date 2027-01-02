//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <array> // array
#include <cstddef> // size_t

#include <nlohmann/detail/abi_macros.hpp>

NLOHMANN_JSON_NAMESPACE_BEGIN
namespace detail
{

/*!
@brief a std::array whose elements are left uninitialized

For buffers that are written before they are read, where zeroing would cost
more than using them. The user-provided constructor keeps the member
initialization (`{}`), which -Weffc++ asks for, from zeroing the elements; a
defaulted constructor would not. Elements of class type are still
default-constructed, which must not throw.
*/
template<typename T, std::size_t N>
struct uninitialized_array : std::array<T, N>
{
    uninitialized_array() noexcept {} // NOLINT(modernize-use-equals-default,hicpp-use-equals-default,cppcoreguidelines-pro-type-member-init,hicpp-member-init): see above
};

}  // namespace detail
NLOHMANN_JSON_NAMESPACE_END
