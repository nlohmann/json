//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

#include <utility>

#include <nlohmann/detail/abi_macros.hpp>
#include <nlohmann/detail/conversions/from_json.hpp>
#include <nlohmann/detail/conversions/to_json.hpp>
#include <nlohmann/detail/macro_scope.hpp> // JSON_HAS_REFLECTION
#include <nlohmann/detail/meta/identity_tag.hpp>

#if JSON_HAS_REFLECTION
    #include <nlohmann/json_serde.hpp>
#endif

NLOHMANN_JSON_NAMESPACE_BEGIN

/// @sa https://json.nlohmann.me/api/adl_serializer/
template<typename ValueType, typename>
struct adl_serializer
{
    /// @brief convert a JSON value to any value type
    /// @sa https://json.nlohmann.me/api/adl_serializer/from_json/
    template<typename BasicJsonType, typename TargetType = ValueType>
    static auto from_json(BasicJsonType && j, TargetType& val) noexcept(
        noexcept(::nlohmann::from_json(std::forward<BasicJsonType>(j), val)))
    -> decltype(::nlohmann::from_json(std::forward<BasicJsonType>(j), val), void())
    {
        ::nlohmann::from_json(std::forward<BasicJsonType>(j), val);
    }

#if JSON_HAS_REFLECTION
    /// @brief reflection fallback: map a JSON object into a serde struct that
    /// has no hand-written from_json and no NLOHMANN_DEFINE_TYPE_* macro
    template<typename BasicJsonType, detail::serde::serde_fallback_struct TargetType = ValueType>
    requires (!detail::serde::has_adl_from_json<BasicJsonType, TargetType>)
    static void from_json(const BasicJsonType& j, TargetType& val)
    {
        detail::serde::deserialize_struct(j, val);
    }
#endif

    /// @brief convert a JSON value to any value type
    /// @sa https://json.nlohmann.me/api/adl_serializer/from_json/
    template<typename BasicJsonType, typename TargetType = ValueType>
    static auto from_json(BasicJsonType && j) noexcept(
    noexcept(::nlohmann::from_json(std::forward<BasicJsonType>(j), detail::identity_tag<TargetType> {})))
    -> decltype(::nlohmann::from_json(std::forward<BasicJsonType>(j), detail::identity_tag<TargetType> {}))
    {
        return ::nlohmann::from_json(std::forward<BasicJsonType>(j), detail::identity_tag<TargetType> {});
    }

    /// @brief convert any value type to a JSON value
    /// @sa https://json.nlohmann.me/api/adl_serializer/to_json/
    template<typename BasicJsonType, typename TargetType = ValueType>
    static auto to_json(BasicJsonType& j, TargetType && val) noexcept(
        noexcept(::nlohmann::to_json(j, std::forward<TargetType>(val))))
    -> decltype(::nlohmann::to_json(j, std::forward<TargetType>(val)), void())
    {
        ::nlohmann::to_json(j, std::forward<TargetType>(val));
    }

#if JSON_HAS_REFLECTION
    /// @brief reflection fallback: map a serde struct that has no hand-written
    /// to_json and no NLOHMANN_DEFINE_TYPE_* macro into a JSON object
    template<typename BasicJsonType, detail::serde::serde_fallback_struct TargetType = ValueType>
    requires (!detail::serde::has_adl_to_json<BasicJsonType, TargetType>)
    static void to_json(BasicJsonType& j, const TargetType& val)
    {
        detail::serde::serialize_struct(j, val);
    }
#endif
};

NLOHMANN_JSON_NAMESPACE_END
