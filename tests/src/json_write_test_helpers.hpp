//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++ (supporting code)
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

#pragma once

// helpers shared by the unit-json_write*.cpp files, which are split to keep every
// object file small enough for the MinGW assembler ("file too big": the names of
// its sections must not take more than 10 MB)

#include <nlohmann/json.hpp>

#include <exception> // exception
#include <string> // string
#include <type_traits> // is_same

namespace json_write_test
{
// the generated functions and the test helpers have external linkage on purpose, as in user code
// NOLINTBEGIN(misc-use-internal-linkage)
struct Inner
{
    std::string s = "inner";
    double d = 1.5;
};
NLOHMANN_JSON_TYPE(Inner, s, d)

// Json::write(t), with sorted keys for json (whose dump() sorts them)
template<typename Json, typename T>
std::string written(const T& t)
{
    const std::string s = Json::write(t);
    return std::is_same<Json, nlohmann::ordered_json>::value ? s : nlohmann::json::parse(s).dump();
}

#if !defined(JSON_NOEXCEPTION)
template<typename Json, typename T>
std::string write_or_exception(const T& t)
{
    try
    {
        return Json::write(t);
    }
    catch (const std::exception& e)
    {
        return std::string("EXC ") + e.what();
    }
}
template<typename Json, typename T>
std::string dump_or_exception(const T& t)
{
    try
    {
        return Json(t).dump();
    }
    catch (const std::exception& e)
    {
        return std::string("EXC ") + e.what();
    }
}
#endif
// NOLINTEND(misc-use-internal-linkage)
}  // namespace json_write_test
