//     __ _____ _____ _____
//  __|  |   __|     |   | |  JSON for Modern C++
// |  |  |__   |  |  | | | |  version 3.12.0
// |_____|_____|_____|_|___|  https://github.com/nlohmann/json
//
// SPDX-FileCopyrightText: 2013-2026 Niels Lohmann <https://nlohmann.me>
// SPDX-License-Identifier: MIT

/****************************************************************************\
 * Note on documentation: The source files contain links to the online      *
 * documentation of the public API at https://json.nlohmann.me. This URL    *
 * contains the most recent documentation and should also be applicable to  *
 * previous versions; documentation for deprecated functions is not         *
 * removed, but marked deprecated. See "Generate documentation" section in  *
 * file docs/README.md.                                                     *
\****************************************************************************/

#ifndef INCLUDE_NLOHMANN_JSON_HPP_
#define INCLUDE_NLOHMANN_JSON_HPP_

#include <algorithm> // all_of, find, for_each, lower_bound, none_of, sort
#include <array> // array
#include <cmath> // isnan
#include <cstddef> // nullptr_t, ptrdiff_t, size_t
#include <cstdint> // uint8_t
#include <functional> // hash, less
#include <initializer_list> // initializer_list
#ifndef JSON_NO_IO
    #include <iosfwd> // istream, ostream
#endif  // JSON_NO_IO
#include <iterator> // make_move_iterator, random_access_iterator_tag
#include <limits> // numeric_limits
#include <map> // map
#include <memory> // unique_ptr
#include <set> // swap, operator!=
#include <stdexcept> // length_error
#include <string> // string, stoi, to_string
#include <type_traits> // enable_if_t, is_same, is_scalar, ...
#include <unordered_map> // swap (for the from_json(..., std::unordered_map&) overload)
#include <utility> // declval, forward, move, pair, swap
#include <vector> // vector

// keep: json.hpp's own basic_json<> default template arguments need the complete definition of
// each of these, not only the forward declarations from json_fwd.hpp, so IWYU's suggestion to
// drop them (nothing in this file otherwise names the type) would break every downstream
// translation unit that relies on basic_json<>'s defaults actually being usable.
// export: client code names what these headers declare (nlohmann::json and ordered_json from
// json_fwd.hpp, adl_serializer for specializations, json_ref behind brace initialization, the
// NLOHMANN_DEFINE_* and NLOHMANN_JSON_NAMESPACE_* macros, and the literals at the end of this file), and include analyzers must
// attribute it to this header, not tell clients to include the internal ones (issue #5812).
// tests/iwyu_consumer checks this.
#include <nlohmann/adl_serializer.hpp> // IWYU pragma: export
#include <nlohmann/byte_container_with_subtype.hpp>
#include <nlohmann/detail/abi_config.hpp>
#include <nlohmann/detail/abi_macros.hpp> // IWYU pragma: export
#include <nlohmann/detail/bit_ops.hpp>
#include <nlohmann/detail/conversions/from_json.hpp> // IWYU pragma: keep
#include <nlohmann/detail/conversions/to_json.hpp> // IWYU pragma: keep
#include <nlohmann/detail/exceptions.hpp> // IWYU pragma: export
#include <nlohmann/detail/hash.hpp>
#include <nlohmann/detail/input/binary_reader.hpp>
#include <nlohmann/detail/input/contiguous_parser.hpp>
#include <nlohmann/detail/input/input_adapters.hpp>
#include <nlohmann/detail/input/json_sax.hpp>
#include <nlohmann/detail/input/lexer.hpp>
#include <nlohmann/detail/input/parser.hpp>
#include <nlohmann/detail/iterators/internal_iterator.hpp>
#include <nlohmann/detail/iterators/iter_impl.hpp>
#include <nlohmann/detail/iterators/iteration_proxy.hpp>
#include <nlohmann/detail/iterators/json_reverse_iterator.hpp>
#include <nlohmann/detail/iterators/primitive_iterator.hpp>
#include <nlohmann/detail/json_custom_base_class.hpp>
#include <nlohmann/detail/json_pointer.hpp>
#include <nlohmann/detail/json_ref.hpp> // IWYU pragma: export
#include <nlohmann/detail/macro_scope.hpp> // IWYU pragma: export
#include <nlohmann/detail/meta/detected.hpp>
#include <nlohmann/detail/string_concat.hpp>
#include <nlohmann/detail/string_escape.hpp>
#include <nlohmann/detail/string_utils.hpp>
#include <nlohmann/detail/meta/cpp_future.hpp>
#include <nlohmann/detail/meta/type_traits.hpp>
#include <nlohmann/detail/output/binary_writer.hpp>
#include <nlohmann/detail/output/output_adapters.hpp>
#include <nlohmann/detail/output/serializer.hpp>
#include <nlohmann/detail/recursion_depth_limit.hpp>
#include <nlohmann/detail/value_t.hpp>
#include <nlohmann/json_fwd.hpp> // IWYU pragma: export
#include <nlohmann/ordered_map.hpp> // IWYU pragma: keep
#include <nlohmann/thirdparty/hedley/hedley.hpp>

#if defined(JSON_HAS_CPP_17)
    #if JSON_HAS_STATIC_RTTI
        #include <any>
    #endif
    #include <string_view>
#endif

#if JSON_HAS_STD_FORMAT
    #include <format> // format_parse_context, format_context, formatter, format_error
#endif

/*!
@brief namespace for Niels Lohmann
@see https://github.com/nlohmann
@since version 1.0.0
*/
NLOHMANN_JSON_NAMESPACE_BEGIN

namespace detail
{
// Trait to detect std::optional<T> specializations. It is defined here rather
// than in type_traits.hpp so that adding the <optional> include does not change
// the include order of the C++20 module's global module fragment (the include
// is already pulled in by the conversion headers above); see src/modules/json.cppm.
template<typename>
struct is_std_optional : std::false_type {};

#ifdef JSON_HAS_CPP_17
template<typename T>
struct is_std_optional<std::optional<T>> : std::true_type {};
#endif
}  // namespace detail

/*!
@brief a class to store JSON values

@internal
@invariant The member variables @a m_data.m_value and @a m_data.m_type have
the following relationship:
- If `m_data.m_type == value_t::object`, then `m_data.m_value.object != nullptr`.
- If `m_data.m_type == value_t::array`, then `m_data.m_value.array != nullptr`.
- If `m_data.m_type == value_t::string`, then `m_data.m_value.string != nullptr`.
- If `m_data.m_type == value_t::binary`, then `m_data.m_value.binary != nullptr`.
The invariants are checked by member function assert_invariant().

@note ObjectType trick from https://stackoverflow.com/a/9860911
@endinternal

@since version 1.0.0

@nosubgrouping
*/
NLOHMANN_BASIC_JSON_TPL_DECLARATION
class basic_json // NOLINT(cppcoreguidelines-special-member-functions,hicpp-special-member-functions)
    : public ::nlohmann::detail::json_base_class<CustomBaseClass>
{
  private:
    template<detail::value_t> friend struct detail::external_constructor;

    template<typename>
    friend class ::nlohmann::json_pointer;
    // can be restored when json_pointer backwards compatibility is removed
    // friend ::nlohmann::json_pointer<StringType>;

    template<typename BasicJsonType, typename InputType, bool DiscardValues>
    friend class ::nlohmann::detail::parser;
    friend ::nlohmann::detail::serializer<basic_json>;
    template<typename BasicJsonType>
    friend class ::nlohmann::detail::iter_impl;
    template<typename BasicJsonType, typename CharType, typename OutputSinkType>
    friend class ::nlohmann::detail::binary_writer;
    template<typename BasicJsonType, typename InputType, typename SAX>
    friend class ::nlohmann::detail::binary_reader;
    template<typename BasicJsonType, typename InputAdapterType, bool Collect, typename LexerType>
    friend class ::nlohmann::detail::json_sax_dom_parser;
    template<typename BasicJsonType, typename InputAdapterType>
    friend class ::nlohmann::detail::json_sax_dom_binary_parser;
    template<typename BasicJsonType, typename InputAdapterType>
    friend class ::nlohmann::detail::json_sax_dom_callback_parser;
#if JSON_DIAGNOSTIC_POSITIONS
    friend struct ::nlohmann::detail::diagnostic_positions;
#endif
    friend class ::nlohmann::detail::exception;

    /// workaround type for MSVC
    using basic_json_t = NLOHMANN_BASIC_JSON_TPL;

  JSON_PRIVATE_UNLESS_TESTED:
    // convenience aliases for types residing in namespace detail;
    using lexer = ::nlohmann::detail::lexer_base<basic_json>;

    template<typename InputAdapterType>
    static ::nlohmann::detail::parser<basic_json, InputAdapterType> parser(
        InputAdapterType adapter,
        detail::parser_callback_t<basic_json>cb = nullptr,
        const bool allow_exceptions = true,
        const bool ignore_comments = false,
        const bool ignore_trailing_commas = false
    )
    {
        return ::nlohmann::detail::parser<basic_json, InputAdapterType>(std::move(adapter),
               std::move(cb), allow_exceptions, ignore_comments, ignore_trailing_commas);
    }

  private:
    template<typename BasicJsonType>
    using iter_impl = ::nlohmann::detail::iter_impl<BasicJsonType>;
    template<typename Iterator>
    using iteration_proxy = ::nlohmann::detail::iteration_proxy<Iterator>;
    template<typename Base> using json_reverse_iterator = ::nlohmann::detail::json_reverse_iterator<Base>;

    template<typename InputType>
    using binary_reader = ::nlohmann::detail::binary_reader<basic_json, InputType>;
    template<typename CharType> using binary_writer = ::nlohmann::detail::binary_writer<basic_json, CharType>;
    // binary_writer over a concrete (non-virtual) sink appending into a std::vector,
    // used by the vector-returning to_* overloads
    template<typename CharType> using vector_binary_writer =
        ::nlohmann::detail::binary_writer<basic_json, CharType, ::nlohmann::detail::output_vector_sink<CharType>>;
    template<typename CharType> static vector_binary_writer<CharType> vector_writer(
        std::vector<CharType>& v, const ::nlohmann::detail::error_handler_t error_handler = ::nlohmann::detail::binary_writer_default_error_handler())
    {
        return vector_binary_writer<CharType>(::nlohmann::detail::output_vector_sink<CharType>(v), error_handler);
    }

  JSON_PRIVATE_UNLESS_TESTED:
    using serializer = ::nlohmann::detail::serializer<basic_json>;

  public:
    using value_t = detail::value_t;
    /// JSON Pointer, see @ref nlohmann::json_pointer
    using json_pointer = ::nlohmann::json_pointer<StringType>;
    template<typename T, typename SFINAE>
    using json_serializer = JSONSerializer<T, SFINAE>;
    /// how to treat decoding errors
    using error_handler_t = detail::error_handler_t;
    /// how to treat CBOR tags
    using cbor_tag_handler_t = detail::cbor_tag_handler_t;
    /// how to encode BJData
    using bjdata_version_t = detail::bjdata_version_t;
    /// base class used to inject custom functionality into each instance of basic_json
    /// @sa https://json.nlohmann.me/api/basic_json/json_base_class_t/
    using json_base_class_t = ::nlohmann::detail::json_base_class<CustomBaseClass>;
    /// helper type for initializer lists of basic_json values
    using initializer_list_t = std::initializer_list<detail::json_ref<basic_json>>;

    using input_format_t = detail::input_format_t;
    /// SAX interface type, see @ref nlohmann::json_sax
    using json_sax_t = json_sax<basic_json>;

    ////////////////////////////////////////////////////////////////////////////////
    // utility templates to create a json type with different template parameters //
    ////////////////////////////////////////////////////////////////////////////////

    /// Json type using a different type for storing objects
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<template<typename, typename, typename...> class ObjectType2>
    using with_object_t = basic_json<ObjectType2, ArrayType, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using a different type for storing arrays
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<template<typename, typename...> class ArrayType2>
    using with_array_t =  basic_json<ObjectType, ArrayType2, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using a different type for storing strings
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<class StringType2>
    using with_string_t =  basic_json<ObjectType, ArrayType, StringType2, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using a different type for storing booleans
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<class BooleanType2>
    using with_boolean_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType2,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using different types for storing signed and unsigned integers
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<class NumberIntegerType2, class NumberUnsignedType2>
    using with_integers_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType,
          NumberIntegerType2, NumberUnsignedType2, NumberFloatType, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using a different type for storing floating point numbers
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<class NumberFloatType2>
    using with_float_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType2, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using a different type as base allocator
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<template<typename> class AllocatorType2>
    using with_allocator_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType2, JSONSerializer, BinaryType, CustomBaseClass>;

    /// Json type using a different type as json serializer
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<template<typename, typename = void> class JSONSerializer2>
    using with_json_serializer_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer2, BinaryType, CustomBaseClass>;

    /// Json type using a different type for storing binary data
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<class BinaryType2>
    using with_binary_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer, BinaryType2, CustomBaseClass>;

    /// Json type using a different type as base class
    /// @sa https://json.nlohmann.me/api/basic_json/with_t/
    template<class CustomBaseClass2>
    using with_base_class_t =  basic_json<ObjectType, ArrayType, StringType, BooleanType,
          NumberIntegerType, NumberUnsignedType, NumberFloatType, AllocatorType, JSONSerializer, BinaryType, CustomBaseClass2>;

    ////////////////
    // exceptions //
    ////////////////

    /// @name exceptions
    /// Classes to implement user-defined exceptions.
    /// @{

    using exception = detail::exception;
    using parse_error = detail::parse_error;
    using invalid_iterator = detail::invalid_iterator;
    using type_error = detail::type_error;
    using out_of_range = detail::out_of_range;
    using other_error = detail::other_error;

    /// @}

    /////////////////////
    // container types //
    /////////////////////

    /// @name container types
    /// The canonic container types to use @ref basic_json like any other STL
    /// container.
    /// @{

    /// the type of elements in a basic_json container
    using value_type = basic_json;

    /// the type of an element reference
    using reference = value_type&;
    /// the type of an element const reference
    using const_reference = const value_type&;

    /// a type to represent differences between iterators
    using difference_type = std::ptrdiff_t;
    /// a type to represent container sizes
    using size_type = std::size_t;

    /// the allocator type
    using allocator_type = AllocatorType<basic_json>;

    /// the type of an element pointer
    using pointer = typename std::allocator_traits<allocator_type>::pointer;
    /// the type of an element const pointer
    using const_pointer = typename std::allocator_traits<allocator_type>::const_pointer;

    /// an iterator for a basic_json container
    using iterator = iter_impl<basic_json>;
    /// a const iterator for a basic_json container
    using const_iterator = iter_impl<const basic_json>;
    /// a reverse iterator for a basic_json container
    using reverse_iterator = json_reverse_iterator<typename basic_json::iterator>;
    /// a const reverse iterator for a basic_json container
    using const_reverse_iterator = json_reverse_iterator<typename basic_json::const_iterator>;

    /// @}

    /// @brief returns the allocator associated with the container
    /// @sa https://json.nlohmann.me/api/basic_json/get_allocator/
    static allocator_type get_allocator()
    {
        return allocator_type();
    }

    /// @brief returns version information on the library
    /// @sa https://json.nlohmann.me/api/basic_json/meta/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json meta()
    {
        basic_json result;

        result["copyright"] = "(C) 2013-2026 Niels Lohmann";
        result["name"] = "JSON for Modern C++";
        result["url"] = "https://github.com/nlohmann/json";
        result["version"]["string"] =
            detail::concat<string_t>(detail::to_string<string_t>(static_cast<std::size_t>(NLOHMANN_JSON_VERSION_MAJOR)), '.',
                                     detail::to_string<string_t>(static_cast<std::size_t>(NLOHMANN_JSON_VERSION_MINOR)), '.',
                                     detail::to_string<string_t>(static_cast<std::size_t>(NLOHMANN_JSON_VERSION_PATCH)));
        result["version"]["major"] = NLOHMANN_JSON_VERSION_MAJOR;
        result["version"]["minor"] = NLOHMANN_JSON_VERSION_MINOR;
        result["version"]["patch"] = NLOHMANN_JSON_VERSION_PATCH;

#ifdef _WIN32
        result["platform"] = "win32";
#elif defined __linux__
        result["platform"] = "linux";
#elif defined __APPLE__
        result["platform"] = "apple";
#elif defined __unix__
        result["platform"] = "unix";
#else
        result["platform"] = "unknown";
#endif

#if defined(__ICC) || defined(__INTEL_COMPILER)
        result["compiler"] = {{"family", "icc"}, {"version", __INTEL_COMPILER}};
#elif defined(__clang__)
        result["compiler"] = {{"family", "clang"}, {"version", __clang_version__}};
#elif defined(__GNUC__) || defined(__GNUG__)
        result["compiler"] = {{"family", "gcc"}, {"version", detail::concat<string_t>(
                    detail::to_string<string_t>(static_cast<std::size_t>(__GNUC__)), '.', // LCOV_EXCL_LINE
                    detail::to_string<string_t>(static_cast<std::size_t>(__GNUC_MINOR__)), '.',
                    detail::to_string<string_t>(static_cast<std::size_t>(__GNUC_PATCHLEVEL__)))
            }
        };
#elif defined(__HP_aCC)
        result["compiler"] = {{"family", "hp"}, {"version", __HP_aCC}};
#elif defined(__IBMCPP__)
        result["compiler"] = {{"family", "ilecpp"}, {"version", __IBMCPP__}};
#elif defined(_MSC_VER)
        result["compiler"] = {{"family", "msvc"}, {"version", _MSC_VER}};
#elif defined(__PGI)
        result["compiler"] = {{"family", "pgcpp"}, {"version", __PGI}};
#elif defined(__SUNPRO_CC)
        result["compiler"] = {{"family", "sunpro"}, {"version", __SUNPRO_CC}};
#else
        result["compiler"] = {{"family", "unknown"}, {"version", "unknown"}};
#endif

#if defined(_MSVC_LANG)
        result["compiler"]["c++"] = detail::to_string<string_t>(static_cast<std::size_t>(_MSVC_LANG));
#elif defined(__cplusplus)
        result["compiler"]["c++"] = detail::to_string<string_t>(static_cast<std::size_t>(__cplusplus));
#else
        result["compiler"]["c++"] = "unknown";
#endif
        return result;
    }

    ///////////////////////////
    // JSON value data types //
    ///////////////////////////

    /// @name JSON value data types
    /// The data types to store a JSON value. These types are derived from
    /// the template arguments passed to class @ref basic_json.
    /// @{

    /// @brief default object key comparator type
    /// The actual object key comparator type (@ref object_comparator_t) may be
    /// different.
    /// @sa https://json.nlohmann.me/api/basic_json/default_object_comparator_t/
#if defined(JSON_HAS_CPP_14)
    // use of transparent comparator avoids unnecessary repeated construction of temporaries
    // in functions involving lookup by key with types other than object_t::key_type (aka. StringType)
    using default_object_comparator_t = std::less<>;
#else
    using default_object_comparator_t = std::less<StringType>;
#endif

    /// @brief a type for an object
    /// @sa https://json.nlohmann.me/api/basic_json/object_t/
    using object_t = ObjectType<StringType,
          basic_json,
          default_object_comparator_t,
          AllocatorType<std::pair<const StringType,
          basic_json>>>;

    /// @brief a type for an array
    /// @sa https://json.nlohmann.me/api/basic_json/array_t/
    using array_t = ArrayType<basic_json, AllocatorType<basic_json>>;

    /// @brief a type for a string
    /// @sa https://json.nlohmann.me/api/basic_json/string_t/
    using string_t = StringType;

    /// @brief a type for a boolean
    /// @sa https://json.nlohmann.me/api/basic_json/boolean_t/
    using boolean_t = BooleanType;

    /// @brief a type for a number (integer)
    /// @sa https://json.nlohmann.me/api/basic_json/number_integer_t/
    using number_integer_t = NumberIntegerType;

    /// @brief a type for a number (unsigned)
    /// @sa https://json.nlohmann.me/api/basic_json/number_unsigned_t/
    using number_unsigned_t = NumberUnsignedType;

    /// @brief a type for a number (floating-point)
    /// @sa https://json.nlohmann.me/api/basic_json/number_float_t/
    using number_float_t = NumberFloatType;

    /// @brief a type for a packed binary type
    /// @sa https://json.nlohmann.me/api/basic_json/binary_t/
    using binary_t = nlohmann::byte_container_with_subtype<BinaryType>;

    /// @brief object key comparator type
    /// @sa https://json.nlohmann.me/api/basic_json/object_comparator_t/
    using object_comparator_t = detail::actual_object_comparator_t<basic_json>;

    /// @}

    // Two template parameter requirements that would otherwise be silently
    // violated: neither produces a diagnostic of its own, and both corrupt
    // values rather than failing.

    static_assert(sizeof(typename BinaryType::value_type) == 1,
                  "BinaryType::value_type must be exactly one byte wide, "
                  "because the binary readers and writers reinterpret the container's storage as raw bytes");

    static_assert(sizeof(NumberUnsignedType) >= sizeof(NumberIntegerType),
                  "NumberUnsignedType must be at least as wide as NumberIntegerType, "
                  "because it has to hold the absolute value of every NumberIntegerType value");

    // NumberUnsignedType may be the same type as NumberIntegerType (#2573), but
    // a repeated NumberFloatType would give overloads that collide, so it gets
    // a readable diagnostic instead.
    static_assert(!std::is_same<NumberFloatType, NumberIntegerType>::value && !std::is_same<NumberFloatType, NumberUnsignedType>::value,
                  "NumberFloatType must be a different type than NumberIntegerType and NumberUnsignedType");

  private:

    /// the kind a value of kind @a t is stored as: if number_unsigned_t is the
    /// same type as number_integer_t, every integer is stored as number_integer
    /// (#2573); every other kind is stored as itself
    static constexpr value_t stored_kind(const value_t t) noexcept
    {
        return (std::is_same<number_integer_t, number_unsigned_t>::value && t == value_t::number_unsigned) ? value_t::number_integer : t;
    }

    /// helper for exception-safe object creation
    template<typename T, typename... Args>
    JSON_HEDLEY_RETURNS_NON_NULL
    static T* create(Args&& ... args)
    {
        AllocatorType<T> alloc;
        using AllocatorTraits = std::allocator_traits<AllocatorType<T>>;

        auto deleter = [&](T * obj)
        {
            AllocatorTraits::deallocate(alloc, obj, 1);
        };
        std::unique_ptr<T, decltype(deleter)> obj(AllocatorTraits::allocate(alloc, 1), deleter);
        AllocatorTraits::construct(alloc, obj.get(), std::forward<Args>(args)...);
        JSON_ASSERT(obj);
        return obj.release();
    }

    ////////////////////////
    // JSON value storage //
    ////////////////////////

  JSON_PRIVATE_UNLESS_TESTED:
    // the type and value of a basic_json without its base class (defined
    // below); the destruction helpers of json_value use it as a stand-in
    struct data;

    /*!
    @brief a JSON value

    The actual storage for a JSON value of the @ref basic_json class. This
    union combines the different storage types for the JSON value types
    defined in @ref value_t.

    JSON type | value_t type    | used type
    --------- | --------------- | ------------------------
    object    | object          | pointer to @ref object_t
    array     | array           | pointer to @ref array_t
    string    | string          | pointer to @ref string_t
    boolean   | boolean         | @ref boolean_t
    number    | number_integer  | @ref number_integer_t
    number    | number_unsigned | @ref number_unsigned_t
    number    | number_float    | @ref number_float_t
    binary    | binary          | pointer to @ref binary_t
    null      | null            | *no value is stored*

    @note Variable-length types (objects, arrays, strings, and binary
    values) are stored as pointers. The size of the union should not exceed
    64 bits if the default value types are used.

    @since version 1.0.0
    */
    union json_value
    {
        /// object (stored with pointer to save storage)
        object_t* object;
        /// array (stored with pointer to save storage)
        array_t* array;
        /// string (stored with pointer to save storage)
        string_t* string;
        /// binary (stored with pointer to save storage)
        binary_t* binary;
        /// boolean
        boolean_t boolean;
        /// number (integer)
        number_integer_t number_integer;
        /// number (unsigned integer)
        number_unsigned_t number_unsigned;
        /// number (floating-point)
        number_float_t number_float;

        /// default constructor (for null values)
        json_value() = default;
        /// constructor for booleans
        json_value(boolean_t v) noexcept : boolean(v) {}
        /// constructor for numbers (integer)
        json_value(number_integer_t v) noexcept : number_integer(v) {}
        /// constructor for numbers (unsigned); takes a placeholder if number_unsigned_t is number_integer_t
        json_value(detail::number_unsigned_overload_type<NumberIntegerType, NumberUnsignedType> v) noexcept : number_unsigned(v) {}
        /// constructor for numbers (floating-point)
        json_value(number_float_t v) noexcept : number_float(v) {}
        /// constructor for empty values of a given type
        json_value(value_t t)
        {
            switch (t)
            {
                case value_t::object:
                case value_t::array:
                case value_t::string:
                case value_t::binary:
                {
                    // allocating: kept out of line, so the scalar cases below inline
                    init_owned(t);
                    break;
                }

                case value_t::boolean:
                {
                    boolean = static_cast<boolean_t>(false);
                    break;
                }

                case value_t::number_integer:
                {
                    number_integer = static_cast<number_integer_t>(0);
                    break;
                }

                case value_t::number_unsigned:
                {
                    number_unsigned = static_cast<number_unsigned_t>(0);
                    break;
                }

                case value_t::number_float:
                {
                    number_float = static_cast<number_float_t>(0.0);
                    break;
                }

                case value_t::null:
                {
                    object = nullptr;  // silence warning, see #821
                    break;
                }

                case value_t::discarded:
                default:
                {
                    object = nullptr;  // silence warning, see #821
                    if (JSON_HEDLEY_UNLIKELY(t == value_t::null))
                    {
                        detail::throw_literal<other_error>(detail::exception_id::internal_error, "961c151d2e87f2686a955a9be24d316f1362bf21 3.12.0", nullptr); // LCOV_EXCL_LINE
                    }
                    break;
                }
            }
        }

        JSON_HEDLEY_NEVER_INLINE
        void init_owned(value_t t)
        {
            switch (t)
            {
                case value_t::object:
                    object = create<object_t>();
                    break;
                case value_t::array:
                    array = create<array_t>();
                    break;
                case value_t::string:
                    string = create<string_t>("");
                    break;
                case value_t::binary:
                    binary = create<binary_t>();
                    break;
                case value_t::null: // LCOV_EXCL_LINE
                case value_t::boolean:
                case value_t::number_integer:
                case value_t::number_unsigned:
                case value_t::number_float:
                case value_t::discarded:
                default:
                    break; // LCOV_EXCL_LINE
            }
        }

        /// constructor for strings
        json_value(const string_t& value) : string(create<string_t>(value)) {}

        /// constructor for rvalue strings
        json_value(string_t&& value) : string(create<string_t>(std::move(value))) {}

        /// constructor for objects
        json_value(const object_t& value) : object(create<object_t>(value)) {}

        /// constructor for rvalue objects
        json_value(object_t&& value) : object(create<object_t>(std::move(value))) {}

        /// constructor for arrays
        json_value(const array_t& value) : array(create<array_t>(value)) {}

        /// constructor for rvalue arrays
        json_value(array_t&& value) : array(create<array_t>(std::move(value))) {}

        /// constructor for binary arrays
        json_value(const typename binary_t::container_type& value) : binary(create<binary_t>(value)) {}

        /// constructor for rvalue binary arrays
        json_value(typename binary_t::container_type&& value) : binary(create<binary_t>(std::move(value))) {}

        /// constructor for binary arrays (internal type)
        json_value(const binary_t& value) : binary(create<binary_t>(value)) {}

        /// constructor for rvalue binary arrays (internal type)
        json_value(binary_t&& value) : binary(create<binary_t>(std::move(value))) {}

        /// constructors taking ownership of an already created value
        explicit json_value(string_t* value) noexcept : string(value) {}
        explicit json_value(object_t* value) noexcept : object(value) {}
        explicit json_value(array_t* value) noexcept : array(value) {}

private:
        // raw, allocation-free transfer of the type and value from src to
        // dst: no set_parents()/assert_invariant() (the former is
        // O(#children) per call under JSON_DIAGNOSTICS, which would make the
        // walk below quadratic); dst takes ownership, src is left as
        // value_t::null.
        static void take(data& dst, data& src) noexcept
        {
            dst.m_type = src.m_type;
            dst.m_value = src.m_value;
            src.m_type = value_t::null;
        }

        // true if v is not an array/object, or is an already-empty one
        static bool has_no_children(const data& v) noexcept
        {
            if (v.m_type == value_t::array)
            {
                return v.m_value.array->empty();
            }
            if (v.m_type == value_t::object)
            {
                return v.m_value.object->empty();
            }
            return true;
        }

        // true if no child of the non-empty array/object v has children of
        // its own, i.e. v can be freed in one go (its destructor then
        // destroys scalars and empty containers only, so it recurses at most
        // one level deep); stops at the first structured child it meets
        static bool all_children_leaves(const data& v) noexcept
        {
            // array_t only needs forward iterators (see custom_array_type)
            if (v.m_type == value_t::array)
            {
                const auto& a = *v.m_value.array;
                return std::all_of(a.begin(), a.end(), [](const basic_json & el)
                {
                    return has_no_children(el.m_data);
                });
            }
            const auto& o = *v.m_value.object;
            return std::all_of(o.begin(), o.end(), [](const typename object_t::value_type & el)
            {
                return has_no_children(el.second.m_data);
            });
        }

        // The walk in destroy_container() may take the children of a
        // container in any order, as long as it picks the same child again
        // while that container is not modified in between. Arrays and
        // objects with bidirectional iterators (std::map, ordered_map, ...)
        // use their last child, which a vector-based container can remove
        // in O(1). ObjectType only needs forward iterators, though (e.g.
        // std::unordered_map), so other objects use their first child.
        template<typename ObjectType_>
        static typename ObjectType_::iterator walk_child_it(ObjectType_& o, std::bidirectional_iterator_tag /*unused*/)
        {
            return std::prev(o.end());
        }

        template<typename ObjectType_>
        static typename ObjectType_::iterator walk_child_it(ObjectType_& o, std::forward_iterator_tag /*unused*/)
        {
            return o.begin();
        }

        template<typename ObjectType_>
        static typename ObjectType_::iterator walk_child_it(ObjectType_& o)
        {
            JSON_ASSERT(!o.empty());
            return walk_child_it(o, typename std::iterator_traits<typename ObjectType_::iterator>::iterator_category());
        }

        // the child of a non-empty array/object v that the walk in
        // destroy_container() continues with (see walk_child_it() above)
        static data& walk_child(data& v)
        {
            if (v.m_type == value_t::array)
            {
                return v.m_value.array->back().m_data;
            }
            JSON_ASSERT(v.m_type == value_t::object);
            return walk_child_it(*v.m_value.object)->second.m_data;
        }

        // removes walk_child(v) from a non-empty array/object v; this never
        // allocates, and since it is only ever called when that child is a
        // scalar or an already-empty array/object, destroying it never
        // recurses more than one level deep (see destroy() below)
        static void pop_walk_child(data& v)
        {
            if (v.m_type == value_t::array)
            {
                v.m_value.array->pop_back();
            }
            else
            {
                JSON_ASSERT(v.m_type == value_t::object);
                v.m_value.object->erase(walk_child_it(*v.m_value.object));
            }
        }

        // deallocates the array/object held by v, which is either empty or
        // holds only scalars and empty containers (so its destructor
        // recurses at most one level deep); this is the same allocator-based
        // free the old recursive implementation used, just factored out so
        // every level of the walk in destroy() can share it
        static void free_container(data& v) noexcept
        {
            JSON_ASSERT(has_no_children(v) || all_children_leaves(v));
            if (v.m_type == value_t::array)
            {
                AllocatorType<array_t> alloc;
                std::allocator_traits<decltype(alloc)>::destroy(alloc, v.m_value.array);
                std::allocator_traits<decltype(alloc)>::deallocate(alloc, v.m_value.array, 1);
            }
            else
            {
                JSON_ASSERT(v.m_type == value_t::object);
                AllocatorType<object_t> alloc;
                std::allocator_traits<decltype(alloc)>::destroy(alloc, v.m_value.object);
                std::allocator_traits<decltype(alloc)>::deallocate(alloc, v.m_value.object, 1);
            }
            v.m_type = value_t::null; // avoid a double free if v is later destructed
        }

public:
        template<typename T>
        static void destroy_pointer(T*& ptr) noexcept
        {
            if (ptr == nullptr)
            {
                // not initialized (e.g., due to exception in the ctor)
                return;
            }
            AllocatorType<T> alloc;
            std::allocator_traits<decltype(alloc)>::destroy(alloc, ptr);
            std::allocator_traits<decltype(alloc)>::deallocate(alloc, ptr, 1);
        }

        // t must be value_t::array or value_t::object
        void destroy_container(value_t t) noexcept
        {
            if (
                (t == value_t::object && object == nullptr) ||
                (t == value_t::array && array == nullptr)
            )
            {
                // not initialized (e.g., due to exception in the ctor)
                return;
            }

            // This json_value is not itself a basic_json, so the top-level
            // container is first moved into a local stand-in ("cur"); a
            // default-constructed data has a null pointer in its m_value
            // (see data::m_value's initializer), so swapping it with *this
            // leaves this union's own pointer null, and it is never looked
            // at or freed a second time. The stand-ins are data, not
            // basic_json, so that destroying a value never constructs a
            // CustomBaseClass, whose constructor may allocate (#5995).
            data cur;
            cur.m_type = t;
            std::swap(cur.m_value, *this);

            destroy_bounded(cur, 0);
        }

        // Destroy the array/object v, whose children are destroyed first.
        // The first recursion_depth_limit() levels are destroyed by plain
        // recursion, which is the fastest way and cannot throw; anything
        // nested deeper is handed to destroy_walk(), which uses no call stack.
        static void destroy_bounded(data& v, std::size_t depth) noexcept
        {
            if (JSON_HEDLEY_UNLIKELY(depth >= detail::recursion_depth_limit()))
            {
                destroy_walk(v);
                return;
            }

            if (v.m_type == value_t::array)
            {
                for (auto& child : *v.m_value.array)
                {
                    if (child.m_data.m_type == value_t::array || child.m_data.m_type == value_t::object)
                    {
                        destroy_bounded(child.m_data, depth + 1);
                    }
                }
            }
            else
            {
                for (auto& child : *v.m_value.object)
                {
                    if (child.second.m_data.m_type == value_t::array || child.second.m_data.m_type == value_t::object)
                    {
                        destroy_bounded(child.second.m_data, depth + 1);
                    }
                }
            }

            // only leaves and already destroyed (null) children remain
            free_container(v);
        }

        // Destroy the tree below top without recursing per nesting level and
        // without any heap allocation: a heap-allocated flattening
        // stack (the previous implementation) can itself throw
        // bad_alloc, which would escape this noexcept destructor and
        // terminate the program (#5135).
        //
        // Instead, walk down a chain of children (always the one
        // walk_child() picks), reversing links as we go: cur is the
        // container currently being emptied, and prev is its parent
        // (value_t::null when there is none). Each parent's
        // walk_child() slot doubles as storage for that parent's own
        // parent link while we are below it, so no extra memory is
        // needed; the parent is not modified meanwhile, so
        // walk_child() finds that same slot again on the way up. We
        // only ever remove a child once it is a scalar or an empty
        // array/object, which neither allocates nor recurses more
        // than one level deep.
        //
        // Like destroy_container(), the walk keeps the containers it
        // holds in data stand-ins (cur, prev, gp, tmp), which never
        // construct a CustomBaseClass.
        static void destroy_walk(data& top) noexcept
        {
            data cur;
            take(cur, top);

            data prev; // value_t::null: no parent

            // true right after cur was entered: its children have not been
            // looked at yet. If none of them has children of its own, cur is
            // freed in one go instead of child by child; this is tried once
            // per container, so the walk stays linear.
            bool fresh = true;

            while (true)
            {
                const bool fresh_now = fresh;
                fresh = false;
                if (has_no_children(cur) || (fresh_now && all_children_leaves(cur)))
                {
                    if (prev.m_type == value_t::null)
                    {
                        free_container(cur);
                        return; // back at the top with nothing left to do
                    }

                    // ascend: detach the grandparent link from prev's
                    // walk_child() slot, drop that (now null) slot, free cur
                    // (it is empty), then move up one level
                    data gp;
                    take(gp, walk_child(prev));
                    pop_walk_child(prev);

                    free_container(cur);

                    take(cur, prev);
                    take(prev, gp);
                    continue;
                }

                data& cur_child_ref = walk_child(cur);

                if (has_no_children(cur_child_ref))
                {
                    // scalar, or already-empty array/object
                    pop_walk_child(cur);
                    continue;
                }

                // descend into the non-empty child, reversing the
                // link: its slot takes over prev, and the child becomes
                // the new cur
                data tmp;
                take(tmp, cur_child_ref);
                take(cur_child_ref, prev);
                take(prev, cur);
                take(cur, tmp);
                fresh = true;
            }
        }

        // keep the check whether t owns memory inline so destroying a scalar
        // is a compare and a branch, and leave the actual work to an
        // out-of-line function
        void destroy(value_t t)
        {
            if (JSON_HEDLEY_UNLIKELY(detail::owns_memory(t)))
            {
                destroy_owned(t);
            }
        }

        JSON_HEDLEY_NEVER_INLINE void destroy_owned(value_t t)
        {
            switch (t)
            {
                case value_t::string:
                    destroy_pointer(string);
                    break;

                case value_t::binary:
                    destroy_pointer(binary);
                    break;

                case value_t::object:
                case value_t::array:
                    destroy_container(t);
                    break;

                case value_t::null: // LCOV_EXCL_LINE
                case value_t::boolean:
                case value_t::number_integer:
                case value_t::number_unsigned:
                case value_t::number_float:
                case value_t::discarded:
                default:
                    break; // LCOV_EXCL_LINE
            }
        }
    };

  private:
    /*!
    @brief checks the class invariants

    This function asserts the class invariants. It needs to be called at the
    end of every constructor to make sure that created objects respect the
    invariant. Furthermore, it has to be called each time the type of a JSON
    value is changed, because the invariant expresses a relationship between
    @a m_data.m_type and @a m_data.m_value.

    Furthermore, the parent relation is checked for arrays and objects: If
    @a check_parents true and the value is an array or object, then the
    container's elements must have the current value as parent.

    @param[in] check_parents  whether the parent relation should be checked.
               The value is true by default and should only be set to false
               during destruction of objects when the invariant does not
               need to hold.
    */
    void assert_invariant(bool check_parents = true) const noexcept
    {
        JSON_ASSERT(m_data.m_type != value_t::object || m_data.m_value.object != nullptr);
        JSON_ASSERT(m_data.m_type != value_t::array || m_data.m_value.array != nullptr);
        JSON_ASSERT(m_data.m_type != value_t::string || m_data.m_value.string != nullptr);
        JSON_ASSERT(m_data.m_type != value_t::binary || m_data.m_value.binary != nullptr);

#if JSON_DIAGNOSTICS
        JSON_TRY
        {
            JSON_ASSERT(!check_parents || !is_structured() || std::all_of(begin(), end(), [this](const basic_json & j)
            {
                return j.m_parent == this;
            }));
        }
        JSON_CATCH(...) {} // LCOV_EXCL_LINE
#endif
        static_cast<void>(check_parents);
    }

    void set_parents()
    {
#if JSON_DIAGNOSTICS
        if (m_data.m_type == value_t::array)
        {
            for (auto& element : *m_data.m_value.array)
            {
                element.m_parent = this;
            }
        }
        else if (m_data.m_type == value_t::object)
        {
            for (auto& element : *m_data.m_value.object)
            {
                element.second.m_parent = this;
            }
        }
#endif
    }

    /// @brief replace the stored value with an already created one
    /// The new value must be created before calling this function: if its
    /// creation throws, the current value is left untouched.
    void replace_value(value_t t, const json_value& v) noexcept
    {
        m_data.m_value.destroy(m_data.m_type);
        m_data.m_value = v;
        m_data.m_type = t;
        set_parents();
        assert_invariant();
    }

    iterator set_parents(iterator it, std::ptrdiff_t count_set_parents)
    {
#if JSON_DIAGNOSTICS
        for (std::ptrdiff_t i = 0; i < count_set_parents; ++i)
        {
            (it + i)->m_parent = this;
        }
#else
        static_cast<void>(count_set_parents);
#endif
        return it;
    }

    /// @brief the key to look up an object member with: the key itself, or its
    ///        std::string_view if the object can only be searched with that
    template < typename KeyType, detail::enable_if_t <
                   !detail::is_string_view_convertible_key_type<basic_json_t, KeyType>::value, int > = 0 >
    static KeyType && lookup_key(KeyType && key) noexcept
    {
        return std::forward<KeyType>(key);
    }

#ifdef JSON_HAS_CPP_17
    template < typename KeyType, detail::enable_if_t <
                   detail::is_string_view_convertible_key_type<basic_json_t, KeyType>::value, int > = 0 >
    static std::string_view lookup_key(KeyType && key)
    {
        return std::forward<KeyType>(key);
    }
#endif

    /// @brief erase an element from the object and return the following one
    /// Not every map returns an iterator from erase(iterator): some containers
    /// (e.g., Abseil's hash maps) return void to avoid computing a successor
    /// the caller may not need. Compute it before erasing for those.
    template < typename It, detail::enable_if_t <
                   !detail::erase_returns_void<object_t, It>::value, int > = 0 >
    typename object_t::iterator erase_from_object(It pos)
    {
        return m_data.m_value.object->erase(pos);
    }

    template < typename It, detail::enable_if_t <
                   detail::erase_returns_void<object_t, It>::value, int > = 0 >
    typename object_t::iterator erase_from_object(It pos)
    {
        auto next = std::next(pos);
        m_data.m_value.object->erase(pos);
        return next;
    }

    /// @brief whether the elements of an array can be shifted by assigning type
    /// and value: a default array whose elements have no other members
#if JSON_DIAGNOSTICS || JSON_DIAGNOSTIC_POSITIONS
    using has_plain_elements = std::false_type;
#else
    using has_plain_elements = detail::conjunction<std::is_same<array_t, std::vector<basic_json, std::allocator<basic_json>>>,
          std::is_same<json_base_class_t, json_default_base>>;
#endif

    /// @brief erase elements from the array and return the following one
    /// Same result as std::vector::erase(), which calls operator= (two swaps
    /// and a destructor) for every element it shifts. A template, because
    /// array_t::iterator may need basic_json to be complete.
    template<typename It>
    It erase_from_array(It first, It last, std::true_type /*plain elements*/)
    {
        auto& array = *m_data.m_value.array;
        const auto offset = first - array.begin();
        auto count = last - first;
        if (count == 0)
        {
            return last;
        }

        for (auto it = first; it != last; ++it)
        {
            it->m_data.m_value.destroy(it->m_data.m_type);
        }

        // from here on, some elements own nothing or share their value with
        // another one; nothing below can throw
        for (; last != array.end(); ++first, ++last)
        {
            first->m_data.m_type = last->m_data.m_type;
            first->m_data.m_value = last->m_data.m_value;
        }

        for (; count != 0; --count)
        {
            array.back().m_data.m_type = value_t::null;
            array.pop_back();
        }
        return array.begin() + offset;
    }

    template<typename It>
    It erase_from_array(It pos, std::true_type plain_elements)
    {
        return erase_from_array(pos, pos + 1, plain_elements);
    }

    /// @brief the same for all other arrays
    template<typename It>
    It erase_from_array(It first, It last, std::false_type /*plain elements*/)
    {
        return m_data.m_value.array->erase(first, last);
    }

    template<typename It>
    It erase_from_array(It pos, std::false_type /*plain elements*/) // NOLINT(performance-unnecessary-value-param)
    {
        return m_data.m_value.array->erase(pos);
    }

    /// @brief the capacity of the stored array or object, or unknown_size()
    /// Only JSON_DIAGNOSTICS uses the value, to detect an insertion that may
    /// have moved the other elements and so invalidated their parent pointers.
    /// unknown_size() means "the elements may have moved". Arrays only grow at
    /// the end, so their capacity tells whether they reallocated; arrays
    /// without a capacity() member report unknown_size(). For objects, only
    /// types known to keep their elements in place (std::map and the other
    /// node-based standard containers) report a fixed 0, and only
    /// nlohmann::ordered_map, which appends members, reports its capacity; any
    /// other object type (a sorted flat map, say) reports unknown_size().
#if JSON_DIAGNOSTICS
    template < typename A = array_t, detail::enable_if_t < detail::has_capacity<A>::value, int > = 0 >
    std::size_t array_capacity() const noexcept
    {
        return m_data.m_value.array->capacity();
    }

    template < typename A = array_t, detail::enable_if_t < !detail::has_capacity<A>::value, int > = 0 >
    std::size_t array_capacity() const noexcept
    {
        return detail::unknown_size();
    }

    template < typename O = object_t, detail::enable_if_t < detail::has_stable_elements<O>::value, int > = 0 >
    std::size_t object_capacity() const noexcept
    {
        return 0;
    }

    template < typename O = object_t, detail::enable_if_t < !detail::has_stable_elements<O>::value && detail::is_nlohmann_ordered_map<O>::value, int > = 0 >
    std::size_t object_capacity() const noexcept
    {
        return m_data.m_value.object->capacity();
    }

    template < typename O = object_t, detail::enable_if_t < !detail::has_stable_elements<O>::value && !detail::is_nlohmann_ordered_map<O>::value, int > = 0 >
    std::size_t object_capacity() const noexcept
    {
        return detail::unknown_size();
    }

    std::size_t container_capacity() const noexcept
    {
        return is_array() ? array_capacity() : object_capacity();
    }
#else
    static constexpr std::size_t container_capacity() noexcept // LCOV_EXCL_LINE
    {
        return detail::unknown_size(); // LCOV_EXCL_LINE
    }
#endif

    /// @brief set the parent of a value that has just been added to an array or object
    /// @param j the added (or looked-up) value
    /// @param old_capacity the value @ref container_capacity() returned before the
    ///        insertion
    reference set_parent_after_insert(reference j, std::size_t old_capacity)
    {
#if JSON_DIAGNOSTICS
        // see https://github.com/nlohmann/json/issues/2838
        if (JSON_HEDLEY_UNLIKELY(old_capacity == detail::unknown_size()
                                 || container_capacity() != old_capacity))
        {
            // the capacity has changed, or the container type does not let us
            // tell: the elements may have moved, so update all parents
            set_parents();
            return j;
        }
#else
        static_cast<void>(old_capacity);
#endif
        return set_parent_at(j);
    }

    /// @brief set the parent of an element accessed via at(); never moves elements
    reference set_parent_at(reference j) noexcept
    {
#if JSON_DIAGNOSTICS
        j.m_parent = this;
#endif
        return j;
    }

#ifndef JSON_NO_THREAD_LOCAL
    // nesting_depth() is a byte that never exceeds the limit (JSON_RECURSION_DEPTH_LIMIT),
    // which is at most 254: the largest value stays one below the byte's maximum, so
    // that the count cannot wrap around to 0 and let a descent go on without a bound.
    // recursion_depth_limit() checks this range with a static_assert.

    /*!
    @brief how many levels the operation going on in this thread has descended into

    Copying a value, converting one from another specialization, and comparing
    two values share this count. The library never nests one of them inside
    another - none of them does either of the other two on the way - and where
    user code nests them anyway, sharing the count only ends a descent sooner
    than it had to, which costs a little speed and is never wrong.

    A byte is enough: only the levels that are descended into are counted
    (@ref nesting_depth_guard), so the count never exceeds the limit, and the
    limit is at most 254.

    The count is per thread and not per value or per library configuration: all
    translation units of a program share it, even if they were compiled with
    different values of JSON_RECURSION_DEPTH_LIMIT (which is not supported, see
    the documentation of the macro); each of them then compares the shared count
    with its own limit.
    */
    static std::uint8_t& nesting_depth() noexcept
    {
        static thread_local std::uint8_t depth = 0; // NOLINT(misc-use-internal-linkage)
        return depth;
    }
#endif

    /*!
    @brief whether a descent must stop here and finish without the call stack

    @a may_descend says whether the operator descends at all; it is a constant
    at every call site, and is passed rather than tested by the caller so that
    the test does not become a constant condition there, which MSVC reports as
    C4127.

    The comparison operators use this rather than @ref nesting_depth_guard::okay,
    because they are written as a macro and a macro cannot use the preprocessor
    the way the guard's constructor does; @ref copy_structured, which can, asks
    the guard instead and never calls this.
    */
    static bool nesting_depth_exhausted(bool may_descend = true) noexcept
    {
#ifdef JSON_NO_THREAD_LOCAL
        // without a count of its own per thread, a descent cannot be bounded
        // without racing another one, so none is made
        static_cast<void>(may_descend);
        return true;
#else
        return !may_descend || nesting_depth() >= detail::recursion_depth_limit();
#endif
    }

    /*!
    @brief counts one level of a bounded descent for as long as it runs, and
           reports whether the descent was still within the limit when it began

    Looks the count up and tests it against the limit itself, rather than
    leaving that to the caller: either way it is reached exactly once, so
    there is nothing to be gained by making the caller do it.

    Does nothing and is never @ref okay without thread-local storage, where no
    descent can be bounded at all: a caller that only descends while this says
    it may always ends up finishing without the call stack, exactly as if every
    value were nested past the limit.
    */
    class nesting_depth_guard
    {
      public:
        nesting_depth_guard() noexcept
#ifdef JSON_NO_THREAD_LOCAL
            : m_okay(false)
#else
            : m_okay(nesting_depth() < detail::recursion_depth_limit())
#endif
        {
#ifndef JSON_NO_THREAD_LOCAL
            // Only a level that is entered is counted, so that the count never
            // exceeds the limit. A level that is not entered is finished without
            // descending, and whatever runs while it is (a copy made by a custom
            // base class, say) sees the same count as the level itself did and
            // is not entered either.
            if (m_okay)
            {
                ++nesting_depth();
            }
#endif
        }

        ~nesting_depth_guard()
        {
#ifndef JSON_NO_THREAD_LOCAL
            if (m_okay)
            {
                --nesting_depth();
            }
#endif
        }

        nesting_depth_guard(const nesting_depth_guard&) = delete;
        nesting_depth_guard& operator=(const nesting_depth_guard&) = delete;
        nesting_depth_guard(nesting_depth_guard&&) = delete;
        nesting_depth_guard& operator=(nesting_depth_guard&&) = delete;

        bool okay() const noexcept
        {
            return m_okay;
        }

      private:
        bool m_okay;
    };

    /// an entry of the iterative deep copy's worklist: a structured value and
    /// the value that is to become its copy
    using copy_worklist_t = std::vector<std::pair<const basic_json*, basic_json*>>;

    /// scratch space to build the key skeleton of an object copy in one go
    using copy_scratch_value_t = std::pair<typename object_t::key_type, basic_json>;
    using copy_scratch_t = std::vector<copy_scratch_value_t, AllocatorType<copy_scratch_value_t>>;

    /// @brief tag selecting the constructor below; used only to build the
    /// elements of a deep copy (@ref copy_array_level, @ref copy_object_level)
    struct copy_construct_tag {};

  public:
    /*!
    @brief construct a null value whose base class - and, with @ref
           JSON_DIAGNOSTIC_POSITIONS, positions - are copied from @a src

    Copy-constructing @ref json_base_class_t here, rather than default-
    constructing the element and assigning its base class afterwards, means
    that copying a @ref basic_json only ever requires a copy-constructible
    base class, and never a move-assignable one as well.

    @note this constructor has to be public: @ref copy_array_level and
          @ref copy_object_level reach it through @ref array_t's or @ref
          object_t's own emplace_back(), which constructs the element from
          outside @ref basic_json and so cannot call a private constructor.
          @ref copy_construct_tag is private, though, and nothing in the
          public interface hands out a value of it, so outside code can still
          never name it to call this constructor itself.
    */
    basic_json(copy_construct_tag /*unused*/, const basic_json& src)
    noexcept(std::is_nothrow_copy_constructible<json_base_class_t>::value)
        : json_base_class_t(src)
#if JSON_DIAGNOSTIC_POSITIONS
        , start_position(src.start_position)
        , end_position(src.end_position)
#endif
    {
    }

  private:

    /*!
    @brief copy the value of @a src into @a dst, which must not be structured

    Objects and arrays are left alone: creating those is the one thing the copy
    constructor and @ref copy_shallow do differently from one another, and it is
    the reason copying a value can descend at all.
    */
    /// @note inlined on purpose: both callers have already told an object or an
    ///       array apart from the rest, and letting the compiler fold that test
    ///       into this switch is worth a few percent when copying a value made
    ///       mostly of numbers
    JSON_HEDLEY_ALWAYS_INLINE
    static void copy_leaf_value(const basic_json& src, basic_json& dst) // LCOV_EXCL_LINE
    {
        switch (src.m_data.m_type)
        {
            case value_t::string:
            {
                dst.m_data.m_value = *src.m_data.m_value.string;
                break;
            }

            case value_t::binary:
            {
                dst.m_data.m_value = *src.m_data.m_value.binary;
                break;
            }

            case value_t::boolean:
            {
                dst.m_data.m_value = src.m_data.m_value.boolean;
                break;
            }

            case value_t::number_integer:
            {
                dst.m_data.m_value = src.m_data.m_value.number_integer;
                break;
            }

            case value_t::number_unsigned:
            {
                dst.m_data.m_value = src.m_data.m_value.number_unsigned;
                break;
            }

            case value_t::number_float:
            {
                dst.m_data.m_value = src.m_data.m_value.number_float;
                break;
            }

            case value_t::object:
            case value_t::array:
            case value_t::null:
            case value_t::discarded:
            default:
                break;
        }
    }

    /*!
    @brief finish the copy @a dst of @a src that a @ref copy_construct_tag
           constructor started, other than the children of an object or array

    @a dst already has @a src's base class and, with @ref
    JSON_DIAGNOSTIC_POSITIONS, positions; only its value is still missing.
    Objects and arrays are not copied here; they are appended to @a worklist to
    be created later by @ref copy_iteratively. Until that happens, @a dst remains
    a null value, so that a partially built copy can be destroyed at any point
    without ever violating the class invariants.
    */
    static void copy_shallow(const basic_json& src, basic_json& dst, copy_worklist_t& worklist)
    {
        if (src.m_data.m_type == value_t::object || src.m_data.m_type == value_t::array)
        {
            // defer: dst stays a null value until its container exists
            worklist.emplace_back(&src, &dst);
            return;
        }

        copy_leaf_value(src, dst);

        // only now that the value exists may the type be set: had the creation
        // of the value thrown, dst would have been left as a valid null value
        dst.m_data.m_type = src.m_data.m_type;
    }

    /// @brief create the copy of the array @a src in @a dst
    /// @note structured elements are appended to @a worklist instead
    static void copy_array_level(const basic_json& src, basic_json& dst, copy_worklist_t& worklist)
    {
        const array_t& src_array = *src.m_data.m_value.array;

        dst.m_data.m_value.array = create<array_t>();
        // only now that the array exists may dst stop being a null value
        dst.m_data.m_type = value_t::array;

        // create every element - its base class already copy-constructed from
        // its counterpart in src, via the copy_construct_tag constructor -
        // before any of their addresses are handed to worklist below: growing
        // the array while that is going on could reallocate it and invalidate
        // addresses taken from an earlier iteration
        for (const auto& src_element : src_array)
        {
            dst.m_data.m_value.array->emplace_back(copy_construct_tag{}, src_element);
        }

        auto dst_it = dst.m_data.m_value.array->begin();
        for (auto src_it = src_array.cbegin(); src_it != src_array.cend(); ++src_it, ++dst_it)
        {
            copy_shallow(*src_it, *dst_it, worklist);
        }
    }

    /// @brief create the object type from a range, preserving @a src_object's
    /// comparator when the object type supports it
    /// Enabled for object types that provide a key_comp() and a matching
    /// range-plus-comparator constructor, such as std::map. Other object
    /// types, such as nlohmann::ordered_map, fall back to the plain range
    /// constructor and default-construct their comparator, just as they
    /// always have (@ref detail::is_comparator_constructible_object_type).
    template<typename Iterator, detail::enable_if_t<
                 detail::is_comparator_constructible_object_type<object_t, Iterator>::value, int> = 0>
    static object_t* create_object_with_comparator(const object_t& src_object, Iterator first, Iterator last)
    {
        return create<object_t>(first, last, src_object.key_comp());
    }

    template<typename Iterator, detail::enable_if_t<
                 detail::negation<detail::is_comparator_constructible_object_type<object_t, Iterator>>::value, int> = 0>
    static object_t* create_object_with_comparator(const object_t& /*src_object*/, Iterator first, Iterator last)
    {
        return create<object_t>(first, last);
    }

    /// @brief compare two object keys for equality, if the key type supports it
    /// @note object_t only needs operator< for its keys (std::map), so operator==
    ///       may not exist; the keys are then reported as different, which makes
    ///       copy_object_level pair the values via object_t::find()
    template<typename K = typename object_t::key_type,
             detail::enable_if_t<detail::is_detected<detail::detect_equal_comparable, K>::value, int> = 0>
    static bool copy_keys_equal(const K& a, const K& b)
    {
        return a == b;
    }

    template < typename K = typename object_t::key_type,
               detail::enable_if_t < !detail::is_detected<detail::detect_equal_comparable, K>::value, int > = 0 >
    static bool copy_keys_equal(const K& /*a*/, const K& /*b*/)
    {
        return false;
    }

    /// @brief create the copy of the object @a src in @a dst
    /// @note structured values are appended to @a worklist instead
    static void copy_object_level(const basic_json& src, basic_json& dst,
                                  copy_worklist_t& worklist, copy_scratch_t& scratch)
    {
        const object_t& src_object = *src.m_data.m_value.object;

        // build the complete key skeleton and hand it to the object's range
        // constructor: adding the keys one by one would be quadratic for object
        // types that are backed by a vector, such as nlohmann::ordered_map; each
        // value's base class is already copy-constructed from its counterpart
        // in src, via the copy_construct_tag constructor
        scratch.clear();
        scratch.reserve(src_object.size());
        for (const auto& element : src_object)
        {
            scratch.emplace_back(element.first, basic_json(copy_construct_tag{}, element.second));
        }

        dst.m_data.m_value.object = create_object_with_comparator(src_object,
                                    std::make_move_iterator(scratch.begin()),
                                    std::make_move_iterator(scratch.end()));
        // only now that the object exists may dst stop being a null value
        dst.m_data.m_type = value_t::object;
        scratch.clear();

        // pair every value of the copy with its counterpart in the original;
        // both are enumerated in the same order for every object type with a
        // deterministic order, so the lookup is only needed for exotic ones
        auto src_it = src_object.cbegin();
        for (auto& element : *dst.m_data.m_value.object)
        {
            if (JSON_HEDLEY_LIKELY(copy_keys_equal(src_it->first, element.first)))
            {
                copy_shallow(src_it->second, element.second, worklist);
                ++src_it;
            }
            else
            {
                const auto found = src_object.find(element.first);
                JSON_ASSERT(found != src_object.cend());
                copy_shallow(found->second, element.second, worklist);
            }
        }
    }

    /*!
    @brief deep-copy the object or array @a src into this value without recursing

    The values whose copy has not been created yet are kept on an explicit
    worklist rather than on the call stack. This is only reached for values
    nested deeper than @ref detail::recursion_depth_limit levels, which is why it copies
    every container by hand instead of letting the container do it: the fast
    ways of doing so would descend into the elements and defeat the purpose.
    */
    void copy_iteratively(const basic_json& src)
    {
        copy_worklist_t worklist;
        copy_scratch_t scratch;

        const basic_json* src_value = &src;
        basic_json* dst_value = this;

        for (;;)
        {
            if (src_value->m_data.m_type == value_t::array)
            {
                copy_array_level(*src_value, *dst_value, worklist);
            }
            else
            {
                copy_object_level(*src_value, *dst_value, worklist, scratch);
            }

            // the container is complete and will not be modified again
            dst_value->set_parents();

            if (worklist.empty())
            {
                break;
            }

            const auto& next = worklist.back();
            src_value = next.first;
            dst_value = next.second;
            worklist.pop_back();
        }
    }

    /*!
    @brief copy one level of the object or array @a src into this value

    The container copies its own elements, which is the fastest way to fill it.
    Every element that is structured itself comes back to @ref copy_structured.
    */
    void copy_level(const basic_json& src)
    {
        if (m_data.m_type == value_t::object)
        {
            m_data.m_value = *src.m_data.m_value.object;
        }
        else
        {
            m_data.m_value = *src.m_data.m_value.array;
        }

        set_parents();
    }

    /*!
    @brief deep-copy the object or array @a src into this value

    Copying a container copies its elements, so a value nested deeply enough
    used to exhaust the call stack. The descent is bounded here: the first
    @ref detail::recursion_depth_limit levels are copied by the containers themselves, just
    as they always were, and anything below that is copied without the call
    stack by @ref copy_iteratively. Copying a value can therefore no longer
    exhaust the stack, however deeply it is nested, just like destroying one
    cannot since #1436.

    Nothing has to be scanned or built by hand to reach that: a value that is
    not nested deeper than the limit - all but a vanishing minority - is copied
    exactly as it was before, and this whole detour costs it one counter.

    @sa https://github.com/nlohmann/json/issues/5387
    */
    void copy_structured(const basic_json& src)
    {
        const nesting_depth_guard guard;

        if (JSON_HEDLEY_LIKELY(guard.okay()))
        {
            copy_level(src);
            return;
        }

        // Finish this value without descending any further. It is completed
        // before this returns, so a copy made by a custom base class - or by
        // anything else that runs while a copy is going on - is unaffected by
        // the copy it is nested in.
        copy_iteratively(src);
    }

    /*!
    @brief convert the value @a val of another specialization into this null
           value; @a val must be neither an object nor an array

    Converting such a value never descends, so both ways of converting an
    object or an array (@ref convert_structured) leave their elements of this
    kind to the converting constructor, which leaves them to this.
    */
    template<typename BasicJsonType>
    void convert_leaf(const BasicJsonType& val)
    {
        using other_boolean_t = typename BasicJsonType::boolean_t;
        using other_number_float_t = typename BasicJsonType::number_float_t;
        using other_number_integer_t = typename BasicJsonType::number_integer_t;
        using other_number_unsigned_t = typename BasicJsonType::number_unsigned_t;
        using other_string_t = typename BasicJsonType::string_t;
        using other_binary_t = typename BasicJsonType::binary_t;

        switch (val.type())
        {
            case value_t::boolean:
                JSONSerializer<other_boolean_t>::to_json(*this, val.template get<other_boolean_t>());
                break;
            case value_t::number_float:
                JSONSerializer<other_number_float_t>::to_json(*this, val.template get<other_number_float_t>());
                break;
            case value_t::number_integer:
                JSONSerializer<other_number_integer_t>::to_json(*this, val.template get<other_number_integer_t>());
                break;
            case value_t::number_unsigned:
                JSONSerializer<other_number_unsigned_t>::to_json(*this, val.template get<other_number_unsigned_t>());
                break;
            case value_t::string:
                JSONSerializer<other_string_t>::to_json(*this, val.template get_ref<const other_string_t&>());
                break;
            case value_t::binary:
                JSONSerializer<other_binary_t>::to_json(*this, val.template get_ref<const other_binary_t&>());
                break;
            case value_t::null:
                // m_data.m_type is already value_t::null
                break;
            case value_t::discarded:
                m_data.m_type = value_t::discarded;
                break;
            case value_t::object: // LCOV_EXCL_LINE
            case value_t::array:  // LCOV_EXCL_LINE
            default:              // LCOV_EXCL_LINE
                JSON_ASSERT(false); // NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) LCOV_EXCL_LINE
        }
    }

    /// scratch space for the converted elements of the arrays that
    /// @ref convert_iteratively has yet to create
    using convert_scratch_t = std::vector<basic_json, AllocatorType<basic_json>>;

    /*!
    @brief create the object or array @a val converted into this null value

    Its converted elements are the last `val.size()` entries of @a elements (an
    array) or of @a members (an object); they are moved into the container in
    one go and then removed.
    */
    template<typename BasicJsonType>
    void convert_level(const BasicJsonType& val, convert_scratch_t& elements, copy_scratch_t& members)
    {
        if (val.is_object())
        {
            const auto first = members.end() - static_cast<typename copy_scratch_t::difference_type>(val.size());
            m_data.m_value.object = create<object_t>(std::make_move_iterator(first),
                                    std::make_move_iterator(members.end()));
            // only now that the object exists may this stop being a null value
            m_data.m_type = value_t::object;
            members.erase(first, members.end());
        }
        else
        {
            const auto first = elements.end() - static_cast<typename convert_scratch_t::difference_type>(val.size());
            m_data.m_value.array = create<array_t>(std::make_move_iterator(first),
                                                   std::make_move_iterator(elements.end()));
            // only now that the array exists may this stop being a null value
            m_data.m_type = value_t::array;
            elements.erase(first, elements.end());
        }

        set_parents();
    }

    /*!
    @brief convert the object or array @a val of another specialization into
           this null value without recursing

    The containers whose conversion has begun are kept on an explicit stack
    rather than on the call stack. Unlike @ref copy_iteratively, this builds
    every container from the bottom up: all its elements are converted first,
    and the container is then created from them in one go, the way the range
    constructor that converts the levels above the bound does. The two object
    types need not enumerate their members in the same order, so the members
    could not be paired up by position anyway, and building from a range keeps
    what the range constructor does with keys that become equal on conversion.

    Every value is complete before it is handed on, and a container gets its
    type only once it exists, so whatever throws, every value left behind can
    be destroyed.
    */
    template<typename BasicJsonType>
    void convert_iteratively(const BasicJsonType& val, std::true_type /*unused*/)
    {
        using other_const_iterator = typename BasicJsonType::const_iterator;

        // the containers whose conversion has begun, innermost last, each with
        // its element to convert next
        std::vector<std::pair<const BasicJsonType*, other_const_iterator>> pending;

        // the converted elements of the pending arrays and the converted
        // members of the pending objects, those of the innermost one last
        convert_scratch_t elements;
        copy_scratch_t members;

        pending.emplace_back(&val, val.cbegin());

        for (;;)
        {
            const BasicJsonType& container = *pending.back().first;
            // a copy, as descending below can reallocate pending; the
            // iterator kept in pending is only advanced through pending.back()
            const other_const_iterator next = pending.back().second;

            if (next != container.cend())
            {
                if (next->is_structured())
                {
                    // convert its elements first; next stays where it is until
                    // the converted container is handed back to this one
                    pending.emplace_back(&*next, next->cbegin());
                    continue;
                }

                // the converting constructor does not descend into this value
                if (container.is_object())
                {
                    members.emplace_back(next.key(), *next);
                }
                else
                {
                    elements.emplace_back(*next);
                }
                ++pending.back().second;
                continue;
            }

            // all elements of the container are converted: create it
            pending.pop_back();

            if (pending.empty())
            {
                convert_level(container, elements, members);
                return;
            }

            basic_json converted;
            converted.convert_level(container, elements, members);
#if JSON_DIAGNOSTIC_POSITIONS
            converted.start_position = container.start_pos();
            converted.end_position = container.end_pos();
#endif

            // hand it to the container it is an element of
            if (pending.back().first->is_object())
            {
                members.emplace_back(pending.back().second.key(), std::move(converted));
            }
            else
            {
                elements.push_back(std::move(converted));
            }
            ++pending.back().second;
        }
    }

    /*!
    @brief convert the object or array @a val of another specialization into
           this null value

    Converting a container converts its elements, so a value nested deeply
    enough used to exhaust the call stack. The descent is bounded here as in
    @ref copy_structured: the first `detail::recursion_depth_limit()` levels
    are converted by the containers' range constructors, just as they always were,
    and anything below that is converted without the call stack by
    @ref convert_iteratively.

    @sa https://github.com/nlohmann/json/issues/5650
    */
    template<typename BasicJsonType>
    void convert_structured(const BasicJsonType& val)
    {
        const nesting_depth_guard guard;

        if (JSON_HEDLEY_LIKELY(guard.okay()))
        {
            convert_by_serializers(val);
            return;
        }

        // the iterative conversion needs to construct this object type's keys
        // from those of @a val; if it cannot, neither can the range constructor,
        // and the serializers convert @a val some other way (see #3425)
        convert_iteratively(val, std::is_constructible<typename object_t::key_type, const typename BasicJsonType::string_t&> {});
    }

    /// @brief convert the object or array @a val with the serializers; every
    /// element comes back to the converting constructor
    template<typename BasicJsonType>
    void convert_by_serializers(const BasicJsonType& val)
    {
        if (val.is_object())
        {
            using other_object_t = typename BasicJsonType::object_t;
            JSONSerializer<other_object_t>::to_json(*this, val.template get_ref<const other_object_t&>());
        }
        else
        {
            using other_array_t = typename BasicJsonType::array_t;
            JSONSerializer<other_array_t>::to_json(*this, val.template get_ref<const other_array_t&>());
        }
    }

    /// @brief convert @a val whose keys cannot be converted, see @ref convert_structured
    template<typename BasicJsonType>
    void convert_iteratively(const BasicJsonType& val, std::false_type /*unused*/)
    {
        convert_by_serializers(val);
    }


    /// the result of comparing two values, including values that cannot be
    /// ordered at all, such as a discarded value or a NaN
    enum class compare_result { less, equal, greater, unordered };

#if JSON_HAS_THREE_WAY_COMPARISON
    /// @brief the ordering that @a result stands for
    static std::partial_ordering to_partial_ordering(compare_result result) noexcept // *NOPAD*
    {
        switch (result)
        {
            case compare_result::less:
                return std::partial_ordering::less;
            case compare_result::greater:
                return std::partial_ordering::greater;
            case compare_result::equal:
                return std::partial_ordering::equivalent;
            case compare_result::unordered:
            default:
                return std::partial_ordering::unordered;
        }
    }
#endif

    /*!
    @brief compare two values that are not both an array or both an object

    Such a pair is compared by the operators themselves, which cannot descend
    into it and therefore cannot recurse.

    That holds for a pair whose types differ as much as for a pair of leaves: an
    array and an object are told apart by their types alone, because an operator
    only ever descends into two values of the same type. So `==` reports them as
    unequal without looking inside either, and an ordering falls back to the
    order of the types - an object sorts before an array - exactly as it does
    for a value that is not nested deeply enough to get here.
    */
    template<bool Ordered>
    static compare_result compare_leaves(const_reference lhs, const_reference rhs) noexcept
    {
        return compare_leaves(lhs, rhs, std::integral_constant<bool, Ordered> {});
    }

    /// @brief compare two leaves that are only being checked for equality
    static compare_result compare_leaves(const_reference lhs, const_reference rhs, std::false_type /*ordered*/) noexcept
    {
        if (lhs == rhs)
        {
            return compare_result::equal;
        }

        return order_leaves(lhs, rhs, std::false_type {});
    }

#if JSON_HAS_THREE_WAY_COMPARISON
    /*!
    @brief compare two leaves that are being ordered, for operator<=>

    Reached only from operator<=>, so the leaves must be classified exactly
    as operator<=> classifies them - which is not the same as asking
    == and then order_leaves(), the way the other overload does it. The two
    disagree on a binary value: == also compares the subtype, but <=> compares
    only the bytes, through std::vector<std::uint8_t>::operator<=>. Using <=>
    itself here keeps a leaf pair classified the same way regardless of how
    deep it is nested - == first would again call operator<=> a level down
    through order_leaves(), but call it after a mismatching == already ended
    the comparison for a pair that <=> alone would still call equivalent.
    */
    static compare_result compare_leaves(const_reference lhs, const_reference rhs, std::true_type /*ordered*/) noexcept
    {
        const std::partial_ordering order = lhs <=> rhs; // *NOPAD*
        if (std::is_eq(order))
        {
            return compare_result::equal;
        }
        if (std::is_lt(order))
        {
            return compare_result::less;
        }
        if (std::is_gt(order))
        {
            return compare_result::greater;
        }
        return compare_result::unordered;
    }
#else
    /// @brief compare two leaves that are being ordered, for operator<
    static compare_result compare_leaves(const_reference lhs, const_reference rhs, std::true_type /*ordered*/) noexcept
    {
        if (lhs == rhs)
        {
            return compare_result::equal;
        }

        return order_leaves(lhs, rhs, std::true_type {});
    }
#endif

    /*!
    @brief compare two object keys

    An object compares its entries as pairs of a key and a value, so its keys
    are compared exactly as std::pair compares them: with < where the objects
    are being ordered, and with == where they are only checked for equality.
    Note that this is not the object's own comparator, which for a vector-backed
    object type such as nlohmann::ordered_map tells equality rather than order.
    */
    static compare_result compare_keys(const typename object_t::key_type& lhs,
                                       const typename object_t::key_type& rhs,
                                       std::true_type /*ordered*/)
    {
        if (lhs < rhs)
        {
            return compare_result::less;
        }

        if (rhs < lhs)
        {
            return compare_result::greater;
        }

        return compare_result::equal;
    }

    /// @brief check two object keys for equality
    static compare_result compare_keys(const typename object_t::key_type& lhs,
                                       const typename object_t::key_type& rhs,
                                       std::false_type /*ordered*/)
    {
        return lhs == rhs ? compare_result::equal : compare_result::unordered;
    }

    /// @brief tell apart two values that are not equal
    /// @note only instantiated where the values are being ordered, as a key or
    ///       string type is not required to be ordered to be compared for equality
    static compare_result order_leaves(const_reference lhs, const_reference rhs, std::true_type /*ordered*/) noexcept
    {
        if (lhs < rhs)
        {
            return compare_result::less;
        }

        if (rhs < lhs)
        {
            return compare_result::greater;
        }

        return compare_result::unordered;
    }

    /// @brief report two values as not equal without ordering them
    static compare_result order_leaves(const_reference /*lhs*/, const_reference /*rhs*/, std::false_type /*ordered*/) noexcept
    {
        return compare_result::unordered;
    }

    /// @brief placeholder for the sorted member index when object order is kept
    struct empty_object_order_index {};
    /// @brief tag for whether ignore-order lookup builds a sorted member index
    /// @note only ordered_map objects whose key type has operator< use the sorted
    ///       index; an ordered_map key type without operator<, or another
    ///       vector-backed object type without capacity(), falls back to the
    ///       linear find() below
    using object_order_index_tag = std::integral_constant < bool,
          detail::is_ordered_map<object_t>::value && detail::has_less<typename object_t::key_type>::value >;

    /// @brief find the member @a key in @a rhs_object when object member order
    ///        is ignored, using a sorted index when find() is a linear scan
    /// @note object types outside @ref object_order_index_tag use the linear
    ///       find() overload instead, so a reordered comparison with large
    ///       objects of those types can be O(n^2)
    template<bool UseSortedIndex>
    static const basic_json* find_member_ignoring_order(const object_t& rhs_object,
            const typename object_t::key_type& key,
            std::vector<const typename object_t::value_type*>& sorted,
            std::true_type /*sorted index*/)
    {
        if (sorted.empty())
        {
            sorted.reserve(rhs_object.size());
            for (const auto& entry : rhs_object)
            {
                sorted.push_back(&entry);
            }
            std::sort(sorted.begin(), sorted.end(),
                      [](const typename object_t::value_type * lhs_entry,
                         const typename object_t::value_type * rhs_entry)
            {
                return lhs_entry->first < rhs_entry->first;
            });
        }
        const auto first = std::lower_bound(sorted.begin(), sorted.end(), key,
                                            [](const typename object_t::value_type * entry,
                                               const typename object_t::key_type & wanted)
        {
            return entry->first < wanted;
        });
        // operator< may consider keys equivalent that are not equal, so check
        // the whole equivalent range for an exact match
        for (auto it = first; it != sorted.end() && !(key < (*it)->first); ++it)
        {
            if ((*it)->first == key)
            {
                return &(*it)->second;
            }
        }
        return nullptr;
    }

    /// @brief find the member @a key in @a rhs_object when object member order
    ///        is ignored and no sorted key index is used
    template<bool UseSortedIndex>
    static const basic_json* find_member_ignoring_order(const object_t& rhs_object,
            const typename object_t::key_type& key,
            std::vector<const typename object_t::value_type*>& /*sorted*/,
            std::false_type /*non-linear find*/)
    {
        const auto found = rhs_object.find(key);
        // the object's comparator may find an entry whose key is only
        // equivalent, not equal, to this one
        if (found == rhs_object.cend() || !(found->first == key))
        {
            return nullptr;
        }
        return &found->second;
    }

    /// @brief find the right-hand value for a differing key in
    ///        compare_iteratively(), keeping member order
    template<bool Ordered, typename Sorted>
    static bool find_iterative_object_member(const typename object_t::key_type& key,
            const object_t& rhs_object,
            Sorted& /*sorted*/,
            const basic_json*& value,
            std::false_type /*keep member order*/)
    {
        // An object type without a fixed order of its entries -
        // std::unordered_map, say - may enumerate two equal
        // objects differently, and its operator== does not care.
        // Equality then finds the entry by its key; an ordering,
        // or an object type that compares its entries in
        // sequence (ordered_map), is decided by the key itself.
        // So is equality of an object type sorted by key: two
        // such objects with the same keys enumerate them in the
        // same order, so differing keys mean differing objects.
        // A ternary keeps this a compile-time constant without
        // triggering MSVC C4127 as an if would.
        const auto found = (!Ordered && !detail::is_ordered_map<object_t>::value && !detail::is_key_sorted_map<object_t>::value)
                           ? rhs_object.find(key) : rhs_object.cend();
        // the object's comparator may find an entry whose
        // key is only equivalent, not equal, to this one
        if (found != rhs_object.cend() && found->first == key)
        {
            value = &found->second;
            return true;
        }
        return false;
    }

    /// @brief find the right-hand value for a differing key in
    ///        compare_iteratively(), ignoring member order
    template<bool Ordered>
    static bool find_iterative_object_member(const typename object_t::key_type& key,
            const object_t& rhs_object,
            std::vector<const typename object_t::value_type*>& sorted,
            const basic_json*& value,
            std::true_type /*ignore member order*/)
    {
        static_assert(!Ordered, "ignoring object order is only defined for equality");
        const auto* found = find_member_ignoring_order<object_order_index_tag::value>(rhs_object, key, sorted,
                            object_order_index_tag {});
        if (found == nullptr)
        {
            return false;
        }
        value = found;
        return true;
    }

    /*!
    @brief compare @a lhs and @a rhs without descending into them

    Reached once a comparison has descended @ref detail::recursion_depth_limit levels, so
    that comparing values cannot exhaust the call stack however deeply they are
    nested. The two values are walked in lockstep on an explicit stack and
    compared lexicographically, element by element in the order the containers
    enumerate them - which is how the container types this library ships compare
    themselves: a std::map enumerates its entries in key order, and
    nlohmann::ordered_map in insertion order. An object type that enumerates its
    entries in an unspecified order, such as std::unordered_map, compares them
    pairwise instead; the difference could only ever show below the bound.

    With @a IgnoreObjectOrder (only valid for equality), object members are
    compared regardless of their order: the two objects are walked in lockstep
    while their keys match, and members whose keys differ are looked up by key.
    Object types outside @ref object_order_index_tag look members up with a
    linear find(), so a reordered comparison can be O(n^2) for those types.

    Note that the stack this walks with is allocated, as is the sorted member
    index when @a IgnoreObjectOrder builds one. The comparison operators are
    noexcept and the container comparison this replaces allocated nothing, so
    for those comparisons failing an allocation ends the process rather than
    throwing. It only arises for values nested past the bound, and only when
    memory has run out - where the same comparison used to exhaust the call
    stack instead - but it is a way to fail that the operators did not have.
    With @a IgnoreObjectOrder, the caller is not noexcept and an allocation
    failure propagates as std::bad_alloc.

    If @a skipped is not 0, @a lhs and @a rhs are arrays with more than that many
    elements, and their first @a skipped ones do not decide the comparison.
    */
    template<bool Ordered, bool IgnoreObjectOrder = false>
    static compare_result compare_iteratively(const_reference lhs, const_reference rhs,
            const bool unordered_compares_equal,
            const difference_type skipped = 0) noexcept(!IgnoreObjectOrder)
    {
        static_assert(!IgnoreObjectOrder || !Ordered, "ignoring object order is only defined for equality");

        /// a pair of containers being compared in lockstep
        struct frame
        {
            const basic_json* lhs_value{nullptr};
            const basic_json* rhs_value{nullptr};
            typename array_t::const_iterator lhs_array_it{};
            typename array_t::const_iterator rhs_array_it{};
            typename object_t::const_iterator lhs_object_it{};
            typename object_t::const_iterator rhs_object_it{};
            /// right-hand members sorted by key, built on the first key
            /// mismatch when object order is ignored
            typename std::conditional<IgnoreObjectOrder,
                     std::vector<const typename object_t::value_type*>,
                     empty_object_order_index>::type rhs_sorted{};
        };

        // the first levels are kept here, so that comparing values that are not
        // nested deeply allocates nothing; the others go to a vector (no {}: it
        // is not needed, and nvc++ 25.5 crashes on it in C++17 and later)
        std::array<frame, 4> first_frames;
        std::vector<frame> deep_frames;
        std::size_t depth = 0;
        const basic_json* left = &lhs;
        const basic_json* right = &rhs;

        if (skipped != 0)
        {
            // continue as if the loop below had just reached these elements
            frame& first = first_frames[0];
            first.lhs_value = left;
            first.rhs_value = right;
            first.lhs_array_it = std::next(left->m_data.m_value.array->cbegin(), skipped);
            first.rhs_array_it = std::next(right->m_data.m_value.array->cbegin(), skipped);
            left = &(*first.lhs_array_it);
            right = &(*first.rhs_array_it);
            ++first.lhs_array_it;
            ++first.rhs_array_it;
            depth = 1;
        }

        for (;;)
        {
            const auto type = left->m_data.m_type;

            if (type == right->m_data.m_type && (type == value_t::array || type == value_t::object))
            {
                // descend: the elements decide, and are compared further down
                if (depth >= first_frames.size())
                {
                    deep_frames.emplace_back();
                }
                frame& pushed = depth < first_frames.size() ? first_frames[depth] : deep_frames.back();
                ++depth;
                pushed.rhs_sorted = decltype(pushed.rhs_sorted)(); // the frame may have been used before
                pushed.lhs_value = left;
                pushed.rhs_value = right;

                if (type == value_t::array)
                {
                    pushed.lhs_array_it = left->m_data.m_value.array->cbegin();
                    pushed.rhs_array_it = right->m_data.m_value.array->cbegin();
                }
                else
                {
                    pushed.lhs_object_it = left->m_data.m_value.object->cbegin();
                    pushed.rhs_object_it = right->m_data.m_value.object->cbegin();
                }
            }
            else
            {
                const compare_result result = compare_leaves<Ordered>(*left, *right);

                // Values that cannot be ordered - a NaN, say - end an ordered
                // comparison for std::lexicographical_compare_three_way, but
                // std::lexicographical_compare treats them as equivalent and
                // carries on with the next element. Both are reproduced here,
                // so that a value nested too deeply to descend into compares
                // exactly as one that is not.
                if (result != compare_result::equal &&
                        !(unordered_compares_equal && result == compare_result::unordered))
                {
                    return result;
                }
            }

            // walk back up past the containers that are exhausted, then take the
            // next pair of elements from the innermost one that is not
            for (;;)
            {
                if (depth == 0)
                {
                    return compare_result::equal;
                }

                frame& current = depth <= first_frames.size() ? first_frames[depth - 1] : deep_frames.back();
                const bool is_object = current.lhs_value->m_data.m_type == value_t::object;

                if (!is_object)
                {
                    // compare elements that are not containers right here
                    const auto lhs_end = current.lhs_value->m_data.m_value.array->cend();
                    const auto rhs_end = current.rhs_value->m_data.m_value.array->cend();
                    for (; current.lhs_array_it != lhs_end && current.rhs_array_it != rhs_end && !current.lhs_array_it->is_structured();
                            ++current.lhs_array_it, ++current.rhs_array_it)
                    {
                        const compare_result result = compare_leaves<Ordered>(*current.lhs_array_it, *current.rhs_array_it);
                        if (result != compare_result::equal &&
                                !(unordered_compares_equal && result == compare_result::unordered))
                        {
                            return result;
                        }
                    }
                }

                const bool lhs_done = is_object
                                      ? current.lhs_object_it == current.lhs_value->m_data.m_value.object->cend()
                                      : current.lhs_array_it == current.lhs_value->m_data.m_value.array->cend();
                const bool rhs_done = is_object
                                      ? current.rhs_object_it == current.rhs_value->m_data.m_value.object->cend()
                                      : current.rhs_array_it == current.rhs_value->m_data.m_value.array->cend();

                if (lhs_done || rhs_done)
                {
                    // whichever ran out first holds the smaller container; if
                    // both did, they are equal and the container above decides
                    if (lhs_done != rhs_done)
                    {
                        return lhs_done ? compare_result::less : compare_result::greater;
                    }

                    if (depth > first_frames.size())
                    {
                        deep_frames.pop_back();
                    }
                    --depth;
                    continue;
                }

                if (is_object)
                {
                    // an entry is a key and a value, and the key decides first
                    const compare_result key_result =
                        compare_keys(current.lhs_object_it->first, current.rhs_object_it->first,
                                     std::integral_constant<bool, Ordered> {});

                    left = &(current.lhs_object_it->second);
                    right = &(current.rhs_object_it->second);

                    if (key_result != compare_result::equal &&
                            !find_iterative_object_member<Ordered>(
                                current.lhs_object_it->first,
                                *current.rhs_value->m_data.m_value.object,
                                current.rhs_sorted,
                                right,
                                std::integral_constant<bool, IgnoreObjectOrder> {}))
                    {
                        return key_result;
                    }

                    ++current.lhs_object_it;
                    ++current.rhs_object_it;
                }
                else
                {
                    left = &(*current.lhs_array_it);
                    right = &(*current.rhs_array_it);
                    ++current.lhs_array_it;
                    ++current.rhs_array_it;
                }

                break;
            }
        }
    }


    /// @brief restore the parent pointers after erasing from an object
    /// Unless the object type is known to keep its elements in place (see
    /// detail::has_stable_elements), erasing a member may move the members
    /// after it; ordered_json, for instance, keeps its members in a vector
    /// and re-constructs every member after the erased one in place, which
    /// resets their parent pointers
    void set_parents_after_object_erase()
    {
#if JSON_DIAGNOSTICS
#ifdef JSON_HEDLEY_MSVC_VERSION
#pragma warning(push )
#pragma warning(disable : 4127) // ignore warning to replace if with if constexpr
#endif
        if (!detail::has_stable_elements<object_t>::value)
        {
            set_parents();
        }
#ifdef JSON_HEDLEY_MSVC_VERSION
#pragma warning( pop )
#endif
#endif
    }

  public:
    //////////////////////////
    // JSON parser callback //
    //////////////////////////

    /// @brief parser event types
    /// @sa https://json.nlohmann.me/api/basic_json/parse_event_t/
    using parse_event_t = detail::parse_event_t;

    /// @brief per-element parser callback type
    /// @sa https://json.nlohmann.me/api/basic_json/parser_callback_t/
    using parser_callback_t = detail::parser_callback_t<basic_json>;

    //////////////////
    // constructors //
    //////////////////

    /// @name constructors and destructors
    /// Constructors of class @ref basic_json, copy/move constructor, copy
    /// assignment, static functions creating objects, and the destructor.
    /// @{

    /// @brief create an empty value with a given type
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    basic_json(const value_t v)
        : m_data(stored_kind(v))
    {
        assert_invariant();
    }

    /// @brief create a null object
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    basic_json(std::nullptr_t = nullptr) noexcept
    {
        assert_invariant();
    }

    /// @brief create a JSON value from compatible types
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    template < typename CompatibleType,
               typename U = detail::uncvref_t<CompatibleType>,
               detail::enable_if_t <
                   !detail::is_basic_json<U>::value && detail::is_compatible_type<basic_json_t, U>::value
#if JSON_DISABLE_TUPLE_REFERENCE_CONVERSION
                   // see https://github.com/nlohmann/json/issues/2226
                   && !detail::is_basic_json_reference_tuple<basic_json_t, U>::value
#endif
                   , int > = 0 >
    basic_json(CompatibleType && val) noexcept(noexcept( // NOLINT(bugprone-forwarding-reference-overload,bugprone-exception-escape)
                JSONSerializer<U>::to_json(std::declval<basic_json_t&>(),
                                           std::forward<CompatibleType>(val))))
    {
        JSONSerializer<U>::to_json(*this, std::forward<CompatibleType>(val));
        set_parents();
        assert_invariant();
    }

  private:
    /// whether a basic_json specialization can be converted implicitly into this one;
    /// with JSON_USE_IMPLICIT_CONVERSIONS set to 0, this is only the case if both share
    /// the same string type (see https://github.com/nlohmann/json/issues/2649)
    template<typename BasicJsonType>
    using is_implicitly_convertible_basic_json = std::integral_constant < bool,
          (JSON_USE_IMPLICIT_CONVERSIONS != 0)
          || std::is_same<typename BasicJsonType::string_t, string_t>::value >;

    /// tag to select the constructor that performs the conversion from another basic_json specialization
    struct convert_basic_json_tag {};

  public:
    /// @brief create a JSON value from an existing one
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    template < typename BasicJsonType,
               detail::enable_if_t <
                   detail::is_basic_json<BasicJsonType>::value&& !std::is_same<basic_json, BasicJsonType>::value
                   && is_implicitly_convertible_basic_json<BasicJsonType>::value, int > = 0 >
    basic_json(const BasicJsonType& val)
        : basic_json(val, convert_basic_json_tag{})
    {}

    /// @brief create a JSON value from an existing one
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    template < typename BasicJsonType,
               detail::enable_if_t <
                   detail::is_basic_json<BasicJsonType>::value&& !std::is_same<basic_json, BasicJsonType>::value
                   && !is_implicitly_convertible_basic_json<BasicJsonType>::value, int > = 0 >
    explicit basic_json(const BasicJsonType& val)
        : basic_json(val, convert_basic_json_tag{})
    {}

  private:
    template<typename BasicJsonType>
    basic_json(const BasicJsonType& val, convert_basic_json_tag /*unused*/)
#if JSON_DIAGNOSTIC_POSITIONS
        : start_position(val.start_pos()),
          end_position(val.end_pos())
#endif
    {
        if (val.is_structured())
        {
            convert_structured(val);
        }
        else
        {
            convert_leaf(val);
        }
        JSON_ASSERT(m_data.m_type == stored_kind(val.type()));

        set_parents();
        assert_invariant();
    }

  public:
    /// @brief create a container (array or object) from an initializer list
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    basic_json(initializer_list_t init,
               bool type_deduction = true,
               value_t manual_type = value_t::array)
    {
#if JSON_BRACE_INIT_COPY_SEMANTICS
        // a single element that is a value rather than a braced list is
        // copied or moved as is, whatever its content looks like
        if (type_deduction && init.size() == 1 && !init.begin()->is_braced_list())
        {
            *this = init.begin()->moved_or_copied();
            set_parents();
            assert_invariant();
            return;
        }
#endif

        // check if each element is an array with two elements whose first
        // element is a string
        bool is_an_object = std::all_of(init.begin(), init.end(),
                                        [](const detail::json_ref<basic_json>& element_ref)
        {
            // The cast is to ensure op[size_type] is called, bearing in mind size_type may not be int;
            // (many string types can be constructed from 0 via its null-pointer guise, so we get a
            // broken call to op[key_type], the wrong semantics, and a 4804 warning on Windows)
            return element_ref->is_array() && element_ref->size() == 2 && (*element_ref)[static_cast<size_type>(0)].is_string();
        });

        // adjust type if type deduction is not wanted
        if (!type_deduction)
        {
            // if an array is wanted, do not create an object though possible
            if (manual_type == value_t::array)
            {
                is_an_object = false;
            }

            // if an object is wanted but impossible, throw an exception
            if (JSON_HEDLEY_UNLIKELY(manual_type == value_t::object && !is_an_object))
            {
                detail::throw_literal<type_error>(detail::exception_id::object_from_non_pairs, "cannot create object from initializer list", nullptr);
            }
        }

        if (is_an_object)
        {
            // the initializer list is a list of pairs -> create an object
            m_data.m_value = value_t::object;
            m_data.m_type = value_t::object;

            for (auto& element_ref : init)
            {
                auto element = element_ref.moved_or_copied();
                m_data.m_value.object->emplace(
                    std::move(*((*element.m_data.m_value.array)[0].m_data.m_value.string)),
                    std::move((*element.m_data.m_value.array)[1]));
            }
        }
        else
        {
#if JSON_BRACE_INIT_COPY_SEMANTICS
            if (type_deduction && init.size() == 1)
            {
                *this = init.begin()->moved_or_copied();
                set_parents();
                assert_invariant();
                return;
            }
#endif
            // the initializer list describes an array -> create an array
            m_data.m_value.array = create<array_t>(init.begin(), init.end());
            m_data.m_type = value_t::array;
        }

        set_parents();
        assert_invariant();
    }

    /// @brief explicitly create a binary array (without subtype)
    /// @sa https://json.nlohmann.me/api/basic_json/binary/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json binary(const typename binary_t::container_type& init)
    {
        auto res = basic_json();
        res.m_data.m_value = init;
        res.m_data.m_type = value_t::binary;
        return res;
    }

    /// @brief explicitly create a binary array (with subtype)
    /// @sa https://json.nlohmann.me/api/basic_json/binary/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json binary(const typename binary_t::container_type& init, typename binary_t::subtype_type subtype)
    {
        auto res = basic_json();
        res.m_data.m_value = binary_t(init, subtype);
        res.m_data.m_type = value_t::binary;
        return res;
    }

    /// @brief explicitly create a binary array
    /// @sa https://json.nlohmann.me/api/basic_json/binary/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json binary(typename binary_t::container_type&& init)
    {
        auto res = basic_json();
        res.m_data.m_value = std::move(init);
        res.m_data.m_type = value_t::binary;
        return res;
    }

    /// @brief explicitly create a binary array (with subtype)
    /// @sa https://json.nlohmann.me/api/basic_json/binary/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json binary(typename binary_t::container_type&& init, typename binary_t::subtype_type subtype)
    {
        auto res = basic_json();
        res.m_data.m_value = binary_t(std::move(init), subtype);
        res.m_data.m_type = value_t::binary;
        return res;
    }

    /// @brief explicitly create an array from an initializer list
    /// @sa https://json.nlohmann.me/api/basic_json/array/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json array(initializer_list_t init = {})
    {
        return basic_json(init, false, value_t::array);
    }

    /// @brief explicitly create an object from an initializer list
    /// @sa https://json.nlohmann.me/api/basic_json/object/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json object(initializer_list_t init = {})
    {
        return basic_json(init, false, value_t::object);
    }

    /// @brief construct an array with count copies of given value
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    basic_json(size_type cnt, const basic_json& val):
        m_data{cnt, val}
    {
        set_parents();
        assert_invariant();
    }

    /// @brief construct a JSON container given an iterator range
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    template < class InputIT, typename std::enable_if <
                   std::is_same<InputIT, typename basic_json_t::iterator>::value ||
                   std::is_same<InputIT, typename basic_json_t::const_iterator>::value, int >::type = 0 >
    basic_json(InputIT first, InputIT last) // NOLINT(performance-unnecessary-value-param)
    {
        JSON_ASSERT(first.m_object != nullptr);
        JSON_ASSERT(last.m_object != nullptr);

        // make sure the iterator fits the current value
        if (JSON_HEDLEY_UNLIKELY(first.m_object != last.m_object))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::iterators_incompatible, "iterators are not compatible", nullptr);
        }

        // copy type from the first iterator
        m_data.m_type = first.m_object->m_data.m_type;

        // check if the iterator range is complete for primitive values
        switch (m_data.m_type)
        {
            case value_t::boolean:
            case value_t::number_float:
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::string:
            case value_t::binary:
            {
                if (JSON_HEDLEY_UNLIKELY(!primitive_range_is_complete(first, last)))
                {
                    detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_range_out_of_range, "iterators out of range", first.m_object);
                }
                break;
            }

            case value_t::null:
            case value_t::object:
            case value_t::array:
            case value_t::discarded:
            default:
                break;
        }

        switch (m_data.m_type)
        {
            case value_t::number_integer:
            {
                m_data.m_value.number_integer = first.m_object->m_data.m_value.number_integer;
                break;
            }

            case value_t::number_unsigned:
            {
                m_data.m_value.number_unsigned = first.m_object->m_data.m_value.number_unsigned;
                break;
            }

            case value_t::number_float:
            {
                m_data.m_value.number_float = first.m_object->m_data.m_value.number_float;
                break;
            }

            case value_t::boolean:
            {
                m_data.m_value.boolean = first.m_object->m_data.m_value.boolean;
                break;
            }

            case value_t::string:
            {
                m_data.m_value = *first.m_object->m_data.m_value.string;
                break;
            }

            case value_t::object:
            {
                m_data.m_value.object = create<object_t>(first.m_it.object_iterator,
                                        last.m_it.object_iterator);
                break;
            }

            case value_t::array:
            {
                m_data.m_value.array = create<array_t>(first.m_it.array_iterator,
                                                       last.m_it.array_iterator);
                break;
            }

            case value_t::binary:
            {
                m_data.m_value = *first.m_object->m_data.m_value.binary;
                break;
            }

            case value_t::null:
            case value_t::discarded:
            default:
                throw_iterator_range_of_null(first.m_object);
        }

        set_parents();
        assert_invariant();
    }

    ///////////////////////////////////////
    // other constructors and destructor //
    ///////////////////////////////////////

    template<typename JsonRef,
             detail::enable_if_t<detail::conjunction<detail::is_json_ref<JsonRef>,
                                 std::is_same<typename JsonRef::value_type, basic_json>>::value, int> = 0 >
    basic_json(const JsonRef& ref) : basic_json(ref.moved_or_copied()) {}

    /// @brief copy constructor
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    basic_json(const basic_json& other)
        : json_base_class_t(other)
#if JSON_DIAGNOSTIC_POSITIONS
        , start_position(other.start_position)
        , end_position(other.end_position)
#endif
    {
        m_data.m_type = other.m_data.m_type;
        // check of passed value is valid
        other.assert_invariant();

        if (JSON_HEDLEY_LIKELY(!detail::owns_memory(m_data.m_type)))
        {
            // null, boolean, numbers, discarded: plain copy of the union
            m_data.m_value = other.m_data.m_value;
        }
        else
        {
            copy_owning(other);
        }

        assert_invariant();
    }

    /// @brief move constructor
    /// @sa https://json.nlohmann.me/api/basic_json/basic_json/
    basic_json(basic_json&& other) noexcept
        : json_base_class_t(std::move(static_cast<json_base_class_t&>(other))),
          m_data(std::move(other.m_data))
#if JSON_DIAGNOSTIC_POSITIONS
        , start_position(other.start_position)
        , end_position(other.end_position)
#endif
    {
        // check that the passed value is valid
        other.assert_invariant(false);

        // invalidate payload
        other.m_data.m_type = value_t::null;
        other.m_data.m_value = {};

#if JSON_DIAGNOSTIC_POSITIONS
        other.start_position = std::string::npos;
        other.end_position = std::string::npos;
#endif

        set_parents();
        assert_invariant();
    }

    /// @brief copy assignment
    /// @sa https://json.nlohmann.me/api/basic_json/operator=/
    basic_json& operator=(basic_json other) noexcept ( // NOLINT(cppcoreguidelines-c-copy-assignment-signature,misc-unconventional-assign-operator)
        std::is_nothrow_move_constructible<value_t>::value&&
        std::is_nothrow_move_assignable<value_t>::value&&
        std::is_nothrow_move_constructible<json_value>::value&&
        std::is_nothrow_move_assignable<json_value>::value&&
        std::is_nothrow_move_assignable<json_base_class_t>::value
    )
    {
        // check that the passed value is valid
        other.assert_invariant();

        using std::swap;
        swap(m_data.m_type, other.m_data.m_type);
        swap(m_data.m_value, other.m_data.m_value);

#if JSON_DIAGNOSTIC_POSITIONS
        swap(start_position, other.start_position);
        swap(end_position, other.end_position);
#endif

        json_base_class_t::operator=(std::move(other));

        set_parents();
        assert_invariant();
        return *this;
    }

    /// @brief destructor
    /// @sa https://json.nlohmann.me/api/basic_json/~basic_json/
    ~basic_json() noexcept
    {
        assert_invariant(false);
    }

    /// @}

  public:
    ///////////////////////
    // object inspection //
    ///////////////////////

    /// @name object inspection
    /// Functions to inspect the type of a JSON value.
    /// @{

    /// @brief serialization
    /// @sa https://json.nlohmann.me/api/basic_json/dump/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    string_t dump(const int indent = -1,
                  const char indent_char = ' ',
                  const bool ensure_ascii = false,
                  const error_handler_t error_handler = error_handler_t::strict) const
    {
        string_t result;
        detail::output_dump_string_adapter<char, string_t> string_adapter(result);

        if (indent >= 0)
        {
            serializer s(string_adapter, indent_char,
                         true, ensure_ascii, static_cast<std::size_t>(indent), error_handler);
            s.dump(*this);
        }
        else
        {
            serializer s(string_adapter, indent_char,
                         false, ensure_ascii, 0, error_handler);
            s.dump(*this);
        }

        return result;
    }

    /// @brief return the type of the JSON value (explicit)
    /// @sa https://json.nlohmann.me/api/basic_json/type/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr value_t type() const noexcept
    {
        return m_data.m_type;
    }

    /// @brief return whether type is primitive
    /// @sa https://json.nlohmann.me/api/basic_json/is_primitive/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_primitive() const noexcept
    {
        return is_null() || is_string() || is_boolean() || is_number() || is_binary();
    }

    /// @brief return whether type is structured
    /// @sa https://json.nlohmann.me/api/basic_json/is_structured/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_structured() const noexcept
    {
        return is_array() || is_object();
    }

    /// @brief return whether value is null
    /// @sa https://json.nlohmann.me/api/basic_json/is_null/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_null() const noexcept
    {
        return m_data.m_type == value_t::null;
    }

    /// @brief return whether value is a boolean
    /// @sa https://json.nlohmann.me/api/basic_json/is_boolean/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_boolean() const noexcept
    {
        return m_data.m_type == value_t::boolean;
    }

    /// @brief return whether value is a number
    /// @sa https://json.nlohmann.me/api/basic_json/is_number/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_number() const noexcept
    {
        return is_number_integer() || is_number_float();
    }

    /// @brief return whether value is an integer number
    /// @sa https://json.nlohmann.me/api/basic_json/is_number_integer/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_number_integer() const noexcept
    {
        return m_data.m_type == value_t::number_integer || m_data.m_type == value_t::number_unsigned;
    }

    /// @brief return whether value is an unsigned integer number
    /// @sa https://json.nlohmann.me/api/basic_json/is_number_unsigned/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_number_unsigned() const noexcept
    {
        return m_data.m_type == value_t::number_unsigned;
    }

    /// @brief return whether value is a floating-point number
    /// @sa https://json.nlohmann.me/api/basic_json/is_number_float/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_number_float() const noexcept
    {
        return m_data.m_type == value_t::number_float;
    }

    /// @brief return whether value is an object
    /// @sa https://json.nlohmann.me/api/basic_json/is_object/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_object() const noexcept
    {
        return m_data.m_type == value_t::object;
    }

    /// @brief return whether value is an array
    /// @sa https://json.nlohmann.me/api/basic_json/is_array/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_array() const noexcept
    {
        return m_data.m_type == value_t::array;
    }

    /// @brief return whether value is a string
    /// @sa https://json.nlohmann.me/api/basic_json/is_string/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_string() const noexcept
    {
        return m_data.m_type == value_t::string;
    }

    /// @brief return whether value is a binary array
    /// @sa https://json.nlohmann.me/api/basic_json/is_binary/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_binary() const noexcept
    {
        return m_data.m_type == value_t::binary;
    }

    /// @brief return whether value is discarded
    /// @sa https://json.nlohmann.me/api/basic_json/is_discarded/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    constexpr bool is_discarded() const noexcept
    {
        return m_data.m_type == value_t::discarded;
    }

    /// @brief return the type of the JSON value (implicit)
    /// @sa https://json.nlohmann.me/api/basic_json/operator_value_t/
    constexpr operator value_t() const noexcept
    {
        return m_data.m_type;
    }

    /// @}

  private:
    //////////////////
    // value access //
    //////////////////

    /// out-of-line part of the copy constructor for owning types
    JSON_HEDLEY_NEVER_INLINE
    void copy_owning(const basic_json& other)
    {
        if (m_data.m_type == value_t::object || m_data.m_type == value_t::array)
        {
            // copying the container directly would call this constructor again
            // for every element, once per nesting level
            copy_structured(other);
        }
        else
        {
            copy_leaf_value(other, *this);
        }
    }

    /// get a pointer to the value (object)
    object_t* get_impl_ptr(object_t* /*unused*/) noexcept
    {
        return is_object() ? m_data.m_value.object : nullptr;
    }

    /// get a pointer to the value (object)
    constexpr const object_t* get_impl_ptr(const object_t* /*unused*/) const noexcept
    {
        return is_object() ? m_data.m_value.object : nullptr;
    }

    /// get a pointer to the value (array)
    array_t* get_impl_ptr(array_t* /*unused*/) noexcept
    {
        return is_array() ? m_data.m_value.array : nullptr;
    }

    /// get a pointer to the value (array)
    constexpr const array_t* get_impl_ptr(const array_t* /*unused*/) const noexcept
    {
        return is_array() ? m_data.m_value.array : nullptr;
    }

    /// get a pointer to the value (string)
    string_t* get_impl_ptr(string_t* /*unused*/) noexcept
    {
        return is_string() ? m_data.m_value.string : nullptr;
    }

    /// get a pointer to the value (string)
    constexpr const string_t* get_impl_ptr(const string_t* /*unused*/) const noexcept
    {
        return is_string() ? m_data.m_value.string : nullptr;
    }

    /// get a pointer to the value (boolean)
    boolean_t* get_impl_ptr(boolean_t* /*unused*/) noexcept
    {
        return is_boolean() ? &m_data.m_value.boolean : nullptr;
    }

    /// get a pointer to the value (boolean)
    constexpr const boolean_t* get_impl_ptr(const boolean_t* /*unused*/) const noexcept
    {
        return is_boolean() ? &m_data.m_value.boolean : nullptr;
    }

    /// get a pointer to the value (integer number)
    number_integer_t* get_impl_ptr(number_integer_t* /*unused*/) noexcept
    {
        return m_data.m_type == value_t::number_integer ? &m_data.m_value.number_integer : nullptr;
    }

    /// get a pointer to the value (integer number)
    constexpr const number_integer_t* get_impl_ptr(const number_integer_t* /*unused*/) const noexcept
    {
        return m_data.m_type == value_t::number_integer ? &m_data.m_value.number_integer : nullptr;
    }

    /// get a pointer to the value (unsigned number); takes a placeholder if
    /// number_unsigned_t is number_integer_t (the integer overload handles it then)
    number_unsigned_t* get_impl_ptr(detail::number_unsigned_overload_type<NumberIntegerType, NumberUnsignedType>* /*unused*/) noexcept
    {
        return is_number_unsigned() ? &m_data.m_value.number_unsigned : nullptr;
    }

    /// get a pointer to the value (unsigned number); takes a placeholder if
    /// number_unsigned_t is number_integer_t (the integer overload handles it then)
    constexpr const number_unsigned_t* get_impl_ptr(const detail::number_unsigned_overload_type<NumberIntegerType, NumberUnsignedType>* /*unused*/) const noexcept
    {
        return is_number_unsigned() ? &m_data.m_value.number_unsigned : nullptr;
    }

    /// get a pointer to the value (floating-point number)
    number_float_t* get_impl_ptr(number_float_t* /*unused*/) noexcept
    {
        return is_number_float() ? &m_data.m_value.number_float : nullptr;
    }

    /// get a pointer to the value (floating-point number)
    constexpr const number_float_t* get_impl_ptr(const number_float_t* /*unused*/) const noexcept
    {
        return is_number_float() ? &m_data.m_value.number_float : nullptr;
    }

    /// get a pointer to the value (binary)
    binary_t* get_impl_ptr(binary_t* /*unused*/) noexcept
    {
        return is_binary() ? m_data.m_value.binary : nullptr;
    }

    /// get a pointer to the value (binary)
    constexpr const binary_t* get_impl_ptr(const binary_t* /*unused*/) const noexcept
    {
        return is_binary() ? m_data.m_value.binary : nullptr;
    }

    /// out-of-line throw helpers (message construction kept out of the hot paths)
    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_iterator_range_of_null(const basic_json* obj)
    {
        static_cast<void>(obj); // unused when JSON_NOEXCEPTION is defined
        JSON_THROW(invalid_iterator::create(detail::exception_id::iterator_range_of_null, detail::concat("cannot construct with iterators from ", obj->type_name()), obj));
    }

    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_incompatible_reference_type(const basic_json& obj)
    {
        static_cast<void>(obj); // unused when JSON_NOEXCEPTION is defined
        JSON_THROW(type_error::create(detail::exception_id::incompatible_reference_type, detail::concat("incompatible ReferenceType for get_ref, actual type is ", obj.type_name()), &obj));
    }

    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_array_index_exceeds_size_type(size_type idx)
    {
        static_cast<void>(idx); // unused when JSON_NOEXCEPTION is defined
        JSON_THROW(std::length_error(detail::concat("array index ", std::to_string(idx), " exceeds size_type")));
    }

    /// @throw type_error.309 always, as insert() is not defined for the type of @a j
    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_insert_wrong_type(const basic_json& j)
    {
        detail::throw_cannot_use_with(detail::exception_id::insert_wrong_type, "insert()", j);
    }

    /// @throw invalid_iterator.202 always, as an iterator belongs to another value than @a obj
    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_iterator_from_other_value(const basic_json* obj)
    {
        detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_from_other_value, "iterator does not fit current value", obj);
    }

    /// @throw type_error.310 always, as swap() with the given operand is not defined for the type of @a j
    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_swap_wrong_type(const char* operation, const basic_json& j)
    {
        detail::throw_cannot_use_with(detail::exception_id::swap_wrong_type, operation, j);
    }

    /// exchange the stored @a Stored value (if the value has that type) with @a other
    template<typename Stored, typename Other>
    void swap_impl(Other& other, const char* operation)
    {
        Stored* const stored = get_impl_ptr(static_cast<Stored*>(nullptr));
        if (JSON_HEDLEY_UNLIKELY(stored == nullptr))
        {
            throw_swap_wrong_type(operation, *this);
        }

        using std::swap;
        swap(*stored, other);
    }

    /// whether [first, last) spans the whole of a primitive value
    template<typename IteratorType>
    JSON_HEDLEY_ALWAYS_INLINE
    static bool primitive_range_is_complete(const IteratorType& first, const IteratorType& last) noexcept
    {
        return first.m_it.primitive_iterator.is_begin() && last.m_it.primitive_iterator.is_end();
    }

    /// destroy the current (primitive) value and become null
    void reset_to_null_impl()
    {
        m_data.m_value.destroy(m_data.m_type);
        m_data.m_value = {};
        m_data.m_type = value_t::null;
        assert_invariant();
    }

    /// append @a val (moved or copied) to the array; a null value becomes an array
    template<typename ValueType>
    JSON_HEDLEY_ALWAYS_INLINE
    void push_back_array_impl(ValueType&& val)
    {
        // push_back only works for null objects or arrays
        if (JSON_HEDLEY_UNLIKELY(!(is_null() || is_array())))
        {
            detail::throw_cannot_use_with(detail::exception_id::push_back_wrong_type, "push_back()", *this);
        }

        // transform a null object into an array
        if (is_null())
        {
            convert_null_to<array_t>();
        }

        // add the element to the array
        const auto old_capacity = container_capacity();
        m_data.m_value.array->push_back(std::forward<ValueType>(val));
        set_parent_after_insert(m_data.m_value.array->back(), old_capacity);
    }

    /// parse the input behind an already created adapter
    template<typename InputAdapterType>
    static basic_json parse_impl(InputAdapterType&& adapter,
                                 parser_callback_t cb,
                                 const bool allow_exceptions,
                                 const bool ignore_comments,
                                 const bool ignore_trailing_commas)
    {
        basic_json result;
        // JSON in one block of memory, with the default options, is read by
        // the faster contiguous_parser; on an error, the default parser reads
        // it again to report it (see contiguous_parser)
        using contiguous = std::integral_constant<bool, detail::can_parse_contiguous<basic_json, typename std::decay<InputAdapterType>::type>::value>;
        if (cb == nullptr && !ignore_comments && !ignore_trailing_commas
                && detail::parse_contiguous(adapter, result, allow_exceptions, contiguous {}))
        {
            return result;
        }
        parser(std::forward<InputAdapterType>(adapter), std::move(cb), allow_exceptions, ignore_comments, ignore_trailing_commas).parse(true, result);
        return result;
    }

    /// check the input behind an already created adapter
    template<typename InputAdapterType>
    static bool accept_impl(InputAdapterType&& adapter,
                            const bool ignore_comments,
                            const bool ignore_trailing_commas)
    {
        // JSON in one block of memory, with the default options, is checked by
        // the faster contiguous_parser (see parse_impl())
        using adapter_t = typename std::decay<InputAdapterType>::type;
        bool accepted = false;
        if (!ignore_comments && !ignore_trailing_commas
                && detail::accept_contiguous<basic_json>(adapter, accepted, std::integral_constant<bool, detail::can_parse_contiguous<basic_json, adapter_t>::value> {}))
        {
            return accepted;
        }
        // the parser and lexer that discard the values of tokens (see lexer)
        return ::nlohmann::detail::parser<basic_json, adapter_t, true>(std::forward<InputAdapterType>(adapter),
                nullptr, false, ignore_comments, ignore_trailing_commas).accept(true);
    }

    /// generate SAX events from the input behind an already created adapter
    template<typename InputAdapterType, typename SAX>
    static bool sax_parse_impl(InputAdapterType ia, SAX* sax,
                               const input_format_t format,
                               const bool strict,
                               const bool ignore_comments,
                               const bool ignore_trailing_commas,
                               const cbor_tag_handler_t tag_handler)
    {
        if (format == input_format_t::json)
        {
            // JSON in one block of memory, with the default options, is read by
            // the faster contiguous_parser; on an error, the default parser
            // reads it again to report it (see parse_impl())
            bool result = false;
            if (strict && !ignore_comments && !ignore_trailing_commas
                    && detail::sax_parse_contiguous<basic_json>(ia, sax, result, std::integral_constant<bool, detail::can_parse_contiguous<basic_json, InputAdapterType>::value> {}))
            {
                return result;
            }
            return parser(std::move(ia), nullptr, true, ignore_comments, ignore_trailing_commas).sax_parse(sax, strict);
        }
        return detail::binary_reader<basic_json, InputAdapterType, SAX>(std::move(ia), format).sax_parse(sax, strict, tag_handler);
    }

    /// serialize @a j into a new vector; @a write receives the vector-backed writer
    template<typename WriteFunction>
    static std::vector<std::uint8_t> to_binary_vector(const basic_json& j, const error_handler_t error_handler, WriteFunction write)
    {
        std::vector<std::uint8_t> result;
        result.reserve(detail::binary_initial_capacity(j));
        {
            // the sink sets the size of result when it is destroyed, which
            // must happen before result is returned (without NRVO, it is moved)
            auto writer = vector_writer(result, error_handler);
            write(writer);
        }
        return result;
    }

    /// @throw out_of_range.401 always, as @a idx is out of range of @a j
    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_array_index_out_of_range(size_type idx, const basic_json& j)
    {
        static_cast<void>(idx); // unused when JSON_NOEXCEPTION is defined
        static_cast<void>(j);
        JSON_THROW(out_of_range::create(detail::exception_id::array_index_out_of_range, detail::concat("array index ", std::to_string(idx), " is out of range"), &j));
    }

    /// @throw out_of_range.403 always, as @a key is not found in @a j
    template<typename KeyType>
    JSON_HEDLEY_NO_RETURN JSON_HEDLEY_NEVER_INLINE
    static void throw_key_not_found(const KeyType& key, const basic_json& j)
    {
        static_cast<void>(key); // unused when JSON_NOEXCEPTION is defined
        static_cast<void>(j);
        JSON_THROW(out_of_range::create(detail::exception_id::key_not_found, detail::concat("key '", key, "' not found"), &j));
    }

    /*!
    @brief helper function to implement get_ref()

    This function helps to implement get_ref() without code duplication for
    const and non-const overloads

    @tparam ThisType will be deduced as `basic_json` or `const basic_json`

    @throw type_error.303 if ReferenceType does not match underlying value
    type of the current JSON
    */
    template<typename ReferenceType, typename ThisType>
    static ReferenceType get_ref_impl(ThisType& obj)
    {
        // delegate the call to get_ptr<>()
        auto* ptr = obj.template get_ptr<typename std::add_pointer<ReferenceType>::type>();

        if (JSON_HEDLEY_LIKELY(ptr != nullptr))
        {
            return *ptr;
        }

        throw_incompatible_reference_type(obj);
    }

  public:
    /// @name value access
    /// Direct access to the stored value of a JSON value.
    /// @{

    /// @brief get a pointer value (implicit)
    /// @sa https://json.nlohmann.me/api/basic_json/get_ptr/
    template<typename PointerType, typename std::enable_if<
                 std::is_pointer<PointerType>::value, int>::type = 0>
    auto get_ptr() noexcept -> decltype(std::declval<basic_json_t&>().get_impl_ptr(std::declval<PointerType>()))
    {
        // delegate the call to get_impl_ptr<>()
        return get_impl_ptr(static_cast<PointerType>(nullptr));
    }

    /// @brief get a pointer value (implicit)
    /// @sa https://json.nlohmann.me/api/basic_json/get_ptr/
    template < typename PointerType, typename std::enable_if <
                   std::is_pointer<PointerType>::value&&
                   std::is_const<typename std::remove_pointer<PointerType>::type>::value, int >::type = 0 >
    constexpr auto get_ptr() const noexcept -> decltype(std::declval<const basic_json_t&>().get_impl_ptr(std::declval<PointerType>()))
    {
        // delegate the call to get_impl_ptr<>() const
        return get_impl_ptr(static_cast<PointerType>(nullptr));
    }

  private:
    /*!
    @brief get a value (explicit)

    Explicit type conversion between the JSON value and a compatible value
    which is [CopyConstructible](https://en.cppreference.com/w/cpp/named_req/CopyConstructible)
    and [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible).
    The value is converted by calling the @ref json_serializer<ValueType>
    `from_json()` method.

    The function is equivalent to executing
    @code {.cpp}
    ValueType ret;
    JSONSerializer<ValueType>::from_json(*this, ret);
    return ret;
    @endcode

    This overloads is chosen if:
    - @a ValueType is not @ref basic_json,
    - @ref json_serializer<ValueType> has a `from_json()` method of the form
      `void from_json(const basic_json&, ValueType&)`, and
    - @ref json_serializer<ValueType> does not have a `from_json()` method of
      the form `ValueType from_json(const basic_json&)`

    @tparam ValueType the returned value type

    @return copy of the JSON value, converted to @a ValueType

    @throw what @ref json_serializer<ValueType> `from_json()` method throws

    The example below shows several conversions from JSON values
    to other types. There a few things to note: (1) Floating-point numbers can
    be converted to integers, (2) A JSON array can be converted to a standard
    `std::vector<short>`, (3) A JSON object can be converted to C++
    associative containers such as `std::unordered_map<std::string,
    json>`.

    @since version 2.1.0
    */
    template < typename ValueType,
               detail::enable_if_t <
                   detail::is_default_constructible<ValueType>::value&&
                   detail::has_from_json<basic_json_t, ValueType>::value,
                   int > = 0 >
    ValueType get_impl(detail::priority_tag<0> /*unused*/) const noexcept(noexcept(
                JSONSerializer<ValueType>::from_json(std::declval<const basic_json_t&>(), std::declval<ValueType&>())))
    {
        auto ret = ValueType();
        JSONSerializer<ValueType>::from_json(*this, ret);
        // false positive: ret is returned by value, not its address
        // @infer-ignore STACK_VARIABLE_ADDRESS_ESCAPE
        return ret;
    }

    /*!
    @brief get a value (explicit); special case

    Explicit type conversion between the JSON value and a compatible value
    which is **not** [CopyConstructible](https://en.cppreference.com/w/cpp/named_req/CopyConstructible)
    and **not** [DefaultConstructible](https://en.cppreference.com/w/cpp/named_req/DefaultConstructible).
    The value is converted by calling the @ref json_serializer<ValueType>
    `from_json()` method.

    The function is equivalent to executing
    @code {.cpp}
    return JSONSerializer<ValueType>::from_json(*this);
    @endcode

    This overloads is chosen if:
    - @a ValueType is not @ref basic_json and
    - @ref json_serializer<ValueType> has a `from_json()` method of the form
      `ValueType from_json(const basic_json&)`

    @note If @ref json_serializer<ValueType> has both overloads of
    `from_json()`, this one is chosen.

    @tparam ValueType the returned value type

    @return copy of the JSON value, converted to @a ValueType

    @throw what @ref json_serializer<ValueType> `from_json()` method throws

    @since version 2.1.0
    */
    template < typename ValueType,
               detail::enable_if_t <
                   detail::has_non_default_from_json<basic_json_t, ValueType>::value,
                   int > = 0 >
    ValueType get_impl(detail::priority_tag<1> /*unused*/) const noexcept(noexcept(
                JSONSerializer<ValueType>::from_json(std::declval<const basic_json_t&>())))
    {
        return JSONSerializer<ValueType>::from_json(*this);
    }

    /*!
    @brief get special-case overload

    This overloads converts the current @ref basic_json in a different
    @ref basic_json type

    @tparam BasicJsonType == @ref basic_json

    @return a copy of *this, converted into @a BasicJsonType

    Complexity: Depending on the implementation of the called `from_json()`
                method.

    @since version 3.2.0
    */
    template < typename BasicJsonType,
               detail::enable_if_t <
                   detail::is_basic_json<BasicJsonType>::value,
                   int > = 0 >
    BasicJsonType get_impl(detail::priority_tag<2> /*unused*/) const
    {
        return BasicJsonType(*this);
    }

    /*!
    @brief get special-case overload

    This overloads avoids a lot of template boilerplate, it can be seen as the
    identity method

    @tparam BasicJsonType == @ref basic_json

    @return a copy of *this

    Complexity: Constant.

    @since version 2.1.0
    */
    template<typename BasicJsonType,
             detail::enable_if_t<
                 std::is_same<BasicJsonType, basic_json_t>::value,
                 int> = 0>
    basic_json get_impl(detail::priority_tag<3> /*unused*/) const
    {
        return *this;
    }

    /*!
    @brief get a pointer value (explicit)
    @copydoc get()
    */
    template<typename PointerType,
             detail::enable_if_t<
                 std::is_pointer<PointerType>::value,
                 int> = 0>
    constexpr auto get_impl(detail::priority_tag<4> /*unused*/) const noexcept
    -> decltype(std::declval<const basic_json_t&>().template get_ptr<PointerType>())
    {
        // delegate the call to get_ptr
        return get_ptr<PointerType>();
    }

  public:
    /*!
    @brief get a (pointer) value (explicit)

    Performs explicit type conversion between the JSON value and a compatible value if required.

    - If the requested type is a pointer to the internally stored JSON value that pointer is returned.
    No copies are made.

    - If the requested type is the current @ref basic_json, or a different @ref basic_json convertible
    from the current @ref basic_json.

    - Otherwise the value is converted by calling the @ref json_serializer<ValueType> `from_json()`
    method.

    @tparam ValueTypeCV the provided value type
    @tparam ValueType the returned value type

    @return copy of the JSON value, converted to @a ValueType if necessary

    @throw what @ref json_serializer<ValueType> `from_json()` method throws if conversion is required

    @since version 2.1.0
    */
    template < typename ValueTypeCV, typename ValueType = detail::uncvref_t<ValueTypeCV>>
#if defined(JSON_HAS_CPP_14)
    constexpr
#endif
    auto get() const noexcept(
    noexcept(std::declval<const basic_json_t&>().template get_impl<ValueType>(detail::priority_tag<4> {})))
    -> decltype(std::declval<const basic_json_t&>().template get_impl<ValueType>(detail::priority_tag<4> {}))
    {
        // we cannot static_assert on ValueTypeCV being non-const, because
        // there is support for get<const basic_json_t>(), which is why we
        // still need the uncvref
        static_assert(!std::is_reference<ValueTypeCV>::value,
                      "get() cannot be used with reference types, you might want to use get_ref()");
        return get_impl<ValueType>(detail::priority_tag<4> {});
    }

    /*!
    @brief get a pointer value (explicit)

    Explicit pointer access to the internally stored JSON value. No copies are
    made.

    @warning The pointer becomes invalid if the underlying JSON object
    changes.

    @tparam PointerType pointer type; must be a pointer to @ref array_t, @ref
    object_t, @ref string_t, @ref boolean_t, @ref number_integer_t,
    @ref number_unsigned_t, @ref number_float_t, or @ref binary_t.

    @return pointer to the internally stored JSON value if the requested
    pointer type @a PointerType fits to the JSON value; `nullptr` otherwise

    Complexity: Constant.

    The example below shows how pointers to internal values of a
    JSON value can be requested. Note that no type conversions are made and a
    `nullptr` is returned if the value and the requested pointer type does not
    match.

    @sa see @ref get_ptr() for explicit pointer-member access

    @since version 1.0.0
    */
    template<typename PointerType, typename std::enable_if<
                 std::is_pointer<PointerType>::value, int>::type = 0>
    auto get() noexcept -> decltype(std::declval<basic_json_t&>().template get_ptr<PointerType>())
    {
        // delegate the call to get_ptr
        return get_ptr<PointerType>();
    }

    /// @brief get a value (explicit)
    /// @sa https://json.nlohmann.me/api/basic_json/get_to/
    template < typename ValueType,
               detail::enable_if_t <
                   !detail::is_basic_json<ValueType>::value&&
                   detail::has_from_json<basic_json_t, ValueType>::value,
                   int > = 0 >
    ValueType & get_to(ValueType& v) const noexcept(noexcept(
                JSONSerializer<ValueType>::from_json(std::declval<const basic_json_t&>(), v)))
    {
        static_assert(!std::is_const<ValueType>::value, "get_to() cannot deserialize into a const value");
        JSONSerializer<ValueType>::from_json(*this, v);
        return v;
    }

    // specialization to allow calling get_to with a basic_json value
    // see https://github.com/nlohmann/json/issues/2175
    template<typename ValueType,
             detail::enable_if_t <
                 detail::is_basic_json<ValueType>::value,
                 int> = 0>
    ValueType & get_to(ValueType& v) const
    {
        v = ValueType(*this);
        return v;
    }

    template <
        typename T, std::size_t N,
        typename Array = T (&)[N], // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
        detail::enable_if_t <
            detail::has_from_json<basic_json_t, Array>::value, int > = 0 >
    Array get_to(T (&v)[N]) const // NOLINT(cppcoreguidelines-avoid-c-arrays,hicpp-avoid-c-arrays,modernize-avoid-c-arrays)
    noexcept(noexcept(JSONSerializer<Array>::from_json(
                          std::declval<const basic_json_t&>(), v)))
    {
        static_assert(!std::is_const<T>::value, "get_to() cannot deserialize into a const value");
        JSONSerializer<Array>::from_json(*this, v);
        return v;
    }

    /// @brief get a reference value (implicit)
    /// @sa https://json.nlohmann.me/api/basic_json/get_ref/
    template<typename ReferenceType, typename std::enable_if<
                 std::is_reference<ReferenceType>::value, int>::type = 0>
    ReferenceType get_ref()
    {
        // delegate call to get_ref_impl
        return get_ref_impl<ReferenceType>(*this);
    }

    /// @brief get a reference value (implicit)
    /// @sa https://json.nlohmann.me/api/basic_json/get_ref/
    template < typename ReferenceType, typename std::enable_if <
                   std::is_reference<ReferenceType>::value&&
                   std::is_const<typename std::remove_reference<ReferenceType>::type>::value, int >::type = 0 >
    ReferenceType get_ref() const
    {
        // delegate call to get_ref_impl
        return get_ref_impl<ReferenceType>(*this);
    }

    /*!
    @brief get a value (implicit)

    Implicit type conversion between the JSON value and a compatible value.
    The call is realized by calling @ref get() const.

    @tparam ValueType non-pointer type compatible to the JSON value, for
    instance `int` for JSON integer numbers, `bool` for JSON booleans, or
    `std::vector` types for JSON arrays. The character type of @ref string_t
    as well as an initializer list of this type is excluded to avoid
    ambiguities as these types implicitly convert to `std::string`.

    @return copy of the JSON value, converted to type @a ValueType

    @throw type_error.302 in case passed type @a ValueType is incompatible
    to the JSON value type (e.g., the JSON value is of type boolean, but a
    string is requested); see example below

    Complexity: Linear in the size of the JSON value.

    The example below shows several conversions from JSON values
    to other types. There a few things to note: (1) Floating-point numbers can
    be converted to integers, (2) A JSON array can be converted to a standard
    `std::vector<short>`, (3) A JSON object can be converted to C++
    associative containers such as `std::unordered_map<std::string,
    json>`.

    @since version 1.0.0
    */
    template < typename ValueType, typename std::enable_if <
                   detail::conjunction <
                       detail::negation<std::is_pointer<ValueType>>,
                       detail::negation<std::is_same<ValueType, std::nullptr_t>>,
                       detail::negation<std::is_same<ValueType, detail::json_ref<basic_json>>>,
                                        detail::negation<std::is_same<ValueType, typename string_t::value_type>>,
                                        detail::negation<detail::is_basic_json<ValueType>>,
                                        detail::negation<std::is_same<ValueType, std::initializer_list<typename string_t::value_type>>>,
#if defined(JSON_HAS_CPP_17) && (defined(__GNUC__) || (defined(_MSC_VER) && _MSC_VER >= 1910 && _MSC_VER <= 1914))
                                                detail::negation<std::is_same<ValueType, std::string_view>>,
#endif
#if defined(JSON_HAS_CPP_17) && JSON_HAS_STATIC_RTTI
                                                detail::negation<std::is_same<ValueType, std::any>>,
#endif
#if defined(JSON_HAS_CPP_17)
                                                // std::optional<T> can construct itself from basic_json; excluding it
                                                // here avoids an ambiguity with that constructor (e.g., under C++26)
                                                detail::negation<detail::is_std_optional<ValueType>>,
#endif
                                                detail::is_detected_lazy<detail::get_template_function, const basic_json_t&, ValueType>
                                                >::value, int >::type = 0 >
                                        JSON_EXPLICIT operator ValueType() const
    {
        // delegate the call to get<>() const
        return get<ValueType>();
    }

    /// @brief get a binary value
    /// @sa https://json.nlohmann.me/api/basic_json/get_binary/
    binary_t& get_binary()
    {
        if (!is_binary())
        {
            detail::throw_type_must_be("binary", *this);
        }

        return *get_ptr<binary_t*>();
    }

    /// @brief get a binary value
    /// @sa https://json.nlohmann.me/api/basic_json/get_binary/
    const binary_t& get_binary() const
    {
        if (!is_binary())
        {
            detail::throw_type_must_be("binary", *this);
        }

        return *get_ptr<const binary_t*>();
    }

    /// @brief access the custom base class
    /// @sa https://json.nlohmann.me/api/basic_json/as_base_class/
    json_base_class_t& as_base_class() noexcept
    {
        return static_cast<json_base_class_t&>(*this);
    }

    /// @brief access the custom base class
    /// @sa https://json.nlohmann.me/api/basic_json/as_base_class/
    const json_base_class_t& as_base_class() const noexcept
    {
        return static_cast<const json_base_class_t&>(*this);
    }

    /// @}

  private:
    /// @brief look up @a key in the object held by @a j, for either constness of @a j
    /// @note the single place that performs a (possibly transparent) object key lookup
    template<typename Self, typename KeyType>
    static auto object_lookup(Self& j, KeyType&& key)
    -> decltype(j.m_data.m_value.object->find(lookup_key(std::forward<KeyType>(key))))
    {
        return j.m_data.m_value.object->find(lookup_key(std::forward<KeyType>(key)));
    }

    /// @brief checked object element access used by the at() overloads taking a key
    /// @throw type_error.304 if @a j is not an object
    /// @throw out_of_range.403 if @a key is not found
    template<typename Self, typename KeyType>
    static auto object_at(Self& j, KeyType&& key)
    -> decltype((object_lookup(j, std::forward<KeyType>(key))->second))
    {
        // at only works for objects
        if (JSON_HEDLEY_UNLIKELY(!j.is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::at_wrong_type, "at()", j);
        }

        auto it = object_lookup(j, std::forward<KeyType>(key));
        if (it == j.m_data.m_value.object->end())
        {
            // key is only forwarded into the lookup above: object_t::find() (a plain
            // std::map or ordered_map) never moves from its argument, so key is still
            // valid here regardless of whether KeyType was deduced as an rvalue reference
            // NOLINTNEXTLINE(bugprone-use-after-move,hicpp-invalid-access-moved)
            throw_key_not_found(key_for_message(key), j);
        }
        return it->second;
    }

    /// @brief key as it is passed to detail::concat for an error message
    /// @note keys with data() and size() (such as string_t itself or a string
    ///       view) are passed through unchanged, so a miss does not copy them;
    ///       other keys (such as string literals or key types that only convert
    ///       to string_t) are converted to string_t
    template < typename KeyType, detail::enable_if_t < detail::detect_string_can_append_data<string_t, KeyType>::value, int > = 0 >
    static const KeyType & key_for_message(const KeyType& key)
    {
        return key; // NOLINT(bugprone-return-const-ref-from-parameter): the result is only passed to concat() within the full-expression that holds key
    }

    template < typename KeyType, detail::enable_if_t < !detail::detect_string_can_append_data<string_t, KeyType>::value, int > = 0 >
    static string_t key_for_message(const KeyType& key)
    {
        return string_t(key);
    }

    /// @brief checked array element access used by the at() overloads taking an index
    /// @throw type_error.304 if @a j is not an array
    /// @throw out_of_range.401 if @a idx is out of range
    template<typename Self>
    static auto array_at(Self& j, size_type idx)
    -> decltype((*j.m_data.m_value.array)[idx])
    {
        // at only works for arrays
        if (JSON_HEDLEY_UNLIKELY(!j.is_array()))
        {
            detail::throw_cannot_use_with(detail::exception_id::at_wrong_type, "at()", j);
        }

        if (JSON_HEDLEY_UNLIKELY(idx >= j.m_data.m_value.array->size()))
        {
            throw_array_index_out_of_range(idx, j);
        }

        return (*j.m_data.m_value.array)[idx];
    }

    /// @brief convert a null value to an empty container of type @a Container
    /// @tparam Container array_t or object_t; any other type does not compile
    template<typename Container>
    void convert_null_to()
    {
        JSON_ASSERT(is_null());
        // create the container before touching the type, so a throwing
        // allocation leaves this value as a valid null rather than a type
        // tag with a dangling/null pointer behind it
        set_container(create<Container>());
        assert_invariant();
    }

    /// @brief store a freshly created array and set the matching type
    void set_container(array_t* array) noexcept
    {
        m_data.m_value.array = array;
        m_data.m_type = value_t::array;
    }

    /// @brief store a freshly created object and set the matching type
    void set_container(object_t* object) noexcept
    {
        m_data.m_value.object = object;
        m_data.m_type = value_t::object;
    }

    /// @brief the member @a key of this object, added as null if it does not exist
    template<typename KeyType>
    reference find_or_emplace_null(KeyType&& key, std::false_type /*search first*/)
    {
        return m_data.m_value.object->emplace(std::forward<KeyType>(key), nullptr).first->second;
    }

    /// @brief the same for a std::map that would create a node before searching
    template<typename KeyType>
    reference find_or_emplace_null(KeyType&& key, std::true_type /*search first*/)
    {
        auto& object = *m_data.m_value.object;
        auto it = object.lower_bound(key);
        if (it == object.end() || object.key_comp()(key, it->first))
        {
            it = object.emplace_hint(it, std::forward<KeyType>(key), nullptr);
        }
        return it->second;
    }

    /// @brief the key argument of emplace() as it is searched for and inserted
    /// @note A C string is converted once instead of in each comparison.
    static const StringType& emplace_key(const StringType& key) noexcept
    {
        return key; // NOLINT(bugprone-return-const-ref-from-parameter): the caller holds the key
    }
#ifdef JSON_HAS_CPP_17
    static std::string_view emplace_key(const char* key)
    {
        return key;
    }
    static std::string_view emplace_key(std::string_view key) noexcept
    {
        return key;
    }
#else
    static StringType emplace_key(const char* key)
    {
        return key;
    }
#endif

    /// @brief whether emplace(@a Args...) of a default std::map may look for the
    ///        key before it creates a member, as the caller cannot see the difference
    /// @note Without a new member, the arguments are neither moved from nor
    ///       converted. So this is limited to lvalues and types without a move,
    ///       and to conversions that run no user code.
    template<typename... Args>
  struct emplace_searches_first : std::false_type {};

    template<typename KeyType, typename ValueType>
    struct emplace_searches_first<KeyType, ValueType>
    {
        using key_t = typename std::decay<KeyType>::type;
        using value_type_t = typename std::decay<ValueType>::type;

        static constexpr bool value =
            std::is_same<StringType, std::string>::value
            && (detail::is_c_string<key_t>::value
                || (std::is_lvalue_reference<KeyType>::value && std::is_same<key_t, StringType>::value)
#ifdef JSON_HAS_CPP_17
                || std::is_same<key_t, std::string_view>::value
#endif
               )
            && (detail::is_c_string<value_type_t>::value || std::is_arithmetic<value_type_t>::value || std::is_same<value_type_t, std::nullptr_t>::value
                || (std::is_lvalue_reference<ValueType>::value
                    && (std::is_same<value_type_t, StringType>::value || std::is_same<value_type_t, basic_json>::value)));
    };

    /// @brief emplace() of the object, for all other arguments and object types
    template<typename... Args>
    auto emplace_member(std::false_type /*search first*/, Args&& ... args)
    -> decltype(std::declval<object_t&>().emplace(std::forward<Args>(args)...))
    {
        return m_data.m_value.object->emplace(std::forward<Args>(args)...);
    }

    /// @brief the same without creating a node if the key exists
    template<typename KeyType, typename ValueType>
    std::pair<typename object_t::iterator, bool> emplace_member(std::true_type /*search first*/, KeyType&& key, ValueType&& value) // NOLINT(cppcoreguidelines-missing-std-forward): forwarded as search_key
    {
        auto& object = *m_data.m_value.object;
        auto&& search_key = emplace_key(key);
        const auto it = object.lower_bound(search_key);
        if (it != object.end() && !object.key_comp()(search_key, it->first))
        {
            return {it, false};
        }
        return {object.emplace_hint(it, std::forward<decltype(search_key)>(search_key), std::forward<ValueType>(value)), true};
    }

    /// @brief throws because operator[] is not supported for the type of this value
    /// @param[in] argument  the kind of the operator's argument, "numeric" or "string"
    /// @throw type_error.305 always
    JSON_HEDLEY_NO_RETURN void throw_subscript_wrong_type(const char* argument) const
    {
        detail::throw_cannot_use_with(detail::exception_id::subscript_wrong_type,
                                      detail::concat("operator[] with a ", argument, " argument").c_str(), *this);
    }

  public:
    ////////////////////
    // element access //
    ////////////////////

    /// @name element access
    /// Access to the JSON value.
    /// @{

    /// @brief access specified array element with bounds checking
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    reference at(size_type idx)
    {
        return set_parent_at(array_at(*this, idx));
    }

    /// @brief access specified array element with bounds checking
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    const_reference at(size_type idx) const
    {
        return array_at(*this, idx);
    }

    /// @brief access specified object element with bounds checking
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    reference at(const typename object_t::key_type& key)
    {
        return set_parent_at(object_at(*this, key));
    }

    /// @brief access specified object element with bounds checking
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    reference at(KeyType && key)
    {
        return set_parent_at(object_at(*this, std::forward<KeyType>(key)));
    }

    /// @brief access specified object element with bounds checking
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    const_reference at(const typename object_t::key_type& key) const
    {
        return object_at(*this, key);
    }

    /// @brief access specified object element with bounds checking
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    const_reference at(KeyType && key) const
    {
        return object_at(*this, std::forward<KeyType>(key));
    }

    /// @brief access specified array element
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    reference operator[](size_type idx)
    {
        // implicitly convert a null value to an empty array
        if (is_null())
        {
            convert_null_to<array_t>();
        }

        // operator[] only works for arrays
        if (JSON_HEDLEY_LIKELY(is_array()))
        {
            // fill up the array with null values if given idx is outside the range
            if (idx >= m_data.m_value.array->size())
            {
                // idx + 1 would overflow size_type and wrap to 0, which would empty
                // the array instead of growing it; reject such an idx the same way
                // resize() rejects other indices that are too large to represent
                if (JSON_HEDLEY_UNLIKELY(idx == (std::numeric_limits<size_type>::max)()))
                {
                    throw_array_index_exceeds_size_type(idx);
                }
#if JSON_DIAGNOSTICS
                // remember array size & capacity before resizing
                const auto old_size = m_data.m_value.array->size();
                const auto old_capacity = container_capacity();
#endif
                m_data.m_value.array->resize(idx + 1);

#if JSON_DIAGNOSTICS
                if (JSON_HEDLEY_UNLIKELY(old_capacity == detail::unknown_size()
                                         || container_capacity() != old_capacity))
                {
                    // capacity has changed: update all parents
                    set_parents();
                }
                else
                {
                    // set parent for values added above
                    set_parents(begin() + static_cast<typename iterator::difference_type>(old_size), static_cast<typename iterator::difference_type>(idx + 1 - old_size));
                }
#endif
                assert_invariant();
            }

            return m_data.m_value.array->operator[](idx);
        }

        throw_subscript_wrong_type("numeric");
    }

    /// @brief access specified array element
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    const_reference operator[](size_type idx) const
    {
        // const operator[] only works for arrays
        if (JSON_HEDLEY_LIKELY(is_array()))
        {
            JSON_ASSERT(idx < m_data.m_value.array->size());
            return m_data.m_value.array->operator[](idx);
        }

        throw_subscript_wrong_type("numeric");
    }

    /// @brief access specified object element
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    reference operator[](typename object_t::key_type key) // NOLINT(performance-unnecessary-value-param)
    {
        // implicitly convert a null value to an empty object
        if (is_null())
        {
            convert_null_to<object_t>();
        }

        // operator[] only works for objects
        if (JSON_HEDLEY_LIKELY(is_object()))
        {
            const auto old_capacity = container_capacity();
#if defined(__GLIBCXX__) && !defined(JSON_HAS_CPP_17)
            // before C++17, libstdc++ creates a node before it searches
            using search_first = std::is_same<object_t, standard_object_t>;
#else
            using search_first = std::false_type;
#endif
            return set_parent_after_insert(find_or_emplace_null(std::move(key), search_first {}), old_capacity);
        }

        throw_subscript_wrong_type("string");
    }

    /// @brief access specified object element
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    const_reference operator[](const typename object_t::key_type& key) const
    {
        // const operator[] only works for objects
        if (JSON_HEDLEY_LIKELY(is_object()))
        {
            auto it = object_lookup(*this, key);
            JSON_ASSERT(it != m_data.m_value.object->end());
            return it->second;
        }

        throw_subscript_wrong_type("string");
    }

    // these two functions resolve a (const) char * ambiguity affecting Clang and MSVC
    // (they seemingly cannot be constrained to resolve the ambiguity)
    template<typename T>
    reference operator[](T* key)
    {
        return operator[](typename object_t::key_type(key));
    }

    template<typename T>
    const_reference operator[](T* key) const
    {
        return operator[](typename object_t::key_type(key));
    }

    /// @brief access specified object element
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int > = 0 >
    reference operator[](KeyType && key)
    {
        // implicitly convert a null value to an empty object
        if (is_null())
        {
            convert_null_to<object_t>();
        }

        // operator[] only works for objects
        if (JSON_HEDLEY_LIKELY(is_object()))
        {
            const auto old_capacity = container_capacity();
#ifdef JSON_HAS_CPP_17
            // a node is created before the search if the key is no key_type
            using search_first = detail::conjunction<std::is_same<detail::uncvref_t<decltype(lookup_key(std::forward<KeyType>(key)))>, std::string_view>,
                  std::is_same<StringType, std::string>,
                  std::is_same<object_t, standard_object_t>>;
#else
            using search_first = std::false_type;
#endif
            return set_parent_after_insert(find_or_emplace_null(lookup_key(std::forward<KeyType>(key)), search_first {}), old_capacity);
        }

        throw_subscript_wrong_type("string");
    }

    /// @brief access specified object element
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int > = 0 >
    const_reference operator[](KeyType && key) const
    {
        // const operator[] only works for objects
        if (JSON_HEDLEY_LIKELY(is_object()))
        {
            auto it = object_lookup(*this, std::forward<KeyType>(key));
            JSON_ASSERT(it != m_data.m_value.object->end());
            return it->second;
        }

        throw_subscript_wrong_type("string");
    }

  private:
    template<typename KeyType>
    using is_comparable_with_object_key = std::integral_constant < bool,
        detail::is_comparable <
            object_comparator_t, const typename object_t::key_type&, KeyType >::value
        || detail::is_string_view_convertible_key_type<basic_json_t, KeyType>::value >;

    template<typename ValueType>
    using value_return_type = std::conditional <
        detail::is_c_string_uncvref<ValueType>::value,
        string_t, typename std::decay<ValueType>::type >;

    /// @brief look up @a key for value(), the single place shared by all key-based overloads
    /// @throw type_error.306 if this is not an object
    /// @return a pointer to the found value, or `nullptr` if @a key was not found
    template<typename KeyType>
    const basic_json* value_member(KeyType&& key) const
    {
        // value only works for objects
        if (JSON_HEDLEY_UNLIKELY(!is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::value_wrong_type, "value()", *this);
        }

        const auto it = find(std::forward<KeyType>(key));
        return it != end() ? &*it : nullptr;
    }

    /// @brief resolve @a ptr for value(), the single place shared by both json_pointer overloads
    /// @throw type_error.306 if this is not an array or object
    /// @return a pointer to the resolved value, or `nullptr` if @a ptr does not resolve
    const basic_json* value_pointee(const json_pointer& ptr) const
    {
        // value only works for arrays and objects
        if (JSON_HEDLEY_UNLIKELY(!is_structured()))
        {
            detail::throw_cannot_use_with(detail::exception_id::value_wrong_type, "value()", *this);
        }

        return ptr.get_checked_or_null(this);
    }

  public:
    // an integer literal 0 would otherwise convert to a null const char* and from there to key_type
    template<typename T, typename ValueType, detail::enable_if_t<std::is_integral<T>::value, int> = 0>
    ValueType value(T, ValueType&&) const = delete;

    /// @brief access specified object element with default value
    /// @sa https://json.nlohmann.me/api/basic_json/value/
    template < class ValueType, detail::enable_if_t <
                   !detail::is_transparent<object_comparator_t>::value
                   && detail::is_getable<basic_json_t, ValueType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    ValueType value(const typename object_t::key_type& key, const ValueType& default_value) const
    {
        // If 'key' is found, return its value. Otherwise, return `default_value'.
        const auto* found = value_member(key);
        return found != nullptr ? found->template get<ValueType>() : default_value;
    }

    /// @brief access specified object element with default value
    /// @sa https://json.nlohmann.me/api/basic_json/value/
    template < class ValueType, class ReturnType = typename value_return_type<ValueType>::type,
               detail::enable_if_t <
                   !detail::is_transparent<object_comparator_t>::value
                   && detail::is_getable<basic_json_t, ReturnType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    ReturnType value(const typename object_t::key_type& key, ValueType && default_value) const
    {
        // If 'key' is found, return its value. Otherwise, return `default_value'.
        const auto* found = value_member(key);
        return found != nullptr ? found->template get<ReturnType>() : std::forward<ValueType>(default_value);
    }

    /// @brief access specified object element with default value
    /// @sa https://json.nlohmann.me/api/basic_json/value/
    template < class ValueType, class KeyType, detail::enable_if_t <
                   detail::is_transparent<object_comparator_t>::value
                   && !detail::is_json_pointer<KeyType>::value
                   && is_comparable_with_object_key<KeyType>::value
                   && detail::is_getable<basic_json_t, ValueType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    ValueType value(KeyType && key, const ValueType& default_value) const
    {
        // If 'key' is found, return its value. Otherwise, return `default_value'.
        const auto* found = value_member(std::forward<KeyType>(key));
        return found != nullptr ? found->template get<ValueType>() : default_value;
    }

    /// @brief access specified object element with default value
    /// @sa https://json.nlohmann.me/api/basic_json/value/
    template < class ValueType, class KeyType, class ReturnType = typename value_return_type<ValueType>::type,
               detail::enable_if_t <
                   detail::is_transparent<object_comparator_t>::value
                   && !detail::is_json_pointer<KeyType>::value
                   && is_comparable_with_object_key<KeyType>::value
                   && detail::is_getable<basic_json_t, ReturnType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    ReturnType value(KeyType && key, ValueType && default_value) const
    {
        // If 'key' is found, return its value. Otherwise, return `default_value'.
        const auto* found = value_member(std::forward<KeyType>(key));
        return found != nullptr ? found->template get<ReturnType>() : std::forward<ValueType>(default_value);
    }

    /// @brief access specified object element via JSON Pointer with default value
    /// @sa https://json.nlohmann.me/api/basic_json/value/
    template < class ValueType, detail::enable_if_t <
                   detail::is_getable<basic_json_t, ValueType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    ValueType value(const json_pointer& ptr, const ValueType& default_value) const
    {
        // If the pointer resolves to a value, return it. Otherwise, return
        // 'default_value'.
        const auto* found = value_pointee(ptr);
        return found != nullptr ? found->template get<ValueType>() : default_value;
    }

    /// @brief access specified object element via JSON Pointer with default value
    /// @sa https://json.nlohmann.me/api/basic_json/value/
    template < class ValueType, class ReturnType = typename value_return_type<ValueType>::type,
               detail::enable_if_t <
                   detail::is_getable<basic_json_t, ReturnType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    ReturnType value(const json_pointer& ptr, ValueType && default_value) const
    {
        // If the pointer resolves to a value, return it. Otherwise, return
        // 'default_value'.
        const auto* found = value_pointee(ptr);
        return found != nullptr ? found->template get<ReturnType>() : std::forward<ValueType>(default_value);
    }

    template < class ValueType, class BasicJsonType, detail::enable_if_t <
                   detail::is_basic_json<BasicJsonType>::value
                   && detail::is_getable<basic_json_t, ValueType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    ValueType value(const ::nlohmann::json_pointer<BasicJsonType>& ptr, const ValueType& default_value) const
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return value(ptr.convert(), default_value);
    }
#endif

    template < class ValueType, class BasicJsonType, class ReturnType = typename value_return_type<ValueType>::type,
               detail::enable_if_t <
                   detail::is_basic_json<BasicJsonType>::value
                   && detail::is_getable<basic_json_t, ReturnType>::value
                   && !std::is_same<value_t, detail::uncvref_t<ValueType>>::value, int > = 0 >
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    ReturnType value(const ::nlohmann::json_pointer<BasicJsonType>& ptr, ValueType && default_value) const
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return value(ptr.convert(), std::forward<ValueType>(default_value));
    }
#endif

    /// @brief access the first element
    /// @sa https://json.nlohmann.me/api/basic_json/front/
    reference front()
    {
        return *begin();
    }

    /// @brief access the first element
    /// @sa https://json.nlohmann.me/api/basic_json/front/
    const_reference front() const
    {
        return *cbegin();
    }

    /// @brief access the last element
    /// @sa https://json.nlohmann.me/api/basic_json/back/
    reference back()
    {
        auto tmp = end();
        --tmp;
        return *tmp;
    }

    /// @brief access the last element
    /// @sa https://json.nlohmann.me/api/basic_json/back/
    const_reference back() const
    {
        auto tmp = cend();
        --tmp;
        return *tmp;
    }

    /// @brief remove element given an iterator
    /// @sa https://json.nlohmann.me/api/basic_json/erase/
    template < class IteratorType, detail::enable_if_t <
                   std::is_same<IteratorType, typename basic_json_t::iterator>::value ||
                   std::is_same<IteratorType, typename basic_json_t::const_iterator>::value, int > = 0 >
    IteratorType erase(IteratorType pos) // NOLINT(performance-unnecessary-value-param)
    {
        // make sure the iterator fits the current value
        if (JSON_HEDLEY_UNLIKELY(this != pos.m_object))
        {
            throw_iterator_from_other_value(this);
        }

        IteratorType result = end();

        switch (m_data.m_type)
        {
            case value_t::boolean:
            case value_t::number_float:
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::string:
            case value_t::binary:
            {
                if (JSON_HEDLEY_UNLIKELY(!pos.m_it.primitive_iterator.is_begin()))
                {
                    detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_out_of_range, "iterator out of range", this);
                }

                reset_to_null_impl();
                break;
            }

            case value_t::object:
            {
                result.m_it.object_iterator = erase_from_object(pos.m_it.object_iterator);
                set_parents_after_object_erase();
                break;
            }

            case value_t::array:
            {
                result.m_it.array_iterator = erase_from_array(pos.m_it.array_iterator, has_plain_elements {});
                break;
            }

            case value_t::null:
            case value_t::discarded:
            default:
                detail::throw_cannot_use_with(detail::exception_id::erase_wrong_type, "erase()", *this);
        }

        return result;
    }

    /// @brief remove elements given an iterator range
    /// @sa https://json.nlohmann.me/api/basic_json/erase/
    template < class IteratorType, detail::enable_if_t <
                   std::is_same<IteratorType, typename basic_json_t::iterator>::value ||
                   std::is_same<IteratorType, typename basic_json_t::const_iterator>::value, int > = 0 >
    IteratorType erase(IteratorType first, IteratorType last) // NOLINT(performance-unnecessary-value-param)
    {
        // make sure the iterator fits the current value
        if (JSON_HEDLEY_UNLIKELY(this != first.m_object || this != last.m_object))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_range_from_other_value, "iterators do not fit current value", this);
        }

        IteratorType result = end();

        switch (m_data.m_type)
        {
            case value_t::boolean:
            case value_t::number_float:
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::string:
            case value_t::binary:
            {
                if (JSON_HEDLEY_UNLIKELY(!primitive_range_is_complete(first, last)))
                {
                    detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_range_out_of_range, "iterators out of range", this);
                }

                reset_to_null_impl();
                break;
            }

            case value_t::object:
            {
                result.m_it.object_iterator = m_data.m_value.object->erase(first.m_it.object_iterator,
                                              last.m_it.object_iterator);
                set_parents_after_object_erase();
                break;
            }

            case value_t::array:
            {
                result.m_it.array_iterator = erase_from_array(first.m_it.array_iterator, last.m_it.array_iterator, has_plain_elements {});
                break;
            }

            case value_t::null:
            case value_t::discarded:
            default:
                detail::throw_cannot_use_with(detail::exception_id::erase_wrong_type, "erase()", *this);
        }

        return result;
    }

  private:
    template < typename KeyType, detail::enable_if_t <
                   detail::has_erase_with_key_type<basic_json_t, KeyType>::value, int > = 0 >
    size_type erase_internal(KeyType && key)
    {
        // this erase only works for objects
        if (JSON_HEDLEY_UNLIKELY(!is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::erase_wrong_type, "erase()", *this);
        }

        const auto erased = m_data.m_value.object->erase(std::forward<KeyType>(key));
        set_parents_after_object_erase();
        return erased;
    }

    template < typename KeyType, detail::enable_if_t <
                   !detail::has_erase_with_key_type<basic_json_t, KeyType>::value, int > = 0 >
    size_type erase_internal(KeyType && key)
    {
        // this erase only works for objects
        if (JSON_HEDLEY_UNLIKELY(!is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::erase_wrong_type, "erase()", *this);
        }

        const auto it = object_lookup(*this, std::forward<KeyType>(key));
        if (it != m_data.m_value.object->end())
        {
            m_data.m_value.object->erase(it);
            set_parents_after_object_erase();
            return 1;
        }
        return 0;
    }

  public:

    /// @brief remove element from a JSON object given a key
    /// @sa https://json.nlohmann.me/api/basic_json/erase/
    size_type erase(const typename object_t::key_type& key)
    {
        // the indirection via erase_internal() is added to avoid making this
        // function a template and thus de-rank it during overload resolution
        return erase_internal(key);
    }

    /// @brief remove element from a JSON object given a key
    /// @sa https://json.nlohmann.me/api/basic_json/erase/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    size_type erase(KeyType && key)
    {
        return erase_internal(lookup_key(std::forward<KeyType>(key)));
    }

    /// @brief remove element from a JSON array given an index
    /// @sa https://json.nlohmann.me/api/basic_json/erase/
    void erase(const size_type idx)
    {
        // this erase only works for arrays
        if (JSON_HEDLEY_LIKELY(is_array()))
        {
            if (JSON_HEDLEY_UNLIKELY(idx >= size()))
            {
                throw_array_index_out_of_range(idx, *this);
            }

            erase_from_array(m_data.m_value.array->begin() + static_cast<difference_type>(idx), has_plain_elements {});
        }
        else
        {
            detail::throw_cannot_use_with(detail::exception_id::erase_wrong_type, "erase()", *this);
        }
    }

    /// @}

    ////////////
    // lookup //
    ////////////

    /// @name lookup
    /// @{

    // an integer literal 0 would otherwise convert to a null const char* and from there to key_type
    template<typename T, detail::enable_if_t<std::is_integral<T>::value, int> = 0>
    iterator find(T) = delete;
    template<typename T, detail::enable_if_t<std::is_integral<T>::value, int> = 0>
    const_iterator find(T) const = delete;
    template<typename T, detail::enable_if_t<std::is_integral<T>::value, int> = 0>
    size_type count(T) const = delete;
    template<typename T, detail::enable_if_t<std::is_integral<T>::value, int> = 0>
    bool contains(T) const = delete;

    /// @brief find an element in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/find/
    iterator find(const typename object_t::key_type& key)
    {
        auto result = end();

        if (is_object())
        {
            result.m_it.object_iterator = object_lookup(*this, key);
        }

        return result;
    }

    /// @brief find an element in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/find/
    const_iterator find(const typename object_t::key_type& key) const
    {
        auto result = cend();

        if (is_object())
        {
            result.m_it.object_iterator = object_lookup(*this, key);
        }

        return result;
    }

    /// @brief find an element in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/find/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    iterator find(KeyType && key)
    {
        auto result = end();

        if (is_object())
        {
            result.m_it.object_iterator = object_lookup(*this, std::forward<KeyType>(key));
        }

        return result;
    }

    /// @brief find an element in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/find/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    const_iterator find(KeyType && key) const
    {
        auto result = cend();

        if (is_object())
        {
            result.m_it.object_iterator = object_lookup(*this, std::forward<KeyType>(key));
        }

        return result;
    }

    /// @brief returns the number of occurrences of a key in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/count/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    size_type count(const typename object_t::key_type& key) const
    {
        // return 0 for all nonobject types
        return is_object() ? m_data.m_value.object->count(key) : 0;
    }

    /// @brief returns the number of occurrences of a key in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/count/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    size_type count(KeyType && key) const
    {
        // return 0 for all nonobject types
        return is_object() ? m_data.m_value.object->count(lookup_key(std::forward<KeyType>(key))) : 0;
    }

    /// @brief check the existence of an element in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/contains/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    bool contains(const typename object_t::key_type& key) const
    {
        return is_object() && object_lookup(*this, key) != m_data.m_value.object->end();
    }

    /// @brief check the existence of an element in a JSON object
    /// @sa https://json.nlohmann.me/api/basic_json/contains/
    template<class KeyType, detail::enable_if_t<
                 detail::is_usable_as_basic_json_key_type<basic_json_t, KeyType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    bool contains(KeyType && key) const
    {
        return is_object() && object_lookup(*this, std::forward<KeyType>(key)) != m_data.m_value.object->end();
    }

    /// @brief check the existence of an element in a JSON object given a JSON pointer
    /// @sa https://json.nlohmann.me/api/basic_json/contains/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    bool contains(const json_pointer& ptr) const
    {
        return ptr.contains(this);
    }

    template<typename BasicJsonType, detail::enable_if_t<detail::is_basic_json<BasicJsonType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    bool contains(const typename ::nlohmann::json_pointer<BasicJsonType>& ptr) const
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return ptr.contains(this);
    }
#endif

    /// @}

    ///////////////
    // iterators //
    ///////////////

    /// @name iterators
    /// @{

    /// @brief returns an iterator to the first element
    /// @sa https://json.nlohmann.me/api/basic_json/begin/
    iterator begin() noexcept
    {
        iterator result(this);
        result.set_begin();
        return result;
    }

    /// @brief returns an iterator to the first element
    /// @sa https://json.nlohmann.me/api/basic_json/begin/
    const_iterator begin() const noexcept
    {
        return cbegin();
    }

    /// @brief returns a const iterator to the first element
    /// @sa https://json.nlohmann.me/api/basic_json/cbegin/
    const_iterator cbegin() const noexcept
    {
        const_iterator result(this);
        result.set_begin();
        return result;
    }

    /// @brief returns an iterator to one past the last element
    /// @sa https://json.nlohmann.me/api/basic_json/end/
    iterator end() noexcept
    {
        iterator result(this);
        result.set_end();
        return result;
    }

    /// @brief returns an iterator to one past the last element
    /// @sa https://json.nlohmann.me/api/basic_json/end/
    const_iterator end() const noexcept
    {
        return cend();
    }

    /// @brief returns an iterator to one past the last element
    /// @sa https://json.nlohmann.me/api/basic_json/cend/
    const_iterator cend() const noexcept
    {
        const_iterator result(this);
        result.set_end();
        return result;
    }

    /// @brief returns an iterator to the reverse-beginning
    /// @sa https://json.nlohmann.me/api/basic_json/rbegin/
    reverse_iterator rbegin() noexcept
    {
        return reverse_iterator(end());
    }

    /// @brief returns an iterator to the reverse-beginning
    /// @sa https://json.nlohmann.me/api/basic_json/rbegin/
    const_reverse_iterator rbegin() const noexcept
    {
        return crbegin();
    }

    /// @brief returns an iterator to the reverse-end
    /// @sa https://json.nlohmann.me/api/basic_json/rend/
    reverse_iterator rend() noexcept
    {
        return reverse_iterator(begin());
    }

    /// @brief returns an iterator to the reverse-end
    /// @sa https://json.nlohmann.me/api/basic_json/rend/
    const_reverse_iterator rend() const noexcept
    {
        return crend();
    }

    /// @brief returns a const reverse iterator to the last element
    /// @sa https://json.nlohmann.me/api/basic_json/crbegin/
    const_reverse_iterator crbegin() const noexcept
    {
        return const_reverse_iterator(cend());
    }

    /// @brief returns a const reverse iterator to one before the first
    /// @sa https://json.nlohmann.me/api/basic_json/crend/
    const_reverse_iterator crend() const noexcept
    {
        return const_reverse_iterator(cbegin());
    }

  public:
    /// @brief wrapper to access iterator member functions in range-based for
    /// @sa https://json.nlohmann.me/api/basic_json/items/
    /// @deprecated This function is deprecated since 3.1.0 and will be removed in
    ///             version 4.0.0 of the library. Please use @ref items() instead;
    ///             that is, replace `json::iterator_wrapper(j)` with `j.items()`.
    JSON_HEDLEY_DEPRECATED_FOR(3.1.0, items())
    static iteration_proxy<iterator> iterator_wrapper(reference ref) noexcept
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return ref.items();
    }
#endif

    /// @brief wrapper to access iterator member functions in range-based for
    /// @sa https://json.nlohmann.me/api/basic_json/items/
    /// @deprecated This function is deprecated since 3.1.0 and will be removed in
    ///         version 4.0.0 of the library. Please use @ref items() instead;
    ///         that is, replace `json::iterator_wrapper(j)` with `j.items()`.
    JSON_HEDLEY_DEPRECATED_FOR(3.1.0, items())
    static iteration_proxy<const_iterator> iterator_wrapper(const_reference ref) noexcept
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return ref.items();
    }
#endif

    /// @brief helper to access iterator member functions in range-based for
    /// @sa https://json.nlohmann.me/api/basic_json/items/
    iteration_proxy<iterator> items() noexcept
    {
        return iteration_proxy<iterator>(*this);
    }

    /// @brief helper to access iterator member functions in range-based for
    /// @sa https://json.nlohmann.me/api/basic_json/items/
    iteration_proxy<const_iterator> items() const noexcept
    {
        return iteration_proxy<const_iterator>(*this);
    }

    /// @}

    //////////////
    // capacity //
    //////////////

    /// @name capacity
    /// @{

    /// @brief checks whether the container is empty.
    /// @sa https://json.nlohmann.me/api/basic_json/empty/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    bool empty() const noexcept
    {
        switch (m_data.m_type)
        {
            case value_t::null:
            {
                // null values are empty
                return true;
            }

            case value_t::array:
            {
                // delegate call to array_t::empty()
                return m_data.m_value.array->empty();
            }

            case value_t::object:
            {
                // delegate call to object_t::empty()
                return m_data.m_value.object->empty();
            }

            case value_t::string:
            case value_t::boolean:
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::number_float:
            case value_t::binary:
            case value_t::discarded:
            default:
            {
                // all other types are nonempty
                return false;
            }
        }
    }

    /// @brief returns the number of elements
    /// @sa https://json.nlohmann.me/api/basic_json/size/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    size_type size() const noexcept
    {
        switch (m_data.m_type)
        {
            case value_t::null:
            {
                // null values are empty
                return 0;
            }

            case value_t::array:
            {
                // delegate call to array_t::size()
                return m_data.m_value.array->size();
            }

            case value_t::object:
            {
                // delegate call to object_t::size()
                return m_data.m_value.object->size();
            }

            case value_t::string:
            case value_t::boolean:
            case value_t::number_integer:
            case value_t::number_unsigned:
            case value_t::number_float:
            case value_t::binary:
            case value_t::discarded:
            default:
            {
                // all other types have size 1
                return 1;
            }
        }
    }

    /// @brief returns the maximum possible number of elements
    /// @sa https://json.nlohmann.me/api/basic_json/max_size/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    size_type max_size() const noexcept
    {
        if (m_data.m_type == value_t::array)
        {
            // delegate call to array_t::max_size()
            return m_data.m_value.array->max_size();
        }

        if (m_data.m_type == value_t::object)
        {
            // delegate call to object_t::max_size()
            return m_data.m_value.object->max_size();
        }

        // all other types have max_size() == size()
        return size();
    }

    /// @}

    ///////////////
    // modifiers //
    ///////////////

    /// @name modifiers
    /// @{

    /// @brief clears the contents
    /// @sa https://json.nlohmann.me/api/basic_json/clear/
    void clear() noexcept
    {
        switch (m_data.m_type)
        {
            case value_t::number_integer:
            {
                m_data.m_value.number_integer = 0;
                break;
            }

            case value_t::number_unsigned:
            {
                m_data.m_value.number_unsigned = 0;
                break;
            }

            case value_t::number_float:
            {
                m_data.m_value.number_float = 0.0;
                break;
            }

            case value_t::boolean:
            {
                m_data.m_value.boolean = false;
                break;
            }

            case value_t::string:
            {
                m_data.m_value.string->clear();
                break;
            }

            case value_t::binary:
            {
                m_data.m_value.binary->clear();
                m_data.m_value.binary->clear_subtype();
                break;
            }

            case value_t::array:
            {
                m_data.m_value.array->clear();
                break;
            }

            case value_t::object:
            {
                m_data.m_value.object->clear();
                break;
            }

            case value_t::null:
            case value_t::discarded:
            default:
                break;
        }
    }

    /// @brief add an object to an array
    /// @sa https://json.nlohmann.me/api/basic_json/push_back/
    void push_back(basic_json&& val)
    {
        push_back_array_impl(std::move(val));
        // if val is moved from, basic_json move constructor marks it null, so we do not call the destructor
    }

    /// @brief add an object to an array
    /// @sa https://json.nlohmann.me/api/basic_json/operator+=/
    reference operator+=(basic_json&& val)
    {
        push_back(std::move(val));
        return *this;
    }

    /// @brief add an object to an array
    /// @sa https://json.nlohmann.me/api/basic_json/push_back/
    void push_back(const basic_json& val)
    {
        push_back_array_impl(val);
    }

    /// @brief add an object to an array
    /// @sa https://json.nlohmann.me/api/basic_json/operator+=/
    reference operator+=(const basic_json& val)
    {
        push_back(val);
        return *this;
    }

    /// @brief add an object to an object
    /// @sa https://json.nlohmann.me/api/basic_json/push_back/
    void push_back(const typename object_t::value_type& val)
    {
        // push_back only works for null objects or objects
        if (JSON_HEDLEY_UNLIKELY(!(is_null() || is_object())))
        {
            detail::throw_cannot_use_with(detail::exception_id::push_back_wrong_type, "push_back()", *this);
        }

        // transform a null object into an object
        if (is_null())
        {
            convert_null_to<object_t>();
        }

        // add the element to the object
        const auto old_capacity = container_capacity();
        auto res = m_data.m_value.object->insert(val);
        set_parent_after_insert(res.first->second, old_capacity);
    }

    /// @brief add an object to an object
    /// @sa https://json.nlohmann.me/api/basic_json/operator+=/
    reference operator+=(const typename object_t::value_type& val)
    {
        push_back(val);
        return *this;
    }

    /// @brief add an object to an object
    /// @sa https://json.nlohmann.me/api/basic_json/push_back/
    void push_back(initializer_list_t init)
    {
        if (is_object() && init.size() == 2 && (*init.begin())->is_string())
        {
            // emplace(), as push_back(value_type) would copy key and value again;
            // both are taken first, as they may refer to this object
            basic_json key = init.begin()->moved_or_copied();
            basic_json value = (init.begin() + 1)->moved_or_copied();
            const auto old_capacity = container_capacity();
            auto res = m_data.m_value.object->emplace(std::move(key.get_ref<string_t&>()), std::move(value));
            set_parent_after_insert(res.first->second, old_capacity);
        }
        else
        {
            push_back(basic_json(init));
        }
    }

    /// @brief add an object to an object
    /// @sa https://json.nlohmann.me/api/basic_json/operator+=/
    reference operator+=(initializer_list_t init)
    {
        push_back(init);
        return *this;
    }

    /// @brief add an object to an array
    /// @sa https://json.nlohmann.me/api/basic_json/emplace_back/
    template<class... Args>
    reference emplace_back(Args&& ... args)
    {
        // emplace_back only works for null objects or arrays
        if (JSON_HEDLEY_UNLIKELY(!(is_null() || is_array())))
        {
            detail::throw_cannot_use_with(detail::exception_id::emplace_wrong_type, "emplace_back()", *this);
        }

        // transform a null object into an array
        if (is_null())
        {
            convert_null_to<array_t>();
        }

        // add the element to the array (perfect forwarding)
        const auto old_capacity = container_capacity();
        m_data.m_value.array->emplace_back(std::forward<Args>(args)...);
        return set_parent_after_insert(m_data.m_value.array->back(), old_capacity);
    }

    /// @brief add an object to an object if key does not exist
    /// @sa https://json.nlohmann.me/api/basic_json/emplace/
    template<class... Args>
    std::pair<iterator, bool> emplace(Args&& ... args)
    {
        // emplace only works for null objects or arrays
        if (JSON_HEDLEY_UNLIKELY(!(is_null() || is_object())))
        {
            detail::throw_cannot_use_with(detail::exception_id::emplace_wrong_type, "emplace()", *this);
        }

        // transform a null object into an object
        if (is_null())
        {
            convert_null_to<object_t>();
        }

        // add the element to the array (perfect forwarding)
        const auto old_capacity = container_capacity();
        using search_first = detail::conjunction<std::is_same<object_t, standard_object_t>,
              detail::bool_constant<emplace_searches_first<Args...>::value>>;
        auto res = emplace_member(search_first {}, std::forward<Args>(args)...);
        set_parent_after_insert(res.first->second, old_capacity);

        // create a result iterator and set iterator to the result of emplace
        auto it = begin();
        it.m_it.object_iterator = res.first;

        // return pair of iterator and boolean
        return {it, res.second};
    }

  private:
    /// Sets the parents of a value when it goes out of scope, also when an
    /// exception is thrown: a container insertion that throws may already
    /// have added elements, whose parents must be set for the value to stay
    /// valid (basic exception guarantee). Does nothing without JSON_DIAGNOSTICS.
    class set_parents_on_exit
    {
      public:
        explicit set_parents_on_exit(basic_json* v) noexcept : m_value(v) {}
        set_parents_on_exit(const set_parents_on_exit&) = delete;
        set_parents_on_exit& operator=(const set_parents_on_exit&) = delete;
        set_parents_on_exit(set_parents_on_exit&&) = delete;
        set_parents_on_exit& operator=(set_parents_on_exit&&) = delete;

        ~set_parents_on_exit()
        {
            m_value->set_parents();
        }

      private:
        basic_json* m_value;
    };

    /// @brief insert one element that does not belong to this array
    /// Same result as std::vector::insert(), which calls operator= (two swaps
    /// and a destructor) for every element it shifts. A template, so that an
    /// explicit instantiation of basic_json does not need it for other arrays.
    template<typename It>
    iterator insert_by_move(It pos, basic_json&& val, std::true_type /*plain elements*/) // NOLINT(performance-unnecessary-value-param)
    {
        auto& array = *m_data.m_value.array;
        if (array.size() == array.capacity())
        {
            // all elements move to a new storage: nothing to gain
            return insert_iterator(pos, std::move(val));
        }

        // cannot throw: there is room for one more element
        const auto offset = pos.m_it.array_iterator - array.begin();
        array.push_back(std::move(val));

        iterator result(this);
        result.m_it.array_iterator = array.begin() + offset;

        // the new element is at the end: shift the others and put it in place
        auto it = array.end() - 1;
        const auto type = it->m_data.m_type;
        const auto value = it->m_data.m_value;
        for (; it != result.m_it.array_iterator; --it)
        {
            it->m_data.m_type = (it - 1)->m_data.m_type;
            it->m_data.m_value = (it - 1)->m_data.m_value;
        }
        it->m_data.m_type = type;
        it->m_data.m_value = value;
        return result;
    }

    /// @brief the same for all other arrays
    template<typename It>
    iterator insert_by_move(It pos, basic_json&& val, std::false_type /*plain elements*/) // NOLINT(performance-unnecessary-value-param)
    {
        return insert_iterator(pos, std::move(val)); // NOLINT(performance-unnecessary-value-param)
    }

  public:
    /// Helper for insertion of an iterator
    /// @note: This uses std::distance to support GCC 4.8,
    ///        see https://github.com/nlohmann/json/pull/1257
    template<typename... Args>
    iterator insert_iterator(const_iterator pos, Args&& ... args) // NOLINT(performance-unnecessary-value-param)
    {
        iterator result(this);
        JSON_ASSERT(m_data.m_value.array != nullptr);

        const set_parents_on_exit parents(this);
        auto insert_pos = std::distance(m_data.m_value.array->begin(), pos.m_it.array_iterator);
        m_data.m_value.array->insert(pos.m_it.array_iterator, std::forward<Args>(args)...);
        result.m_it.array_iterator = m_data.m_value.array->begin() + insert_pos;

        // This could have been written as:
        // result.m_it.array_iterator = m_data.m_value.array->insert(pos.m_it.array_iterator, cnt, val);
        // but the return value of insert is missing in GCC 4.8, so it is written this way instead.

        return result;
    }

    /// @brief inserts element into array
    /// @sa https://json.nlohmann.me/api/basic_json/insert/
    iterator insert(const_iterator pos, const basic_json& val) // NOLINT(performance-unnecessary-value-param)
    {
        // insert only works for arrays
        if (JSON_HEDLEY_UNLIKELY(!is_array()))
        {
            throw_insert_wrong_type(*this);
        }

        // check if iterator pos fits to this JSON value
        if (JSON_HEDLEY_UNLIKELY(pos.m_object != this))
        {
            throw_iterator_from_other_value(this);
        }

        // vector::insert has no effects if copying a single element to the
        // end throws; elsewhere, it may already have shifted the elements, so
        // copy first and insert by move, which cannot throw but by allocating
        if (pos.m_it.array_iterator == m_data.m_value.array->end())
        {
            return insert_iterator(pos, val);
        }

        basic_json tmp(val);
        return insert_by_move(pos, std::move(tmp), has_plain_elements {});
    }

    /// @brief inserts element into array
    /// @sa https://json.nlohmann.me/api/basic_json/insert/
    iterator insert(const_iterator pos, basic_json&& val) // NOLINT(performance-unnecessary-value-param)
    {
        // insert only works for arrays
        if (JSON_HEDLEY_UNLIKELY(!is_array()))
        {
            throw_insert_wrong_type(*this);
        }

        // check if iterator pos fits to this JSON value
        if (JSON_HEDLEY_UNLIKELY(pos.m_object != this))
        {
            throw_iterator_from_other_value(this);
        }

        // moving into a local first keeps this safe even if val aliases
        // an element of this array
        basic_json tmp(std::move(val));
        return insert_by_move(pos, std::move(tmp), has_plain_elements {});
    }

    /// @brief inserts copies of element into array
    /// @sa https://json.nlohmann.me/api/basic_json/insert/
    iterator insert(const_iterator pos, size_type cnt, const basic_json& val) // NOLINT(performance-unnecessary-value-param)
    {
        // insert only works for arrays
        if (JSON_HEDLEY_UNLIKELY(!is_array()))
        {
            throw_insert_wrong_type(*this);
        }

        // check if iterator pos fits to this JSON value
        if (JSON_HEDLEY_UNLIKELY(pos.m_object != this))
        {
            throw_iterator_from_other_value(this);
        }

        // insert to array and return iterator
        return insert_iterator(pos, cnt, val);
    }

    /// @brief inserts range of elements into array
    /// @sa https://json.nlohmann.me/api/basic_json/insert/
    iterator insert(const_iterator pos, const_iterator first, const_iterator last) // NOLINT(performance-unnecessary-value-param)
    {
        // insert only works for arrays
        if (JSON_HEDLEY_UNLIKELY(!is_array()))
        {
            throw_insert_wrong_type(*this);
        }

        // check if iterator pos fits to this JSON value
        if (JSON_HEDLEY_UNLIKELY(pos.m_object != this))
        {
            throw_iterator_from_other_value(this);
        }

        // check if range iterators belong to the same JSON object
        if (JSON_HEDLEY_UNLIKELY(first.m_object != last.m_object))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::insert_range_incompatible, "iterators do not fit", this);
        }

        if (JSON_HEDLEY_UNLIKELY(first.m_object == this))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::insert_range_into_itself, "passed iterators may not belong to container", this);
        }

        // passed iterators must belong to arrays
        if (JSON_HEDLEY_UNLIKELY(!first.m_object->is_array()))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_from_other_value, "iterators first and last must point to arrays", this);
        }

        // insert to array and return iterator
        return insert_iterator(pos, first.m_it.array_iterator, last.m_it.array_iterator);
    }

    /// @brief inserts elements from initializer list into array
    /// @sa https://json.nlohmann.me/api/basic_json/insert/
    iterator insert(const_iterator pos, initializer_list_t ilist) // NOLINT(performance-unnecessary-value-param)
    {
        // insert only works for arrays
        if (JSON_HEDLEY_UNLIKELY(!is_array()))
        {
            throw_insert_wrong_type(*this);
        }

        // check if iterator pos fits to this JSON value
        if (JSON_HEDLEY_UNLIKELY(pos.m_object != this))
        {
            throw_iterator_from_other_value(this);
        }

        // copy the values first: ilist may refer to elements of this array
        array_t values;
        detail::reserve_array(values, ilist.size(), detail::priority_tag<1> {});
        for (const auto& element : ilist)
        {
            values.push_back(element.moved_or_copied());
        }

        // insert to array and return iterator
        return insert_iterator(pos, std::make_move_iterator(values.begin()), std::make_move_iterator(values.end()));
    }

    /// @brief inserts range of elements into object
    /// @sa https://json.nlohmann.me/api/basic_json/insert/
    void insert(const_iterator first, const_iterator last) // NOLINT(performance-unnecessary-value-param)
    {
        // insert only works for objects
        if (JSON_HEDLEY_UNLIKELY(!is_object()))
        {
            throw_insert_wrong_type(*this);
        }

        // check if range iterators belong to the same JSON object
        if (JSON_HEDLEY_UNLIKELY(first.m_object != last.m_object))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::insert_range_incompatible, "iterators do not fit", this);
        }

        // passed iterators must belong to objects
        if (JSON_HEDLEY_UNLIKELY(!first.m_object->is_object()))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::iterator_from_other_value, "iterators first and last must point to objects", this);
        }

        const set_parents_on_exit parents(this);
        m_data.m_value.object->insert(first.m_it.object_iterator, last.m_it.object_iterator);
    }

    /// @brief updates a JSON object from another object, overwriting existing keys
    /// @sa https://json.nlohmann.me/api/basic_json/update/
    void update(const_reference j, bool merge_objects = false)
    {
        prepare_update();

        // passed value must be an object (checked here so a type_error names
        // j, not the copy made below)
        if (JSON_HEDLEY_UNLIKELY(!j.is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::update_wrong_type, "update()", j);
        }

        if (!merge_objects)
        {
            object_t& source_object = *j.m_data.m_value.object;
            if (update_with_values(source_object.begin(), source_object.end(), source_object.size()))
            {
                return;
            }
        }

        // copy first: j may be *this or one of its descendants, and is
        // iterated (and moved from) below to update *this
        basic_json source = j;
        update_from(source, merge_objects);
    }

    /// @brief updates a JSON object from another object, overwriting existing keys
    /// @sa https://json.nlohmann.me/api/basic_json/update/
    void update(const_iterator first, const_iterator last, bool merge_objects = false) // NOLINT(performance-unnecessary-value-param)
    {
        prepare_update();

        // check if range iterators belong to the same JSON object
        if (JSON_HEDLEY_UNLIKELY(first.m_object != last.m_object))
        {
            detail::throw_literal<invalid_iterator>(detail::exception_id::insert_range_incompatible, "iterators do not fit", this);
        }

        // passed iterators must belong to objects
        if (JSON_HEDLEY_UNLIKELY(!first.m_object->is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::update_wrong_type, "update()", *first.m_object);
        }

        if (!merge_objects
                && update_with_values(first.m_it.object_iterator, last.m_it.object_iterator, detail::unknown_size()))
        {
            return;
        }

        // copy first: the range may belong to *this or one of its
        // descendants, and is iterated (and moved from) below to update
        // *this
        basic_json source(first, last);
        update_from(source, merge_objects);
    }

  private:
    /// @brief an object @ref update_members_iteratively or @ref
    /// merge_patch_iteratively is merging into, and the members still to merge
    struct merge_frame
    {
        merge_frame(basic_json* target_, iterator position_, iterator last_) noexcept
            : target(target_), position(std::move(position_)), last(std::move(last_))
        {}

        basic_json* target;
        iterator position;
        iterator last;
    };

    /// @brief converts a null value to an empty object and checks that this
    /// value is an object; called first by both @ref update overloads
    void prepare_update()
    {
        // implicitly convert a null value to an empty object
        if (is_null())
        {
            convert_null_to<object_t>();
        }

        if (JSON_HEDLEY_UNLIKELY(!is_object()))
        {
            detail::throw_cannot_use_with(detail::exception_id::update_wrong_type, "update()", *this);
        }
    }

    /*!
    @brief @ref update without merging, copying the values but not their object

    The members @a first to @a last may belong to this object, to one of its
    descendants, or to an object that contains it. So all values are copied
    before the first change, and exchanged rather than assigned: the old values
    are only destroyed at the end, one of them may hold the source.

    @param[in] count  number of members, or detail::unknown_size()
    @return whether the update was done; if not, nothing was changed
    */
    bool update_with_values(const typename object_t::iterator& first, const typename object_t::iterator& last, const std::size_t count)
    {
        // adding a member must never destroy another one, as a vector does that
        // copies its elements to grow: that one may hold the source
        using keeps_members = detail::disjunction<std::is_same<object_t, standard_object_t>,
              detail::conjunction<detail::is_nlohmann_ordered_map<object_t>, std::is_nothrow_move_assignable<basic_json>>>;
        return update_with_values(first, last, count, keeps_members {});
    }

    bool update_with_values(const typename object_t::iterator& first, const typename object_t::iterator& last, const std::size_t count, std::true_type /*keeps members*/)
    {
        std::vector<basic_json> values;
        values.reserve(count == detail::unknown_size() ? static_cast<std::size_t>(std::distance(first, last)) : count);
        for (auto it = first; it != last; ++it)
        {
            values.push_back(it->second);
        }

        auto value = values.begin();
        for (auto it = first; it != last; ++it, ++value)
        {
            const auto old_capacity = container_capacity();
            auto result = m_data.m_value.object->emplace(it->first, nullptr);
            set_parent_after_insert(result.first->second, old_capacity).swap(*value);
        }
        return true;
    }

    /// @brief other object types: nothing is done, @ref update copies the object
    static bool update_with_values(const typename object_t::iterator& /*first*/, const typename object_t::iterator& /*last*/, const std::size_t /*count*/, std::false_type /*keeps members*/) noexcept
    {
        return false;
    }

    /// @brief starts the @ref update_members loop over an already-copied @a
    /// source; called by both @ref update overloads
    void update_from(basic_json& source, const bool merge_objects)
    {
        update_members(source.begin(), source.end(), merge_objects, 0);
    }

    /// @brief add the member @a it of a private copy to this object, or
    ///        overwrite the member with its key; advances @a it
    void move_member_from(iterator& it)
    {
#ifdef JSON_HAS_CPP_17
        // the nodes of a std::map can be moved over as they are
        if constexpr (std::is_same<object_t, standard_object_t>::value
                      && std::allocator_traits<typename standard_object_t::allocator_type>::is_always_equal::value)
        {
            // (only for a new key: taking a node out of its tree costs more
            // than moving a value)
            const auto member = it.m_it.object_iterator;
            object_t& source = *it.m_object->m_data.m_value.object;
            object_t& target = *m_data.m_value.object;
            ++it;
            auto position = target.lower_bound(member->first);
            if (position != target.end() && !target.key_comp()(member->first, position->first))
            {
                position->second = std::move(member->second);
            }
            else
            {
                position = target.insert(position, source.extract(member));
            }
            set_parent_at(position->second);
        }
        else // NOLINT(readability/braces)
#endif
        {
            // operator[] repairs the other members if the object type moves
            // them; assigning through it keeps this O(1) per key
            operator[](it.key()) = std::move(it.value());
            ++it;
        }
    }

    /*!
    @brief the members loop of @ref update, for this object and range

    Merging a nested object calls this function again, once per nesting
    level, so a value nested deeply enough used to exhaust the call stack and
    terminate the process. The descent is bounded here: once @ref
    detail::recursion_depth_limit levels have been entered, @ref
    update_members_iteratively merges what is left without the call stack.

    @param[in] depth  nesting level of this object, counted from the object
                      @ref update was called on
    */
    void update_members(const iterator& first, const iterator& last, const bool merge_objects, const std::size_t depth)
    {
        // without merge_objects the loop below never descends, so there is no
        // call stack to save (and the explicit stack always merges); the
        // distinction matters for a limit of 0, which reaches this at depth 0
        if (JSON_HEDLEY_UNLIKELY(merge_objects && depth >= detail::recursion_depth_limit()))
        {
            update_members_iteratively(first, last);
            return;
        }

        for (auto it = first; it != last; ++it)
        {
            if (merge_objects && it.value().is_object())
            {
                const auto it2 = m_data.m_value.object->find(it.key());
                // Only recurse when the existing value is itself an object.
                // Otherwise overwrite, matching the documented "all other values
                // are overwritten as usual" behavior (see #5402).
                if (it2 != m_data.m_value.object->end() && it2->second.is_object())
                {
                    it2->second.update_members(it.value().begin(), it.value().end(), true, depth + 1);
                    continue;
                }
            }
            // operator[] repairs the other members if the object type moves
            // them; assigning through it keeps this O(1) per key
            operator[](it.key()) = std::move(it.value());
        }
    }

    /*!
    @brief merge @a first to @a last into this object without the call stack

    Does the same as @ref update_members with `merge_objects` set, keeping the
    objects whose merge was interrupted by a nested one on an explicit stack
    instead of descending into them. A nested object is still merged
    completely before the next member, in the same order as the recursive
    version. Only reached for values nested deeper than @ref
    detail::recursion_depth_limit.
    */
    void update_members_iteratively(iterator first, iterator last)
    {
        std::vector<merge_frame> stack;

        basic_json* target = this;
        while (true)
        {
            if (first == last)
            {
                if (stack.empty())
                {
                    break;
                }

                // a nested object is merged: continue with its parent
                target = stack.back().target;
                first = stack.back().position;
                last = stack.back().last;
                stack.pop_back();
                continue;
            }

            if (first.value().is_object())
            {
                const auto it2 = target->m_data.m_value.object->find(first.key());
                if (it2 != target->m_data.m_value.object->end() && it2->second.is_object())
                {
                    basic_json& source = first.value();
                    ++first;
                    stack.emplace_back(target, first, last);
                    target = &it2->second;
                    first = source.begin();
                    last = source.end();
                    continue;
                }
            }
            // operator[] repairs the other members if the object type moves them
            target->operator[](first.key()) = std::move(first.value());
            ++first;
        }
    }

  public:
    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    void swap(reference other) noexcept (
        std::is_nothrow_move_constructible<value_t>::value&&
        std::is_nothrow_move_assignable<value_t>::value&&
        std::is_nothrow_move_constructible<json_value>::value&& // NOLINT(cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
        std::is_nothrow_move_assignable<json_value>::value&&
        std::is_nothrow_move_constructible<json_base_class_t>::value&&
        std::is_nothrow_move_assignable<json_base_class_t>::value
    )
    {
        std::swap(m_data.m_type, other.m_data.m_type);
        std::swap(m_data.m_value, other.m_data.m_value);

        // the custom base class travels with the value when it is copied or
        // moved, so it is exchanged along with it
        {
            using std::swap;
            swap(static_cast<json_base_class_t&>(*this), static_cast<json_base_class_t&>(other));
        }

#if JSON_DIAGNOSTIC_POSITIONS
        std::swap(start_position, other.start_position);
        std::swap(end_position, other.end_position);
#endif

        set_parents();
        other.set_parents();
        assert_invariant();
    }

    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    friend void swap(reference left, reference right) noexcept (
        std::is_nothrow_move_constructible<value_t>::value&&
        std::is_nothrow_move_assignable<value_t>::value&&
        std::is_nothrow_move_constructible<json_value>::value&& // NOLINT(cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
        std::is_nothrow_move_assignable<json_value>::value&&
        std::is_nothrow_move_constructible<json_base_class_t>::value&&
        std::is_nothrow_move_assignable<json_base_class_t>::value
    )
    {
        left.swap(right);
    }

    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    void swap(array_t& other) // NOLINT(bugprone-exception-escape,cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
    {
        swap_impl<array_t>(other, "swap(array_t&)");
        set_parents();
    }

    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    void swap(object_t& other) // NOLINT(bugprone-exception-escape,cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
    {
        swap_impl<object_t>(other, "swap(object_t&)");
        set_parents();
    }

    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    void swap(string_t& other) // NOLINT(bugprone-exception-escape,cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
    {
        swap_impl<string_t>(other, "swap(string_t&)");
    }

    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    void swap(binary_t& other) // NOLINT(bugprone-exception-escape,cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
    {
        swap_impl<binary_t>(other, "swap(binary_t&)");
    }

    /// @brief exchanges the values
    /// @sa https://json.nlohmann.me/api/basic_json/swap/
    void swap(typename binary_t::container_type& other) // NOLINT(bugprone-exception-escape)
    {
        swap_impl<binary_t>(other, "swap(binary_t::container_type&)");
    }

    /// @}

    //////////////////////////////////////////
    // lexicographical comparison operators //
    //////////////////////////////////////////

    /// @name lexicographical comparison operators
    /// @{

    // the same-type cases for non-owning scalars, used by JSON_IMPLEMENT_SCALAR_FAST
#define JSON_IMPLEMENT_SCALAR_CASES(op, null_result)                                                     \
  case value_t::null:                                                                                  \
        return (null_result);                                                                            \
  case value_t::boolean:                                                                               \
        return lhs.m_data.m_value.boolean op rhs.m_data.m_value.boolean;                                 \
  case value_t::number_integer:                                                                        \
        return lhs.m_data.m_value.number_integer op rhs.m_data.m_value.number_integer;                   \
  case value_t::number_unsigned:                                                                       \
        return lhs.m_data.m_value.number_unsigned op rhs.m_data.m_value.number_unsigned;                 \
  case value_t::number_float:                                                                          \
        return lhs.m_data.m_value.number_float op rhs.m_data.m_value.number_float;

    // note parentheses around the container operands are necessary, because
    // GCC otherwise parses `array <` as std::array; see
    // https://github.com/nlohmann/json/issues/1530
    // Mixed signed/unsigned integer comparisons check whether the signed value
    // is negative before casting. If it is, the comparison is performed with
    // the fixed values -1 and 1, which preserves the ordering relationship
    // because any negative signed value is smaller than any unsigned value.
    // Otherwise, the non-negative signed value is cast to unsigned before the
    // comparison to avoid wraparound.
#define JSON_IMPLEMENT_OPERATOR(op, unordered_result, default_result, deep_result, may_descend)          \
    const auto lhs_type = lhs.type();                                                                    \
    const auto rhs_type = rhs.type();                                                                    \
    \
    if (lhs_type == rhs_type) /* NOLINT(readability/braces) */                                           \
    {                                                                                                    \
        switch (lhs_type)                                                                                \
        {                                                                                                \
            case value_t::array:                                                                         \
            {                                                                                            \
                if (JSON_HEDLEY_UNLIKELY(nesting_depth_exhausted(may_descend)))                        \
                {                                                                                        \
                    return (deep_result);                                                                \
                }                                                                                        \
                const nesting_depth_guard guard;                                                         \
                return (*lhs.m_data.m_value.array) op (*rhs.m_data.m_value.array);                                     \
            }                                                                                            \
            \
            case value_t::object:                                                                        \
            {                                                                                            \
                if (JSON_HEDLEY_UNLIKELY(nesting_depth_exhausted(may_descend)))                        \
                {                                                                                        \
                    return (deep_result);                                                                \
                }                                                                                        \
                const nesting_depth_guard guard;                                                         \
                return (*lhs.m_data.m_value.object) op (*rhs.m_data.m_value.object);                                   \
            }                                                                                            \
            \
                /* same-type scalars never get here: the inline fast path of the operator handles them */ \
            case value_t::null:                                                                          \
            case value_t::boolean:                                                                       \
            case value_t::number_integer:                                                                \
            case value_t::number_unsigned:                                                               \
            case value_t::number_float:                                                                  \
                JSON_ASSERT(false); /* NOLINT(cert-dcl03-c,hicpp-static-assert,misc-static-assert) */ \
                return (unordered_result);                                                               \
                \
            case value_t::string:                                                                        \
                return (*lhs.m_data.m_value.string) op (*rhs.m_data.m_value.string);                                   \
                \
            case value_t::binary:                                                                        \
                return (*lhs.m_data.m_value.binary) op (*rhs.m_data.m_value.binary);                                   \
                \
            case value_t::discarded:                                                                     \
            default:                                                                                     \
                return (unordered_result);                                                               \
        }                                                                                                \
    }                                                                                                    \
    else if (lhs_type == value_t::number_integer && rhs_type == value_t::number_float)                   \
    {                                                                                                    \
        return (detail::compare_integer_with_float(lhs.m_data.m_value.number_integer, rhs.m_data.m_value.number_float)) op (static_cast<number_float_t>(0)); \
    }                                                                                                    \
    else if (lhs_type == value_t::number_float && rhs_type == value_t::number_integer)                   \
    {                                                                                                    \
        return (static_cast<number_float_t>(0)) op (detail::compare_integer_with_float(rhs.m_data.m_value.number_integer, lhs.m_data.m_value.number_float)); \
    }                                                                                                    \
    else if (lhs_type == value_t::number_unsigned && rhs_type == value_t::number_float)                  \
    {                                                                                                    \
        return (detail::compare_integer_with_float(lhs.m_data.m_value.number_unsigned, rhs.m_data.m_value.number_float)) op (static_cast<number_float_t>(0)); \
    }                                                                                                    \
    else if (lhs_type == value_t::number_float && rhs_type == value_t::number_unsigned)                  \
    {                                                                                                    \
        return (static_cast<number_float_t>(0)) op (detail::compare_integer_with_float(rhs.m_data.m_value.number_unsigned, lhs.m_data.m_value.number_float)); \
    }                                                                                                    \
    else if (lhs_type == value_t::number_unsigned && rhs_type == value_t::number_integer)                \
    {                                                                                                    \
        return (rhs.m_data.m_value.number_integer < 0)                                                   \
               ? (number_integer_t(1) op number_integer_t(-1))                                           \
               : (lhs.m_data.m_value.number_unsigned op static_cast<number_unsigned_t>(rhs.m_data.m_value.number_integer)); \
    }                                                                                                    \
    else if (lhs_type == value_t::number_integer && rhs_type == value_t::number_unsigned)                \
    {                                                                                                    \
        return (lhs.m_data.m_value.number_integer < 0)                                                   \
               ? (number_integer_t(-1) op number_integer_t(1))                                           \
               : (static_cast<number_unsigned_t>(lhs.m_data.m_value.number_integer) op rhs.m_data.m_value.number_unsigned); \
    }                                                                                             \
    else if(lhs_type == value_t::discarded || rhs_type == value_t::discarded)\
    {\
        return (unordered_result);\
    }\
    \
    return (default_result);

    // inline fast path for two values of the same non-owning scalar type; anything
    // else falls through to the out-of-line general comparison
#define JSON_IMPLEMENT_SCALAR_FAST(op, null_result)                                                      \
    if (lhs.m_data.m_type == rhs.m_data.m_type) /* NOLINT(readability/braces) */                         \
    {                                                                                                    \
        switch (lhs.m_data.m_type)                                                                       \
        {                                                                                                \
                JSON_IMPLEMENT_SCALAR_CASES(op, null_result)                                                 \
            case value_t::object:                                                                       \
            case value_t::array:                                                                        \
            case value_t::string:                                                                       \
            case value_t::binary:                                                                       \
            case value_t::discarded:                                                                    \
            default:                                                                                     \
                break;                                                                                   \
        }                                                                                                \
    }

  JSON_PRIVATE_UNLESS_TESTED:
    // returns true if:
    // - any operand is NaN and the other operand is of number type
    // - any operand is discarded
    // in legacy mode, discarded values are considered ordered if
    // an operation is computed as an odd number of inverses of others
    static bool compares_unordered(const_reference lhs, const_reference rhs, bool inverse = false) noexcept
    {
        if ((lhs.is_number_float() && std::isnan(lhs.m_data.m_value.number_float) && rhs.is_number())
                || (rhs.is_number_float() && std::isnan(rhs.m_data.m_value.number_float) && lhs.is_number()))
        {
            return true;
        }
#if JSON_USE_LEGACY_DISCARDED_VALUE_COMPARISON
        return (lhs.is_discarded() || rhs.is_discarded()) && !inverse;
#else
        static_cast<void>(inverse);
        return lhs.is_discarded() || rhs.is_discarded();
#endif
    }

  private:
    bool compares_unordered(const_reference rhs, bool inverse = false) const noexcept
    {
        return compares_unordered(*this, rhs, inverse);
    }

    /// @brief whether objects and arrays are the standard containers, whose
    ///        elements equal_bounded() may therefore compare itself
    using standard_object_t = std::map<StringType, basic_json, default_object_comparator_t,
          AllocatorType<std::pair<const StringType, basic_json>>>;
    using standard_array_t = std::vector<basic_json, AllocatorType<basic_json>>;
    using equal_bounded_containers = detail::conjunction<std::is_same<object_t, standard_object_t>, std::is_same<array_t, standard_array_t>>;

    // out-of-line general comparisons; the operators below handle same-type
    // scalars inline and fall through to these
    template<bool IgnoreObjectOrder = false>
    JSON_HEDLEY_NEVER_INLINE
    static bool equal_general(const_reference lhs, const_reference rhs) noexcept(!IgnoreObjectOrder)
    {
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_PUSH
        JSON_HEDLEY_PRAGMA(GCC diagnostic ignored "-Wfloat-equal")
#endif
        JSON_IMPLEMENT_OPERATOR( ==, false, false,
                                 (compare_iteratively<false, IgnoreObjectOrder>(lhs, rhs, false) == compare_result::equal), true)
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_POP
#endif
    }

#if JSON_HAS_THREE_WAY_COMPARISON
    JSON_HEDLEY_NEVER_INLINE
    static std::partial_ordering three_way_general(const_reference lhs, const_reference rhs) noexcept // *NOPAD*
    {
        // default_result is used if we cannot compare values. In that case,
        // we compare types.
        JSON_IMPLEMENT_OPERATOR(<=>, // *NOPAD*
                                std::partial_ordering::unordered,
                                lhs_type <=> rhs_type, // *NOPAD*
                                to_partial_ordering(compare_iteratively<true>(lhs, rhs, false)), true)
    }
#else
    /// @brief order two values or two strings: negative, zero, or positive; zero
    ///        also if they cannot be ordered (NaN)
    template<typename T>
    static int order_values(const T& lhs, const T& rhs) noexcept
    {
        const bool less = lhs < rhs;
        return less ? -1 : static_cast<int>(rhs < lhs);
    }

    static int order_values(const std::string& lhs, const std::string& rhs) noexcept
    {
        return lhs.compare(rhs);
    }

    /// @brief order two array elements that are not both containers
    /// @return as order_values(); values that cannot be ordered count as equal,
    ///         as they do for std::lexicographical_compare
    JSON_HEDLEY_ALWAYS_INLINE
    static int order_elements(const_reference lhs, const_reference rhs) noexcept
    {
        if (lhs.m_data.m_type == rhs.m_data.m_type)
        {
            switch (lhs.m_data.m_type)
            {
                case value_t::null:
                    return 0;
                case value_t::boolean:
                    return order_values(lhs.m_data.m_value.boolean, rhs.m_data.m_value.boolean);
                case value_t::number_integer:
                    return order_values(lhs.m_data.m_value.number_integer, rhs.m_data.m_value.number_integer);
                case value_t::number_unsigned:
                    return order_values(lhs.m_data.m_value.number_unsigned, rhs.m_data.m_value.number_unsigned);
                case value_t::number_float:
                    return order_values(lhs.m_data.m_value.number_float, rhs.m_data.m_value.number_float);
                case value_t::string:
                    return order_values(*lhs.m_data.m_value.string, *rhs.m_data.m_value.string);
                case value_t::object:
                case value_t::array:
                case value_t::binary:
                case value_t::discarded:
                default:
                    break;
            }
        }

        const compare_result result = compare_leaves<true>(lhs, rhs);
        return result == compare_result::less ? -1 : static_cast<int>(result == compare_result::greater);
    }

    /// @brief whether the array or object @a lhs is less than @a rhs, which has
    ///        the same type
    /// Arrays are compared here up to the first element that is a container:
    /// most arrays that are compared or sorted have none.
    static bool less_containers(const_reference lhs, const_reference rhs) noexcept
    {
        difference_type skipped = 0;
        if (lhs.m_data.m_type == value_t::array)
        {
            const array_t& a = *lhs.m_data.m_value.array;
            const array_t& b = *rhs.m_data.m_value.array;
            const auto end_a = a.cend();
            const auto end_b = b.cend();
            auto it_a = a.cbegin();
            auto it_b = b.cbegin();
            for (;; ++it_a, ++it_b, ++skipped)
            {
                if (it_b == end_b)
                {
                    return false;
                }
                if (it_a == end_a)
                {
                    return true;
                }
                if (it_a->is_structured())
                {
                    break;
                }
                const int order = order_elements(*it_a, *it_b);
                if (order != 0)
                {
                    return order < 0;
                }
            }
        }
        return compare_iteratively<true>(lhs, rhs, true, skipped) == compare_result::less;
    }

    JSON_HEDLEY_NEVER_INLINE
    static bool less_general(const_reference lhs, const_reference rhs) noexcept
    {
        // default_result is used if we cannot compare values. In that case,
        // we compare types. Note we have to call the operator explicitly,
        // because MSVC has problems otherwise.
        JSON_IMPLEMENT_OPERATOR( <, false, operator<(lhs_type, rhs_type),
                                 less_containers(lhs, rhs), false)
    }
#endif

    // the results of equal_leaf(); the negative ones mean that the values were not
    // compared
    static constexpr int leaf_containers = -2;  ///< two objects or two arrays, see equal_containers()
    static constexpr int leaf_unhandled = -1;   ///< different types or not handled, see equal_general()
    static constexpr int leaf_unequal = 0;      ///< two leaves that are not equal
    static constexpr int leaf_equal = 1;        ///< two leaves that are equal

    /// @brief compare two leaves of the same type inside equal_structured()
    /// @tparam Containers  the result for two objects or two arrays:
    ///                     leaf_containers, or leaf_unhandled if the caller does
    ///                     not tell them apart from other unhandled values
    /// @return leaf_equal, leaf_unequal, leaf_unhandled, or @a Containers
    /// @note Unlike JSON_IMPLEMENT_SCALAR_FAST, this also compares strings:
    ///       they are the most common leaves in a document, so comparing them
    ///       inline pays off in the container walk, while the operators keep
    ///       their inlined code at each call site small. Binary values are
    ///       rare and left to equal_general().
    template<int Containers>
    JSON_HEDLEY_ALWAYS_INLINE
    static int equal_leaf(const_reference lhs, const_reference rhs) noexcept // LCOV_EXCL_LINE
    {
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_PUSH
        JSON_HEDLEY_PRAGMA(GCC diagnostic ignored "-Wfloat-equal")
#endif
        if (lhs.m_data.m_type == rhs.m_data.m_type)
        {
            switch (lhs.m_data.m_type)
            {
                case value_t::null:
                    return leaf_equal;
                case value_t::boolean:
                    return lhs.m_data.m_value.boolean == rhs.m_data.m_value.boolean;
                case value_t::number_integer:
                    return lhs.m_data.m_value.number_integer == rhs.m_data.m_value.number_integer;
                case value_t::number_unsigned:
                    return lhs.m_data.m_value.number_unsigned == rhs.m_data.m_value.number_unsigned;
                case value_t::number_float:
                    return lhs.m_data.m_value.number_float == rhs.m_data.m_value.number_float;
                case value_t::string:
                    return *lhs.m_data.m_value.string == *rhs.m_data.m_value.string;
                case value_t::object:
                case value_t::array:
                    return Containers;
                case value_t::binary:
                case value_t::discarded:
                default:
                    break;
            }
        }
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_POP
#endif
        return leaf_unhandled;
    }

    /// @brief compare for equality, walking objects and arrays here instead of
    ///        in their containers so that the depth is a parameter and needs no
    ///        thread-local count
    template<bool IgnoreObjectOrder = false>
    JSON_HEDLEY_ALWAYS_INLINE
    static bool equal_bounded(const_reference lhs, const_reference rhs, std::size_t depth) noexcept(!IgnoreObjectOrder)
    {
        const int leaf = equal_leaf<leaf_unhandled>(lhs, rhs);
        return leaf < leaf_unequal ? equal_structured<IgnoreObjectOrder>(lhs, rhs, depth) : leaf != leaf_unequal;
    }

    template<bool IgnoreObjectOrder>
    JSON_HEDLEY_NEVER_INLINE
    static bool equal_structured(const_reference lhs, const_reference rhs, std::size_t depth) noexcept(!IgnoreObjectOrder)
    {
        const auto type = lhs.m_data.m_type;
        if (type != rhs.m_data.m_type || (type != value_t::array && type != value_t::object))
        {
            return equal_general<IgnoreObjectOrder>(lhs, rhs);
        }
        return equal_containers<IgnoreObjectOrder>(lhs, rhs, depth);
    }

    /// @brief compare two values for which equal_leaf() returned @a leaf,
    ///        which is leaf_containers or leaf_unhandled
    template<bool IgnoreObjectOrder>
    JSON_HEDLEY_ALWAYS_INLINE
    static bool equal_rest(const int leaf, const_reference lhs, const_reference rhs, std::size_t depth) noexcept(!IgnoreObjectOrder)
    {
        return JSON_HEDLEY_LIKELY(leaf == leaf_containers) ? equal_containers<IgnoreObjectOrder>(lhs, rhs, depth) : equal_general<IgnoreObjectOrder>(lhs, rhs);
    }

    /// @brief compare the elements of two arrays for equality
    template<bool IgnoreObjectOrder>
    JSON_HEDLEY_NEVER_INLINE
    static bool equal_arrays(const_reference lhs, const_reference rhs, std::size_t depth) noexcept(!IgnoreObjectOrder)
    {
        const auto& a = *lhs.m_data.m_value.array;
        const auto& b = *rhs.m_data.m_value.array;
        if (a.size() != b.size())
        {
            return false;
        }
        auto it_b = b.cbegin();
        const auto end = a.cend();
        for (auto it_a = a.cbegin(); it_a != end; ++it_a, ++it_b)
        {
            if (!equal_bounded<IgnoreObjectOrder>(*it_a, *it_b, depth + 1))
            {
                return false;
            }
        }
        return true;
    }

    /// @brief compare two objects or two arrays
    template<bool IgnoreObjectOrder>
    static bool equal_containers(const_reference lhs, const_reference rhs, std::size_t depth) noexcept(!IgnoreObjectOrder)
    {
        if (JSON_HEDLEY_UNLIKELY(depth >= detail::recursion_depth_limit()))
        {
            return compare_iteratively<false, IgnoreObjectOrder>(lhs, rhs, false) == compare_result::equal;
        }

        if (lhs.m_data.m_type == value_t::array)
        {
            return equal_arrays<IgnoreObjectOrder>(lhs, rhs, depth);
        }

        return equal_object_members<IgnoreObjectOrder>(lhs, rhs, depth);
    }

    /// @brief compare the members of two objects for equality, optionally
    ///        ignoring member order
    template<bool IgnoreObjectOrder>
    static bool equal_object_members(const_reference lhs, const_reference rhs, std::size_t depth) noexcept(!IgnoreObjectOrder)
    {
        return equal_object_members_impl<IgnoreObjectOrder>(lhs, rhs, depth,
                std::integral_constant<bool, IgnoreObjectOrder> {});
    }

    template<bool IgnoreObjectOrder>
    static bool equal_object_members_impl(const_reference lhs, const_reference rhs,
                                          std::size_t depth, std::false_type /*keep member order*/) noexcept
    {
        const auto& a = *lhs.m_data.m_value.object;
        const auto& b = *rhs.m_data.m_value.object;
        if (a.size() != b.size())
        {
            return false;
        }
        auto it_b = b.cbegin();
        for (auto it_a = a.cbegin(); it_a != a.cend(); ++it_a, ++it_b)
        {
            if (!detail::strings_equal(it_a->first, it_b->first))
            {
                return false;
            }
            const int leaf = equal_leaf<leaf_unhandled>(it_a->second, it_b->second);
            if (leaf < leaf_unequal ? !equal_structured<false>(it_a->second, it_b->second, depth + 1) : leaf == leaf_unequal)
            {
                return false;
            }
        }
        return true;
    }

    template<bool IgnoreObjectOrder>
    static bool equal_object_members_impl(const_reference lhs, const_reference rhs,
                                          std::size_t depth, std::true_type /*ignore member order*/)
    {
        const auto& a = *lhs.m_data.m_value.object;
        const auto& b = *rhs.m_data.m_value.object;
        if (a.size() != b.size())
        {
            return false;
        }

        // walk both objects in lockstep while their members are in the same
        // order, which is linear for the common case
        auto it_b = b.cbegin();
        auto it_a = a.cbegin();
        for (; it_a != a.cend() && it_a->first == it_b->first; ++it_a, ++it_b)
        {
            const int leaf = equal_leaf<leaf_containers>(it_a->second, it_b->second);
            if (leaf < leaf_unequal ? !equal_rest<true>(leaf, it_a->second, it_b->second, depth + 1) : leaf == leaf_unequal)
            {
                return false;
            }
        }
        if (it_a == a.cend())
        {
            return true;
        }

        // member order differs from the first differing key on: look up the
        // remaining members by key
        std::vector<const typename object_t::value_type*> sorted;
        for (; it_a != a.cend(); ++it_a)
        {
            const auto* found = find_member_ignoring_order<object_order_index_tag::value>(b, it_a->first, sorted,
                                object_order_index_tag {});
            if (found == nullptr)
            {
                return false;
            }
            const int leaf = equal_leaf<leaf_containers>(it_a->second, *found);
            if (leaf < leaf_unequal ? !equal_rest<true>(leaf, it_a->second, *found, depth + 1) : leaf == leaf_unequal)
            {
                return false;
            }
        }
        return true;
    }

    template<bool IgnoreObjectOrder = false>
    static bool equal_dispatch(const_reference lhs, const_reference rhs, std::true_type /*standard containers*/) noexcept(!IgnoreObjectOrder)
    {
        return equal_bounded<IgnoreObjectOrder>(lhs, rhs, 0);
    }

    template<bool IgnoreObjectOrder = false>
    static bool equal_dispatch(const_reference lhs, const_reference rhs, std::false_type /*other containers*/) noexcept(!IgnoreObjectOrder)
    {
        return equal_dispatch_other<IgnoreObjectOrder>(lhs, rhs, std::integral_constant<bool, IgnoreObjectOrder> {});
    }

    template<bool IgnoreObjectOrder>
    static bool equal_dispatch_other(const_reference lhs, const_reference rhs, std::false_type /*keep member order*/) noexcept
    {
        return equal_general(lhs, rhs);
    }

    template<bool IgnoreObjectOrder>
    static bool equal_dispatch_other(const_reference lhs, const_reference rhs, std::true_type /*ignore member order*/)
    {
        return equal_bounded<true>(lhs, rhs, 0);
    }

    /// @brief whether @a ScalarType is converted by the primary template of the serializer
    template<typename ScalarType>
    using has_primary_serializer = detail::is_primary_serializer<JSONSerializer<ScalarType, void>>;

    /// @brief whether a value of @a ScalarType is a C string that is known to be
    ///        converted to a string with the same characters
    /// @note only for json and ordered_json: any other basic_json may have a
    ///       to_json() for C strings, in its serializer or found by the
    ///       namespaces of its template arguments
    template<typename ScalarType>
    using compares_as_c_string = detail::conjunction<std::is_same<const typename std::remove_pointer<ScalarType>::type, const char>,
        std::is_pointer<ScalarType>,
        detail::disjunction<std::is_same<basic_json, nlohmann::json>, std::is_same<basic_json, nlohmann::ordered_json>>,
        has_primary_serializer<ScalarType>>;

    /// @brief compare with a C string without converting it
    static bool equal_scalar(const_reference lhs, const char* rhs, std::true_type /*C string*/)
    {
        // a null pointer is reported by the conversion
        return JSON_HEDLEY_LIKELY(rhs != nullptr)
               ? lhs.is_string() && *lhs.m_data.m_value.string == rhs
               : lhs == basic_json(rhs);
    }

    /// @brief compare with any other scalar
    template<typename ScalarType>
    static bool equal_scalar(const_reference lhs, ScalarType rhs, std::false_type /*C string*/)
    {
        return lhs == basic_json(rhs);
    }

  public:
#if JSON_HAS_THREE_WAY_COMPARISON
    /// @brief comparison: equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_eq/
    bool operator==(const_reference rhs) const noexcept
    {
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_PUSH
        JSON_HEDLEY_PRAGMA(GCC diagnostic ignored "-Wfloat-equal")
#endif
        const_reference lhs = *this;
        JSON_IMPLEMENT_SCALAR_FAST( ==, true)
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_POP
#endif
        return equal_dispatch(lhs, rhs, equal_bounded_containers {});
    }

    /// @brief comparison: equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_eq/
    template<typename ScalarType>
    requires std::is_scalar_v<ScalarType>
    bool operator==(ScalarType rhs) const noexcept(std::is_nothrow_constructible<basic_json, ScalarType>::value)
    {
        return equal_scalar(*this, rhs, compares_as_c_string<ScalarType> {});
    }

    /// @brief comparison: 3-way
    /// @sa https://json.nlohmann.me/api/basic_json/operator_spaceship/
    std::partial_ordering operator<=>(const_reference rhs) const noexcept // *NOPAD*
    {
        const_reference lhs = *this;
        JSON_IMPLEMENT_SCALAR_FAST(<=>, std::partial_ordering::equivalent) // *NOPAD*
        return three_way_general(lhs, rhs);
    }

    /// @brief comparison: 3-way
    /// @sa https://json.nlohmann.me/api/basic_json/operator_spaceship/
    template<typename ScalarType>
    requires std::is_scalar_v<ScalarType>
    std::partial_ordering operator<=>(ScalarType rhs) const noexcept(std::is_nothrow_constructible<basic_json, ScalarType>::value) // *NOPAD*
    {
        return *this <=> basic_json(rhs); // *NOPAD*
    }

#if JSON_USE_LEGACY_DISCARDED_VALUE_COMPARISON
    // all operators that are computed as an odd number of inverses of others
    // need to be overloaded to emulate the legacy comparison behavior

    /// @brief comparison: less than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_le/
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, undef JSON_USE_LEGACY_DISCARDED_VALUE_COMPARISON)
    bool operator<=(const_reference rhs) const noexcept
    {
        if (compares_unordered(rhs, true))
        {
            return false;
        }
        return !(rhs < *this);
    }

    /// @brief comparison: less than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_le/
    template<typename ScalarType>
    requires std::is_scalar_v<ScalarType>
    bool operator<=(ScalarType rhs) const noexcept(std::is_nothrow_constructible<basic_json, ScalarType>::value)
    {
        return *this <= basic_json(rhs);
    }

    /// @brief comparison: greater than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ge/
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, undef JSON_USE_LEGACY_DISCARDED_VALUE_COMPARISON)
    bool operator>=(const_reference rhs) const noexcept
    {
        if (compares_unordered(rhs, true))
        {
            return false;
        }
        return !(*this < rhs);
    }

    /// @brief comparison: greater than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ge/
    template<typename ScalarType>
    requires std::is_scalar_v<ScalarType>
    bool operator>=(ScalarType rhs) const noexcept(std::is_nothrow_constructible<basic_json, ScalarType>::value)
    {
        return *this >= basic_json(rhs);
    }

    // a scalar on the left-hand side would otherwise select the candidate
    // rewritten from operator<=>, which does not emulate the legacy behavior

    /// @brief comparison: less than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_le/
    template<typename ScalarType>
    requires std::is_scalar_v<ScalarType>
    friend bool operator<=(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return basic_json(lhs) <= rhs;
    }

    /// @brief comparison: greater than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ge/
    template<typename ScalarType>
    requires std::is_scalar_v<ScalarType>
    friend bool operator>=(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return basic_json(lhs) >= rhs;
    }
#endif
#else
    /// @brief comparison: equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_eq/
    friend bool operator==(const_reference lhs, const_reference rhs) noexcept
    {
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_PUSH
        JSON_HEDLEY_PRAGMA(GCC diagnostic ignored "-Wfloat-equal")
#endif
        JSON_IMPLEMENT_SCALAR_FAST( ==, true)
#ifdef __GNUC__
        JSON_HEDLEY_DIAGNOSTIC_POP
#endif
        return equal_dispatch(lhs, rhs, equal_bounded_containers {});
    }

    // The friend comparisons with a scalar name the JSON type via decltype of
    // their parameter in noexcept, because older MSVC versions do not see the
    // class scope there: MSVC 2015 and 2017 take basic_json as the template,
    // and MSVC 2019 16.0 rejects member types and template parameters.

    /// @brief comparison: equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_eq/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator==(const_reference lhs, ScalarType rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(lhs)>, ScalarType>::value)
    {
        return equal_scalar(lhs, rhs, compares_as_c_string<ScalarType> {});
    }

    /// @brief comparison: equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_eq/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator==(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return equal_scalar(rhs, lhs, compares_as_c_string<ScalarType> {});
    }

    /// @brief comparison: not equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ne/
    friend bool operator!=(const_reference lhs, const_reference rhs) noexcept
    {
        return !(lhs == rhs);
    }

    /// @brief comparison: not equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ne/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator!=(const_reference lhs, ScalarType rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(lhs)>, ScalarType>::value)
    {
        return !equal_scalar(lhs, rhs, compares_as_c_string<ScalarType> {});
    }

    /// @brief comparison: not equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ne/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator!=(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return !equal_scalar(rhs, lhs, compares_as_c_string<ScalarType> {});
    }

    /// @brief comparison: less than
    /// @sa https://json.nlohmann.me/api/basic_json/operator_lt/
    friend bool operator<(const_reference lhs, const_reference rhs) noexcept
    {
        JSON_IMPLEMENT_SCALAR_FAST( <, false)
        return less_general(lhs, rhs);
    }

    /// @brief comparison: less than
    /// @sa https://json.nlohmann.me/api/basic_json/operator_lt/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator<(const_reference lhs, ScalarType rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(lhs)>, ScalarType>::value)
    {
        return lhs < basic_json(rhs);
    }

    /// @brief comparison: less than
    /// @sa https://json.nlohmann.me/api/basic_json/operator_lt/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator<(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return basic_json(lhs) < rhs;
    }

    /// @brief comparison: less than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_le/
    friend bool operator<=(const_reference lhs, const_reference rhs) noexcept
    {
        if (compares_unordered(lhs, rhs, true))
        {
            return false;
        }
        return !(rhs < lhs);
    }

    /// @brief comparison: less than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_le/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator<=(const_reference lhs, ScalarType rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(lhs)>, ScalarType>::value)
    {
        return lhs <= basic_json(rhs);
    }

    /// @brief comparison: less than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_le/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator<=(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return basic_json(lhs) <= rhs;
    }

    /// @brief comparison: greater than
    /// @sa https://json.nlohmann.me/api/basic_json/operator_gt/
    friend bool operator>(const_reference lhs, const_reference rhs) noexcept
    {
        // double inverse
        if (compares_unordered(lhs, rhs))
        {
            return false;
        }
        return !(lhs <= rhs);
    }

    /// @brief comparison: greater than
    /// @sa https://json.nlohmann.me/api/basic_json/operator_gt/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator>(const_reference lhs, ScalarType rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(lhs)>, ScalarType>::value)
    {
        return lhs > basic_json(rhs);
    }

    /// @brief comparison: greater than
    /// @sa https://json.nlohmann.me/api/basic_json/operator_gt/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator>(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return basic_json(lhs) > rhs;
    }

    /// @brief comparison: greater than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ge/
    friend bool operator>=(const_reference lhs, const_reference rhs) noexcept
    {
        if (compares_unordered(lhs, rhs, true))
        {
            return false;
        }
        return !(lhs < rhs);
    }

    /// @brief comparison: greater than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ge/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator>=(const_reference lhs, ScalarType rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(lhs)>, ScalarType>::value)
    {
        return lhs >= basic_json(rhs);
    }

    /// @brief comparison: greater than or equal
    /// @sa https://json.nlohmann.me/api/basic_json/operator_ge/
    template<typename ScalarType, typename std::enable_if<
                 std::is_scalar<ScalarType>::value, int>::type = 0>
    friend bool operator>=(ScalarType lhs, const_reference rhs) noexcept(std::is_nothrow_constructible<detail::uncvref_t<decltype(rhs)>, ScalarType>::value)
    {
        return basic_json(lhs) >= rhs;
    }
#endif

#undef JSON_IMPLEMENT_OPERATOR
#undef JSON_IMPLEMENT_SCALAR_FAST
#undef JSON_IMPLEMENT_SCALAR_CASES

    /// @}

    ///////////////////
    // serialization //
    ///////////////////

    /// @name serialization
    /// @{
#ifndef JSON_NO_IO
    /// @brief serialize to stream
    /// @sa https://json.nlohmann.me/api/operator_ltlt/
    friend std::ostream& operator<<(std::ostream& o, const basic_json& j)
    {
        // read width member and use it as the indentation parameter if nonzero
        const bool pretty_print = o.width() > 0;
        const auto indentation = pretty_print ? o.width() : 0;

        // reset width to 0 for subsequent calls to this stream
        o.width(0);

        // do the actual serialization
        detail::output_stream_adapter<char> stream_adapter(o);
        serializer s(stream_adapter, o.fill(),
                     pretty_print, false, static_cast<std::size_t>(indentation));
        s.dump(j);
        return o;
    }

#if !JSON_DELETE_DEPRECATED_FUNCTIONS
    // the deleted version is a function template after the class, because
    // GCC < 5 and Clang < 10 reject deleted friend functions in class templates
    /// @brief serialize to stream
    /// @sa https://json.nlohmann.me/api/operator_ltlt/
    /// @deprecated This function is deprecated since 3.0.0 and will be removed in
    ///             version 4.0.0 of the library. Please use
    ///             operator<<(std::ostream&, const basic_json&) instead; that is,
    ///             replace calls like `j >> o;` with `o << j;`.
    JSON_HEDLEY_DEPRECATED_FOR(3.0.0, operator<<(std::ostream&, const basic_json&))
    friend std::ostream& operator>>(const basic_json& j, std::ostream& o)
    {
        return o << j;
    }
#endif
#endif  // JSON_NO_IO
    /// @}

    /////////////////////
    // deserialization //
    /////////////////////

    /// @name deserialization
    /// @{

    /// @brief deserialize from a compatible input
    /// @sa https://json.nlohmann.me/api/basic_json/parse/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json parse(InputType&& i,
                            parser_callback_t cb = nullptr,
                            const bool allow_exceptions = true,
                            const bool ignore_comments = false,
                            const bool ignore_trailing_commas = false)
    {
        return parse_impl(detail::input_adapter(std::forward<InputType>(i)), std::move(cb), allow_exceptions, ignore_comments, ignore_trailing_commas);
    }

    /// @brief deserialize from a pair of character iterators (or an iterator+sentinel pair, C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/parse/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json parse(IteratorType first,
                            SentinelType last,
                            parser_callback_t cb = nullptr,
                            const bool allow_exceptions = true,
                            const bool ignore_comments = false,
                            const bool ignore_trailing_commas = false)
    {
        return parse_impl(detail::input_adapter(std::move(first), std::move(last)), std::move(cb), allow_exceptions, ignore_comments, ignore_trailing_commas);
    }

    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, parse(ptr, ptr + len))
    static basic_json parse(detail::span_input_adapter&& i,
                            parser_callback_t cb = nullptr,
                            const bool allow_exceptions = true,
                            const bool ignore_comments = false,
                            const bool ignore_trailing_commas = false)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return parse_impl(i.get(), std::move(cb), allow_exceptions, ignore_comments, ignore_trailing_commas);
    }
#endif

    /// @brief check if the input is valid JSON
    /// @sa https://json.nlohmann.me/api/basic_json/accept/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static bool accept(InputType&& i,
                       const bool ignore_comments = false,
                       const bool ignore_trailing_commas = false)
    {
        return accept_impl(detail::input_adapter(std::forward<InputType>(i)), ignore_comments, ignore_trailing_commas);
    }

    /// @brief check if the input is valid JSON (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/accept/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static bool accept(IteratorType first, SentinelType last,
                       const bool ignore_comments = false,
                       const bool ignore_trailing_commas = false)
    {
        return accept_impl(detail::input_adapter(std::move(first), std::move(last)), ignore_comments, ignore_trailing_commas);
    }

    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, accept(ptr, ptr + len))
    static bool accept(detail::span_input_adapter&& i,
                       const bool ignore_comments = false,
                       const bool ignore_trailing_commas = false)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return accept_impl(i.get(), ignore_comments, ignore_trailing_commas);
    }
#endif

    /// @brief generate SAX events
    /// @sa https://json.nlohmann.me/api/basic_json/sax_parse/
    template <typename InputType, typename SAX>
    JSON_HEDLEY_NON_NULL(2)
    static bool sax_parse(InputType&& i, SAX* sax,
                          input_format_t format = input_format_t::json,
                          const bool strict = true,
                          const bool ignore_comments = false,
                          const bool ignore_trailing_commas = false,
                          const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
    {
        return sax_parse_impl(detail::input_adapter(std::forward<InputType>(i)), sax, format, strict, ignore_comments, ignore_trailing_commas, tag_handler);
    }

    /// @brief generate SAX events (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/sax_parse/
    template<class IteratorType, class SAX, class SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_NON_NULL(3)
    static bool sax_parse(IteratorType first, SentinelType last, SAX* sax,
                          input_format_t format = input_format_t::json,
                          const bool strict = true,
                          const bool ignore_comments = false,
                          const bool ignore_trailing_commas = false,
                          const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
    {
        return sax_parse_impl(detail::input_adapter(std::move(first), std::move(last)), sax, format, strict, ignore_comments, ignore_trailing_commas, tag_handler);
    }

    /// @brief generate SAX events
    /// @sa https://json.nlohmann.me/api/basic_json/sax_parse/
    /// @deprecated This function is deprecated since 3.8.0 and will be removed in
    ///             version 4.0.0 of the library. Please use
    ///             sax_parse(ptr, ptr + len) instead.
    //
    // Clang reports "declaration is marked with '@deprecated' command but does
    // not have a deprecation attribute" for this overload even though
    // JSON_HEDLEY_DEPRECATED_FOR below does expand to __attribute__((deprecated));
    // isolated reproductions of this exact declaration shape (doc comment,
    // template<>, two stacked __attribute__ lines, an overload set of the same
    // name) do not reproduce it, so this looks like a Clang comment/declaration
    // association quirk specific to this overload within basic_json, not a
    // genuine documentation bug. See #5725 item 2.
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdocumentation-deprecated-sync"
#endif
    template <typename SAX>
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, sax_parse(ptr, ptr + len, ...))
    JSON_HEDLEY_NON_NULL(2)
    static bool sax_parse(detail::span_input_adapter&& i, SAX* sax,
                          input_format_t format = input_format_t::json,
                          const bool strict = true,
                          const bool ignore_comments = false,
                          const bool ignore_trailing_commas = false,
                          const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return sax_parse_impl(i.get(), sax, format, strict, ignore_comments, ignore_trailing_commas, tag_handler);
    }
#endif
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
#ifndef JSON_NO_IO
#if !JSON_DELETE_DEPRECATED_FUNCTIONS
    // the deleted version is a function template after the class, because
    // GCC < 5 and Clang < 10 reject deleted friend functions in class templates
    /// @brief deserialize from stream
    /// @sa https://json.nlohmann.me/api/operator_gtgt/
    /// @deprecated This stream operator is deprecated since 3.0.0 and will be removed in
    ///             version 4.0.0 of the library. Please use
    ///             operator>>(std::istream&, basic_json&) instead; that is,
    ///             replace calls like `j << i;` with `i >> j;`.
    JSON_HEDLEY_DEPRECATED_FOR(3.0.0, operator>>(std::istream&, basic_json&))
    friend std::istream& operator<<(basic_json& j, std::istream& i)
    {
        return operator>>(i, j);
    }
#endif

    /// @brief deserialize from stream
    /// @sa https://json.nlohmann.me/api/operator_gtgt/
    friend std::istream& operator>>(std::istream& i, basic_json& j)
    {
        // parse into a temporary so that j is left unchanged if parsing fails
        basic_json result;
        parser(detail::input_adapter(i)).parse(false, result);
        j = std::move(result);
        return i;
    }
#endif  // JSON_NO_IO
    /// @}

    ///////////////////////////
    // convenience functions //
    ///////////////////////////

    /// @brief return the type as string
    /// @sa https://json.nlohmann.me/api/basic_json/type_name/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_RETURNS_NON_NULL
    const char* type_name() const noexcept
    {
        return detail::value_type_name(m_data.m_type);
    }

  JSON_PRIVATE_UNLESS_TESTED:
    //////////////////////
    // member variables //
    //////////////////////

    struct data
    {
        /// the type of the current element
        value_t m_type = value_t::null;

        /// the value of the current element
        json_value m_value = {};

        data(const value_t v)
            : m_type(v), m_value(v)
        {
        }

        data(size_type cnt, const basic_json& val)
            : m_type(value_t::array)
        {
            m_value.array = create<array_t>(cnt, val);
        }

        data() noexcept = default;
        data(data&&) noexcept = default;
        data(const data&) noexcept = delete;
        data& operator=(data&&) noexcept = delete;
        data& operator=(const data&) noexcept = delete;

        ~data() noexcept
        {
            m_value.destroy(m_type);
        }
    };

    data m_data = {}; // NOLINT(readability-redundant-member-init)

#if JSON_DIAGNOSTICS
    /// a pointer to a parent value (for debugging purposes)
    basic_json* m_parent = nullptr;
#endif

#if JSON_DIAGNOSTIC_POSITIONS
    /// the start position of the value
    std::size_t start_position = std::string::npos;
    /// the end position of the value
    std::size_t end_position = std::string::npos;
  public:
    constexpr std::size_t start_pos() const noexcept
    {
        return start_position;
    }

    constexpr std::size_t end_pos() const noexcept
    {
        return end_position;
    }
#endif

  private:
    /*!
    @brief shared implementation of the binary from_cbor/from_msgpack/
           from_ubjson/from_bjdata/from_bon8/from_bson overloads

    Building the @ref binary_reader as a named local, rather than as a
    temporary that @ref detail::json_sax_dom_binary_parser::parse is called on in
    the same expression, avoids a false-positive cppcheck accessMoved
    warning in each of the 16 callers.
    */
    template<typename InputAdapterType>
    static basic_json from_binary_impl(InputAdapterType ia, const input_format_t format,
                                       const bool strict, const bool allow_exceptions,
                                       const error_handler_t error_handler = error_handler_t::keep,
                                       const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
    {
        basic_json result;
        detail::json_sax_dom_binary_parser<basic_json, InputAdapterType> sdp(result, allow_exceptions);
        binary_reader<InputAdapterType> reader(std::move(ia), format, error_handler);
        if (!reader.sax_parse(&sdp, strict, tag_handler))
        {
            result = value_t::discarded;
        }
        return result;
    }

    //////////////////////////////////////////
    // binary serialization/deserialization //
    //////////////////////////////////////////

    /// @name binary serialization/deserialization support
    /// @{

  public:
    /// @brief create a CBOR serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_cbor/
    static std::vector<std::uint8_t> to_cbor(const basic_json& j,
            const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        return to_binary_vector(j, error_handler, [&](vector_binary_writer<std::uint8_t>& w)
        {
            w.write_cbor(j);
        });
    }

    /// @brief create a CBOR serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_cbor/
    static void to_cbor(const basic_json& j, detail::output_adapter<std::uint8_t> o,
                        const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<std::uint8_t> writer(o, error_handler);
        writer.write_cbor(j);
        writer.flush();
    }

    /// @brief create a CBOR serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_cbor/
    static void to_cbor(const basic_json& j, detail::output_adapter<char> o,
                        const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<char> writer(o, error_handler);
        writer.write_cbor(j);
        writer.flush();
    }

    /// @brief create a MessagePack serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_msgpack/
    static std::vector<std::uint8_t> to_msgpack(const basic_json& j,
            const error_handler_t error_handler = error_handler_t::keep)
    {
        return to_binary_vector(j, error_handler, [&](vector_binary_writer<std::uint8_t>& w)
        {
            w.write_msgpack(j);
        });
    }

    /// @brief create a MessagePack serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_msgpack/
    static void to_msgpack(const basic_json& j, detail::output_adapter<std::uint8_t> o,
                           const error_handler_t error_handler = error_handler_t::keep)
    {
        binary_writer<std::uint8_t> writer(o, error_handler);
        writer.write_msgpack(j);
        writer.flush();
    }

    /// @brief create a MessagePack serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_msgpack/
    static void to_msgpack(const basic_json& j, detail::output_adapter<char> o,
                           const error_handler_t error_handler = error_handler_t::keep)
    {
        binary_writer<char> writer(o, error_handler);
        writer.write_msgpack(j);
        writer.flush();
    }

    /// @brief create a UBJSON serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_ubjson/
    static std::vector<std::uint8_t> to_ubjson(const basic_json& j,
            const bool use_size = false,
            const bool use_type = false,
            const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        return to_binary_vector(j, error_handler, [&](vector_binary_writer<std::uint8_t>& w)
        {
            w.write_ubjson(j, use_size, use_type);
        });
    }

    /// @brief create a UBJSON serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_ubjson/
    static void to_ubjson(const basic_json& j, detail::output_adapter<std::uint8_t> o,
                          const bool use_size = false, const bool use_type = false,
                          const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<std::uint8_t> writer(o, error_handler);
        writer.write_ubjson(j, use_size, use_type);
        writer.flush();
    }

    /// @brief create a UBJSON serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_ubjson/
    static void to_ubjson(const basic_json& j, detail::output_adapter<char> o,
                          const bool use_size = false, const bool use_type = false,
                          const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<char> writer(o, error_handler);
        writer.write_ubjson(j, use_size, use_type);
        writer.flush();
    }

    /// @brief create a BJData serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bjdata/
    static std::vector<std::uint8_t> to_bjdata(const basic_json& j,
            const bool use_size = false,
            const bool use_type = false,
            const bjdata_version_t version = bjdata_version_t::draft2,
            const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        return to_binary_vector(j, error_handler, [&](vector_binary_writer<std::uint8_t>& w)
        {
            w.write_ubjson(j, use_size, use_type, true, true, version);
        });
    }

    /// @brief create a BJData serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bjdata/
    static void to_bjdata(const basic_json& j, detail::output_adapter<std::uint8_t> o,
                          const bool use_size = false, const bool use_type = false,
                          const bjdata_version_t version = bjdata_version_t::draft2,
                          const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<std::uint8_t> writer(o, error_handler);
        writer.write_ubjson(j, use_size, use_type, true, true, version);
        writer.flush();
    }

    /// @brief create a BJData serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bjdata/
    static void to_bjdata(const basic_json& j, detail::output_adapter<char> o,
                          const bool use_size = false, const bool use_type = false,
                          const bjdata_version_t version = bjdata_version_t::draft2,
                          const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<char> writer(o, error_handler);
        writer.write_ubjson(j, use_size, use_type, true, true, version);
        writer.flush();
    }

    /// @brief create a BSON serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bson/
    static std::vector<std::uint8_t> to_bson(const basic_json& j,
            const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        return to_binary_vector(j, error_handler, [&](vector_binary_writer<std::uint8_t>& w)
        {
            w.write_bson(j);
        });
    }

    /// @brief create a BSON serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bson/
    static void to_bson(const basic_json& j, detail::output_adapter<std::uint8_t> o,
                        const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<std::uint8_t> writer(o, error_handler);
        writer.write_bson(j);
        writer.flush();
    }

    /// @brief create a BSON serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bson/
    static void to_bson(const basic_json& j, detail::output_adapter<char> o,
                        const error_handler_t error_handler = detail::binary_writer_default_error_handler())
    {
        binary_writer<char> writer(o, error_handler);
        writer.write_bson(j);
        writer.flush();
    }

    /// @brief create a BON8 serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bon8/
    static std::vector<std::uint8_t> to_bon8(const basic_json& j)
    {
        return to_binary_vector(j, detail::binary_writer_default_error_handler(), [&](vector_binary_writer<std::uint8_t>& w)
        {
            w.write_bon8(j);
        });
    }

    /// @brief create a BON8 serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bon8/
    static void to_bon8(const basic_json& j, detail::output_adapter<std::uint8_t> o)
    {
        binary_writer<std::uint8_t> writer(o);
        writer.write_bon8(j);
        writer.flush();
    }

    /// @brief create a BON8 serialization of a given JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/to_bon8/
    static void to_bon8(const basic_json& j, detail::output_adapter<char> o)
    {
        binary_writer<char> writer(o);
        writer.write_bon8(j);
        writer.flush();
    }

    /// @brief create a JSON value from an input in CBOR format
    /// @sa https://json.nlohmann.me/api/basic_json/from_cbor/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_cbor(InputType&& i,
                                const bool strict = true,
                                const bool allow_exceptions = true,
                                const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error,
                                const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::forward<InputType>(i)), input_format_t::cbor, strict, allow_exceptions, error_handler, tag_handler);
    }

    /// @brief create a JSON value from an input in CBOR format (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/from_cbor/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_cbor(IteratorType first, SentinelType last,
                                const bool strict = true,
                                const bool allow_exceptions = true,
                                const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error,
                                const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::move(first), std::move(last)), input_format_t::cbor, strict, allow_exceptions, error_handler, tag_handler);
    }

    template<typename T>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_cbor(ptr, ptr + len))
    static basic_json from_cbor(const T* ptr, std::size_t len,
                                const bool strict = true,
                                const bool allow_exceptions = true,
                                const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return from_cbor(ptr, ptr + len, strict, allow_exceptions, tag_handler);
    }
#endif

    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_cbor(ptr, ptr + len))
    static basic_json from_cbor(detail::span_input_adapter&& i,
                                const bool strict = true,
                                const bool allow_exceptions = true,
                                const cbor_tag_handler_t tag_handler = cbor_tag_handler_t::error)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return from_binary_impl(i.get(), input_format_t::cbor, strict, allow_exceptions, error_handler_t::keep, tag_handler);
    }
#endif

    /// @brief create a JSON value from an input in MessagePack format
    /// @sa https://json.nlohmann.me/api/basic_json/from_msgpack/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_msgpack(InputType&& i,
                                   const bool strict = true,
                                   const bool allow_exceptions = true,
                                   const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::forward<InputType>(i)), input_format_t::msgpack, strict, allow_exceptions, error_handler);
    }

    /// @brief create a JSON value from an input in MessagePack format (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/from_msgpack/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_msgpack(IteratorType first, SentinelType last,
                                   const bool strict = true,
                                   const bool allow_exceptions = true,
                                   const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::move(first), std::move(last)), input_format_t::msgpack, strict, allow_exceptions, error_handler);
    }

    template<typename T>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_msgpack(ptr, ptr + len))
    static basic_json from_msgpack(const T* ptr, std::size_t len,
                                   const bool strict = true,
                                   const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return from_msgpack(ptr, ptr + len, strict, allow_exceptions);
    }
#endif

    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_msgpack(ptr, ptr + len))
    static basic_json from_msgpack(detail::span_input_adapter&& i,
                                   const bool strict = true,
                                   const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return from_binary_impl(i.get(), input_format_t::msgpack, strict, allow_exceptions);
    }
#endif

    /// @brief create a JSON value from an input in UBJSON format
    /// @sa https://json.nlohmann.me/api/basic_json/from_ubjson/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_ubjson(InputType&& i,
                                  const bool strict = true,
                                  const bool allow_exceptions = true,
                                  const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::forward<InputType>(i)), input_format_t::ubjson, strict, allow_exceptions, error_handler);
    }

    /// @brief create a JSON value from an input in UBJSON format (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/from_ubjson/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_ubjson(IteratorType first, SentinelType last,
                                  const bool strict = true,
                                  const bool allow_exceptions = true,
                                  const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::move(first), std::move(last)), input_format_t::ubjson, strict, allow_exceptions, error_handler);
    }

    template<typename T>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_ubjson(ptr, ptr + len))
    static basic_json from_ubjson(const T* ptr, std::size_t len,
                                  const bool strict = true,
                                  const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return from_ubjson(ptr, ptr + len, strict, allow_exceptions);
    }
#endif

    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_ubjson(ptr, ptr + len))
    static basic_json from_ubjson(detail::span_input_adapter&& i,
                                  const bool strict = true,
                                  const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return from_binary_impl(i.get(), input_format_t::ubjson, strict, allow_exceptions);
    }
#endif

    /// @brief create a JSON value from an input in BJData format
    /// @sa https://json.nlohmann.me/api/basic_json/from_bjdata/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_bjdata(InputType&& i,
                                  const bool strict = true,
                                  const bool allow_exceptions = true,
                                  const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::forward<InputType>(i)), input_format_t::bjdata, strict, allow_exceptions, error_handler);
    }

    /// @brief create a JSON value from an input in BJData format (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/from_bjdata/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_bjdata(IteratorType first, SentinelType last,
                                  const bool strict = true,
                                  const bool allow_exceptions = true,
                                  const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::move(first), std::move(last)), input_format_t::bjdata, strict, allow_exceptions, error_handler);
    }

    template<typename T>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.13.0, from_bjdata(ptr, ptr + len))
    static basic_json from_bjdata(const T* ptr, std::size_t len,
                                  const bool strict = true,
                                  const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return from_bjdata(ptr, ptr + len, strict, allow_exceptions);
    }
#endif

    /// @brief create a JSON value from an input in BON8 format
    /// @sa https://json.nlohmann.me/api/basic_json/from_bon8/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_bon8(InputType&& i,
                                const bool strict = true,
                                const bool allow_exceptions = true)
    {
        return from_binary_impl(detail::input_adapter(std::forward<InputType>(i)), input_format_t::bon8, strict, allow_exceptions);
    }

    /// @brief create a JSON value from an input in BON8 format (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/from_bon8/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_bon8(IteratorType first, SentinelType last,
                                const bool strict = true,
                                const bool allow_exceptions = true)
    {
        return from_binary_impl(detail::input_adapter(std::move(first), std::move(last)), input_format_t::bon8, strict, allow_exceptions);
    }

    template<typename T>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.13.0, from_bon8(ptr, ptr + len))
    static basic_json from_bon8(const T* ptr, std::size_t len,
                                const bool strict = true,
                                const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return from_bon8(ptr, ptr + len, strict, allow_exceptions);
    }
#endif

    /// @brief create a JSON value from an input in BSON format
    /// @sa https://json.nlohmann.me/api/basic_json/from_bson/
    template<typename InputType>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_bson(InputType&& i,
                                const bool strict = true,
                                const bool allow_exceptions = true,
                                const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::forward<InputType>(i)), input_format_t::bson, strict, allow_exceptions, error_handler);
    }

    /// @brief create a JSON value from an input in BSON format (iterator pair, or iterator+sentinel pair for C++20 ranges support)
    /// @sa https://json.nlohmann.me/api/basic_json/from_bson/
    template<typename IteratorType, typename SentinelType = IteratorType,
             detail::enable_if_t<detail::can_compare_ne<IteratorType, SentinelType>::value, int> = 0>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json from_bson(IteratorType first, SentinelType last,
                                const bool strict = true,
                                const bool allow_exceptions = true,
                                const error_handler_t error_handler = error_handler_t::keep)
    {
        return from_binary_impl(detail::input_adapter(std::move(first), std::move(last)), input_format_t::bson, strict, allow_exceptions, error_handler);
    }

    template<typename T>
    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_bson(ptr, ptr + len))
    static basic_json from_bson(const T* ptr, std::size_t len,
                                const bool strict = true,
                                const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return from_bson(ptr, ptr + len, strict, allow_exceptions);
    }
#endif

    JSON_HEDLEY_WARN_UNUSED_RESULT
    JSON_HEDLEY_DEPRECATED_FOR(3.8.0, from_bson(ptr, ptr + len))
    static basic_json from_bson(detail::span_input_adapter&& i,
                                const bool strict = true,
                                const bool allow_exceptions = true)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
        = delete;
#else
    {
        return from_binary_impl(i.get(), input_format_t::bson, strict, allow_exceptions);
    }
#endif
    /// @}

    //////////////////////////
    // JSON Pointer support //
    //////////////////////////

    /// @name JSON Pointer functions
    /// @{

    /// @brief access specified element via JSON Pointer
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    reference operator[](const json_pointer& ptr)
    {
        return ptr.get_unchecked(this);
    }

    template<typename BasicJsonType, detail::enable_if_t<detail::is_basic_json<BasicJsonType>::value, int> = 0>
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    reference operator[](const ::nlohmann::json_pointer<BasicJsonType>& ptr)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return ptr.get_unchecked(this);
    }
#endif

    /// @brief access specified element via JSON Pointer
    /// @sa https://json.nlohmann.me/api/basic_json/operator%5B%5D/
    const_reference operator[](const json_pointer& ptr) const
    {
        return ptr.get_unchecked(this);
    }

    template<typename BasicJsonType, detail::enable_if_t<detail::is_basic_json<BasicJsonType>::value, int> = 0>
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    const_reference operator[](const ::nlohmann::json_pointer<BasicJsonType>& ptr) const
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return ptr.get_unchecked(this);
    }
#endif

    /// @brief access specified element via JSON Pointer
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    reference at(const json_pointer& ptr)
    {
        return ptr.get_checked(this);
    }

    template<typename BasicJsonType, detail::enable_if_t<detail::is_basic_json<BasicJsonType>::value, int> = 0>
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    reference at(const ::nlohmann::json_pointer<BasicJsonType>& ptr)
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return ptr.get_checked(this);
    }
#endif

    /// @brief access specified element via JSON Pointer
    /// @sa https://json.nlohmann.me/api/basic_json/at/
    const_reference at(const json_pointer& ptr) const
    {
        return ptr.get_checked(this);
    }

    template<typename BasicJsonType, detail::enable_if_t<detail::is_basic_json<BasicJsonType>::value, int> = 0>
    JSON_HEDLEY_DEPRECATED_FOR(3.11.0, basic_json::json_pointer or nlohmann::json_pointer<basic_json::string_t>) // NOLINT(readability/alt_tokens)
    const_reference at(const ::nlohmann::json_pointer<BasicJsonType>& ptr) const
#if JSON_DELETE_DEPRECATED_FUNCTIONS
    = delete;
#else
    {
        return ptr.get_checked(this);
    }
#endif

    /// @brief return flattened JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/flatten/
    basic_json flatten() const
    {
        basic_json result(value_t::object);
        json_pointer::flatten("", *this, result);
        return result;
    } // LCOV_EXCL_LINE (exception cleanup only)

    /// @brief unflatten a previously flattened JSON value
    /// @sa https://json.nlohmann.me/api/basic_json/unflatten/
    basic_json unflatten() const
    {
        return json_pointer::unflatten(*this);
    }

    /// @}

    //////////////////////////
    // JSON Patch functions //
    //////////////////////////

    /// @name JSON Patch functions
    /// @{

  private:
    /// the members of an operation of a JSON patch that are of interest
    struct patch_members
    {
        basic_json* op = nullptr;
        basic_json* path = nullptr;
        basic_json* value = nullptr;
        basic_json* from = nullptr;
    };

    /// @brief find the members "op", "path", "value", and "from" of the object @a val in one pass
    static patch_members find_patch_members(const basic_json& val, std::true_type /*key_type is string_t*/)
    {
        patch_members members;
        for (auto& member : *val.m_data.m_value.object)
        {
            const string_t& key = member.first;
            switch (key.size())
            {
                case 2:
                    if (key == "op")
                    {
                        members.op = &member.second;
                    }
                    break;
                case 4:
                    if (key == "path")
                    {
                        members.path = &member.second;
                    }
                    else if (key == "from")
                    {
                        members.from = &member.second;
                    }
                    break;
                case 5:
                    if (key == "value")
                    {
                        members.value = &member.second;
                    }
                    break;
                default:
                    break;
            }
        }
        return members;
    }

    /// @brief find the members by lookup for key types other than string_t
    static patch_members find_patch_members(const basic_json& val, std::false_type /*key_type is not string_t*/)
    {
        const auto find_member = [&val](const char* name) -> basic_json *
        {
            const auto it = val.m_data.m_value.object->find(string_t(name));
            return it != val.m_data.m_value.object->end() ? &it->second : nullptr;
        };

        patch_members members;
        members.op = find_member("op");
        members.path = find_member("path");
        members.value = find_member("value");
        members.from = find_member("from");
        return members;
    }

    /// @brief compare two values for the JSON Patch "test" operation
    /// @note object equality ignores member order (RFC 6902, Section 4.6)
    static bool patch_test_equal(const_reference lhs, const_reference rhs)
    {
        return patch_test_equal_dispatch(lhs, rhs, detail::is_key_sorted_map<object_t> {});
    }

    static bool patch_test_equal_dispatch(const_reference lhs, const_reference rhs, std::true_type /*sorted by key*/)
    {
        // an object type sorted by key (std::map, say) enumerates two objects
        // with the same keys in the same order, so operator== already ignores
        // insertion order; it also bounds its own recursion depth
        return lhs == rhs;
    }

    static bool patch_test_equal_dispatch(const_reference lhs, const_reference rhs, std::false_type /*other object types*/)
    {
        return equal_dispatch<true>(lhs, rhs, std::false_type {});
    }

  public:
    /// @brief applies a JSON patch in-place without copying the object
    /// @note the "test" operation compares objects regardless of member order
    /// @sa https://json.nlohmann.me/api/basic_json/patch/
    void patch_inplace(const basic_json& json_patch)
    {
        // the operations below change *this while iterating json_patch: apply
        // a copy when a value is applied as patch to itself or, with
        // JSON_DIAGNOSTICS, to a value stored inside it
        // NOLINTNEXTLINE(misc-const-correctness): only the JSON_DIAGNOSTICS build modifies it
        bool patch_aliases_this = (&json_patch == this);
#if JSON_DIAGNOSTICS
        for (const basic_json* p = json_patch.m_parent; !patch_aliases_this && p != nullptr; p = p->m_parent)
        {
            patch_aliases_this = (p == this);
        }
#endif
        if (JSON_HEDLEY_UNLIKELY(patch_aliases_this))
        {
            // NOLINTNEXTLINE(performance-unnecessary-copy-initialization): *this is modified below
            const basic_json json_patch_copy = json_patch;
            patch_inplace(json_patch_copy);
            return;
        }

        basic_json& result = *this;
        // the valid JSON Patch operations
        enum class patch_operations {add, remove, replace, move, copy, test, invalid};

        const auto get_op = [](const string_t& op)
        {
            if (op == "add")
            {
                return patch_operations::add;
            }
            if (op == "remove")
            {
                return patch_operations::remove;
            }
            if (op == "replace")
            {
                return patch_operations::replace;
            }
            if (op == "move")
            {
                return patch_operations::move;
            }
            if (op == "copy")
            {
                return patch_operations::copy;
            }
            if (op == "test")
            {
                return patch_operations::test;
            }

            return patch_operations::invalid;
        };

        // wrapper for "add" operation; add value at ptr
        const auto operation_add = [&result](json_pointer & ptr, basic_json val)
        {
            // adding to the root of the target document means replacing it
            if (ptr.empty())
            {
                result = std::move(val);
                return;
            }

            // get reference to the parent of the JSON pointer ptr; a missing
            // parent (or one of its ancestors) is reported by at()
            auto last_path = std::move(ptr.reference_tokens.back());
            ptr.pop_back();
            // parent must exist when performing patch add per RFC6902 specs
            basic_json& parent = result.at(ptr);

            switch (parent.m_data.m_type)
            {
                case value_t::object:
                {
                    // use operator[] to add value
                    parent[std::move(last_path)] = std::move(val);
                    break;
                }

                case value_t::array:
                {
                    if (last_path == "-")
                    {
                        // special case: append to back
                        parent.push_back(std::move(val));
                    }
                    else
                    {
                        const auto idx = json_pointer::template array_index<basic_json_t>(last_path);
                        if (JSON_HEDLEY_UNLIKELY(idx > parent.size()))
                        {
                            // avoid undefined behavior
                            throw_array_index_out_of_range(idx, parent);
                        }

                        // default case: insert add offset
                        parent.insert(parent.begin() + static_cast<difference_type>(idx), std::move(val));
                    }
                    break;
                }

                // the parent of an "add" target must be an object or array
                // (see #4292)
                case value_t::null:
                case value_t::string:
                case value_t::boolean:
                case value_t::number_integer:
                case value_t::number_unsigned:
                case value_t::number_float:
                case value_t::binary:
                case value_t::discarded:
                default:
                    detail::throw_patch_add_parent(parent);
            }
        };

        // wrapper for "remove" operation; remove value at ptr
        const auto operation_remove = [this, & result](json_pointer & ptr)
        {
            // get reference to the parent of the JSON pointer ptr
            static_cast<void>(ptr.back()); // throws out_of_range.405 if ptr is the root
            const auto last_path = std::move(ptr.reference_tokens.back());
            ptr.pop_back();
            basic_json& parent = result.at(ptr);

            // remove child
            if (parent.is_object())
            {
                // perform range check
                auto it = parent.find(last_path);
                if (JSON_HEDLEY_LIKELY(it != parent.end()))
                {
                    parent.erase(it);
                }
                else
                {
                    throw_key_not_found(last_path, *this);
                }
            }
            else if (parent.is_array())
            {
                // note erase performs range check
                parent.erase(json_pointer::template array_index<basic_json_t>(last_path));
            }
            else
            {
                // the parent of a "remove" target must be an object or array
                // (see #5396)
                detail::throw_patch_remove_parent(parent);
            }
        };

        // RFC 6902 (section 4.4) forbids "from" from being a proper prefix
        // of "path" for a "move" operation: a location cannot be moved into
        // one of its own children. Compares reference tokens (already
        // unescaped by json_pointer's parser) rather than the raw pointer
        // strings, since a token may itself contain an escaped '/' or '~'
        // that would defeat a naive string-prefix comparison. "from" equal
        // to "path" is *not* a proper prefix and must return false.
        const auto is_proper_prefix = [](const json_pointer & from, const json_pointer & to)
        {
            const auto from_size = from.reference_tokens.size();
            if (from_size >= to.reference_tokens.size())
            {
                return false;
            }
            for (std::size_t i = 0; i < from_size; ++i)
            {
                if (!(from.reference_tokens[i] == to.reference_tokens[i]))
                {
                    return false;
                }
            }
            return true;
        };

        // type check: top level value must be an array
        if (JSON_HEDLEY_UNLIKELY(!json_patch.is_array()))
        {
            detail::throw_patch_not_an_array(json_patch);
        }

        // the usual patch operations "add", "remove", "replace" and "test" on
        // a pointer without escapes that denotes existing array elements and
        // object members (as "add" does for the parent of the new value), as
        // a diff creates them: apply the operation and return true; return
        // false, with nothing changed, for all others
        string_t token;
        typename json_pointer::template plain_steps<basic_json> steps;
        // Batches reuse the token buffer; copying into it is cheaper than comparing
        // std::string with std::string_view on MSVC and libc++; see #6241.
        steps.prefer_copy = json_patch.size() > 1;
        const auto try_plain = [&result, &token, &steps](patch_operations operation, const string_t& path, const patch_members & members, const basic_json & val)
        {
            if (path.empty())
            {
                return false;
            }

            // a missing "value" is reported below
            const basic_json* const value_ptr = members.value;
            const basic_json& value = value_ptr != nullptr ? *value_ptr : val;
            if (operation != patch_operations::remove && value_ptr == nullptr)
            {
                return false;
            }

            switch (operation)
            {
                case patch_operations::replace:
                {
                    basic_json* const target = json_pointer::resolve_plain(&result, path, path.size(), token, steps);
                    if (target == nullptr)
                    {
                        return false;
                    }
                    *target = value;
                    return true;
                }

                case patch_operations::test:
                {
                    const basic_json* const target = json_pointer::resolve_plain(&result, path, path.size(), token, steps);
                    // a failing test is reported below
                    return target != nullptr && patch_test_equal(*target, value);
                }

                case patch_operations::add:
                case patch_operations::remove:
                {
                    // the parent of the pointer and its last reference token
                    std::size_t slash = path.size();
                    while (slash > 0 && path[slash - 1] != '/')
                    {
                        --slash;
                    }
                    if (slash == 0)
                    {
                        return false;
                    }
                    --slash;

                    basic_json* const parent = json_pointer::resolve_plain(&result, path, slash, token, steps);
                    if (parent == nullptr)
                    {
                        return false;
                    }
                    token.clear();
                    token.append(path.data() + slash + 1, path.size() - slash - 1);
                    if (token.find_first_of('~') != string_t::npos)
                    {
                        return false;
                    }

                    if (operation == patch_operations::add)
                    {
                        if (parent->is_object())
                        {
                            (*parent)[token] = value;
                            return true;
                        }
                        if (parent->is_array())
                        {
                            typename basic_json::size_type idx{};
                            if (token == "-")
                            {
                                parent->push_back(value);
                                return true;
                            }
                            if (json_pointer::template parse_array_index<basic_json_t>(token, idx) == json_pointer::array_index_status::ok && idx <= parent->size())
                            {
                                parent->insert(parent->begin() + static_cast<difference_type>(idx), value);
                                return true;
                            }
                        }
                        return false;
                    }

                    if (parent->is_object())
                    {
                        const auto it = parent->find(token);
                        if (it == parent->end())
                        {
                            return false;
                        }
                        parent->erase(it);
                        return true;
                    }
                    if (parent->is_array())
                    {
                        typename basic_json::size_type idx{};
                        if (json_pointer::template parse_array_index<basic_json_t>(token, idx) == json_pointer::array_index_status::ok && idx < parent->size())
                        {
                            parent->erase(idx);
                            return true;
                        }
                    }
                    return false;
                }

                case patch_operations::move:
                case patch_operations::copy:
                case patch_operations::invalid:
                default:
                    return false;
            }
        };

        // the name of the first member to check
        const string_t op_member = "op";

        // iterate and apply the operations
        for (const auto& val : json_patch)
        {
            // wrapper to get a value for an operation
            const auto get_value = [&val](basic_json * found,
                                          const string_t& op,
                                          const char* member,
                                          bool string_type) -> basic_json &
            {
                // check if the desired value is present
                if (JSON_HEDLEY_UNLIKELY(found == nullptr))
                {
                    detail::throw_patch_missing_member(op, string_t(member), false, val);
                }

                // check if the result is of type string
                if (JSON_HEDLEY_UNLIKELY(string_type && !found->is_string()))
                {
                    detail::throw_patch_missing_member(op, string_t(member), true, val);
                }

                // no error: return value
                return *found;
            };

            // type check: every element of the array must be an object
            if (JSON_HEDLEY_UNLIKELY(!val.is_object()))
            {
                detail::throw_patch_not_an_array(val);
            }

            const patch_members members = find_patch_members(val, std::is_same<typename object_t::key_type, string_t> {});

            // collect mandatory members
            const string_t& op = *get_value(members.op, op_member, "op", true).m_data.m_value.string;
            const string_t& path = *get_value(members.path, op, "path", true).m_data.m_value.string;
            const patch_operations operation = get_op(op);

            // the usual operations on a plain pointer are applied without
            // building the pointer's reference tokens; anything else (and
            // every error) is handled below
            if (try_plain(operation, path, members, val))
            {
                continue;
            }

            // the general operations may change any container
            steps.reset();
            json_pointer ptr(path);

            switch (operation)
            {
                case patch_operations::add:
                {
                    operation_add(ptr, get_value(members.value, "add", "value", false));
                    break;
                }

                case patch_operations::remove:
                {
                    operation_remove(ptr);
                    break;
                }

                case patch_operations::replace:
                {
                    // the "path" location must exist - use at()
                    result.at(ptr) = get_value(members.value, "replace", "value", false);
                    break;
                }

                case patch_operations::move:
                {
                    const string_t& from_path = *get_value(members.from, "move", "from", true).m_data.m_value.string;
                    json_pointer from_ptr(from_path);

                    if (JSON_HEDLEY_UNLIKELY(is_proper_prefix(from_ptr, ptr)))
                    {
                        detail::throw_patch_move_into_child(from_path, path, result);
                    }

                    // the "from" location must exist - use at()
                    // a root "from" is rejected by operation_remove below, which must leave result intact
                    basic_json v = from_ptr.empty() ? basic_json(result) : std::move(result.at(from_ptr));

                    // The move operation is functionally identical to a
                    // "remove" operation on the "from" location, followed
                    // immediately by an "add" operation at the target
                    // location with the value that was just removed.
                    operation_remove(from_ptr);
                    operation_add(ptr, std::move(v));
                    break;
                }

                case patch_operations::copy:
                {
                    const string_t& from_path = *get_value(members.from, "copy", "from", true).m_data.m_value.string;
                    const json_pointer from_ptr(from_path);

                    // The copy is functionally identical to an "add"
                    // operation at the target location using the value
                    // specified in the "from" member; the "from" location
                    // must exist - use at()
                    operation_add(ptr, result.at(from_ptr));
                    break;
                }

                case patch_operations::test:
                {
                    bool success = false;
                    JSON_TRY
                    {
                        // check if "value" matches the one at "path"
                        // the "path" location must exist - use at(); it is read
                        // before "value", so a missing location fails the test
                        const basic_json& target = result.at(ptr);
                        success = patch_test_equal(target, get_value(members.value, "test", "value", false));
                    }
                    JSON_INTERNAL_CATCH (out_of_range&)
                    {
                        // ignore out of range errors: success remains false
                    }

                    // throw an exception if the test fails
                    if (JSON_HEDLEY_UNLIKELY(!success))
                    {
                        detail::throw_patch_test_failed(val);
                    }

                    break;
                }

                case patch_operations::invalid:
                default:
                {
                    // op must be "add", "remove", "replace", "move", "copy", or
                    // "test"
                    detail::throw_patch_invalid_operation(op, val);
                }
            }
        }
    }

    /// @brief applies a JSON patch to a copy of the current object
    /// @note the "test" operation compares objects regardless of member order
    /// @sa https://json.nlohmann.me/api/basic_json/patch/
    basic_json patch(const basic_json& json_patch) const
    {
        basic_json result = *this;
        result.patch_inplace(json_patch);
        return result;
    }

    /// @brief creates a diff as a JSON patch
    /// @sa https://json.nlohmann.me/api/basic_json/diff/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json diff(const basic_json& source, const basic_json& target,
                           const string_t& path = "")
    {
        // the patch
        basic_json result(value_t::array);
        string_t buffer = path;
        diff_recursively(result, source, target, buffer, 0);
        return result;
    }

  private:
    /// @brief two arrays or two objects @ref diff_iteratively is diffing
    struct diff_frame
    {
        diff_frame(const basic_json* source_, const basic_json* target_, const std::size_t path_length_) noexcept
            : source(source_), target(target_), path_length(path_length_)
        {}

        // declared for GCC's -Weffc++, which asks for them in a class with
        // pointer members and a non-trivial destructor; the exception
        // specifications are left implicit, as GCC 4.8 rejects explicit ones
        // that differ from them
        diff_frame(const diff_frame&) = default;
        diff_frame(diff_frame&&) = default;
        diff_frame& operator=(const diff_frame&) = default;
        diff_frame& operator=(diff_frame&&) = default;
        ~diff_frame() = default;

        /// the values being diffed, both arrays or both objects
        const basic_json* source;
        const basic_json* target;
        /// the length of their path in `current_path`
        std::size_t path_length;
        /// arrays: the next index to diff
        std::size_t index = 0;
        /// objects: the next member of source to look at
        const_iterator member{}; // NOLINT(readability-redundant-member-init)
        /// objects: for each member of source (in order), its value in
        /// target, or nullptr if target has no such key; `index` is the next
        std::vector<const basic_json*> target_values{}; // NOLINT(readability-redundant-member-init)
        /// objects: the members only target has, in target's order
        std::vector<const_iterator> added{}; // NOLINT(readability-redundant-member-init)
    };

    // The operations of a diff are built by the functions below rather than
    // where they are needed: building one takes several temporaries, and
    // unoptimized builds give each temporary a stack slot of its own in the
    // function it appears in. In diff_recursively, which is on the call stack
    // once per nesting level, that made every level cost kilobytes of stack.

    /// @brief append an operation @a op for @a path to @a result, with @a value if it is not null
    static void diff_operation(basic_json& result, const char* op, const string_t& path, const basic_json* value)
    {
        // the keys are distinct and in the order of std::map; the members are
        // added without looking them up
        basic_json entry(value_t::object);
        auto& members = *entry.m_data.m_value.object;
        auto hint = members.end();
        json_pointer::add_flattened(members, hint, string_t("op"), string_t(op), detail::priority_tag<2> {});
        json_pointer::add_flattened(members, hint, string_t("path"), path, detail::priority_tag<2> {});
        if (value != nullptr)
        {
            json_pointer::add_flattened(members, hint, string_t("value"), *value, detail::priority_tag<2> {});
        }
        entry.set_parents();
        result.push_back(std::move(entry));
    }

    /// @brief append a "replace" operation for @a path with @a value to @a result
    static void diff_replace(basic_json& result, const string_t& path, const basic_json& value)
    {
        diff_operation(result, "replace", path, &value);
    }

    /// @brief append a "remove" operation for @a path to @a result
    static void diff_remove(basic_json& result, const string_t& path)
    {
        diff_operation(result, "remove", path, nullptr);
    }

    /// @brief append an "add" operation for @a path with @a value to @a result
    static void diff_add(basic_json& result, const string_t& path, const basic_json& value)
    {
        diff_operation(result, "add", path, &value);
    }

    /// @brief the values in the target of the members of a source object, for the
    ///        objects of up to 16 members without allocating
    ///
    /// reserve() must be called with the number of values that are added.
    class diff_target_values
    {
      public:
        diff_target_values() noexcept
            : inline_items() // NOLINT(readability-redundant-member-init)
        {}
        diff_target_values(const diff_target_values&) = delete;
        diff_target_values& operator=(const diff_target_values&) = delete;
        diff_target_values(diff_target_values&&) = delete;
        diff_target_values& operator=(diff_target_values&&) = delete;
        ~diff_target_values() = default;

        void reserve(const std::size_t n)
        {
            if (n > inline_size)
            {
                large.resize(n);
                items = large.data();
            }
        }

        void push_back(const basic_json* value)
        {
            items[count++] = value;
        }

        std::size_t size() const noexcept
        {
            return count;
        }

        const basic_json* operator[](const std::size_t i) const noexcept
        {
            return items[i];
        }

      private:
        static constexpr std::size_t inline_size = 16;
        /// the values of a small object, left uninitialized: they are written
        /// before they are read (the user-provided constructor keeps the
        /// member initialization, which -Weffc++ asks for, from zeroing them)
        struct uninitialized_items : std::array<const basic_json*, inline_size>
        {
            uninitialized_items() noexcept {} // NOLINT(modernize-use-equals-default,hicpp-use-equals-default,cppcoreguidelines-pro-type-member-init,hicpp-member-init): see above
        };

        std::size_t count = 0;
        std::vector<const basic_json*> large{}; // NOLINT(readability-redundant-member-init)
        uninitialized_items inline_items;
        const basic_json** items = inline_items.data();
    };

    /// @brief append "/" and the decimal representation of @a index to @a path
    static void diff_append_index(string_t& path, std::size_t index)
    {
        path.push_back('/');
        json_pointer::append_index(path, index);
    }

    /// @brief append "/" and the escaped @a key to @a path
    static void diff_append_key(string_t& path, const string_t& key)
    {
        path.push_back('/');
        detail::escape_into(path, key);
    }

    /// @brief the path of the member @a key of the value at @a path
    static string_t diff_key_path(const string_t& path, const string_t& key)
    {
        string_t result;
        result.reserve(path.size() + key.size() + 1);
        result.append(path.data(), path.size());
        diff_append_key(result, key);
        return result;
    } // LCOV_EXCL_LINE (exception cleanup only)

    /// @brief the path of the element @a index of the value at @a path
    static string_t diff_index_path(const string_t& path, const std::size_t index)
    {
        string_t result;
        result.reserve(path.size() + 8);
        result.append(path.data(), path.size());
        diff_append_index(result, index);
        return result;
    } // LCOV_EXCL_LINE (exception cleanup only)

    /// @brief append the "remove" operations for the elements of array
    ///        @a source from @a index on, and the "add" operations for the
    ///        elements of array @a target from source's size on, to @a result
    static void diff_array_tails(basic_json& result, const basic_json& source, const basic_json& target,
                                 const string_t& path, const std::size_t index)
    {
        // remove my remaining elements, highest index first; appending
        // in that order avoids the quadratic reinsertion done before
        for (std::size_t j = source.size(); j > index; --j)
        {
            diff_remove(result, diff_index_path(path, j - 1));
        }

        // add other remaining elements
        if (source.size() < target.size())
        {
            string_t tail_path = path;
            tail_path.append("/-", 2);
            for (std::size_t i = source.size(); i < target.size(); ++i)
            {
                diff_add(result, tail_path, target[i]);
            }
        }
    }

    /// @brief appends the "add" operations for the members @a added to @a result
    static void diff_added(basic_json& result, const std::vector<const_iterator>& added, const string_t& path)
    {
        for (const auto& it : added)
        {
            diff_add(result, diff_key_path(path, it.key()), it.value());
        }
    }

    /*!
    @brief compare the keys of objects @a source and @a target

    If object_t does not keep its members in insertion order, or if the keys
    both objects have are in the same order in both, and the keys only
    @a target has come after them, stores in @a target_values, for each member
    of source in order, its value in target (nullptr for a key target does not
    have), stores the members only target has in @a added, and returns true:
    the caller then diffs the objects member by member. Otherwise, appends
    operations that remove every member of @a source and add every member of
    @a target to @a result, and returns false.
    */
    template<typename TargetValues>
    static bool diff_object_keys(basic_json& result, const basic_json& source, const basic_json& target,
                                 const string_t& path, TargetValues& target_values,
                                 std::vector<const_iterator>& added)
    {
        // first pass: one lookup per source key
        // Objects of the same size usually have the same keys, in the same
        // order: walk them together as long as that holds, which takes no lookups.
        target_values.reserve(source.size());
        std::size_t common = 0;
        bool together = source.size() == target.size();
        for (auto it = source.cbegin(), partner = target.cbegin(); it != source.cend(); ++it)
        {
            if (together)
            {
                if (it.key() == partner.key())
                {
                    target_values.push_back(&partner.value());
                    ++common;
                    ++partner;
                    continue;
                }
                together = false;
            }

            const auto found = target.find(it.key());
            if (found != target.cend())
            {
                target_values.push_back(&found.value());
                ++common;
            }
            else
            {
                target_values.push_back(nullptr);
            }
        }

        // the same keys in the same order
        if (together)
        {
            return true;
        }

        // second pass: find the keys only target has. An object type that
        // keeps its members in insertion order, such as the one backing
        // ordered_json, also needs the common keys to be in the same order
        // in both objects, and the new keys to come after them, as patch()
        // appends a new member at the end of such an object. Any other
        // object type places its members itself, so a member-by-member diff
        // always reproduces target there.
#ifdef JSON_HEDLEY_MSVC_VERSION
#pragma warning(push )
#pragma warning(disable : 4127) // ignore warning to replace if with if constexpr
#endif
        bool fast_path = true;
        if (detail::is_ordered_map<object_t>::value)
        {
            // walk the common keys of source in lockstep with target: a key
            // of target that is not the next one is either new or out of order
            auto src = source.cbegin();
            std::size_t next = 0;
            bool seen_new = false;
            for (auto it = target.cbegin(); it != target.cend() && fast_path; ++it)
            {
                while (next < target_values.size() && target_values[next] == nullptr)
                {
                    ++src;
                    ++next;
                }

                if (next < target_values.size() && src.key() == it.key())
                {
                    // a common key after a new one: new keys are no suffix
                    fast_path = !seen_new;
                    ++src;
                    ++next;
                }
                else if (source.find(it.key()) == source.cend())
                {
                    seen_new = true;
                    added.push_back(it);
                }
                else
                {
                    // a common key out of order
                    fast_path = false;
                }
            }
        }
        else if (target.size() != common)
        {
            for (auto it = target.cbegin(); it != target.cend(); ++it)
            {
                if (source.find(it.key()) == source.cend())
                {
                    added.push_back(it);
                }
            }
        }
#ifdef JSON_HEDLEY_MSVC_VERSION
#pragma warning( pop )
#endif

        if (fast_path)
        {
            return true;
        }

        // equal objects, whose members are in a different order, need no
        // operations
        if (source == target)
        {
            return false; // LCOV_EXCL_LINE (equal objects with the same members in the same order return early)
        }

        // slow path: the common keys are in a different relative
        // order in source and target (only possible for a
        // reorderable object_t like ordered_map). Building a
        // minimal reordering patch is a nontrivial (LCS-like)
        // problem; instead, remove every source key -- both
        // deleted keys (which must be removed regardless) and
        // common keys (removed so they can be re-added in
        // target's order) -- and re-add every key that should
        // remain, with its final target value, in target's
        // order. basic_json::patch()'s "add" operation on an
        // object uses operator[], which appends at the end for a
        // vector-backed insertion-ordered map when the key does
        // not already exist -- so removing a key and then adding
        // it moves it to the end, fixing its position.
        for (auto it = source.cbegin(); it != source.cend(); ++it)
        {
            diff_remove(result, diff_key_path(path, it.key()));
        }

        // add every key that is either common (just removed
        // above) or brand new, in target's iteration order, so
        // that the final order after applying the patch matches
        // target exactly
        for (auto it = target.cbegin(); it != target.cend(); ++it)
        {
            diff_add(result, diff_key_path(path, it.key()), it.value());
        }
        return false;
    }

    /*!
    @brief @ref diff, for values at nesting level @a depth, appending the
           operations to @a result

    @a path is the path of the values; it is a buffer that is extended and
    shortened again below, and is the same when the function returns.

    Diffing two arrays or objects calls this function again, once per nesting
    level, so values nested deeply enough used to exhaust the call stack and
    terminate the process. The descent is bounded here: once @ref
    detail::recursion_depth_limit levels have been entered, @ref
    diff_iteratively diffs what is left without the call stack.
    */
    static void diff_recursively(basic_json& result, const basic_json& source, const basic_json& target,
                                 string_t& path, const std::size_t depth)
    {
        // if the values are the same, there is nothing to do
        if (source == target)
        {
            return;
        }

        diff_unequal(result, source, target, path, depth);
    }

    /// @brief @ref diff_recursively for values known to be unequal; callers
    ///        compare first so they extend the path only for unequal ones
    static void diff_unequal(basic_json& result, const basic_json& source, const basic_json& target,
                             string_t& path, const std::size_t depth)
    {
        if (JSON_HEDLEY_UNLIKELY(depth >= detail::recursion_depth_limit()))
        {
            diff_iteratively(result, source, target, path);
            return;
        }

        if (source.type() != target.type())
        {
            // different types: replace value
            diff_replace(result, path, target);
            return;
        }

        if (detail::is_primitive(source.type()))
        {
            // both primitive types: replace value
            diff_replace(result, path, target);
            return;
        }

        if (source.is_array())
        {
            const std::size_t path_length = path.size();

            // first pass: traverse common elements
            std::size_t i = 0;
            while (i < source.size() && i < target.size())
            {
                // recursive call to compare array values at index i
                if (!(source[i] == target[i]))
                {
                    diff_append_index(path, i);
                    diff_unequal(result, source[i], target[i], path, depth + 1);
                    path.resize(path_length);
                }
                ++i;
            }

            // We now reached the end of at least one array
            // in a second pass, traverse the remaining elements
            diff_array_tails(result, source, target, path, i);
        }
        else
        {
            diff_target_values target_values;
            std::vector<const_iterator> added;
            if (diff_object_keys(result, source, target, path, target_values, added))
            {
                // fast path: target_values holds, for every member of
                // source in order, its value in target -- so no further
                // lookup is needed. Deleted keys are interleaved here
                // too, in source's original order, to match the
                // historical (pre-reordering-aware) output order.
                const std::size_t path_length = path.size();
                std::size_t i = 0;
                for (auto it = source.cbegin(); it != source.cend(); ++it, ++i)
                {
                    if (target_values[i] != nullptr)
                    {
                        if (!(it.value() == *target_values[i]))
                        {
                            diff_append_key(path, it.key());
                            diff_unequal(result, it.value(), *target_values[i], path, depth + 1);
                            path.resize(path_length);
                        }
                    }
                    else
                    {
                        // found a key that is not in target -> remove it
                        diff_remove(result, diff_key_path(path, it.key()));
                    }
                }

                // append the "add" operations for brand-new keys
                diff_added(result, added, path);
            }
        }
    }

    /*!
    @brief @ref diff without the call stack, appending the operations to
           @a result

    Produces the same operations as @ref diff_recursively. Only reached for
    values nested more deeply than @ref detail::recursion_depth_limit.
    */
    static void diff_iteratively(basic_json& result, const basic_json& source, const basic_json& target,
                                 const string_t& path)
    {
        // The arrays and objects being diffed are kept on an explicit stack,
        // and every pair of elements is still diffed completely before the
        // next one, so the operations come out in the same order as in
        // diff_recursively. The path of the values being diffed is kept in
        // one buffer that grows and shrinks with the stack, rather than in a
        // new string per level.
        std::vector<diff_frame> stack;
        string_t current_path = path;

        // diff `s` against `t`, whose path is current_path: primitives,
        // values of different types, and objects whose members were reordered
        // are handled right away; arrays and other objects get a frame
        const auto enter = [&result, &stack, &current_path](const basic_json & s, const basic_json & t)
        {
            // if the values are the same, there is nothing to do. Arrays and
            // objects are not compared up front: comparing them visits
            // everything below them, so doing that at every level would take
            // quadratic time in the nesting depth - equal ones yield no
            // operations anyway.
            if ((!s.is_structured() || !t.is_structured()) && s == t)
            {
                return;
            }

            if (s.type() != t.type())
            {
                // different types: replace value
                diff_replace(result, current_path, t);
                return;
            }

            if (detail::is_primitive(s.type()))
            {
                // both primitive types: replace value
                diff_replace(result, current_path, t);
                return;
            }

            if (s.is_array())
            {
                stack.emplace_back(&s, &t, current_path.size());
                return;
            }
            std::vector<const basic_json*> target_values;
            std::vector<const_iterator> added;
            if (diff_object_keys(result, s, t, current_path, target_values, added))
            {
                // fast path: the frame walks source in lockstep with
                // common_keys, as diff_recursively does, and appends
                // added_ops once all members are done
                stack.emplace_back(&s, &t, current_path.size());
                stack.back().member = s.cbegin();
                stack.back().target_values = std::move(target_values);
                stack.back().added = std::move(added);
            }
            return;
        };

        enter(source, target);
        while (!stack.empty())
        {
            // the frame is copied out member by member and changed through
            // stack.back(): enter() may push a frame and the end of the loop
            // pops it, either of which would invalidate a reference to it
            const basic_json* const s = stack.back().source;
            const basic_json* const t = stack.back().target;
            const std::size_t path_length = stack.back().path_length;
            const std::size_t depth = stack.size();

            if (s->is_array())
            {
                const auto& source_array = *s->m_data.m_value.array;
                const auto& target_array = *t->m_data.m_value.array;

                // first pass: traverse common elements
                const std::size_t i = stack.back().index;
                if (i < source_array.size() && i < target_array.size())
                {
                    ++stack.back().index;
                    diff_append_index(current_path, i);
                    enter(source_array[i], target_array[i]);
                    if (stack.size() == depth)
                    {
                        current_path.resize(path_length);
                    }
                    continue;
                }

                // We now reached the end of at least one array
                // in a second pass, traverse the remaining elements
                diff_array_tails(result, *s, *t, current_path, i);
            }
            else
            {
                const const_iterator it = stack.back().member;
                if (it != s->cend())
                {
                    ++stack.back().member;
                    const basic_json* const target_value_ptr = stack.back().target_values[stack.back().index++];
                    if (target_value_ptr != nullptr)
                    {
                        const basic_json& target_value = *target_value_ptr;
                        diff_append_key(current_path, it.key());
                        enter(it.value(), target_value);
                        if (stack.size() == depth)
                        {
                            current_path.resize(path_length);
                        }
                    }
                    else
                    {
                        // found a key that is not in target -> remove it
                        diff_remove(result, diff_key_path(current_path, it.key()));
                    }
                    continue;
                }

                // append the "add" ops for brand-new keys collected when the
                // object was entered
                diff_added(result, stack.back().added, current_path);
            }

            // this array or object is done: continue with the one it is in
            stack.pop_back();
            if (!stack.empty())
            {
                current_path.resize(stack.back().path_length);
            }
        }
    }

  public:
    /// @}

    ////////////////////////////////
    // JSON Merge Patch functions //
    ////////////////////////////////

    /// @name JSON Merge Patch functions
    /// @{

    /// @brief applies a JSON Merge Patch
    /// @sa https://json.nlohmann.me/api/basic_json/merge_patch/
    void merge_patch(const basic_json& apply_patch)
    {
        // copy first: apply_patch may be *this or one of its descendants,
        // and is iterated (and moved from) below to patch *this
        basic_json patch = apply_patch;
        apply_merge_patch(patch, 0);
    }

  private:
    /*!
    @brief @ref merge_patch, for a patch at nesting level @a depth

    Applying a nested object calls this function again, once per nesting
    level, so a patch nested deeply enough used to exhaust the call stack and
    terminate the process. The descent is bounded here: once @ref
    detail::recursion_depth_limit levels have been entered, @ref
    merge_patch_iteratively applies what is left without the call stack.
    */
    void apply_merge_patch(basic_json& apply_patch, const std::size_t depth)
    {
        if (apply_patch.is_object())
        {
            if (JSON_HEDLEY_UNLIKELY(depth >= detail::recursion_depth_limit()))
            {
                merge_patch_iteratively(apply_patch);
                return;
            }

            if (!is_object())
            {
                *this = object();
            }
            for (auto it = apply_patch.begin(); it != apply_patch.end();)
            {
                if (it.value().is_null())
                {
                    erase(it.key());
                    ++it;
                }
                else if (it.value().is_object())
                {
                    operator[](it.key()).apply_merge_patch(it.value(), depth + 1);
                    ++it;
                }
                else
                {
                    move_member_from(it);
                }
            }
        }
        else
        {
            *this = std::move(apply_patch);
        }
    }

    /*!
    @brief apply @a apply_patch to this value without the call stack

    Does the same as @ref merge_patch, keeping the objects being patched on an
    explicit stack instead of descending into them. A nested object is still
    patched completely before the next member, in the same order as the
    recursive version. Only reached for patches nested deeper than @ref
    detail::recursion_depth_limit.
    */
    void merge_patch_iteratively(basic_json& apply_patch)
    {
        std::vector<merge_frame> stack;

        // patch `target` with `patch`, or start patching it member by member
        const auto apply = [&stack](basic_json & target, basic_json & patch)
        {
            if (patch.is_object())
            {
                if (!target.is_object())
                {
                    target = basic_json::object();
                }
                stack.emplace_back(&target, patch.begin(), patch.end());
            }
            else
            {
                target = std::move(patch);
            }
        };

        apply(*this, apply_patch);
        while (!stack.empty())
        {
            // a copy, as applying a member below can reallocate the stack;
            // the frame itself is only changed through stack.back()
            const merge_frame frame = stack.back();
            if (frame.position == frame.last)
            {
                stack.pop_back();
                continue;
            }

            iterator member = frame.position;
            ++stack.back().position;
            if (member.value().is_null())
            {
                frame.target->erase(member.key());
            }
            else if (!member.value().is_object())
            {
                frame.target->move_member_from(member);
            }
            else
            {
                apply(frame.target->operator[](member.key()), member.value());
            }
        }
    }

  public:
    /// @brief creates a diff as a JSON Merge Patch
    /// @sa https://json.nlohmann.me/api/basic_json/merge_diff/
    JSON_HEDLEY_WARN_UNUSED_RESULT
    static basic_json merge_diff(const basic_json& source, const basic_json& target)
    {
        // unless both are objects, the patch is the target itself
        if (!source.is_object() || !target.is_object())
        {
            return target;
        }

        return merge_diff_recursively(source, target, 0);
    }

  private:
    /// @brief two objects @ref merge_diff_iteratively is diffing
    struct merge_diff_frame
    {
        merge_diff_frame(const basic_json* source_, const basic_json* target_)
            : source(source_), target(target_), member(source_->cbegin()), patch(value_t::object)
        {}

        // declared for GCC's -Weffc++, as in diff_frame
        merge_diff_frame(const merge_diff_frame&) = default;
        merge_diff_frame(merge_diff_frame&&) = default;
        merge_diff_frame& operator=(const merge_diff_frame&) = default;
        merge_diff_frame& operator=(merge_diff_frame&&) = default;
        ~merge_diff_frame() = default;

        /// the objects being diffed
        const basic_json* source;
        const basic_json* target;
        /// the member of source being diffed; advanced once it is done
        const_iterator member;
        /// the patch for the members of source diffed so far
        basic_json patch;
    };

    /// @brief add the members of object @a target that @a source does not
    ///        have to the merge patch @a result
    static void merge_diff_added_members(basic_json& result, const basic_json& source, const basic_json& target)
    {
        for (auto it = target.begin(); it != target.end(); ++it)
        {
            auto itf = source.find(it.key());
            if (itf == source.end())
            {
                result[it.key()] = it.value();
            }
        }
    }

    /*!
    @brief @ref merge_diff of two objects at nesting level @a depth

    Diffing two nested objects calls this function again, once per nesting
    level, so values nested deeply enough would exhaust the call stack and
    terminate the process. The descent is bounded here: once @ref
    detail::recursion_depth_limit levels have been entered, @ref
    merge_diff_iteratively diffs what is left without the call stack.
    */
    static basic_json merge_diff_recursively(const basic_json& source, const basic_json& target, const std::size_t depth)
    {
        JSON_ASSERT(source.is_object() && target.is_object());

        if (JSON_HEDLEY_UNLIKELY(depth >= detail::recursion_depth_limit()))
        {
            return merge_diff_iteratively(source, target);
        }

        basic_json result(value_t::object);

        for (auto it = source.begin(); it != source.end(); ++it)
        {
            auto itf = target.find(it.key());
            if (itf != target.end())
            {
                if (it.value().is_object() && itf.value().is_object())
                {
                    auto diff = merge_diff_recursively(it.value(), itf.value(), depth + 1);
                    if (!diff.empty())
                    {
                        result[it.key()] = std::move(diff);
                    }
                }
                else if (it.value() != itf.value())
                {
                    result[it.key()] = itf.value();
                }
            }
            else
            {
                result[it.key()] = value_t::null;
            }
        }

        merge_diff_added_members(result, source, target);
        return result;
    }

    /*!
    @brief @ref merge_diff of two objects without the call stack

    Produces the same patch as @ref merge_diff_recursively, keeping the objects
    being diffed on an explicit stack instead of descending into them. Two
    nested objects are still diffed completely before the next member, so the
    patch has its members in the same order as in the recursive version. Only
    reached for objects nested more deeply than @ref
    detail::recursion_depth_limit.
    */
    static basic_json merge_diff_iteratively(const basic_json& source, const basic_json& target)
    {
        // the patch of source and target, set once their frame is popped
        basic_json result;
        std::vector<merge_diff_frame> stack;
        stack.emplace_back(&source, &target);
        while (!stack.empty())
        {
            // the frame's members are copied out and it is changed through
            // stack.back(): pushing a frame for nested objects or popping
            // this one would invalidate a reference to it
            const basic_json* const s = stack.back().source;
            const basic_json* const t = stack.back().target;
            const const_iterator it = stack.back().member;

            if (it != s->cend())
            {
                const const_iterator itf = t->find(it.key());
                if (itf != t->cend())
                {
                    if (it.value().is_object() && itf.value().is_object())
                    {
                        // member is advanced once their patch is under its key
                        stack.emplace_back(&it.value(), &itf.value());
                        continue;
                    }
                    if (it.value() != itf.value())
                    {
                        stack.back().patch[it.key()] = itf.value();
                    }
                }
                else
                {
                    stack.back().patch[it.key()] = value_t::null;
                }
                ++stack.back().member;
                continue;
            }

            merge_diff_added_members(stack.back().patch, *s, *t);

            // these objects are done: continue with the ones they are in
            basic_json patch = std::move(stack.back().patch);
            stack.pop_back();
            if (stack.empty())
            {
                result = std::move(patch);
            }
            else
            {
                if (!patch.empty())
                {
                    stack.back().patch[stack.back().member.key()] = std::move(patch);
                }
                ++stack.back().member;
            }
        }
        return result;
    }

    /// @}
};

/// @brief user-defined to_string function for JSON values
/// @sa https://json.nlohmann.me/api/basic_json/to_string/
NLOHMANN_BASIC_JSON_TPL_DECLARATION
std::string to_string(const NLOHMANN_BASIC_JSON_TPL& j)
{
    return j.dump();
}

/// @brief user-defined format_as function for JSON values (fmt <= 11.0.x support)
/// @sa https://json.nlohmann.me/api/basic_json/format_as/
NLOHMANN_BASIC_JSON_TPL_DECLARATION
std::string format_as(const NLOHMANN_BASIC_JSON_TPL& j)
{
    return j.dump();
}

#if JSON_DELETE_DEPRECATED_FUNCTIONS && !defined(JSON_NO_IO)
    /// @brief serialize to stream (deleted; use operator<<(std::ostream&, const basic_json&))
    /// @sa https://json.nlohmann.me/api/operator_ltlt/
    NLOHMANN_BASIC_JSON_TPL_DECLARATION
    std::ostream& operator>>(const NLOHMANN_BASIC_JSON_TPL& j, std::ostream& o) = delete;

    /// @brief deserialize from stream (deleted; use operator>>(std::istream&, basic_json&))
    /// @sa https://json.nlohmann.me/api/operator_gtgt/
    NLOHMANN_BASIC_JSON_TPL_DECLARATION
    std::istream& operator<<(NLOHMANN_BASIC_JSON_TPL& j, std::istream& i) = delete;
#endif

NLOHMANN_JSON_NAMESPACE_END

///////////////////////
// nonmember support //
///////////////////////

namespace std // NOLINT(cert-dcl58-cpp)
{

/// @brief hash value for JSON objects
/// @sa https://json.nlohmann.me/api/basic_json/std_hash/
NLOHMANN_BASIC_JSON_TPL_DECLARATION
struct hash<nlohmann::NLOHMANN_BASIC_JSON_TPL> // NOLINT(cert-dcl58-cpp,bugprone-std-namespace-modification)
{
    std::size_t operator()(const nlohmann::NLOHMANN_BASIC_JSON_TPL& j) const
    {
        return nlohmann::detail::hash(j);
    }
};

// specialization for std::less<value_t>
template<>
struct less< ::nlohmann::detail::value_t> // do not remove the space after '<', see https://github.com/nlohmann/json/pull/679
{
    /*!
    @brief compare two value_t enum values
    @since version 3.0.0
    */
    bool operator()(::nlohmann::detail::value_t lhs,
                    ::nlohmann::detail::value_t rhs) const noexcept
    {
#if JSON_HAS_THREE_WAY_COMPARISON
        return std::is_lt(lhs <=> rhs); // *NOPAD*
#else
        return ::nlohmann::detail::operator<(lhs, rhs);
#endif
    }
};

// C++20 prohibit function specialization in the std namespace.
#ifndef JSON_HAS_CPP_20

/// @brief exchanges the values of two JSON objects
/// @sa https://json.nlohmann.me/api/basic_json/std_swap/
NLOHMANN_BASIC_JSON_TPL_DECLARATION
inline void swap(nlohmann::NLOHMANN_BASIC_JSON_TPL& j1, nlohmann::NLOHMANN_BASIC_JSON_TPL& j2) noexcept(  // NOLINT(readability-inconsistent-declaration-parameter-name, cert-dcl58-cpp,bugprone-std-namespace-modification)
    is_nothrow_move_constructible<nlohmann::NLOHMANN_BASIC_JSON_TPL>::value&&                          // NOLINT(misc-redundant-expression,cppcoreguidelines-noexcept-swap,performance-noexcept-swap)
    is_nothrow_move_assignable<nlohmann::NLOHMANN_BASIC_JSON_TPL>::value)
{
    j1.swap(j2);
}

#endif

#if JSON_HAS_STD_FORMAT

/// @brief std::formatter specialization for JSON values
/// @sa https://json.nlohmann.me/api/basic_json/std_formatter/
NLOHMANN_BASIC_JSON_TPL_DECLARATION
struct formatter<nlohmann::NLOHMANN_BASIC_JSON_TPL, char> // NOLINT(cert-dcl58-cpp,bugprone-std-namespace-modification)
{
    // -1 means compact output (dump()); any value >= 0 means pretty-printed
    // output with that many spaces (or indent_char) per level (dump(indent, indent_char)).
    int indent = -1;
    char indent_char = ' ';

    constexpr format_parse_context::iterator parse(format_parse_context& ctx)
    {
        format_parse_context::iterator it = ctx.begin();
        const format_parse_context::iterator end = ctx.end();
        constexpr auto is_align = [](char c)
        {
            return c == '<' || c == '>' || c == '^';
        };

        // [[fill] align] - repurposed here to pick a custom indent character,
        // e.g. "{:.>#4}" pretty-prints with '.' as the indent character. A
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

        // [width] - repurposed here to pick the indent size for pretty-printing,
        // e.g. "{:2}" or "{:#2}" pretty-print with an indent of 2; a width without
        // '#' implies pretty-printing since an indent otherwise has no meaning;
        // a width that does not fit in int is rejected like other invalid specs
        if (it != end && *it >= '1' && *it <= '9')
        {
            indent = 0;
            while (it != end && *it >= '0' && *it <= '9')
            {
                const int digit = *it - '0';
                // check before multiplying, so the check itself cannot overflow
                if (indent > ((std::numeric_limits<int>::max)() - digit) / 10)
                {
                    JSON_THROW(format_error("invalid format args for nlohmann::json"));
                }
                indent = (indent * 10) + digit;
                ++it;
            }
        }

        // sign, the '0' flag, precision, locale-specific formatting ('L'), dynamic
        // width/precision ("{...}"), and type characters all have no meaning for
        // JSON values; none of them are consumed above, so they all end up rejected
        // by this single check along with any other unrecognized trailing spec.
        if (it != end && *it != '}')
        {
            JSON_THROW(format_error("invalid format args for nlohmann::json"));
        }

        return it;
    }

    template<typename FormatContext>
    auto format(const nlohmann::NLOHMANN_BASIC_JSON_TPL& j, FormatContext& ctx) const -> decltype(ctx.out())
    {
        // dump()'s own default (indent = -1) already means compact output, so this
        // covers both the compact and pretty-printed cases without a branch.
        const auto dumped = j.dump(indent, indent_char);
        // (not std::copy: a string is passed on in blocks, not character by character)
        return std::format_to(ctx.out(), "{}", std::string_view(dumped));
    }
};

#endif

}  // namespace std

// keep: undoes the macros defined via detail/macro_scope.hpp at the top of this file; removing it
// (nothing in this file *uses* a symbol from it) would leak JSON_* macros into every translation
// unit that includes this header.
#include <nlohmann/detail/macro_unscope.hpp> // IWYU pragma: keep

// The user-defined string literals are in a separate header, because their
// bodies instantiate the parser in every translation unit that includes them.
// Define JSON_NO_AUTOMATIC_UDLS to include <nlohmann/json_literals.hpp> only
// where needed.
#ifndef JSON_NO_AUTOMATIC_UDLS
    // NOLINTNEXTLINE(misc-header-include-cycle): json_literals.hpp includes this header
    #include <nlohmann/json_literals.hpp> // IWYU pragma: export
#endif

#endif  // INCLUDE_NLOHMANN_JSON_HPP_
