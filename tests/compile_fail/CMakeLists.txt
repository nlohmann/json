# Code that must not compile. Each case is a target outside "all"; its test builds it and
# passes only if the build output contains the expected error (whatever the exit code), so a
# case that fails for another reason fails the test. Case 0 is the correct use and must build.

set(json_misuse_cases
    "1\;strict is reserved for types"
    "2\;strict is reserved for types"
    "3\;NLOHMANN_JSON_ENUM takes only the options strict and intrusive"
    "4\;NLOHMANN_JSON_ENUM takes only the options strict and intrusive"
    "5\;NLOHMANN_JSON_options_with_empty_parens_is_an_error_just_leave_it_out"
    "6\;NLOHMANN_JSON_TYPE_inside_a_class_needs_options_intrusive"
    "7\;NLOHMANN_JSON_ENUM_inside_a_class_needs_options_intrusive"
)
# EDG-based compilers (Intel icpc, NVHPC) do not print the namespace of the using-declaration
set(json_misuse_edg_message "a class-qualified name is required")

add_executable(test-compile_fail_json_type_macro_0 json_type_macro_misuse.cpp)
target_compile_definitions(test-compile_fail_json_type_macro_0 PRIVATE JSON_MISUSE_CASE=0)
target_compile_features(test-compile_fail_json_type_macro_0 PRIVATE cxx_std_11)
target_compile_options(test-compile_fail_json_type_macro_0 PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/EHsc>)
target_link_libraries(test-compile_fail_json_type_macro_0 PRIVATE ${NLOHMANN_JSON_TARGET_NAME})
add_test(NAME test-compile_fail_json_type_macro_0 COMMAND test-compile_fail_json_type_macro_0)

foreach(entry ${json_misuse_cases})
    list(GET entry 0 misuse_case)
    list(GET entry 1 misuse_message)
    set(target test-compile_fail_json_type_macro_${misuse_case})
    add_executable(${target} EXCLUDE_FROM_ALL json_type_macro_misuse.cpp)
    target_compile_definitions(${target} PRIVATE JSON_MISUSE_CASE=${misuse_case})
    target_compile_features(${target} PRIVATE cxx_std_11)
    target_compile_options(${target} PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/EHsc>)
    target_link_libraries(${target} PRIVATE ${NLOHMANN_JSON_TARGET_NAME})
    add_test(NAME ${target}
        COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target ${target} --config $<CONFIG>
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
    if(misuse_case GREATER_EQUAL 6)
        list(APPEND misuse_message "${json_misuse_edg_message}")
    endif()
    # FIXTURES_REQUIRED: download_test_data builds in the same tree; two builds at once
    # reconfigure it at once and fail ("Configuring incomplete")
    set_tests_properties(${target} PROPERTIES PASS_REGULAR_EXPRESSION "${misuse_message}" LABELS "all"
        RESOURCE_LOCK json_compile_fail FIXTURES_REQUIRED TEST_DATA)
endforeach()
