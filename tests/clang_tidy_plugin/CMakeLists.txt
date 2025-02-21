include(CTest)

if(NOT LLVM_TOOLS_BINARY_DIR)
    message(FATAL_ERROR "Could not determine LLVM binary directory")
endif()

# The plugin can only be loaded by the clang-tidy from the same LLVM version
# that it was built against, so don't search anywhere else.
find_program(JSON_PLUGIN_CLANG_TIDY NAMES clang-tidy PATHS ${LLVM_TOOLS_BINARY_DIR} NO_DEFAULT_PATH)
if(NOT JSON_PLUGIN_CLANG_TIDY)
    message(FATAL_ERROR "Could not find clang-tidy in ${LLVM_TOOLS_BINARY_DIR}")
endif()

# Use -isystem so that clang-tidy doesn't report fixes in the json.hpp header itself.
add_test(NAME modernize-nlohmann-json-explicit-conversions-output-check COMMAND ${CMAKE_COMMAND} -E env PATH=${LLVM_TOOLS_BINARY_DIR}:$ENV{PATH}
  ${CMAKE_CURRENT_LIST_DIR}/check_clang_tidy.py -std=c++17
  -plugin=$<TARGET_FILE:NlohmannJsonClangTidyPlugin>
  ${CMAKE_CURRENT_LIST_DIR}/modernize-nlohmann-json-explicit-conversions.cpp modernize-nlohmann-json-explicit-conversions temp -- -- -isystem ${CMAKE_SOURCE_DIR}/single_include)

file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/test_artifacts")

add_test(
    NAME modernize-nlohmann-json-explicit-conversions-compile-check
    COMMAND ${CMAKE_COMMAND}
      "-DTEMPLATE_FILE=${CMAKE_CURRENT_LIST_DIR}/modernize-nlohmann-json-explicit-conversions.cpp"
      "-DTEST_WORK_DIR=${CMAKE_BINARY_DIR}/test_artifacts"
      "-DCLANG_TIDY_TOOL=${JSON_PLUGIN_CLANG_TIDY}"
      "-DCXX_COMPILER=${CMAKE_CXX_COMPILER}"
      "-DINCLUDE_PATH=${CMAKE_SOURCE_DIR}/single_include"
      "-DPLUGIN_PATH=$<TARGET_FILE:NlohmannJsonClangTidyPlugin>"
        -P "${CMAKE_CURRENT_LIST_DIR}/clang_tidy_compile_test.cmake"
)

set_tests_properties(modernize-nlohmann-json-explicit-conversions-compile-check PROPERTIES
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/test_artifacts"
)
