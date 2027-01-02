add_library(NlohmannJsonClangTidyPlugin MODULE "")

# The LLVM headers require C++17
target_compile_features(NlohmannJsonClangTidyPlugin PRIVATE cxx_std_17)

# Build the plugin in the same way as LLVM itself was built.
separate_arguments(JSON_LLVM_DEFINITIONS NATIVE_COMMAND "${LLVM_DEFINITIONS}")
target_compile_definitions(NlohmannJsonClangTidyPlugin PRIVATE ${JSON_LLVM_DEFINITIONS})
if(NOT LLVM_ENABLE_RTTI)
    target_compile_options(NlohmannJsonClangTidyPlugin PRIVATE -fno-rtti)
endif()

target_include_directories(NlohmannJsonClangTidyPlugin
    PRIVATE
        ${CLANG_INCLUDE_DIRS}
        ${LLVM_INCLUDE_DIRS}
)
target_sources(NlohmannJsonClangTidyPlugin PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}/Module.cpp
  ${CMAKE_CURRENT_LIST_DIR}/ModernizeNlohmannJsonExplicitConversionsCheck.cpp
)
