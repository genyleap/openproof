cmake_minimum_required(VERSION 3.30)
project(openproof_steady_deadline_regression LANGUAGES CXX)

# Standalone production-module regression: no libpq or Boost.
# Isolate compiler/clock arithmetic from the expensive gateway.
add_library(openproof_gateway_deadline STATIC ../../../src/gateway/deadline.cpp)
target_sources(openproof_gateway_deadline PUBLIC FILE_SET CXX_MODULES BASE_DIRS ../../../src/gateway FILES
    ../../../src/gateway/deadline.cppm)
target_compile_features(openproof_gateway_deadline PUBLIC cxx_std_26)
set_target_properties(openproof_gateway_deadline PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
add_executable(openproof_steady_deadline_test ../steady_deadline_test.cpp)
target_compile_features(openproof_steady_deadline_test PRIVATE cxx_std_26)
set_target_properties(openproof_steady_deadline_test PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_EXTENSIONS OFF)
target_link_libraries(openproof_steady_deadline_test PRIVATE openproof_gateway_deadline)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(openproof_gateway_deadline PRIVATE
        -O2 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Werror)
    target_compile_options(openproof_steady_deadline_test PRIVATE
        -O2 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Werror)
endif()
# The server's GCC 16 toolchain ships a newer C++ runtime than the host.
# Match OpenProof's existing test targets: link a self-contained test binary.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND UNIX AND NOT APPLE)
    target_link_options(openproof_steady_deadline_test PRIVATE
        -static-libstdc++ -static-libgcc)
endif()
enable_testing()
add_test(NAME gateway.steady-deadline COMMAND openproof_steady_deadline_test)
