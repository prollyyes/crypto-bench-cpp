cmake_minimum_required(VERSION 3.15)
project(crypto-bench-cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(BUILD_TESTS "Build small test targets" ON)

find_package(OpenSSL REQUIRED)

# Force OpenSSL include and library directories globally
if(OPENSSL_INCLUDE_DIR)
    include_directories(SYSTEM ${OPENSSL_INCLUDE_DIR})
endif()
if(OPENSSL_CRYPTO_LIBRARY)
    get_filename_component(OPENSSL_LIB_DIR ${OPENSSL_CRYPTO_LIBRARY} DIRECTORY)
    link_directories(${OPENSSL_LIB_DIR})
endif()

message(STATUS "OpenSSL include dir: ${OPENSSL_INCLUDE_DIR}")
message(STATUS "OpenSSL libraries: ${OPENSSL_CRYPTO_LIBRARY}")

include_directories(${CMAKE_SOURCE_DIR}/include)

# library with core implementation files
add_library(cryptobench_lib STATIC
    src/key_derivation.cpp
    src/encrypt_then_mac.cpp
    src/encrypt_aead.cpp
    src/poly1305.cpp
)
target_include_directories(cryptobench_lib PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(cryptobench_lib PRIVATE OpenSSL::Crypto OpenSSL::SSL)
target_include_directories(cryptobench_lib PRIVATE ${OPENSSL_INCLUDE_DIR})

# small utility to generate testfile
add_executable(generate_testfile
    src/generate_testfile.cpp
)
target_compile_features(generate_testfile PRIVATE cxx_std_17)

# key derivation test (links cryptobench_lib) - only add if source exists
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/key_derivation_test.cpp")
    add_executable(key_derivation_test
        tests/key_derivation_test.cpp
    )
    target_include_directories(key_derivation_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(key_derivation_test PRIVATE cryptobench_lib)
endif()

# encrypt-then-MAC test (links cryptobench_lib) - only add if source exists
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/encrypt_then_mac_test.cpp")
    add_executable(encrypt_then_mac_test
        tests/encrypt_then_mac_test.cpp
    )
    target_include_directories(encrypt_then_mac_test PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(encrypt_then_mac_test PRIVATE cryptobench_lib)
    set_target_properties(encrypt_then_mac_test PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
endif()

# bench runner (stubbed for now)
add_executable(crypto_bench
    src/bench_runner.cpp
)
target_include_directories(crypto_bench PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(crypto_bench PRIVATE cryptobench_lib)

install(TARGETS generate_testfile key_derivation_test encrypt_then_mac_test crypto_bench
        RUNTIME DESTINATION bin)
set_target_properties(key_derivation_test PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES)
