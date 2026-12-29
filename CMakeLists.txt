cmake_minimum_required(VERSION 3.16)
project(sz_rust_encrypt_plugin_examples VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

set(RUST_TARGET_DIR ${CMAKE_SOURCE_DIR}/target/release)
set(PQ_KEYTOOL ${RUST_TARGET_DIR}/sz_pq_keytool${CMAKE_EXECUTABLE_SUFFIX})
foreach(PLUGIN aes aes_v4 dummy pq)
    set(${PLUGIN}_LIB ${RUST_TARGET_DIR}/libsz_${PLUGIN}_encrypt_plugin${CMAKE_SHARED_LIBRARY_SUFFIX})
    list(APPEND PLUGIN_LIBS ${${PLUGIN}_LIB})
endforeach()

add_custom_target(rust_plugins
    COMMAND cargo build --release --workspace --locked
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Building Rust encryption plugins..."
)

# Loads a plugin with dlopen, as Senzing does. The keys below are for tests only.
add_executable(test_plugin examples/test_plugin.c)
target_link_libraries(test_plugin ${CMAKE_DL_LIBS})

string(REPEAT "0123456789abcdef" 4 TEST_KEY)
string(REPEAT "fedcba9876543210" 4 TEST_HASH_KEY)
string(REPEAT "00112233" 4 TEST_IV)

add_custom_target(run_aes_test
    COMMAND test_plugin ${aes_LIB} ENCRYPTION_KEY=${TEST_KEY} ENCRYPTION_HASH_KEY=${TEST_HASH_KEY}
    DEPENDS rust_plugins
)
add_custom_target(run_aes_v4_test
    COMMAND test_plugin ${aes_v4_LIB} --text ENCRYPTION_KEY=${TEST_KEY} ENCRYPTION_INITIALIZATION_VECTOR=${TEST_IV}
    DEPENDS rust_plugins
)
add_custom_target(run_dummy_test
    COMMAND test_plugin ${dummy_LIB}
    COMMAND test_plugin ${dummy_LIB} ENCRYPTION_KEY=0a0b
    DEPENDS rust_plugins
)
add_custom_target(run_pq_test
    COMMAND sh ${CMAKE_SOURCE_DIR}/examples/run_test_pq.sh ${PQ_KEYTOOL} $<TARGET_FILE:test_plugin> ${pq_LIB}
    DEPENDS rust_plugins test_plugin
)
add_custom_target(run_all_tests
    DEPENDS run_aes_test run_aes_v4_test run_dummy_test run_pq_test
)

install(TARGETS test_plugin RUNTIME DESTINATION bin)
install(FILES ${PLUGIN_LIBS} DESTINATION lib)
install(PROGRAMS ${PQ_KEYTOOL} examples/run_test_pq.sh DESTINATION bin)
