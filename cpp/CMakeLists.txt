cmake_minimum_required(VERSION 3.16)
project(ranger_greenplum_engine LANGUAGES CXX)

find_package(nlohmann_json 3.11 REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)
find_path(BOOST_MULTIPRECISION_INCLUDE_DIR boost/multiprecision/cpp_int.hpp)
if(NOT BOOST_MULTIPRECISION_INCLUDE_DIR)
    message(FATAL_ERROR "The C++ engine needs the Boost.Multiprecision headers.")
endif()
if(CMAKE_EXE_LINKER_FLAGS MATCHES "-static")
    set(saved_library_suffixes "${CMAKE_FIND_LIBRARY_SUFFIXES}")
    set(CMAKE_FIND_LIBRARY_SUFFIXES ".a")
endif()
find_package(ICU REQUIRED COMPONENTS i18n uc data)
if(DEFINED saved_library_suffixes)
    set(CMAKE_FIND_LIBRARY_SUFFIXES "${saved_library_suffixes}")
endif()
include(cmake/cctz.cmake)

set(case_data "${CMAKE_CURRENT_SOURCE_DIR}/../internal/requestprocessor/unicode17.json.gz")
set(case_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_casefold.inc")
add_custom_command(
    OUTPUT "${case_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_casefold.py"
            "${case_data}" "${case_header}"
    DEPENDS tools/generate_casefold.py "${case_data}"
    VERBATIM)

set(lowercase_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_lowercase.inc")
set(regex_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_regex_properties.inc")
set(grapheme_data "${CMAKE_CURRENT_SOURCE_DIR}/../internal/requestprocessor/grapheme17.json.gz")
set(canonical_data "${CMAKE_CURRENT_SOURCE_DIR}/../internal/requestprocessor/canonical17.json.gz")
set(canonical_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_regex_canonical.inc")
add_custom_command(
    OUTPUT "${canonical_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_regex_canonical.py"
            "${canonical_data}" "${grapheme_data}" "${canonical_header}"
    DEPENDS tools/generate_regex_canonical.py "${canonical_data}" "${grapheme_data}"
    VERBATIM)
set(regex_names "${CMAKE_CURRENT_BINARY_DIR}/ranger_regex_names.inc")
set(name_data "${CMAKE_CURRENT_SOURCE_DIR}/../internal/requestprocessor/unicode17_names.json.gz")
add_custom_command(
    OUTPUT "${regex_names}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_regex_names.py"
            "${name_data}" "${regex_names}"
    DEPENDS tools/generate_regex_names.py "${name_data}"
    VERBATIM)
add_custom_command(
    OUTPUT "${regex_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_regex_properties.py"
            "${case_data}" "${regex_header}" "${grapheme_data}"
    DEPENDS tools/generate_regex_properties.py "${case_data}" "${grapheme_data}"
    VERBATIM)
add_custom_command(
    OUTPUT "${lowercase_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/unpack_text.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/jdk17-lowercase.inc.gz" "${lowercase_header}"
    DEPENDS tools/unpack_text.py tools/jdk17-lowercase.inc.gz
    VERBATIM)

set(namecase_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_namecase.inc")
set(thai_headers)
foreach(table IN ITEMS word dictionary)
    set(header "${CMAKE_CURRENT_BINARY_DIR}/ranger_thai_${table}.inc")
    add_custom_command(
        OUTPUT "${header}"
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/unpack_text.py"
                "${CMAKE_CURRENT_SOURCE_DIR}/tools/jdk17-thai-${table}.inc.gz" "${header}"
        DEPENDS tools/unpack_text.py "tools/jdk17-thai-${table}.inc.gz"
        VERBATIM)
    list(APPEND thai_headers "${header}")
endforeach()
add_custom_command(
    OUTPUT "${namecase_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/unpack_text.py"
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/jdk17-namecase.inc.gz" "${namecase_header}"
    DEPENDS tools/unpack_text.py tools/jdk17-namecase.inc.gz
    VERBATIM)

set(geo_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_geolocation.inc")
set(raw_offsets "${CMAKE_CURRENT_SOURCE_DIR}/../internal/tzdb/jdk17-raw-offsets.txt")
set(zone_header "${CMAKE_CURRENT_BINARY_DIR}/ranger_zone_offsets.inc")
add_custom_command(
    OUTPUT "${zone_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_zone_offsets.py"
            "${raw_offsets}" "${zone_header}"
    DEPENDS tools/generate_zone_offsets.py "${raw_offsets}"
    VERBATIM)
set(geo_data "${CMAKE_CURRENT_SOURCE_DIR}/../internal/geolocation/data")
add_custom_command(
    OUTPUT "${geo_header}"
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/tools/generate_geolocation.py"
            "${geo_header}" "${geo_data}/geo.txt" "${geo_data}/geo_long.txt"
    DEPENDS tools/generate_geolocation.py "${geo_data}/geo.txt" "${geo_data}/geo_long.txt"
    VERBATIM)

add_library(ranger_greenplum_engine STATIC
    "${zone_header}"
    src/java_value.cpp
    src/java_hash_order.cpp
    src/geolocation.cpp
    "${geo_header}"
    src/java_text.cpp
    src/java_thai_words.cpp
    "${thai_headers}"
    src/java_lookbehind.cpp
    src/java_lookbehind_captures.cpp
    src/java_utf16.cpp
    src/java_json.cpp
    "${lowercase_header}"
    "${namecase_header}"
    src/conditions.cpp
    src/audit_policy.cpp
    src/engine.cpp
    src/name_mapper.cpp
    src/java_ci_reference.cpp
    src/java_utf16_pattern.cpp
    src/java_canonical.cpp
    "${canonical_header}"
    "${regex_header}"
    "${regex_names}"
    src/policy_engine.cpp
    src/requested_access.cpp
    src/request_processor.cpp
    src/resource_acls.cpp
    src/resource_matcher.cpp
    src/roles.cpp
    src/security_zone.cpp
    src/tag_enricher.cpp
    src/transforms.cpp
    src/tag_policy.cpp
    src/validity_schedule.cpp
    "${case_header}")
set_target_properties(ranger_greenplum_engine PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(ranger_greenplum_engine PUBLIC cxx_std_17)
target_include_directories(ranger_greenplum_engine PUBLIC include PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_include_directories(ranger_greenplum_engine PRIVATE "${BOOST_MULTIPRECISION_INCLUDE_DIR}")
target_link_libraries(ranger_greenplum_engine PUBLIC nlohmann_json::nlohmann_json Threads::Threads
    PRIVATE cctz::cctz ICU::i18n ICU::uc ICU::data)

add_executable(greenplum-pdp src/main.cpp)
target_link_libraries(greenplum-pdp PRIVATE ranger_greenplum_engine)

option(RANGER_BUILD_SCHEDULE_PROBE "Build the native probes and the in-process API test" OFF)
option(RANGER_BUILD_NATIVE_TESTS "Build standalone Greenplum engine tests for CTest" OFF)
if(RANGER_BUILD_SCHEDULE_PROBE OR RANGER_BUILD_NATIVE_TESTS)
    add_executable(greenplum-compiled-pdp src/main.cpp)
    target_compile_definitions(greenplum-compiled-pdp PRIVATE RANGER_VERIFY_COMPILED_IMAGE)
    target_link_libraries(greenplum-compiled-pdp PRIVATE ranger_greenplum_engine)
    add_executable(ranger-embed-smoke tests/embed_smoke.cpp)
    target_link_libraries(ranger-embed-smoke PRIVATE ranger_greenplum_engine)
endif()
if(RANGER_BUILD_SCHEDULE_PROBE)
    add_executable(ranger-calendar-probe tests/schedule_probe.cpp)
    target_link_libraries(ranger-calendar-probe PRIVATE ranger_greenplum_engine)
    add_executable(ranger-name-mapper-probe tests/name_mapper_probe.cpp)
    target_link_libraries(ranger-name-mapper-probe PRIVATE ranger_greenplum_engine)
endif()
if(RANGER_BUILD_NATIVE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
