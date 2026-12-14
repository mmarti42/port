find_package(nlohmann_json 3.11 REQUIRED)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(Threads REQUIRED)
find_path(BOOST_MULTIPRECISION_INCLUDE_DIR boost/multiprecision/cpp_int.hpp)
if(NOT BOOST_MULTIPRECISION_INCLUDE_DIR)
    message(FATAL_ERROR "The C++ engine needs the Boost.Multiprecision headers.")
endif()
find_package(ICU REQUIRED COMPONENTS i18n uc data)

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

add_library(sdp_objects OBJECT
    "${zone_header}"
    ranger/java_value.cpp
    ranger/java_hash_order.cpp
    ranger/geolocation.cpp
    "${geo_header}"
    ranger/java_text.cpp
    ranger/java_thai_words.cpp
    "${thai_headers}"
    ranger/java_lookbehind.cpp
    ranger/java_lookbehind_captures.cpp
    ranger/java_utf16.cpp
    ranger/java_json.cpp
    "${lowercase_header}"
    "${namecase_header}"
    ranger/conditions.cpp
    ranger/audit_policy.cpp
    ranger/engine.cpp
    ranger/name_mapper.cpp
    ranger/java_ci_reference.cpp
    ranger/java_utf16_pattern.cpp
    ranger/java_canonical.cpp
    "${canonical_header}"
    "${regex_header}"
    "${regex_names}"
    ranger/policy_engine.cpp
    ranger/requested_access.cpp
    ranger/request_processor.cpp
    ranger/resource_acls.cpp
    ranger/resource_matcher.cpp
    ranger/roles.cpp
    ranger/security_zone.cpp
    ranger/tag_enricher.cpp
    ranger/transforms.cpp
    ranger/tag_policy.cpp
    ranger/validity_schedule.cpp
    "${case_header}")
set_target_properties(sdp_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(sdp_objects PUBLIC cxx_std_17)
target_include_directories(sdp_objects PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/../include"
    PRIVATE "${CMAKE_CURRENT_BINARY_DIR}" "${BOOST_MULTIPRECISION_INCLUDE_DIR}")
target_link_libraries(sdp_objects PUBLIC nlohmann_json::nlohmann_json Threads::Threads
    ICU::i18n ICU::uc ICU::data)
include(../cmake/cctz.cmake)
