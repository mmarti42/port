find_package(nlohmann_json 3.11 REQUIRED)
find_package(Threads REQUIRED)
find_path(BOOST_MULTIPRECISION_INCLUDE_DIR boost/multiprecision/cpp_int.hpp)
if(NOT BOOST_MULTIPRECISION_INCLUDE_DIR)
    message(FATAL_ERROR "The C++ engine needs the Boost.Multiprecision headers.")
endif()
find_package(ICU 60.3 REQUIRED COMPONENTS i18n uc data)

add_library(sdp_objects OBJECT
    ranger/java_value.cpp
    ranger/java_hash_order.cpp
    ranger/java_text.cpp
    ranger/java_lookbehind.cpp
    ranger/java_lookbehind_captures.cpp
    ranger/java_utf16.cpp
    ranger/java_json.cpp
    ranger/conditions.cpp
    ranger/audit_policy.cpp
    ranger/engine.cpp
    ranger/name_mapper.cpp
    ranger/java_ci_reference.cpp
    ranger/java_utf16_pattern.cpp
    ranger/java_canonical.cpp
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
    ranger/time_zone.cpp
    ranger/validity_schedule.cpp)
set_target_properties(sdp_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(sdp_objects PUBLIC cxx_std_17)
target_include_directories(sdp_objects PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/../include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/data/tables" "${BOOST_MULTIPRECISION_INCLUDE_DIR}")
target_link_libraries(sdp_objects PUBLIC nlohmann_json::nlohmann_json Threads::Threads
    ICU::i18n ICU::uc ICU::data)

# The engine has a narrow C ABI and no PostgreSQL or HTTP dependencies.
add_library(sdp_authz SHARED image.cpp)
target_link_libraries(sdp_authz PRIVATE sdp_objects)
set(engine_exports "${CMAKE_CURRENT_SOURCE_DIR}/sdp_authz.exports")
set_target_properties(sdp_authz PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    LINK_DEPENDS "${engine_exports}")
target_link_options(sdp_authz PRIVATE "-Wl,--version-script=${engine_exports}" "-Wl,-z,defs")
