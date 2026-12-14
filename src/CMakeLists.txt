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

# The module and the standalone ABI tests use the same publisher code.
if(SDP_AUTHZ_WITH_RUNTIME)
    find_package(CURL REQUIRED)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(MIT_KRB5 REQUIRED IMPORTED_TARGET krb5 krb5-gssapi)
    target_sources(sdp_objects PRIVATE image.cpp fetch.c keytab.c)
    target_link_libraries(sdp_objects PUBLIC CURL::libcurl PkgConfig::MIT_KRB5)
endif()
