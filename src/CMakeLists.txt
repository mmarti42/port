find_package(nlohmann_json 3.11 REQUIRED)
find_package(Threads REQUIRED)
find_package(ICU 60.3 REQUIRED COMPONENTS i18n uc data)

add_library(sdp_objects OBJECT
    engine/java_value.cpp
    engine/java_hash_order.cpp
    engine/java_text.cpp
    engine/java_lookbehind.cpp
    engine/java_lookbehind_captures.cpp
    engine/java_utf16.cpp
    engine/java_json.cpp
    engine/conditions.cpp
    engine/audit_policy.cpp
    engine/engine.cpp
    engine/name_mapper.cpp
    engine/java_ci_reference.cpp
    engine/java_utf16_pattern.cpp
    engine/java_canonical.cpp
    engine/policy_engine.cpp
    engine/requested_access.cpp
    engine/request_processor.cpp
    engine/resource_acls.cpp
    engine/resource_matcher.cpp
    engine/roles.cpp
    engine/security_zone.cpp
    engine/tag_enricher.cpp
    engine/transforms.cpp
    engine/tag_policy.cpp
    engine/time_zone.cpp
    engine/validity_schedule.cpp)
set_target_properties(sdp_objects PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(sdp_objects PUBLIC cxx_std_17)
target_include_directories(sdp_objects PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/../include"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/data/tables")
target_link_libraries(sdp_objects PUBLIC nlohmann_json::nlohmann_json Threads::Threads
    ICU::i18n ICU::uc ICU::data)

# The engine has a narrow C ABI and no PostgreSQL or HTTP dependencies.
add_library(sdp_authz SHARED image.cpp)
target_link_libraries(sdp_authz PRIVATE sdp_objects)
set(engine_exports "${CMAKE_CURRENT_SOURCE_DIR}/sdp_authz.exports")
set_target_properties(sdp_authz PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    LINK_DEPENDS "${engine_exports}")
target_link_options(sdp_authz PRIVATE "-Wl,--version-script=${engine_exports}" "-Wl,-z,defs")
