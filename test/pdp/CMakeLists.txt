cmake_minimum_required(VERSION 3.16)
project(sdp_authz_policy_tests LANGUAGES CXX)

option(SDP_AUTHZ_WITH_RUNTIME "Also test DSM images and the Ranger HTTP client" OFF)
if(SDP_AUTHZ_WITH_RUNTIME)
    enable_language(C)
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_subdirectory(../../src engine EXCLUDE_FROM_ALL)
enable_testing()
function(add_probe target source)
    add_executable(${target} "src/${source}.cpp")
    target_link_libraries(${target} PRIVATE sdp_objects)
endfunction()

add_probe(ranger-engine-probe engine_probe)
add_probe(ranger-embed-smoke embed_smoke)
add_probe(ranger-calendar-probe schedule_probe)
add_probe(ranger-name-mapper-probe name_mapper_probe)

set(fixtures "${CMAKE_CURRENT_SOURCE_DIR}/greenplum")
set(zone_dir "${CMAKE_CURRENT_SOURCE_DIR}/../tzdb/icu")

add_test(NAME pdp.embed COMMAND ranger-embed-smoke "${fixtures}/greenplum_access.json")
set_tests_properties(pdp.embed PROPERTIES ENVIRONMENT "TZ=UTC;ICU_TIMEZONE_FILES_DIR=${zone_dir}")

foreach(mode IN ITEMS json compiled)
    if(mode STREQUAL "compiled")
        set(compiled 1)
    else()
        set(compiled 0)
    endif()
    foreach(suite IN ITEMS greenplum_access greenplum_matchers greenplum_conditions greenplum_composite
                           greenplum_evaluator_order greenplum_transforms greenplum_path_tags
                           zones/greenplum_zones greenplum_programs)
        set(fixture "${fixtures}/${suite}.json")
        get_filename_component(name "${fixture}" NAME_WE)
        set(options)
        if(suite STREQUAL "greenplum_programs")
            set(options --deny-javascript)
        endif()
        add_test(NAME pdp.${mode}.${name}
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/native_decisions.py"
                    $<TARGET_FILE:ranger-engine-probe> "${fixture}" ${options})
        set_tests_properties(pdp.${mode}.${name} PROPERTIES
            ENVIRONMENT "TZ=UTC;ICU_TIMEZONE_FILES_DIR=${zone_dir};RANGER_TEST_COMPILED=${compiled}")
    endforeach()
endforeach()

if(SDP_AUTHZ_WITH_RUNTIME)
    add_subdirectory(../gp6 gp6)
endif()
